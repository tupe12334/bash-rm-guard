//! The only rule: a recursive or forced `rm` whose target can become empty or
//! the root, because a variable or a command substitution in it is empty.

use tree_sitter::Node;

use crate::shell;

/// The denial message for the first offending `rm`, or `None` when none offends.
pub(crate) fn check(script: &str) -> Option<String> {
    let tree = shell::parse(script)?;
    shell::commands(&tree)
        .into_iter()
        .find_map(|call| violation(call, script))
}

fn violation(call: Node, script: &str) -> Option<String> {
    let name = call.child_by_field_name("name")?;
    if basename(&literal(name, script)?) != "rm" {
        return None;
    }

    let mut cursor = call.walk();
    let args: Vec<Node> = call
        .children_by_field_name("argument", &mut cursor)
        .collect();
    let (forced, operands) = split(&args, script);
    if !forced {
        return None;
    }

    operands.into_iter().find_map(|operand| {
        if !risky(operand, script) {
            return None;
        }
        let unguarded: Vec<Node> = expansions(operand)
            .into_iter()
            .filter(|node| !guarded(*node, script))
            .collect();
        let command = &script[call.byte_range()];
        let path = &script[operand.byte_range()];
        Some(match rewrite(operand, &unguarded, script) {
            Some(fixed) => format!(
                "Dangerous rm operation on possibly-empty variable path: {path} in `{command}` \
                 (rewrite it as {fixed} or use a literal path)."
            ),
            None => format!(
                "Dangerous rm operation on possibly-empty path: {path} in `{command}` (use a \
                 literal path)."
            ),
        })
    })
}

/// Whether `rm` has `-r`, `-R`, `-f`, `--recursive` or `--force`, and its
/// operands. A word with an expansion is never an option.
fn split<'a>(args: &[Node<'a>], script: &str) -> (bool, Vec<Node<'a>>) {
    let mut forced = false;
    let mut ended = false;
    let mut operands = Vec::new();
    for arg in args {
        let text = literal(*arg, script);
        match text.as_deref() {
            Some("--") if !ended => ended = true,
            Some(text) if !ended && text.starts_with("--") => {
                forced |= matches!(text, "--recursive" | "--force");
            }
            Some(text) if !ended && text.len() > 1 && text.starts_with('-') => {
                forced |= text[1..].chars().any(|c| matches!(c, 'r' | 'R' | 'f'));
            }
            _ => operands.push(*arg),
        }
    }
    (forced, operands)
}

/// True when the operand starts with an unguarded command substitution, or with
/// an unguarded variable that is followed by `/`. Claude Code 2.1.325 uses the
/// same test: such a target becomes `/`, `/*` or a top-level path when empty.
fn risky(operand: Node, script: &str) -> bool {
    let quote = usize::from(script[operand.byte_range()].starts_with('"'));
    let start = operand.start_byte() + quote;
    let Some(lead) = expansions(operand)
        .into_iter()
        .find(|node| node.start_byte() == start)
    else {
        return false;
    };
    if guarded(lead, script) {
        return false;
    }
    match lead.kind() {
        "command_substitution" => true,
        "simple_expansion" | "expansion" => {
            let rest = &script[lead.end_byte()..];
            rest.strip_prefix('"').unwrap_or(rest).starts_with('/')
        }
        _ => false,
    }
}

/// The text of a word without quotes, or `None` when it has an expansion.
fn literal(node: Node, script: &str) -> Option<String> {
    if !expansions(node).is_empty() {
        return None;
    }
    Some(
        script[node.byte_range()]
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '\\'))
            .collect(),
    )
}

fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The expansion and substitution nodes in `node`, in source order. It does
/// not look inside one of them.
fn expansions(node: Node) -> Vec<Node> {
    let mut found = Vec::new();
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        match current.kind() {
            "simple_expansion" | "expansion" | "command_substitution" | "arithmetic_expansion" => {
                found.push(current)
            }
            _ => {
                let mut cursor = current.walk();
                let children: Vec<Node> = current.children(&mut cursor).collect();
                stack.extend(children.into_iter().rev());
            }
        }
    }
    found
}

/// True for `${NAME:?...}`. The `:?` makes an empty value an error.
fn guarded(node: Node, script: &str) -> bool {
    let text = &script[node.byte_range()];
    let Some(rest) = text.strip_prefix("${") else {
        return false;
    };
    let name = identifier(rest);
    !name.is_empty() && rest[name.len()..].starts_with(":?")
}

/// The leading run of letters, digits and underscores.
fn identifier(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// The operand with each unguarded expansion made `${NAME:?}`. `None` when an
/// expansion has no name, such as a command substitution.
fn rewrite(operand: Node, unguarded: &[Node], script: &str) -> Option<String> {
    let mut out = String::new();
    let mut at = operand.start_byte();
    for node in unguarded {
        let text = &script[node.byte_range()];
        let name = match node.kind() {
            "simple_expansion" => text.strip_prefix('$')?,
            "expansion" => identifier(text.strip_prefix("${")?),
            _ => return None,
        };
        if name.is_empty() || identifier(name) != name {
            return None;
        }
        out.push_str(&script[at..node.start_byte()]);
        out.push_str(&format!("${{{name}:?}}"));
        at = node.end_byte();
    }
    out.push_str(&script[at..operand.end_byte()]);
    Some(out)
}

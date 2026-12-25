//! Rule 1: an `rm` whose target can become empty or
//! the root, because a variable or a command substitution in it is empty.

use std::ops::Range;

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
    if basename(&literal(&[name], script)?) != "rm" {
        return None;
    }

    let mut cursor = call.walk();
    let args: Vec<Node> = call
        .children_by_field_name("argument", &mut cursor)
        .collect();
    let operands = operands(&args, script);

    operands.into_iter().find_map(|operand| {
        if !risky(&operand, script) {
            return None;
        }
        let unguarded: Vec<Node> = expansions(&operand, script)
            .into_iter()
            .filter(|node| !guarded(*node, script))
            .collect();
        let command = &script[call.byte_range()];
        let path = &script[span(&operand)];
        Some(match rewrite(&operand, &unguarded, script) {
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

/// The words that are not options. A word with an expansion is never an option.
/// The grammar can split one word into adjacent argument nodes, so touching
/// nodes are joined again.
pub(crate) fn operands<'a>(args: &[Node<'a>], script: &str) -> Vec<Vec<Node<'a>>> {
    let mut words: Vec<Vec<Node<'a>>> = Vec::new();
    for arg in args {
        match words.last_mut().filter(|word| {
            word.last()
                .is_some_and(|prev| prev.end_byte() == arg.start_byte())
        }) {
            Some(word) => word.push(*arg),
            None => words.push(vec![*arg]),
        }
    }
    let mut ended = false;
    let mut operands = Vec::new();
    for word in words {
        match literal(&word, script).as_deref() {
            Some("--") if !ended => ended = true,
            Some(text) if !ended && text.len() > 1 && text.starts_with('-') => {}
            _ => operands.push(word),
        }
    }
    operands
}

/// True when the operand starts with an unguarded command substitution, or with
/// an unguarded variable that is followed by `/`. Claude Code 2.1.325 uses the
/// same test: such a target becomes `/`, `/*` or a top-level path when empty.
fn risky(operand: &[Node], script: &str) -> bool {
    let start = span(operand).start;
    let quote = usize::from(script[start..].starts_with('"'));
    let start = start + quote;
    let Some(lead) = expansions(operand, script)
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
        "simple_expansion" | "expansion" | "$" => {
            let rest = &script[variable_end(lead, script)..];
            rest.strip_prefix('"').unwrap_or(rest).starts_with('/')
        }
        _ => false,
    }
}

/// The text of a word without quotes, or `None` when it has an expansion.
pub(crate) fn literal(word: &[Node], script: &str) -> Option<String> {
    if !expansions(word, script).is_empty() {
        return None;
    }
    Some(
        script[span(word)]
            .chars()
            .filter(|c| !matches!(c, '"' | '\'' | '\\'))
            .collect(),
    )
}

/// The bytes from the start of the first node to the end of the last node.
pub(crate) fn span(word: &[Node]) -> Range<usize> {
    word[0].start_byte()..word[word.len() - 1].end_byte()
}

pub(crate) fn basename(word: &str) -> &str {
    word.rsplit('/').next().unwrap_or(word)
}

/// The expansion and substitution nodes in `nodes`, in source order. It does
/// not look inside one of them.
fn expansions<'t>(nodes: &[Node<'t>], script: &str) -> Vec<Node<'t>> {
    let mut found = Vec::new();
    let mut stack: Vec<Node<'t>> = nodes.iter().rev().copied().collect();
    while let Some(current) = stack.pop() {
        match current.kind() {
            "simple_expansion" | "expansion" | "command_substitution" | "arithmetic_expansion" => {
                found.push(current)
            }
            "$" if !identifier(&script[current.end_byte()..]).is_empty() => found.push(current),
            _ => {
                let mut cursor = current.walk();
                let children: Vec<Node> = current.children(&mut cursor).collect();
                stack.extend(children.into_iter().rev());
            }
        }
    }
    found
}

/// The end of a variable node. A bare `$` that the grammar split from its
/// name ends after that name.
fn variable_end(node: Node, script: &str) -> usize {
    match node.kind() {
        "$" => node.end_byte() + identifier(&script[node.end_byte()..]).len(),
        _ => node.end_byte(),
    }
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
pub(crate) fn identifier(text: &str) -> &str {
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(text.len());
    &text[..end]
}

/// The operand with each unguarded expansion made `${NAME:?}`. `None` when an
/// expansion has no name, such as a command substitution. An unquoted expansion
/// gets quotes, as in the Claude Code message.
fn rewrite(operand: &[Node], unguarded: &[Node], script: &str) -> Option<String> {
    let mut out = String::new();
    let mut at = span(operand).start;
    for node in unguarded {
        let end = variable_end(*node, script);
        let text = &script[node.start_byte()..end];
        let name = match node.kind() {
            "simple_expansion" | "$" => text.strip_prefix('$')?,
            "expansion" => identifier(text.strip_prefix("${")?),
            _ => return None,
        };
        if name.is_empty() || identifier(name) != name {
            return None;
        }
        out.push_str(&script[at..node.start_byte()]);
        let quoted = node
            .parent()
            .is_some_and(|parent| parent.kind() == "string");
        let quote = if quoted { "" } else { "\"" };
        out.push_str(&format!("{quote}${{{name}:?}}{quote}"));
        at = end;
    }
    out.push_str(&script[at..span(operand).end]);
    Some(out)
}

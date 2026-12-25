//! Rule 1b: Claude Code also splits the raw command at `;`, `|`, `&` and line
//! breaks, with no regard for quotes, and asks for approval when a part reads
//! as an `rm` of a path such as `$X/*`.

use crate::{rm::identifier, shell};

/// Words that can come before the command name in a part.
const SKIP: &[&str] = &[
    "do", "then", "else", "elif", "if", "while", "until", "!", "coproc", "sudo", "doas", "exec",
    "command", "env", "nice", "nohup", "busybox", "time", "timeout", "stdbuf", "setsid", "ionice",
    "pkexec", "runuser", "eval", "xargs",
];

pub(crate) fn check(script: &str) -> Option<String> {
    without_heredocs(script)?
        .split([';', '|', '&', '\n', '\r'])
        .find_map(violation)
}

fn violation(part: &str) -> Option<String> {
    let part = part.trim_start_matches([' ', '\t', '(', '{']).trim_end();
    let mut words = part.split_whitespace().skip_while(|word| {
        SKIP.contains(word)
            || word.starts_with('-')
            || word.starts_with(|c: char| c.is_ascii_digit())
            || word
                .split_once('=')
                .is_some_and(|(name, _)| !name.is_empty() && identifier(name) == name)
    });
    let name = words.next()?.trim_start_matches('\\');
    if !matches!(name.rsplit('/').next(), Some("rm" | "rmdir")) {
        return None;
    }
    let path = words.find(|word| rootable(word))?;
    Some(format!(
        "Dangerous rm operation on possibly-empty variable path: {path} in `{part}`. Claude Code \
         reads this text as an rm, also inside quotes. Put the text in a file with the Write tool, \
         or use a literal path."
    ))
}

/// True for `$X/`, `${X}/*` and the like: the root or `/*` when `X` is empty.
fn rootable(word: &str) -> bool {
    let quotes = ['"', '\''];
    let Some(rest) = word.trim_start_matches(quotes).strip_prefix('$') else {
        return false;
    };
    let braced = rest.strip_prefix('{');
    let body = braced.unwrap_or(rest);
    let mut len = identifier(body).len();
    if len == 0 && body.starts_with(['@', '*', '!']) {
        len = 1;
    }
    if len == 0 {
        return false;
    }
    let mut after = &body[len..];
    if braced.is_some() {
        // `${X:?}` does not match here, so a guard passes.
        let after_default = after.strip_prefix(":-").or(after.strip_prefix('-'));
        let Some(tail) = after_default.unwrap_or(after).strip_prefix('}') else {
            return false;
        };
        after = tail;
    }
    after
        .trim_start_matches(quotes)
        .trim_start_matches('\\')
        .strip_prefix('/')
        .is_some_and(|next| {
            next.is_empty() || next.starts_with(['*', '?', '[', '{', '$', '/', '"', '\''])
        })
}

/// The script with each heredoc body removed.
fn without_heredocs(script: &str) -> Option<String> {
    let tree = shell::tree(script).ok()?;
    let mut out = String::new();
    let mut at = 0;
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "heredoc_body" {
            out.push_str(&script[at..node.start_byte()]);
            at = node.end_byte();
            continue;
        }
        let mut cursor = node.walk();
        let children: Vec<_> = node.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
    out.push_str(&script[at..]);
    Some(out)
}

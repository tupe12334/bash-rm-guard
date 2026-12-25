//! Rule 3: an `rm` or `rmdir` whose literal target is the current directory of
//! the hook event, or an ancestor of it. A `cd` with one literal operand moves
//! the directory that later commands in the same command line see.

use std::path::{Component, Path, PathBuf};

use tree_sitter::Node;

use crate::{
    rm::{basename, literal, operands, span},
    shell,
};

/// The denial message for the first `rm` or `rmdir` that would remove the
/// directory or one of its ancestors, or `None` when none would.
pub(crate) fn check(script: &str, cwd: &Path) -> Option<String> {
    if !cwd.is_absolute() {
        return None;
    }
    let tree = shell::parse(script)?;
    // shortcut: a cd inside a subshell still moves this directory, upgrade: track subshell scope.
    let mut here = cwd.to_path_buf();
    for call in shell::commands(&tree) {
        let Some(name) = call.child_by_field_name("name") else {
            continue;
        };
        let Some(name) = literal(&[name], script) else {
            continue;
        };
        let mut cursor = call.walk();
        let args: Vec<Node> = call
            .children_by_field_name("argument", &mut cursor)
            .collect();
        let words = operands(&args, script);
        match basename(&name) {
            "cd" => here = moved(&words, script, &here),
            "rm" | "rmdir" => {
                let hit = words
                    .iter()
                    .filter_map(|word| target(word, script, &here))
                    .find(|target| here.starts_with(target) || cwd.starts_with(target));
                if let Some(target) = hit {
                    return Some(message(&target, &script[call.byte_range()]));
                }
            }
            _ => {}
        }
    }
    None
}

/// The directory after a `cd`. A `cd` with no operand goes home. `cd -`, a word
/// with an expansion or a glob, and more than one operand keep the directory.
fn moved(words: &[Vec<Node>], script: &str, here: &Path) -> PathBuf {
    let keep = here.to_path_buf();
    match words {
        [] => home().map(PathBuf::from).unwrap_or(keep),
        [word] if literal(word, script).as_deref() == Some("-") => keep,
        [word] => target(word, script, here).unwrap_or(keep),
        _ => keep,
    }
}

/// The absolute, lexically normal path that a word names from `here`.
fn target(word: &[Node], script: &str, here: &Path) -> Option<PathBuf> {
    Some(normalize(&here.join(expand(word, script)?)))
}

/// The text of a literal word. An unquoted leading `~` or `~/` becomes `HOME`.
/// `None` for an expansion, a glob, an empty word, or `~user`.
fn expand(word: &[Node], script: &str) -> Option<String> {
    let raw = &script[span(word)];
    if raw.contains(['*', '?', '[', '{']) {
        return None;
    }
    let text = literal(word, script)?;
    if !raw.starts_with('~') {
        return (!text.is_empty()).then_some(text);
    }
    let rest = text.strip_prefix('~')?;
    if !(rest.is_empty() || rest.starts_with('/')) {
        return None;
    }
    Some(home()? + rest)
}

/// The `HOME` folder, when it is set.
fn home() -> Option<String> {
    std::env::var("HOME").ok().filter(|home| !home.is_empty())
}

/// Drops `.` and resolves `..` from the text alone, without the file system.
fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            part => out.push(part),
        }
    }
    out
}

/// The denial for `target`. It says how to leave the directory, and what to do
/// when the shell returns to the old directory.
fn message(target: &Path, command: &str) -> String {
    let advice = match target.parent() {
        Some(parent) => format!(
            "Run `cd {}` alone as its own Bash call, then run the rm in a second call. If the \
             rm is denied again, leave the directory in place.",
            parent.display()
        ),
        None => "Leave the directory in place.".to_string(),
    };
    format!(
        "Dangerous rm operation on working directory or its ancestor: {} in `{command}`. {advice}",
        target.display()
    )
}

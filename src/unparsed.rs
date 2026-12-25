//! Rule 2: a command that the bash grammar cannot parse, and that bash rejects.
//! Claude Code asks for approval for such a command, so the hook denies it.

use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::shell;

const MESSAGE: &str = "Command not parsed: bash cannot parse this command, so it would fail. Check \
    it with `bash -n`. A line cannot start with `|`: end the line before it with `|`, or put the \
    lines in a script file.";

/// How long `bash -n` may run before the command is let through.
const LIMIT: Duration = Duration::from_secs(2);

const SHAPE_MESSAGE: &str = "Command not checked: a command substitution runs a subshell after \
    `||` or `&&`, and the approval check asks for it. Put the lines in a script file and run it, \
    or split the command.";

/// The denial message for a command that Claude Code asks about, or `None`.
/// Two forms are denied: a command substitution whose list holds a subshell (seen
/// in the owner's prompts), and a command that the tree and `bash -n` both reject.
pub(crate) fn check(script: &str) -> Option<String> {
    let tree = shell::tree(script)?;
    if has_subshell_list_in_substitution(&tree) {
        return Some(SHAPE_MESSAGE.to_owned());
    }
    if !tree.root_node().has_error() {
        return None;
    }
    rejected(script).then(|| MESSAGE.to_owned())
}

/// True when a `command_substitution` holds a `list` (`||` or `&&`) with a `subshell` in it.
fn has_subshell_list_in_substitution(tree: &tree_sitter::Tree) -> bool {
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "command_substitution" {
            let mut cursor = node.walk();
            let lists: Vec<_> = node
                .named_children(&mut cursor)
                .filter(|child| child.kind() == "list")
                .collect();
            for list in lists {
                let mut inner = list.walk();
                if list
                    .named_children(&mut inner)
                    .any(|child| child.kind() == "subshell")
                {
                    return true;
                }
            }
        }
        let mut cursor = node.walk();
        stack.extend(node.children(&mut cursor));
    }
    false
}

/// True when `bash -n` rejects the script, or when bash is older than 4 and `zsh -n` does.
/// macOS /bin/bash is 3.2 and accepts some commands that Claude Code rejects.
fn rejected(script: &str) -> bool {
    rejected_by("bash", &["--norc", "--noprofile", "-n"], script)
        || (bash_is_older_than_4() && rejected_by("zsh", &["-f", "-n"], script))
}

/// True when `bash --version` reports a major version below 4. Any failure gives false.
fn bash_is_older_than_4() -> bool {
    let Ok(out) = Command::new("bash")
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
    else {
        return false;
    };
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .and_then(|line| line.split("version ").nth(1))
        .and_then(|version| version.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|major| major < 4)
}

/// True only when `program` ran, exited nonzero, and finished within `LIMIT`.
/// Every other outcome, such as a missing program, gives no opinion.
fn rejected_by(program: &str, args: &[&str], script: &str) -> bool {
    let Ok(mut child) = Command::new(program)
        .args(args)
        // A non-interactive shell reads these at startup, which would run code.
        // zsh reads ZDOTDIR for its rc files. `-f` skips them, but /etc/zshenv still runs.
        .env_remove("BASH_ENV")
        .env_remove("ENV")
        .env_remove("ZDOTDIR")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    if let Some(mut stdin) = child.stdin.take() {
        // A thread: a large script must not block this one while bash waits.
        let input = script.to_owned();
        thread::spawn(move || {
            let _ = stdin.write_all(input.as_bytes());
        });
    }
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().is_some_and(|code| code != 0),
            Ok(None) if start.elapsed() < LIMIT => thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

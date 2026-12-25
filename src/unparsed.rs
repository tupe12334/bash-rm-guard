//! Rule 2: a command that the bash grammar cannot parse, and that bash rejects.
//! Claude Code asks for approval for such a command, so the hook denies it.

use std::io::{self, Write};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::{Error, shell};

const MESSAGE: &str = "Command not parsed: bash cannot parse this command, so it would fail. Check \
    it with `bash -n`. A line cannot start with `|`: end the line before it with `|`, or put the \
    lines in a script file.";

/// How long `bash -n` may run before it is stopped and reported.
const LIMIT: Duration = Duration::from_secs(2);

const SHAPE_MESSAGE: &str = "Command not checked: a command substitution runs a subshell after \
    `||` or `&&`, and the approval check asks for it. Put the lines in a script file and run it, \
    or split the command.";

/// The denial message for a command that Claude Code asks about, or `None`.
/// Two forms are denied: a command substitution whose list holds a subshell (seen
/// in the owner's prompts), and a command that the tree and `bash -n` both reject.
pub(crate) fn check(script: &str) -> Result<Option<String>, Error> {
    let tree = shell::tree(script)?;
    if has_subshell_list_in_substitution(&tree) {
        return Ok(Some(SHAPE_MESSAGE.to_owned()));
    }
    if !tree.root_node().has_error() {
        return Ok(None);
    }
    Ok(rejected(script)?.then(|| MESSAGE.to_owned()))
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
fn rejected(script: &str) -> Result<bool, Error> {
    Ok(
        rejected_by("bash", &["--norc", "--noprofile", "-n"], script)?
            || (bash_is_older_than_4()? && rejected_by("zsh", &["-f", "-n"], script)?),
    )
}

/// True when `bash --version` reports a major version below 4.
fn bash_is_older_than_4() -> Result<bool, Error> {
    let out = Command::new("bash")
        .arg("--version")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|source| Error::Shell {
            program: "bash",
            source,
        })?;
    Ok(String::from_utf8_lossy(&out.stdout)
        .lines()
        .next()
        .and_then(|line| line.split("version ").nth(1))
        .and_then(|version| version.split('.').next()?.parse::<u32>().ok())
        .is_some_and(|major| major < 4))
}

/// True when `program` exited nonzero. An error when it did not run to its end
/// within `LIMIT`.
fn rejected_by(program: &'static str, args: &[&str], script: &str) -> Result<bool, Error> {
    let failed = |source| Error::Shell { program, source };
    let mut child = Command::new(program)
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
        .map_err(failed)?;
    // A thread: a large script must not block this one while bash waits.
    let writer = child.stdin.take().map(|mut stdin| {
        let input = script.to_owned();
        thread::spawn(move || stdin.write_all(input.as_bytes()))
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < LIMIT => thread::sleep(Duration::from_millis(5)),
            outcome => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(failed(outcome.err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "no answer in time")
                })));
            }
        }
    };
    match status.code() {
        None => Err(failed(io::Error::other("stopped by a signal"))),
        // A rejecting shell can exit before it reads all input, so only an
        // accept needs a complete write.
        Some(0) => match writer.map(thread::JoinHandle::join) {
            Some(Ok(Err(source))) => Err(failed(source)),
            _ => Ok(false),
        },
        Some(_) => Ok(true),
    }
}

//! Rule 2: a command that the bash grammar cannot parse. Claude Code asks for
//! approval for such a command, so the hook denies it and says how to rewrite it.

use crate::shell;

const MESSAGE: &str = "Command not parsed: the shell may read this command differently than it \
    was parsed. Put the lines in a script file and run it, or pass values to jq with --arg and \
    a single-quoted filter.";

/// The denial message when the tree has a syntax error, or `None`.
pub(crate) fn check(script: &str) -> Option<String> {
    let tree = shell::tree(script)?;
    tree.root_node().has_error().then(|| MESSAGE.to_owned())
}

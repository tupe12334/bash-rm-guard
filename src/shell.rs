//! Parses a shell command with the bash grammar and lists its simple commands.

use tree_sitter::{Node, Parser, Tree};

use crate::Error;

/// Parse `script`, with or without syntax errors.
pub(crate) fn tree(script: &str) -> Result<Tree, Error> {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_bash::LANGUAGE.into())
        .map_err(|_| Error::Parser)?;
    parser.parse(script, None).ok_or(Error::Parser)
}

/// Parse `script`. `None` when the grammar finds a syntax error.
pub(crate) fn parse(script: &str) -> Option<Tree> {
    let tree = tree(script).ok()?;
    (!tree.root_node().has_error()).then_some(tree)
}

/// Every `command` node, in source order.
pub(crate) fn commands(tree: &Tree) -> Vec<Node<'_>> {
    let mut found = Vec::new();
    // An explicit stack: a long `a && b && ...` chain nests deeply.
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        if node.kind() == "command" {
            found.push(node);
        }
        let mut cursor = node.walk();
        let children: Vec<Node> = node.children(&mut cursor).collect();
        stack.extend(children.into_iter().rev());
    }
    found
}

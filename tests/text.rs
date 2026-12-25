//! The rule on raw text parts. The commands are only parsed, never run.

use bash_rm_guard::check;

#[test]
fn denies_an_rm_that_follows_a_separator_inside_quotes() {
    for command in [
        r#"echo '{"command":"S=/tmp/x; rm -rf $S/*.log"}}' | bash -c "$h""#,
        r#"git commit -m "x; rm -rf $S/""#,
        r#"printf '%s' 'a && sudo rm -rf "${S}"/*'"#,
        "echo 'a\nrm $1/*'",
    ] {
        assert!(check(command).is_some(), "expected a deny for: {command}");
    }
}

#[test]
fn allows_text_that_claude_code_does_not_read_as_a_root_rm() {
    for command in [
        r#"echo 'rm -rf $S/*'"#,
        r#"echo 'x; rm -rf ${S:?}/*'"#,
        r#"echo 'x; rm -rf /tmp/y/*'"#,
        r#"echo 'x; rm -rf $S/build'"#,
        "cat > n.md <<'EOF'\nx; rm -rf $S/*\nEOF",
    ] {
        assert!(check(command).is_none(), "expected an allow for: {command}");
    }
}

//! The rm rule on command text. The commands are only parsed, never run.

use bash_rm_guard::check;

fn denied(command: &str) -> String {
    check(command).unwrap_or_else(|| panic!("expected a deny for: {command}"))
}

fn allowed(command: &str) {
    assert!(
        check(command).is_none(),
        "expected an allow for: {command} ({:?})",
        check(command)
    );
}

#[test]
fn denies_a_loop_with_an_unguarded_variable() {
    let message = denied(r#"for d in a b; do [ -d "$B/$d" ] && rm -rf "$B/$d"; done"#);
    assert!(
        message.starts_with(
            r#"Dangerous rm operation on possibly-empty variable path: "$B/$d" in `rm -rf "$B/$d"`"#
        ),
        "{message}"
    );
    assert!(
        message.contains(r#"rewrite it as "${B:?}/${d:?}" or use a literal path"#),
        "{message}"
    );
}

#[test]
fn denies_when_the_variable_is_set_in_the_same_command() {
    denied(r#"B=/tmp/x; for d in a b; do rm -rf "$B/$d"; done"#);
}

#[test]
fn denies_home_in_a_recursive_rm() {
    let message = denied(r#"rm -rf "$HOME/.cache/x/y""#);
    assert!(
        message.contains(r#"rewrite it as "${HOME:?}/.cache/x/y""#),
        "{message}"
    );
}

#[test]
fn denies_a_command_substitution_with_a_literal_path_hint() {
    let message = denied(r#"rm -rf "$(dirname $(find /var/folders -name r | head -1))""#);
    assert!(
        message.starts_with("Dangerous rm operation on possibly-empty path:"),
        "{message}"
    );
    assert!(message.contains("use a literal path"), "{message}");
}

#[test]
fn denies_home_after_a_list_and_a_redirect() {
    denied(r#"ls -d ~/x; rm -rf "$HOME/.cache/x/registry-868"; echo rm=$?"#);
}

#[test]
fn denies_a_substitution_after_cd_with_a_redirect() {
    denied(
        r#"cd ~ && rm -rf "$(dirname $(find /var/folders -maxdepth 6 -name r | head -1))" 2>/dev/null; echo ok"#,
    );
}

#[test]
fn denies_rm_in_a_pipeline() {
    denied(r#"true | rm -rf "$x/a""#);
}

#[test]
fn denies_rm_in_a_subshell() {
    denied(r#"(rm -r "$x/a")"#);
}

#[test]
fn denies_rm_after_and_with_long_force() {
    denied(r#"true && rm --force "$x/a""#);
}

#[test]
fn denies_rm_with_end_of_options_marker() {
    denied(r#"rm -rf -- "$x/a""#);
}

#[test]
fn denies_an_unquoted_variable_after_combined_flags() {
    denied("rm -fR $x/a");
}

#[test]
fn denies_rm_inside_a_command_substitution() {
    denied(r#"echo $(rm -rf "$x/a")"#);
}

#[test]
fn denies_the_owner_cases() {
    for command in [
        r#"rm -rf "$B/$d""#,
        r#"rm -rf "$HOME/.cache/x/y""#,
        r#"rm -rf "$X/""#,
        r#"rm -rf "$X"/y"#,
        "rm -rf $X/*",
        r#"rm -rf "${X}/a""#,
        r#"rm -rf "${X:-}/a""#,
        r#"rm -rf /ok "$X/a""#,
        r#"rm -rf "$1/a""#,
        r#"rm -rf "$(dirname a)""#,
        "rm -rf `pwd`/x",
    ] {
        denied(command);
    }
}

#[test]
fn allows_the_owner_cases() {
    for command in [
        r#"rm -f "$f""#,
        r#"rm -rf "$X""#,
        r#"rm -rf "/home/x/$y""#,
        "rm -f build/$x.o",
        r#"rm -rf "${X:?}/$Y""#,
        r#"rm -f "$tmp.log""#,
    ] {
        allowed(command);
    }
}

#[test]
fn rewrites_only_the_variables_of_the_operand() {
    let message = denied(r#"rm -rf "$X/a""#);
    assert!(message.contains(r#"rewrite it as "${X:?}/a""#), "{message}");
}

#[test]
fn denies_a_default_value_that_is_not_a_guard() {
    denied(r#"rm -rf "${B:-/tmp}/x""#);
}

#[test]
fn denies_a_braced_variable_without_a_guard() {
    let message = denied(r#"rm -rf "${B}/x""#);
    assert!(message.contains(r#"rewrite it as "${B:?}/x""#), "{message}");
}

#[test]
fn allows_guarded_variables() {
    allowed(r#"rm -rf "${B:?}/${d:?}""#);
    allowed("rm -rf ${B:?}/x");
    allowed(r#"rm -rf "${B:?}" "/home/x""#);
}

#[test]
fn allows_a_literal_absolute_path() {
    allowed("rm -rf /home/ofek/.cache/x/y");
}

#[test]
fn denies_a_non_forced_rm() {
    denied(r#"rm "$B/$d""#);
    denied(r#"rm -- "$B/$d""#);
    denied(r#"rm -i "$B/$d""#);
}

#[test]
fn quotes_each_unquoted_variable_in_the_rewrite() {
    assert_eq!(
        denied("rm $sha/$s-$w.png"),
        r#"Dangerous rm operation on possibly-empty variable path: $sha/$s-$w.png in `rm $sha/$s-$w.png` (rewrite it as "${sha:?}"/"${s:?}"-"${w:?}".png or use a literal path)."#
    );
}

#[test]
fn checks_words_that_the_grammar_splits() {
    denied(r#"rm -rf "$a/$s-1""#);
    denied("rm $a/$b");
    allowed(r#"rm -rf "${a:?}"/"${s:?}"-x"#);
}

#[test]
fn allows_the_text_inside_a_quoted_string() {
    allowed(r#"echo 'rm -rf "$B/$d"'"#);
    allowed(r#"git commit -m "never run rm -rf \"$B/$d\"""#);
}

#[test]
fn allows_the_text_inside_a_heredoc() {
    allowed("cat > note.md <<'EOF'\nrm -rf \"$B/$d\"\nEOF");
}

#[test]
fn allows_a_command_that_is_not_rm() {
    allowed(r#"ls "$B/$d""#);
}

#[test]
fn allows_forms_that_are_not_covered() {
    allowed(r#"sudo rm -rf "$B/$d""#);
    allowed(r#"printf x | xargs rm -rf "$B""#);
    allowed(r#"find . -exec rm -rf "$B/{}" ;"#);
    allowed(r#"bash -c 'rm -rf "$B/$d"'"#);
}

#[test]
fn allows_a_command_that_cannot_be_parsed() {
    allowed(r#"rm -rf "$x" )("#);
}

#[test]
fn denies_a_glob_under_a_variable_at_the_end_of_a_long_command() {
    let message = denied(
        r#"S=/tmp/x; ssh a@b 'echo ok'; timeout 4 bash -c '</dev/tcp/1.2.3.4/1' 2>/dev/null || echo "closed"; rm -rf $S/prow $S/caddy_* $S/*.log"#,
    );
    assert!(message.contains(r#""${S:?}"/prow"#), "{message}");
    denied("rm -rf $S/*.log");
}

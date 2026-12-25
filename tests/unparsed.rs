//! Rule 2 on command text: a command that the bash grammar cannot parse.
//! The commands are only parsed, never run.

use bash_rm_guard::check_unparsed;

fn denied(command: &str) {
    assert!(
        check_unparsed(command).unwrap().is_some(),
        "expected a deny for: {command}"
    );
}

fn allowed(command: &str) {
    assert!(
        check_unparsed(command).unwrap().is_none(),
        "expected an allow for: {command}"
    );
}

#[test]
fn denies_the_owner_case() {
    denied(
        r####"ME="$(gh api user --jq .login)"
HEAD="$(gh pr view 1018 --json headRefOid --jq .headRefOid)"
PUSHED="$(gh api --paginate repos/o/r/events --jq ".[] | select(
  .type == \"PushEvent\" and .payload.head == \"$HEAD\") | .created_at"
  | sort | tail -1)"
gh pr view 1018 --json comments --jq "[.comments[] | select(
  .author.login == \"$ME\" and (.body | startswith(\"Product fit:\"))
  )] | last | {verdict: .body, at: .createdAt}""####,
    );
}

#[test]
fn denies_the_smallest_form() {
    denied("a\n| b");
}

#[test]
fn denies_a_pipe_line_inside_a_substitution() {
    denied("X=\"$(cmd\n| sort)\"");
}

#[test]
fn denies_a_command_that_is_not_valid_bash() {
    denied(r#"rm -rf "$x" )("#);
}

#[test]
fn denies_a_substitution_with_a_subshell_after_or() {
    denied("echo $(true || (date +%s))");
    denied("echo $(( $(true || (date +%s | true)) + 600 ))");
    denied("echo $(cat /dev/null 2>/dev/null || (date +%s | tee /dev/null))");
}

#[test]
fn allows_substitutions_without_a_subshell_list() {
    allowed("echo $(true || date +%s)");
    allowed("echo $( (date +%s) )");
    allowed("echo $(( (1 + 2) * 3 ))");
    allowed("echo $(( $(date +%s) + 600 ))");
}

#[test]
fn allows_valid_bash_that_the_tree_reports_as_an_error() {
    allowed("exec 3<>/dev/tcp/host/80; printf x >&3");
}

#[test]
fn allows_valid_commands_with_heredocs_quotes_and_filters() {
    for command in [
        "bash /home/me/scripts/posted-fit.sh 1018",
        "gh api repos/o/r/events > /tmp/e.json\njq -r --arg head \"$HEAD\" '.[] | select(.type == \"PushEvent\" and .payload.head == $head) | .created_at' /tmp/e.json",
        "cat > note.md <<'EOF'\nrm -rf \"$B/$d\"\nEOF",
        "gh pr comment 5 -b \"$(cat <<'EOF'\nhello\nEOF\n)\"",
        "git commit -m \"never run rm -rf \\\"$B/$d\\\"\"",
        "echo 'rm -rf \"$B/$d\"'",
        "case \"$x\" in a) echo a;; *) echo b;; esac",
        "arr=(one two \"three four\"); echo \"${arr[@]}\"; echo \"${#arr[0]}\"",
        "if [[ -n \"$x\" && $y == foo* ]]; then echo yes; fi",
        "jq -r --arg h \"$HEAD\" '.[] | select(.head == $h) | .at' /tmp/e.json",
        "cat <<EOF\nhello \"$USER\"\nEOF",
        "cat <<'EOF' > out.txt\nline with 'quotes' and $x\nEOF",
        "gh pr view 5 --json title --jq \".title\"",
        "gh api repos/o/r/pulls --jq '.[] | {n: .number, t: .title}'",
        "for f in *.txt; do echo \"$f\"; done",
        "while read -r line; do echo \"$line\"; done < file.txt",
        "f() { echo \"$1\"; }; f hi",
        "x=$(printf \"%s\\n\" a b | sort | head -1)",
        "echo \"$(date +%F)\" | tee log.txt",
        "diff <(sort a) <(sort b)",
        "test -f \"$HOME/.config\" && echo ok || echo no",
        "echo ${x:-default} ${y//a/b}",
        "grep -E \"^a|b$\" file | wc -l",
        "printf \"%s\\n\" \"$@\" | xargs -0 -I{} echo {}",
        "python3 - <<'PY'\nprint(\"hi\")\nPY",
        "echo a &&\n  echo b ||\n  echo c",
        "cmd1 \\\n  --flag value",
        "a |\nb",
        "a\n> f",
        "echo \"multi\nline\nstring\"",
        "gh pr list --json number,title --jq 'map(select(.title | test(\"fix\")))'",
        "ls -la \"$(dirname \"$0\")\"",
    ] {
        allowed(command);
    }
}

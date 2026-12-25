//! The rm rule on the working directory. The commands are only parsed, never run.

use std::path::Path;

use bash_rm_guard::check_cwd;

const SEEN: &str = "/home/u/.cache/public-post-brew/try.WWYY/rein/examples";

fn denied(cwd: &str, command: &str) -> String {
    check_cwd(command, Path::new(cwd))
        .unwrap_or_else(|| panic!("expected a deny in {cwd} for: {command}"))
}

fn allowed(cwd: &str, command: &str) {
    assert!(
        check_cwd(command, Path::new(cwd)).is_none(),
        "expected an allow in {cwd} for: {command}"
    );
}

#[test]
fn denies_an_ancestor_of_the_working_directory_with_the_steps() {
    let message = denied(SEEN, "rm -rf /home/u/.cache/public-post-brew/try.WWYY");
    assert!(
        message.starts_with(
            "Dangerous rm operation on working directory or its ancestor: \
             /home/u/.cache/public-post-brew/try.WWYY in `rm -rf /home/u/.cache/public-post-brew/try.WWYY`"
        ),
        "{message}"
    );
    assert!(
        message.contains("Run `cd /home/u/.cache/public-post-brew` alone as its own Bash call"),
        "{message}"
    );
    assert!(
        message.contains("leave the directory in place"),
        "{message}"
    );
}

#[test]
fn denies_the_working_directory_itself() {
    denied("/work/app", "rm -rf .");
    denied("/work/app", "rmdir ./");
}

#[test]
fn denies_the_parent_of_the_working_directory() {
    denied("/work/app", "rm -rf ..");
    denied("/work/app/src", "rm -r ../");
    denied("/work/app", "rm -rf ../app");
}

#[test]
fn allows_a_sibling_and_a_child() {
    allowed("/work/app", "rm -rf ../other");
    allowed("/work/app", "rm -rf /work/other");
    allowed("/work/app", "rm -rf build");
    allowed("/work/app", "rm -rf /work/app/build/x");
}

#[test]
fn denies_a_cd_to_the_parent_then_the_rm() {
    denied("/work/app/examples", "cd /work && rm -rf app");
}

#[test]
fn denies_a_relative_cd_then_the_rm() {
    denied("/a/b/c/d", "cd ../.. && rm -rf .");
    denied("/a/b/c/d", "cd ../.. && rm -rf c");
    allowed("/a/b/c/d", "cd ../.. && rm -rf x");
}

#[test]
fn a_cd_into_a_child_then_a_rm_of_a_sibling_is_allowed() {
    allowed("/work/app", "cd sub && rm -rf ../other");
}

#[test]
fn a_cd_with_an_expansion_or_a_dash_keeps_the_directory() {
    denied("/work/app/src", "cd \"$X\" && rm -rf ..");
    denied("/work/app/src", "cd - && rm -rf ..");
}

#[test]
fn denies_a_home_path_when_home_holds_the_working_directory() {
    let home = std::env::var("HOME").unwrap();
    denied(&format!("{home}/proj"), "rm -rf ~");
    allowed(&format!("{home}/proj"), "rm -rf \"~\"");
}

#[test]
fn globs_and_expansions_stay_with_the_other_rules() {
    allowed("/work/app", "rm -rf /work/app*");
    allowed("/work/app", "rm -rf .*");
    allowed("/work/app", "rm -rf \"$X\"");
}

#[test]
fn a_relative_working_directory_gives_no_denial() {
    allowed("app", "rm -rf .");
}

#[test]
fn a_command_that_does_not_parse_gives_no_denial() {
    allowed("/work/app", "rm -rf .\n| b");
}

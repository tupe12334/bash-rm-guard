//! Runs the release binary the way Claude Code runs a hook.

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn hook_with_env(payload: &[u8], env: &[(&str, &Path)]) -> (i32, String) {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bash-rm-guard"));
    for (key, value) in env {
        command.env(key, value);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(payload).unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap(),
        String::from_utf8(out.stdout).unwrap(),
    )
}

fn hook(payload: &[u8]) -> (i32, String) {
    hook_with_env(payload, &[])
}

fn bash(command: &str) -> (i32, String) {
    bash_with_env(command, &[])
}

fn bash_with_env(command: &str, env: &[(&str, &Path)]) -> (i32, String) {
    let event = serde_json::json!({
        "session_id": "s",
        "transcript_path": "/dev/null",
        "cwd": "/tmp",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    hook_with_env(event.to_string().as_bytes(), env)
}

/// A fresh, empty folder under the system temp folder.
fn scratch_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bash-rm-guard-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn denies_an_unguarded_rm_with_a_reason() {
    let (code, out) = bash(r#"rm -rf "$HOME/.cache/x/y""#);
    assert_eq!(code, 0);
    assert!(out.contains(r#""permissionDecision":"deny""#), "{out}");
    assert!(out.contains("possibly-empty variable path"), "{out}");
}

#[test]
fn allows_a_guarded_rm_with_no_output() {
    let (code, out) = bash(r#"rm -rf "${B:?}/${d:?}""#);
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
}

#[test]
fn denies_a_command_bash_cannot_parse_with_a_reason() {
    let (code, out) = bash("a\n| b");
    assert_eq!(code, 0);
    assert!(out.contains(r#""permissionDecision":"deny""#), "{out}");
    assert!(out.contains("bash cannot parse this command"), "{out}");
}

#[test]
fn reports_a_tree_error_when_bash_is_not_on_path() {
    let empty = scratch_dir("no-bash");
    let (code, out) = bash_with_env("a\n| b", &[("PATH", &empty)]);
    assert_eq!(code, 1);
    assert!(out.is_empty(), "{out}");
    let _ = std::fs::remove_dir_all(&empty);
}

#[test]
fn never_sources_bash_env_while_checking() {
    let dir = scratch_dir("bash-env");
    let marker = dir.join("marker");
    let env_file = dir.join("env.sh");
    std::fs::write(&env_file, format!("touch '{}'\n", marker.display())).unwrap();
    let (code, _) = bash_with_env("a\n| b", &[("BASH_ENV", &env_file)]);
    assert_eq!(code, 0);
    assert!(!marker.exists(), "BASH_ENV ran during the check");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A folder with a fake bash that reports `version` and accepts, and a fake zsh that rejects.
fn fake_shells(name: &str, version: &str) -> PathBuf {
    let dir = scratch_dir(name);
    let bash_body =
        format!(r#"[ "$1" = --version ] && echo "GNU bash, version {version}(1)-release"; exit 0"#);
    fake_tool(&dir, "bash", &bash_body);
    fake_tool(&dir, "zsh", "exit 1");
    dir
}

/// A PATH with `dir` first, so the hook finds the fake tools before the real ones.
fn path_first(dir: &Path) -> PathBuf {
    PathBuf::from(format!(
        "{}:{}",
        dir.display(),
        std::env::var("PATH").unwrap_or_default()
    ))
}

fn fake_tool(dir: &Path, name: &str, body: &str) {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn denies_what_zsh_rejects_when_bash_is_older_than_4() {
    let dir = fake_shells("old-bash", "3.2.57");
    let path = path_first(&dir);
    let (code, out) = bash_with_env("a\n| b", &[("PATH", &path)]);
    assert_eq!(code, 0);
    assert!(out.contains(r#""permissionDecision":"deny""#), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ignores_what_zsh_rejects_when_bash_is_4_or_newer() {
    let dir = fake_shells("new-bash", "5.2.15");
    let path = path_first(&dir);
    let (code, out) = bash_with_env("a\n| b", &[("PATH", &path)]);
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ignores_other_tools() {
    let event = serde_json::json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": "/tmp/x" },
    });
    let (code, out) = hook(event.to_string().as_bytes());
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
}

#[test]
fn lets_bad_input_through() {
    let (code, out) = hook(b"not json");
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
}

/// Sends a Bash event with `cwd` set, or without the key when `cwd` is `None`.
fn bash_in(command: &str, cwd: Option<&str>) -> (i32, String) {
    let mut event = serde_json::json!({
        "session_id": "s",
        "transcript_path": "/dev/null",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    if let Some(cwd) = cwd {
        event["cwd"] = serde_json::Value::from(cwd);
    }
    hook(event.to_string().as_bytes())
}

#[test]
fn denies_an_rm_of_the_working_directory_ancestor_from_the_event_cwd() {
    let (code, out) = bash_in(
        "rm -rf /home/u/.cache/public-post-brew/try.WWYY",
        Some("/home/u/.cache/public-post-brew/try.WWYY/rein/examples"),
    );
    assert_eq!(code, 0);
    assert!(out.contains(r#""permissionDecision":"deny""#), "{out}");
    assert!(out.contains("working directory or its ancestor"), "{out}");
}

#[test]
fn allows_the_same_rm_when_the_event_has_no_cwd() {
    let (code, out) = bash_in("rm -rf .", None);
    assert_eq!(code, 0);
    assert!(out.is_empty(), "{out}");
}

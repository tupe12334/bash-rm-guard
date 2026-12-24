//! Runs the release binary the way Claude Code runs a hook.

use std::io::Write;
use std::process::{Command, Stdio};

fn hook(payload: &[u8]) -> (i32, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_bash-rm-guard"))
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

fn bash(command: &str) -> (i32, String) {
    let event = serde_json::json!({
        "session_id": "s",
        "transcript_path": "/dev/null",
        "cwd": "/tmp",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    hook(event.to_string().as_bytes())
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

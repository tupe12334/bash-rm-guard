//! Denies a Bash command that runs `rm -r` or `rm -f` on a path that can
//! become empty or the root. Hook input and output go through [`polyhook`].

mod rm;
mod shell;

use std::panic::{AssertUnwindSafe, catch_unwind};

pub use polyhook::{HookEvent, HookEventEvent, HookResponse};

/// The denial message for `command`, or `None` when the command is allowed.
/// A command that cannot be parsed is allowed.
pub fn check(command: &str) -> Option<String> {
    rm::check(command)
}

/// The hook answer for `event`: a deny, or `None` for no opinion.
/// A panic inside the check gives no opinion, never a deny.
pub fn decide(event: &HookEvent) -> Option<HookResponse> {
    if event.event != HookEventEvent::ToolBefore || event.tool.as_deref() != Some("bash") {
        return None;
    }
    let command = event.input.as_ref()?.get("command")?.as_str()?;
    let message = catch_unwind(AssertUnwindSafe(|| check(command))).ok()??;
    Some(HookResponse::block(&message))
}

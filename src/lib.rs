//! Denies a Bash command that runs `rm -r` or `rm -f` on a path that can
//! become empty or the root, a Bash command that the bash grammar cannot
//! parse, and an `rm` or `rmdir` of the working directory or its ancestor.
//! Hook input and output go through [`polyhook`].

mod cwd;
mod rm;
mod shell;
mod text;
mod unparsed;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;

pub use polyhook::{HookEvent, HookEventEvent, HookResponse};

/// The rule 1 denial message for `command`, or `None` when rule 1 allows it.
/// A command that cannot be parsed is allowed by this rule.
pub fn check(command: &str) -> Option<String> {
    rm::check(command).or_else(|| text::check(command))
}

/// The rule 2 denial message for `command`, or `None` when the grammar parses it.
pub fn check_unparsed(command: &str) -> Option<String> {
    unparsed::check(command)
}

/// The rule 3 denial message for `command` run in `cwd`, or `None` when rule 3 allows it.
/// A relative `cwd` gives no denial.
pub fn check_cwd(command: &str, cwd: &Path) -> Option<String> {
    cwd::check(command, cwd)
}

/// The hook answer for `event` run in `cwd`: a deny, or `None` for no opinion.
/// No `cwd` gives no denial from rule 3. A panic inside a check gives no opinion, never a deny.
pub fn decide(event: &HookEvent, cwd: Option<&Path>) -> Option<HookResponse> {
    if event.event != HookEventEvent::ToolBefore || event.tool.as_deref() != Some("bash") {
        return None;
    }
    let command = event.input.as_ref()?.get("command")?.as_str()?;
    let message = catch_unwind(AssertUnwindSafe(|| {
        check(command)
            .or_else(|| check_unparsed(command))
            .or_else(|| cwd.and_then(|cwd| check_cwd(command, cwd)))
    }))
    .ok()??;
    Some(HookResponse::block(&message))
}

//! Denies a Bash command that runs `rm -r` or `rm -f` on a path that can
//! become empty or the root, a Bash command that the bash grammar cannot
//! parse, and an `rm` or `rmdir` of the working directory or its ancestor.
//! Hook input and output go through [`polyhook`].

mod cwd;
mod error;
mod rm;
mod shell;
mod text;
mod unparsed;

use std::panic::{AssertUnwindSafe, catch_unwind, set_hook, take_hook};
use std::path::Path;

pub use error::Error;
pub use polyhook::{HookEvent, HookEventEvent, HookResponse};

/// The rule 1 denial message for `command`, or `None` when rule 1 allows it.
/// A command that cannot be parsed is allowed by this rule.
pub fn check(command: &str) -> Option<String> {
    rm::check(command).or_else(|| text::check(command))
}

/// The rule 2 denial message for `command`, or `None` when the grammar parses it.
/// An error when the check could not run.
pub fn check_unparsed(command: &str) -> Result<Option<String>, Error> {
    unparsed::check(command)
}

/// The rule 3 denial message for `command` run in `cwd`, or `None` when rule 3 allows it.
/// A relative `cwd` gives no denial.
pub fn check_cwd(command: &str, cwd: &Path) -> Option<String> {
    cwd::check(command, cwd)
}

/// The hook answer for `event` run in `cwd`: a deny, or `None` for no opinion.
/// No `cwd` gives no denial from rule 3. An error, such as a panic inside a check,
/// is never a deny, and a deny from another rule wins over it.
pub fn decide(event: &HookEvent, cwd: Option<&Path>) -> Result<Option<HookResponse>, Error> {
    if event.event != HookEventEvent::ToolBefore || event.tool.as_deref() != Some("bash") {
        return Ok(None);
    }
    let Some(command) = event
        .input
        .as_ref()
        .and_then(|input| input.get("command")?.as_str())
    else {
        return Ok(None);
    };
    let message = quiet_catch(|| {
        if let Some(message) = check(command) {
            return Ok(Some(message));
        }
        let unparsed = check_unparsed(command);
        if let Ok(Some(message)) = unparsed {
            return Ok(Some(message));
        }
        match cwd.and_then(|cwd| check_cwd(command, cwd)) {
            Some(message) => {
                // The deny wins, so the failed check only goes to the log.
                if let Err(error) = unparsed {
                    eprintln!("bash-rm-guard: {error}");
                }
                Ok(Some(message))
            }
            None => unparsed,
        }
    })??;
    Ok(message.map(|message| HookResponse::block(&message)))
}

/// Runs `check` and turns a panic into an error. The default panic report is
/// off meanwhile: the error carries the panic text.
fn quiet_catch<T>(check: impl FnOnce() -> T) -> Result<T, Error> {
    let report = take_hook();
    set_hook(Box::new(|_| {}));
    let result = catch_unwind(AssertUnwindSafe(check));
    set_hook(report);
    result.map_err(|panic| {
        let cause = panic
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| panic.downcast_ref::<String>().cloned());
        Error::Panic(cause.unwrap_or_else(|| "no panic text".to_owned()))
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_panic_becomes_an_error_with_its_text() {
        let error = super::quiet_catch::<()>(|| panic!("boom")).unwrap_err();
        assert!(error.to_string().starts_with("a check panicked (boom)"));
    }
}

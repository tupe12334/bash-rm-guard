//! Reads one Claude Code hook event from stdin and answers it. It exits 1, a
//! non-blocking error, when a command could not be checked.

use std::io::Read;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut raw = Vec::new();
    if std::io::stdin().read_to_end(&mut raw).is_err() {
        return ExitCode::SUCCESS;
    }
    let Ok(event) = polyhook::read_from(&mut raw.as_slice()) else {
        return ExitCode::SUCCESS;
    };
    // polyhook does not keep `cwd`, so it is read from the same bytes.
    let cwd = serde_json::from_slice::<serde_json::Value>(&raw)
        .ok()
        .and_then(|value| value.get("cwd")?.as_str().map(PathBuf::from));
    match bash_rm_guard::decide(&event, cwd.as_deref()) {
        // A failed write gives no opinion: the command goes through.
        Ok(Some(response)) => {
            let _ = polyhook::respond(&response);
        }
        Ok(None) => {}
        Err(error) => {
            eprintln!("bash-rm-guard: {error}");
            return ExitCode::from(1);
        }
    }
    ExitCode::SUCCESS
}

//! Reads one Claude Code hook event from stdin and answers it. It always exits 0.

use std::io::Read;
use std::process::ExitCode;

fn main() -> ExitCode {
    let mut raw = Vec::new();
    if std::io::stdin().read_to_end(&mut raw).is_err() {
        return ExitCode::SUCCESS;
    }
    let Ok(event) = polyhook::read_from(&mut raw.as_slice()) else {
        return ExitCode::SUCCESS;
    };
    if let Some(response) = bash_rm_guard::decide(&event) {
        // A failed write gives no opinion: the command goes through.
        let _ = polyhook::respond(&response);
    }
    ExitCode::SUCCESS
}

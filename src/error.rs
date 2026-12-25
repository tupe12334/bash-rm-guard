//! The failures that leave a command unchecked.

use std::fmt;
use std::io;
use std::time::UNIX_EPOCH;

/// Why a check could not run. The command is then not denied.
#[derive(Debug)]
pub enum Error {
    /// A check panicked, with the panic text.
    Panic(String),
    /// The bash grammar parser could not be set up or gave no tree.
    Parser,
    /// A shell syntax check did not run to its end.
    Shell {
        program: &'static str,
        source: io::Error,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Panic(cause) => write!(f, "a check panicked ({cause})")?,
            Self::Parser => f.write_str("the bash grammar parser failed")?,
            Self::Shell { program, source } => {
                write!(f, "cannot run the `{program}` syntax check ({source})")?
            }
        }
        // One process is one hook run, so the time and the process id name the run.
        let seconds = UNIX_EPOCH.elapsed().map_or(0, |time| time.as_secs());
        write!(
            f,
            ". The command was not fully checked and is not blocked. This is our fault, not \
             yours. Report it with this text at https://github.com/tupe12334/bash-rm-guard/issues. \
             Run code: {seconds}-{}",
            std::process::id()
        )
    }
}

impl std::error::Error for Error {}

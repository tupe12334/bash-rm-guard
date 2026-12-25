//! The failures that leave a command unchecked.

use std::fmt;
use std::io;

/// Why a check could not run. The command is then not denied.
#[derive(Debug)]
pub enum Error {
    /// A check panicked.
    Panic,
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
            Self::Panic => f.write_str("a check panicked")?,
            Self::Parser => f.write_str("the bash grammar parser failed")?,
            Self::Shell { program, source } => write!(f, "`{program}` failed: {source}")?,
        }
        f.write_str(". The command was not fully checked and is not blocked.")
    }
}

impl std::error::Error for Error {}

//! Errors that end a command with exit code 2.

use std::error::Error as _;
use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("cannot read {}", path.display())]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot read stdin")]
    ReadStdin(#[source] io::Error),
    #[error("cannot write {}", path.display())]
    WriteFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot write output")]
    WriteOutput(#[source] io::Error),
    #[error("cannot use --write with stdin")]
    WriteToStdin,
    #[error("unknown operation `{0}`")]
    UnknownOperation(String),
}

impl CliError {
    /// The error and its source chain on one line: `outer: cause: root cause`.
    pub fn report(&self) -> String {
        let mut out = self.to_string();
        let mut source = self.source();
        while let Some(cause) = source {
            let _ = write!(out, ": {cause}");
            source = cause.source();
        }
        out
    }
}

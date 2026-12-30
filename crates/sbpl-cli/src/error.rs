//! Errors that end a command.

use std::error::Error as _;
use std::fmt::Write as _;
use std::io;
use std::path::PathBuf;
use std::string::FromUtf8Error;

#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("cannot read {}", path.display())]
    ReadFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not UTF-8", path.display())]
    FileNotUtf8 {
        path: PathBuf,
        #[source]
        source: FromUtf8Error,
    },
    #[error("cannot read stdin")]
    ReadStdin(#[source] io::Error),
    #[error("stdin is not UTF-8")]
    StdinNotUtf8(#[source] FromUtf8Error),
    #[error("cannot write {}", path.display())]
    WriteFile {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("cannot write output")]
    WriteOutput(#[source] io::Error),
    #[error("cannot write messages")]
    WriteMessages(#[source] io::Error),
    /// The reader of stdout or stderr went away, as `head` does once it has
    /// its lines. Not reported: nobody is left to read it.
    #[error("output closed")]
    OutputClosed,
    #[error("cannot use --write with stdin")]
    WriteToStdin,
    #[error("unknown operation `{0}`")]
    UnknownOperation(String),
}

impl CliError {
    /// A failed write to stdout.
    pub fn stdout(source: io::Error) -> Self {
        if source.kind() == io::ErrorKind::BrokenPipe {
            Self::OutputClosed
        } else {
            Self::WriteOutput(source)
        }
    }

    /// A failed write to stderr.
    pub fn stderr(source: io::Error) -> Self {
        if source.kind() == io::ErrorKind::BrokenPipe {
            Self::OutputClosed
        } else {
            Self::WriteMessages(source)
        }
    }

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

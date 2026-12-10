#![cfg_attr(not(feature = "std"), no_std)]
#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Lossless syntax toolkit for Apple Sandbox Profile Language (SBPL).
//!
//! The crate has two deliberately separate layers:
//!
//! 1. [`syntax`] is a total, lossless lexer and CST. It accepts any byte string,
//!    never panics, records diagnostics, and reproduces its input exactly.
//! 2. [`ops`] interprets only the parts of a profile that describe operations:
//!    `(allow …)`, `(deny …)` and `(delegate …)` rules, their filters and
//!    `(with …)` modifiers. Everything else is recorded as *dynamic* and never
//!    evaluated.
//!
//! No layer evaluates Scheme, resolves includes, or claims to model kernel
//! behaviour. See the crate README for the scope.

extern crate alloc;

pub mod build;
pub mod diff;
pub mod format;
pub mod lint;
pub mod ops;
pub mod syntax;

pub use lint::check;
pub use syntax::{
    parse, Diagnostic, DiagnosticCode, Severity, Span, SyntaxNode, SyntaxTree, Token, TokenKind,
};

/// Crate version, used in machine-readable envelopes.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Schema versions emitted by the CLI and machine-readable APIs.
pub mod schema {
    pub const PARSE: &str = "sbpl.parse/1";
    pub const ANALYZE: &str = "sbpl.analyze/1";
    pub const LINT: &str = "sbpl.lint/1";
    pub const DIFF: &str = "sbpl.diff/1";
    pub const FORMAT: &str = "sbpl.format/1";
}

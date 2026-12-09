//! Byte spans and diagnostics shared by the lexer, parser and analyses.

use alloc::string::String;
use core::fmt;

/// A half-open byte range into the original source.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

impl Span {
    pub const fn new(start: usize, end: usize) -> Self {
        Self { start, end }
    }

    pub const fn empty(at: usize) -> Self {
        Self { start: at, end: at }
    }

    pub const fn len(self) -> usize {
        self.end.saturating_sub(self.start)
    }

    pub const fn is_empty(self) -> bool {
        self.start >= self.end
    }

    pub fn text(self, source: &str) -> &str {
        source.get(self.start..self.end).unwrap_or("")
    }

    /// 1-based line and column for the start of the span.
    pub fn line_col(self, source: &str) -> (usize, usize) {
        let mut line = 1usize;
        let mut col = 1usize;
        for (i, ch) in source.char_indices() {
            if i >= self.start {
                break;
            }
            if ch == '\n' {
                line += 1;
                col = 1;
            } else {
                col += 1;
            }
        }
        (line, col)
    }
}

impl fmt::Debug for Span {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..{}", self.start, self.end)
    }
}

/// Diagnostic severity. Diagnostics never stop parsing.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub const fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable diagnostic codes. Codes are part of the public interface; adding a
/// code is a minor change, renaming one is a breaking change.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum DiagnosticCode {
    // lexer
    UnterminatedString,
    UnterminatedBlockComment,
    UnterminatedDirective,
    // parser
    UnclosedList,
    UnexpectedClose,
    UnexpectedEof,
    DepthLimit,
    // operations
    EmptyRule,
    MissingOperation,
    DuplicateDefault,
    DuplicateVersion,
    UnknownOperation,
    UnknownFilter,
    UnknownModifier,
    DuplicateRule,
    DynamicConstruct,
    // lint
    OperationWithoutFilters,
    RelativePath,
    HomePath,
    NoSandboxModifier,
    PlainStringRegex,
    ControlCharacter,
    UnsupportedMarker,
    ConflictingDefault,
    EmptyProfile,
    UnknownFamily,
}

impl DiagnosticCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            DiagnosticCode::UnterminatedString => "lex.unterminated-string",
            DiagnosticCode::UnterminatedBlockComment => "lex.unterminated-block-comment",
            DiagnosticCode::UnterminatedDirective => "lex.unterminated-directive",
            DiagnosticCode::UnclosedList => "parse.unclosed-list",
            DiagnosticCode::UnexpectedClose => "parse.unexpected-close",
            DiagnosticCode::UnexpectedEof => "parse.unexpected-eof",
            DiagnosticCode::DepthLimit => "parse.depth-limit",
            DiagnosticCode::EmptyRule => "ops.empty-rule",
            DiagnosticCode::MissingOperation => "ops.missing-operation",
            DiagnosticCode::DuplicateDefault => "ops.duplicate-default",
            DiagnosticCode::DuplicateVersion => "ops.duplicate-version",
            DiagnosticCode::UnknownOperation => "ops.unknown-operation",
            DiagnosticCode::UnknownFilter => "ops.unknown-filter",
            DiagnosticCode::UnknownModifier => "ops.unknown-modifier",
            DiagnosticCode::DuplicateRule => "ops.duplicate-rule",
            DiagnosticCode::DynamicConstruct => "ops.dynamic",
            DiagnosticCode::OperationWithoutFilters => "lint.operation-without-filters",
            DiagnosticCode::RelativePath => "lint.relative-path",
            DiagnosticCode::HomePath => "lint.home-path",
            DiagnosticCode::NoSandboxModifier => "lint.no-sandbox",
            DiagnosticCode::PlainStringRegex => "lint.plain-string-regex",
            DiagnosticCode::ControlCharacter => "lint.control-character",
            DiagnosticCode::UnsupportedMarker => "lint.unsupported-marker",
            DiagnosticCode::ConflictingDefault => "lint.conflicting-default",
            DiagnosticCode::EmptyProfile => "lint.empty-profile",
            DiagnosticCode::UnknownFamily => "lint.unknown-family",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single diagnostic tied to a byte span.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Diagnostic {
    pub severity: Severity,
    pub code: DiagnosticCode,
    pub message: String,
    pub span: Span,
}

impl Diagnostic {
    pub fn new(
        severity: Severity,
        code: DiagnosticCode,
        message: impl Into<String>,
        span: Span,
    ) -> Self {
        Self {
            severity,
            code,
            message: message.into(),
            span,
        }
    }

    pub fn error(code: DiagnosticCode, message: impl Into<String>, span: Span) -> Self {
        Self::new(Severity::Error, code, message, span)
    }

    pub fn warning(code: DiagnosticCode, message: impl Into<String>, span: Span) -> Self {
        Self::new(Severity::Warning, code, message, span)
    }

    pub fn info(code: DiagnosticCode, message: impl Into<String>, span: Span) -> Self {
        Self::new(Severity::Info, code, message, span)
    }

    /// Human-readable location, e.g. `12:5 (bytes 340..345)`.
    pub fn location(&self, source: &str) -> (usize, usize) {
        self.span.line_col(source)
    }
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}[{}]: {}", self.severity, self.code, self.message)
    }
}

//! Byte spans and diagnostics shared by the lexer, parser and analyses.

use alloc::string::String;
use core::fmt;

use strum::{Display, EnumIter, EnumString, IntoStaticStr};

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
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, IntoStaticStr, Display, EnumString, EnumIter,
)]
#[strum(serialize_all = "lowercase")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Stable diagnostic codes. Codes are part of the public interface; adding a
/// code is a minor change, renaming one is a breaking change.
#[derive(
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Debug,
    IntoStaticStr,
    Display,
    EnumString,
    EnumIter,
)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
#[non_exhaustive]
pub enum DiagnosticCode {
    // lexer
    #[strum(serialize = "lex.unterminated-string")]
    UnterminatedString,
    #[strum(serialize = "lex.unterminated-block-comment")]
    UnterminatedBlockComment,
    #[strum(serialize = "lex.unterminated-directive")]
    UnterminatedDirective,
    // parser
    #[strum(serialize = "parse.unclosed-list")]
    UnclosedList,
    #[strum(serialize = "parse.unexpected-close")]
    UnexpectedClose,
    #[strum(serialize = "parse.unexpected-eof")]
    UnexpectedEof,
    #[strum(serialize = "parse.depth-limit")]
    DepthLimit,
    // operations
    #[strum(serialize = "ops.empty-rule")]
    EmptyRule,
    #[strum(serialize = "ops.missing-operation")]
    MissingOperation,
    #[strum(serialize = "ops.duplicate-default")]
    DuplicateDefault,
    #[strum(serialize = "ops.duplicate-version")]
    DuplicateVersion,
    #[strum(serialize = "ops.unknown-operation")]
    UnknownOperation,
    #[strum(serialize = "ops.unknown-filter")]
    UnknownFilter,
    #[strum(serialize = "ops.unknown-modifier")]
    UnknownModifier,
    #[strum(serialize = "ops.duplicate-rule")]
    DuplicateRule,
    #[strum(serialize = "ops.dynamic")]
    DynamicConstruct,
    // lint
    #[strum(serialize = "lint.operation-without-filters")]
    OperationWithoutFilters,
    #[strum(serialize = "lint.relative-path")]
    RelativePath,
    #[strum(serialize = "lint.home-path")]
    HomePath,
    #[strum(serialize = "lint.no-sandbox")]
    NoSandboxModifier,
    #[strum(serialize = "lint.plain-string-regex")]
    PlainStringRegex,
    #[strum(serialize = "lint.control-character")]
    ControlCharacter,
    #[strum(serialize = "lint.long-literal")]
    LongLiteral,
    #[strum(serialize = "lint.unsupported-marker")]
    UnsupportedMarker,
    #[strum(serialize = "lint.conflicting-default")]
    ConflictingDefault,
    #[strum(serialize = "lint.empty-profile")]
    EmptyProfile,
    #[strum(serialize = "lint.ineffective-order")]
    IneffectiveOrder,
    #[strum(serialize = "lint.unknown-family")]
    UnknownFamily,
}

impl DiagnosticCode {
    pub fn as_str(self) -> &'static str {
        self.into()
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

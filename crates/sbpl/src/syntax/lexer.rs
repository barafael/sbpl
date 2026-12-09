//! Total lexer for SBPL text.
//!
//! Every byte of the input belongs to exactly one token, including whitespace
//! and comments. That is what makes the byte-for-byte round-trip independent of
//! the parser: printing a tree is printing its token stream.

use alloc::string::String;
use alloc::vec::Vec;

use super::span::{Diagnostic, DiagnosticCode, Severity, Span};

/// Token classes. The set is intentionally syntactic: nothing here knows what
/// `file-read*` means.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum TokenKind {
    Whitespace,
    LineComment,
    BlockComment,
    OpenParen,
    CloseParen,
    OpenBracket,
    CloseBracket,
    /// `"…"` string literal.
    Str,
    /// `#"…"` regex literal.
    Regex,
    Atom,
    Quote,
    QuasiQuote,
    Unquote,
    UnquoteSplicing,
    /// Datum comment `#;`; the following datum is ignored semantically.
    DatumComment,
    /// Preprocessor, Jinja or placeholder span, e.g. `#include <…>` or `{% … %}`.
    Directive,
    /// Bytes the lexer could not classify (currently only unterminated literals).
    Error,
}

impl TokenKind {
    pub const fn is_trivia(self) -> bool {
        matches!(
            self,
            TokenKind::Whitespace | TokenKind::LineComment | TokenKind::BlockComment
        )
    }

    pub const fn is_comment(self) -> bool {
        matches!(self, TokenKind::LineComment | TokenKind::BlockComment)
    }

    pub const fn is_open(self) -> bool {
        matches!(self, TokenKind::OpenParen | TokenKind::OpenBracket)
    }

    pub const fn is_close(self) -> bool {
        matches!(self, TokenKind::CloseParen | TokenKind::CloseBracket)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            TokenKind::Whitespace => "whitespace",
            TokenKind::LineComment => "line-comment",
            TokenKind::BlockComment => "block-comment",
            TokenKind::OpenParen => "open-paren",
            TokenKind::CloseParen => "close-paren",
            TokenKind::OpenBracket => "open-bracket",
            TokenKind::CloseBracket => "close-bracket",
            TokenKind::Str => "string",
            TokenKind::Regex => "regex",
            TokenKind::Atom => "atom",
            TokenKind::Quote => "quote",
            TokenKind::QuasiQuote => "quasiquote",
            TokenKind::Unquote => "unquote",
            TokenKind::UnquoteSplicing => "unquote-splicing",
            TokenKind::DatumComment => "datum-comment",
            TokenKind::Directive => "directive",
            TokenKind::Error => "error",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

impl Token {
    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        self.span.text(source)
    }
}

/// Result of lexing: a complete token stream plus non-fatal diagnostics.
#[derive(Clone, Debug)]
pub struct Lexed {
    pub tokens: Vec<Token>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Lex an entire source string. Never panics and always consumes every byte.
pub fn lex(source: &str) -> Lexed {
    Lexer::new(source).run()
}

struct Lexer<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    tokens: Vec<Token>,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
            tokens: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    fn run(mut self) -> Lexed {
        while self.pos < self.bytes.len() {
            self.next_token();
        }
        Lexed {
            tokens: self.tokens,
            diagnostics: self.diagnostics,
        }
    }

    fn push(&mut self, kind: TokenKind, start: usize) {
        let span = Span::new(start, self.pos);
        if span.is_empty() {
            // Defensive: never emit zero-width tokens from the lexer.
            self.pos += 1;
            self.push(kind, start);
            return;
        }
        self.tokens.push(Token { kind, span });
    }

    fn next_token(&mut self) {
        let start = self.pos;
        let b = self.bytes[self.pos];
        match b {
            b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c => {
                while self.pos < self.bytes.len() && is_ws(self.bytes[self.pos]) {
                    self.pos += 1;
                }
                self.push(TokenKind::Whitespace, start);
            }
            b';' => {
                self.skip_line();
                self.push(TokenKind::LineComment, start);
            }
            b'(' => {
                self.pos += 1;
                self.push(TokenKind::OpenParen, start);
            }
            b')' => {
                self.pos += 1;
                self.push(TokenKind::CloseParen, start);
            }
            b'[' => {
                self.pos += 1;
                self.push(TokenKind::OpenBracket, start);
            }
            b']' => {
                self.pos += 1;
                self.push(TokenKind::CloseBracket, start);
            }
            b'"' => self.lex_string(start, false),
            b'\'' => {
                self.pos += 1;
                self.push(TokenKind::Quote, start);
            }
            b'`' => {
                self.pos += 1;
                self.push(TokenKind::QuasiQuote, start);
            }
            b',' => {
                self.pos += 1;
                if self.pos < self.bytes.len() && self.bytes[self.pos] == b'@' {
                    self.pos += 1;
                    self.push(TokenKind::UnquoteSplicing, start);
                } else {
                    self.push(TokenKind::Unquote, start);
                }
            }
            b'{' => {
                if self.src[self.pos..].starts_with("{%") {
                    self.lex_template(start, "{%", "%}");
                } else if self.src[self.pos..].starts_with("{{") {
                    self.lex_template(start, "{{", "}}");
                } else {
                    self.lex_atom(start);
                }
            }
            b'#' => self.lex_hash(start),
            _ => self.lex_atom(start),
        }
    }

    fn skip_line(&mut self) {
        while self.pos < self.bytes.len() && self.bytes[self.pos] != b'\n' {
            self.pos += 1;
        }
    }

    fn lex_string(&mut self, start: usize, regex: bool) {
        // Opening delimiter: `"` or `#"`.
        self.pos += 1;
        if regex {
            self.pos += 1;
        }
        let mut terminated = false;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'\\' => {
                    self.pos += 1;
                    if self.pos < self.bytes.len() {
                        // Advance one byte. Escapes are ASCII; multi-byte
                        // characters after a backslash are left intact.
                        self.pos += 1;
                    }
                }
                b'"' => {
                    self.pos += 1;
                    terminated = true;
                    break;
                }
                _ => self.pos += 1,
            }
        }
        if !terminated {
            self.diagnostics.push(Diagnostic::new(
                Severity::Error,
                DiagnosticCode::UnterminatedString,
                "unterminated string literal",
                Span::new(start, self.pos),
            ));
            self.push(TokenKind::Error, start);
        } else {
            self.push(
                if regex {
                    TokenKind::Regex
                } else {
                    TokenKind::Str
                },
                start,
            );
        }
    }

    fn lex_hash(&mut self, start: usize) {
        match self.bytes.get(self.pos + 1).copied() {
            Some(b'|') => {
                self.pos += 2;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.bytes[self.pos] == b'|' && self.bytes.get(self.pos + 1) == Some(&b'#') {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.diagnostics.push(Diagnostic::new(
                        Severity::Error,
                        DiagnosticCode::UnterminatedBlockComment,
                        "unterminated block comment",
                        Span::new(start, self.pos),
                    ));
                    self.push(TokenKind::Error, start);
                } else {
                    self.push(TokenKind::BlockComment, start);
                }
            }
            Some(b'"') => self.lex_string(start, true),
            Some(b';') => {
                self.pos += 2;
                self.push(TokenKind::DatumComment, start);
            }
            Some(b'\\') => {
                // Character literal: consume the delimiter and at least one
                // more character so `#\(` stays a single token.
                self.pos += 2;
                if self.pos < self.bytes.len() {
                    let ch_len = self.src[self.pos..]
                        .chars()
                        .next()
                        .map(|c| c.len_utf8())
                        .unwrap_or(1);
                    self.pos += ch_len;
                }
                while self.pos < self.bytes.len() && !is_atom_delim(self.bytes[self.pos]) {
                    self.pos += 1;
                }
                self.push(TokenKind::Atom, start);
            }
            _ => {
                if self.at_line_start() && self.lex_preprocessor(start) {
                    return;
                }
                // `#t`, `#f` or an unknown `#`-prefixed atom.
                self.pos += 1;
                while self.pos < self.bytes.len() && !is_atom_delim(self.bytes[self.pos]) {
                    self.pos += 1;
                }
                self.push(TokenKind::Atom, start);
            }
        }
    }

    /// Whether only horizontal whitespace precedes `pos` on this line.
    fn at_line_start(&self) -> bool {
        let mut i = self.pos;
        while i > 0 {
            let b = self.bytes[i - 1];
            if b == b'\n' {
                return true;
            }
            if b != b' ' && b != b'\t' && b != b'\r' {
                return false;
            }
            i -= 1;
        }
        true
    }

    /// Lex a line-oriented preprocessor directive (`#include`, `#if`, …).
    /// Returns false if the word is not a known directive.
    fn lex_preprocessor(&mut self, start: usize) -> bool {
        let after = start + 1;
        let mut end = after;
        while end < self.bytes.len() && (self.bytes[end].is_ascii_alphabetic()) {
            end += 1;
        }
        let word = &self.src[after..end];
        if !is_preprocessor_word(word) {
            return false;
        }
        // Must be a complete word (`#ifdef` is fine, `#iffy` is not).
        if end < self.bytes.len() && !is_atom_delim(self.bytes[end]) {
            return false;
        }
        self.pos = end;
        self.skip_line();
        self.push(TokenKind::Directive, start);
        true
    }

    fn lex_template(&mut self, start: usize, open: &str, close: &str) {
        // At `{{` (the caller already checked), or `{%`.
        self.pos += open.len();
        let mut closed = false;
        while self.pos < self.bytes.len() {
            if self.src[self.pos..].starts_with(close) {
                self.pos += close.len();
                closed = true;
                break;
            }
            let ch_len = self.src[self.pos..]
                .chars()
                .next()
                .map(|c| c.len_utf8())
                .unwrap_or(1);
            self.pos += ch_len;
        }
        if !closed {
            self.diagnostics.push(Diagnostic::new(
                Severity::Error,
                DiagnosticCode::UnterminatedDirective,
                "unterminated template directive",
                Span::new(start, self.pos),
            ));
            self.push(TokenKind::Error, start);
        } else {
            self.push(TokenKind::Directive, start);
        }
    }

    fn lex_atom(&mut self, start: usize) {
        while self.pos < self.bytes.len() && !is_atom_delim(self.bytes[self.pos]) {
            self.pos += 1;
        }
        if self.pos == start {
            // Unknown byte that is also a delimiter (should not happen with the
            // current table, but keep the lexer total).
            self.pos += 1;
        }
        self.push(TokenKind::Atom, start);
    }
}

/// Words that make a `#`-prefixed token a line-oriented preprocessor directive
/// when they appear at the start of a line.
pub(crate) fn is_preprocessor_word(word: &str) -> bool {
    const WORDS: &[&str] = &[
        "if", "ifdef", "ifndef", "else", "elif", "endif", "include", "define", "undef", "pragma",
        "error", "warning", "line",
    ];
    WORDS.contains(&word)
}

fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n' | 0x0b | 0x0c)
}

fn is_atom_delim(b: u8) -> bool {
    is_ws(b)
        || matches!(
            b,
            b'(' | b')' | b'[' | b']' | b'"' | b';' | b'\'' | b'`' | b','
        )
}

/// Convenience: tokenize and return only the tokens.
pub fn tokenize(source: &str) -> Vec<Token> {
    lex(source).tokens
}

/// Reconstruct text from a token slice; used by tests and `--tokens`.
pub fn tokens_to_string(source: &str, tokens: &[Token]) -> String {
    let mut out = String::new();
    for t in tokens {
        out.push_str(t.text(source));
    }
    out
}

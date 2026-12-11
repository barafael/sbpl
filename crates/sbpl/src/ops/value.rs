//! Values that can appear inside filters and modifiers.
//!
//! SBPL arguments are not just strings: `(param …)` and `(string-append …)` are
//! computed expressions. The value model keeps those as opaque calls and never
//! evaluates them.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::syntax::{QuoteKind, Span, StringKind, SyntaxNode};

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum ValueKind {
    /// A plain `"…"` string.
    String(StringValue),
    /// A `#"…"` regex literal.
    Regex(StringValue),
    /// A bare atom: number, identifier, `default`, `*`, …
    Atom(String),
    /// `(head …)`, including `(param …)` and `(string-append …)`.
    Call { head: String, items: Vec<Value> },
    /// A list without an atom head.
    List(Vec<Value>),
    /// `'x`, `` `x ``, `,x`, `,@x`.
    Quote {
        kind: QuoteKind,
        value: alloc::boxed::Box<Value>,
    },
    /// Preprocessor or template text kept verbatim.
    Other(String),
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct StringValue {
    /// Token text including quotes.
    pub raw: String,
    /// Best-effort decoded contents, without quotes.
    pub decoded: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Value {
    pub kind: ValueKind,
    pub span: Span,
}

impl Value {
    pub fn as_str(&self) -> Option<&str> {
        match &self.kind {
            ValueKind::String(s) | ValueKind::Regex(s) => Some(&s.decoded),
            ValueKind::Atom(s) => Some(s),
            _ => None,
        }
    }

    pub fn is_regex(&self) -> bool {
        matches!(self.kind, ValueKind::Regex(_))
    }

    /// Canonical signature used by duplicate detection and diffing.
    pub fn signature(&self) -> String {
        let mut out = String::new();
        self.write_signature(&mut out);
        out
    }

    /// As [`Value::write_signature`], but a plain string is a pattern too: a
    /// regex filter takes either, and they mean the same.
    pub(crate) fn write_pattern_signature(&self, out: &mut String) {
        match &self.kind {
            ValueKind::String(s) => {
                let _ = write!(out, "{}", display_regex(&s.decoded));
            }
            _ => self.write_signature(out),
        }
    }

    pub(crate) fn write_signature(&self, out: &mut String) {
        match &self.kind {
            ValueKind::String(s) => {
                let _ = write!(out, "{}", display_string(&s.decoded));
            }
            ValueKind::Regex(s) => {
                let _ = write!(out, "{}", display_regex(&s.decoded));
            }
            ValueKind::Atom(a) => out.push_str(a),
            ValueKind::Call { head, items } => {
                out.push('(');
                out.push_str(head);
                for item in items {
                    out.push(' ');
                    item.write_signature(out);
                }
                out.push(')');
            }
            ValueKind::List(items) => {
                out.push('(');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(' ');
                    }
                    item.write_signature(out);
                }
                out.push(')');
            }
            ValueKind::Quote { kind, value } => {
                out.push_str(kind.marker());
                value.write_signature(out);
            }
            ValueKind::Other(text) => out.push_str(text),
        }
    }
}

/// Convert a CST node to a value.
pub(crate) fn value_from_node(node: &SyntaxNode, source: &str) -> Value {
    let kind = match node.kind {
        crate::syntax::NodeKind::Str(kind) => {
            let raw = node.text(source);
            let is_regex = kind == StringKind::Regex;
            let body = if is_regex {
                raw.strip_prefix("#\"")
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw)
            } else {
                raw.strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(raw)
            };
            let decoded = if is_regex {
                // Backslashes are regex syntax; nothing is an escape.
                body.into()
            } else {
                decode_plain_body(body)
            };
            let string = StringValue {
                raw: raw.into(),
                decoded,
            };
            if is_regex {
                ValueKind::Regex(string)
            } else {
                ValueKind::String(string)
            }
        }
        crate::syntax::NodeKind::Atom => ValueKind::Atom(node.text(source).into()),
        crate::syntax::NodeKind::Quote(kind) => {
            let inner = node
                .children
                .first()
                .map(|child| value_from_node(child, source))
                .unwrap_or(Value {
                    kind: ValueKind::Other(String::new()),
                    span: node.span,
                });
            ValueKind::Quote {
                kind,
                value: alloc::boxed::Box::new(inner),
            }
        }
        crate::syntax::NodeKind::List(_) => {
            if let Some(head) = node.head_atom(source) {
                let items = node
                    .datums()
                    .skip(1)
                    .map(|child| value_from_node(child, source))
                    .collect();
                ValueKind::Call {
                    head: head.into(),
                    items,
                }
            } else {
                ValueKind::List(
                    node.datums()
                        .map(|child| value_from_node(child, source))
                        .collect(),
                )
            }
        }
        crate::syntax::NodeKind::Directive => ValueKind::Other(node.text(source).into()),
        crate::syntax::NodeKind::DatumComment => ValueKind::Other(node.text(source).into()),
        crate::syntax::NodeKind::Root => ValueKind::List(
            node.datums()
                .map(|child| value_from_node(child, source))
                .collect(),
        ),
        crate::syntax::NodeKind::Error => ValueKind::Other(node.text(source).into()),
    };
    Value {
        kind,
        span: node.span,
    }
}

/// Decode the body of a plain SBPL string.
///
/// Recognised escapes are `\\`, `\"`, `\n`, `\t`, `\r`, `\0` and `\xNN`
/// (exactly two hex digits): a byte, so `\xc3\xa9` is `é`, as on macOS 15
/// and 26. Bytes that are not UTF-8 become U+FFFD. A `\x` without two hex
/// digits decodes as a literal `x`. Unknown escapes keep the escaped
/// character; SBPL inherits Scheme's permissive behaviour here.
pub fn decode_plain_body(body: &str) -> String {
    let mut out: Vec<u8> = Vec::with_capacity(body.len());
    let mut chars = body.chars();
    let push = |out: &mut Vec<u8>, ch: char| {
        out.extend_from_slice(ch.encode_utf8(&mut [0; 4]).as_bytes());
    };
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            push(&mut out, ch);
            continue;
        }
        match chars.next() {
            None => push(&mut out, '\\'),
            Some('n') => push(&mut out, '\n'),
            Some('t') => push(&mut out, '\t'),
            Some('r') => push(&mut out, '\r'),
            Some('0') => push(&mut out, '\0'),
            Some('x') => match hex_escape(chars.as_str()) {
                Some(byte) => {
                    out.push(byte);
                    chars = chars.as_str()[2..].chars();
                }
                // Fewer than two hex digits: keep `x` and let the
                // following characters decode as plain text.
                None => push(&mut out, 'x'),
            },
            Some(other) => push(&mut out, other),
        }
    }
    match String::from_utf8(out) {
        Ok(text) => text,
        Err(error) => String::from_utf8_lossy(error.as_bytes()).into_owned(),
    }
}

/// Whether the body of a plain string holds an escape that
/// [`decode_plain_body`] does not know, whose backslash is therefore lost.
pub(crate) fn loses_a_backslash(body: &str) -> bool {
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\'
            && !matches!(
                chars.next(),
                Some('\\' | '"' | 'n' | 't' | 'r' | '0' | 'x') | None
            )
        {
            return true;
        }
    }
    false
}

/// The character that the `NN` of a `\xNN` escape stands for, if `rest` starts
/// with two hex digits.
fn hex_escape(rest: &str) -> Option<u8> {
    let digits = rest.get(..2)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u8::from_str_radix(digits, 16).ok()
}

/// The longest text a literal may hold, in bytes. Escapes do not count: it
/// is the text they stand for.
///
/// `libsandbox` rejects the whole profile when one literal is longer, as
/// measured on macOS 15 and 26.
pub const MAX_LITERAL_LEN: usize = 1023;

/// Why a value cannot be written as an SBPL literal.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuoteError {
    /// A NUL ends the profile, which is a C string.
    #[error("NUL at byte {offset}")]
    Nul { offset: usize },
    /// The text is longer than [`MAX_LITERAL_LEN`].
    #[error("literal of {len} bytes is over the limit of {MAX_LITERAL_LEN}")]
    TooLong { len: usize },
    /// A pattern ending in a lone backslash would escape its closing quote.
    #[error("the pattern ends in a lone backslash")]
    TrailingBackslash,
}

fn refuse_unknown(text: &str) -> Result<(), QuoteError> {
    match text.char_indices().find(|(_, c)| is_unknown_control(*c)) {
        Some((offset, _)) => Err(QuoteError::Nul { offset }),
        None => Ok(()),
    }
}

/// Whether `c` is a character that a plain string cannot hold: NUL. Other
/// control characters are written as `\n`, `\r`, `\t` or `\xNN` (C0, DEL),
/// or as they are (C1).
pub(crate) fn is_unknown_control(c: char) -> bool {
    c == '\0'
}

fn refuse_long(text: &str) -> Result<(), QuoteError> {
    match text.len() {
        0..=MAX_LITERAL_LEN => Ok(()),
        len => Err(QuoteError::TooLong { len }),
    }
}

/// `text` as a string literal: `"…"`, with `\` and `"` escaped.
///
/// Control characters become `\n`, `\r`, `\t` or `\xNN`, and C1 ones stay
/// as they are, which Seatbelt reads back: measured on macOS 15 and 26 for
/// `\n`, `\t`, `\r`, `\x01`, `\x1b`, `\x7f`, U+0085 and U+0098. Text with a
/// NUL is refused, and so is text over [`MAX_LITERAL_LEN`].
///
/// To refuse control characters too, check for them before quoting.
pub fn quote(text: &str) -> Result<String, QuoteError> {
    refuse_unknown(text)?;
    refuse_long(text)?;
    Ok(display_string(text))
}

/// `pattern` as a literal for a regex filter: `#"…"`, where backslashes are
/// regex syntax and stay as they are.
///
/// Nothing can be escaped in there, so a pattern with a `"` or a control
/// character becomes a plain string instead: `"…"`, with `\` and `"` escaped. Regex
/// filters take either. A backslash that already escapes a `"` is dropped.
///
/// The same texts are refused as by [`quote`], and so is a pattern that ends
/// in a lone backslash.
pub fn quote_regex(pattern: &str) -> Result<String, QuoteError> {
    refuse_unknown(pattern)?;
    let trailing = pattern.len() - pattern.trim_end_matches('\\').len();
    if trailing % 2 == 1 {
        return Err(QuoteError::TrailingBackslash);
    }
    if !pattern.contains(|c: char| c == '"' || c.is_control()) {
        refuse_long(pattern)?;
        return Ok(alloc::format!("#\"{pattern}\""));
    }
    let mut plain = String::with_capacity(pattern.len());
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => match chars.next() {
                Some('"') => plain.push('"'),
                next => {
                    plain.push('\\');
                    plain.extend(next);
                }
            },
            ch => plain.push(ch),
        }
    }
    quote(&plain)
}

/// `text` with every regex metacharacter escaped, so that inside a pattern it
/// matches only itself. Pass the finished pattern to [`quote_regex`].
pub fn escape_regex(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(
            ch,
            '\\' | '.' | '*' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
        ) {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

/// A string literal for showing any text, control characters included. Reads
/// back through [`decode_plain_body`]. To write a profile, use [`quote`],
/// which also refuses NUL and long text.
pub(crate) fn display_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_ascii_control() => {
                let _ = write!(out, "\\x{:02x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A regex literal for showing any pattern; see [`display_string`].
pub(crate) fn display_regex(pattern: &str) -> String {
    let shown = pattern
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    alloc::format!("#\"{shown}\"")
}

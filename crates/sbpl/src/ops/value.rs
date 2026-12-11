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
pub struct StringValue {
    /// Token text including quotes.
    pub raw: String,
    /// Best-effort decoded contents, without quotes.
    pub decoded: String,
    pub kind: StringKind,
}

#[derive(Clone, PartialEq, Eq, Debug)]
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

    pub fn is_plain_string(&self) -> bool {
        matches!(self.kind, ValueKind::String(_))
    }

    /// Canonical signature used by duplicate detection and diffing.
    pub fn signature(&self) -> String {
        let mut out = String::new();
        self.write_signature(&mut out);
        out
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
                decode_regex_body(body)
            } else {
                decode_plain_body(body)
            };
            let string = StringValue {
                raw: raw.into(),
                decoded,
                kind,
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
/// Recognised escapes are `\\`, `\"`, `\n`, `\t`, `\r`, `\0` and `\xNN[;]`
/// (exactly two hex digits, optional `;` terminator). A `\x` without two hex
/// digits decodes as a literal `x`. Unknown escapes keep the escaped
/// character; SBPL inherits Scheme's permissive behaviour here.
pub fn decode_plain_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('0') => out.push('\0'),
            Some('x') => match hex_escape(chars.as_str()) {
                Some((ch, consumed)) => {
                    out.push(ch);
                    chars = chars.as_str()[consumed..].chars();
                }
                // Fewer than two hex digits: keep `x` and let the
                // following characters decode as plain text.
                None => out.push('x'),
            },
            Some(other) => out.push(other),
        }
    }
    out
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

/// Decode the body of a `#"…"` regex literal into its pattern.
///
/// A backslash and the character after it are regex syntax and are kept, so
/// `\\` (a backslash) and `\$` (a dollar sign) stay different patterns. Only
/// `\"` is unescaped.
pub fn decode_regex_body(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('"') => out.push('"'),
                next => {
                    out.push('\\');
                    out.extend(next);
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Parse the `NN[;]` tail of a `\xNN` escape: exactly two hex digits and an
/// optional `;`. Returns the character and the number of bytes consumed.
fn hex_escape(rest: &str) -> Option<(char, usize)> {
    let digits = rest.get(..2)?;
    if !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let value = u32::from_str_radix(digits, 16).ok()?;
    let ch = char::from_u32(value)?;
    let consumed = if rest[2..].starts_with(';') { 3 } else { 2 };
    Some((ch, consumed))
}

/// The longest string literal [`quote`] and [`quote_regex`] write, in bytes
/// between the quotes.
///
/// `libsandbox` rejects the whole profile when one literal is longer. Two
/// projects that measured it put the limit at 1023 and 1025; this is the
/// lower.
pub const MAX_LITERAL_LEN: usize = 1023;

/// Why a value cannot be written as an SBPL literal.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum QuoteError {
    /// What `libsandbox` reads for an escaped control character is not known,
    /// and a wrong guess names a different path without any error.
    #[error("control character U+{:04X} at byte {offset}", u32::from(*character))]
    ControlCharacter { offset: usize, character: char },
    /// The literal would be longer than [`MAX_LITERAL_LEN`].
    #[error("literal of {len} bytes is over the limit of {MAX_LITERAL_LEN}")]
    TooLong { len: usize },
    /// A pattern ending in a lone backslash would escape its closing quote.
    #[error("the pattern ends in a lone backslash")]
    TrailingBackslash,
}

fn refuse_control_characters(text: &str) -> Result<(), QuoteError> {
    match text.char_indices().find(|(_, c)| c.is_control()) {
        Some((offset, character)) => Err(QuoteError::ControlCharacter { offset, character }),
        None => Ok(()),
    }
}

fn refuse_long(literal: String, quotes: usize) -> Result<String, QuoteError> {
    let len = literal.len() - quotes;
    if len > MAX_LITERAL_LEN {
        Err(QuoteError::TooLong { len })
    } else {
        Ok(literal)
    }
}

/// `text` as a string literal: `"…"`, with `\` and `"` escaped.
///
/// Text with a control character (C0, DEL or C1) is refused, and so is a
/// literal over [`MAX_LITERAL_LEN`].
pub fn quote(text: &str) -> Result<String, QuoteError> {
    refuse_control_characters(text)?;
    refuse_long(display_string(text), 2)
}

/// `pattern` as a regex literal: `#"…"`.
///
/// Backslashes are regex syntax and are written as they are; a `"` that is
/// not escaped yet is escaped. The same texts are refused as by [`quote`],
/// and so is a pattern that ends in a lone backslash.
pub fn quote_regex(pattern: &str) -> Result<String, QuoteError> {
    refuse_control_characters(pattern)?;
    let trailing = pattern.len() - pattern.trim_end_matches('\\').len();
    if trailing % 2 == 1 {
        return Err(QuoteError::TrailingBackslash);
    }
    refuse_long(display_regex(pattern), 3)
}

/// How many bytes `text` takes between the quotes of the literal that
/// [`quote`] writes, to compare with [`MAX_LITERAL_LEN`].
pub fn quoted_len(text: &str) -> usize {
    text.len() + text.matches(['"', '\\']).count()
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
/// back through [`decode_plain_body`], but what `libsandbox` makes of the
/// control characters is unknown: use [`quote`] to write a profile.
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
                let _ = write!(out, "\\x{:02x};", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A regex literal for showing any pattern; see [`display_string`].
pub(crate) fn display_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 3);
    out.push_str("#\"");
    let mut chars = pattern.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => {
                out.push('\\');
                out.push(chars.next().unwrap_or('\\'));
            }
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

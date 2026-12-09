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
                let _ = write!(out, "{}", quote(&s.decoded));
            }
            ValueKind::Regex(s) => {
                let _ = write!(out, "{}", quote_regex(&s.decoded));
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
pub fn value_from_node(node: &SyntaxNode, source: &str) -> Value {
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
                let items = node.children[1..]
                    .iter()
                    .map(|child| value_from_node(child, source))
                    .collect();
                match head {
                    "param"
                    | "string-append"
                    | "require-all"
                    | "require-any"
                    | "require-not"
                    | "require-entitlement" => ValueKind::Call {
                        head: head.into(),
                        items,
                    },
                    _ => ValueKind::Call {
                        head: head.into(),
                        items,
                    },
                }
            } else {
                ValueKind::List(
                    node.children
                        .iter()
                        .map(|child| value_from_node(child, source))
                        .collect(),
                )
            }
        }
        crate::syntax::NodeKind::Directive => ValueKind::Other(node.text(source).into()),
        crate::syntax::NodeKind::DatumComment => ValueKind::Other(node.text(source).into()),
        crate::syntax::NodeKind::Root => ValueKind::List(
            node.children
                .iter()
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
/// (exactly two hex digits, optional `;` terminator), which is the form
/// [`quote`] emits for other control characters. A `\x` without two hex
/// digits decodes as a literal `x`. Unknown escapes keep the escaped
/// character; SBPL inherits Scheme's permissive behaviour here.
pub fn decode_plain_body(body: &str) -> String {
    decode_with(body, EscapeMode::Plain)
}

/// Decode the body of a `#"…"` regex literal: `\\` and `\"` are unescaped,
/// every other backslash sequence is preserved for the regex engine.
pub fn decode_regex_body(body: &str) -> String {
    decode_with(body, EscapeMode::Regex)
}

enum EscapeMode {
    Plain,
    Regex,
}

fn decode_with(body: &str, mode: EscapeMode) -> String {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            None => out.push('\\'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some(other) => match mode {
                EscapeMode::Plain => match other {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    '0' => out.push('\0'),
                    'x' => match hex_escape(chars.as_str()) {
                        Some((ch, consumed)) => {
                            out.push(ch);
                            chars = chars.as_str()[consumed..].chars();
                        }
                        // Fewer than two hex digits: keep `x` and let the
                        // following characters decode as plain text.
                        None => out.push('x'),
                    },
                    c => out.push(c),
                },
                EscapeMode::Regex => {
                    // Preserve regex escapes such as `\.` or `\d`.
                    out.push('\\');
                    out.push(other);
                }
            },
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

/// Canonical SBPL quoting.
///
/// This is the primitive the emitter crates need. It escapes the characters
/// that change tokenization (`\` and `"`) and the common control characters.
/// Other control characters are emitted as `\xNN;` (two lowercase hex digits
/// and a `;` terminator, so a following `;` stays unambiguous), which
/// [`decode_plain_body`] reads back; use [`try_quote`]
/// when the input must be rejected instead.
pub fn quote(text: &str) -> String {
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
            c if (c as u32) < 0x20 || (c as u32) == 0x7f => {
                let _ = write!(out, "\\x{:02x};", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Quote a `#"…"` regex literal. Backslashes are doubled so the regex engine
/// sees exactly the intended pattern.
pub fn quote_regex(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len() + 3);
    out.push_str("#\"");
    for ch in pattern.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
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

/// A control character that [`try_quote`] refuses to escape.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("control character U+{:04X} at byte {offset}", u32::from(*character))]
pub struct QuoteError {
    pub offset: usize,
    pub character: char,
}

/// Quoting that rejects control characters instead of inventing an escape.
pub fn try_quote(text: &str) -> Result<String, QuoteError> {
    for (offset, ch) in text.char_indices() {
        if (ch as u32) < 0x20 || (ch as u32) == 0x7f {
            return Err(QuoteError {
                offset,
                character: ch,
            });
        }
    }
    Ok(quote(text))
}

/// Quote a path, rejecting control characters. Convenience for emitter crates.
pub fn quote_path(path: &str) -> Result<String, QuoteError> {
    try_quote(path)
}

/// Whether a string needs any escaping at all.
pub fn needs_escaping(text: &str) -> bool {
    text.chars().any(|c| {
        c == '\\'
            || c == '"'
            || c == '\n'
            || c == '\r'
            || c == '\t'
            || c == '\0'
            || (c as u32) < 0x20
            || (c as u32) == 0x7f
    })
}

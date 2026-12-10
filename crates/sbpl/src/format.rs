//! Formatting styles.
//!
//! * [`Style::Preserve`] keeps the author's line breaks and only normalizes
//!   leading indentation.
//! * [`Style::Canonical`] is deterministic and idempotent. It never reorders
//!   forms (order is semantic) and leaves any form containing comments in its
//!   original line layout, re-indented.
//!
//! Input with an unterminated string, regex, block comment or directive is
//! returned unchanged by both styles: the literal runs to the end of input, so
//! any layout change after its opener would change the literal's text.

use alloc::string::String;
use alloc::vec::Vec;

use strum::{Display, EnumIter, EnumString, IntoStaticStr};

use crate::syntax::{DiagnosticCode, NodeKind, Span, SyntaxNode, SyntaxTree, TokenKind};

/// Formatting style; named `preserve` and `canonical` in text.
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
#[strum(serialize_all = "lowercase")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Style {
    Preserve,
    Canonical,
}

#[derive(Clone, Copy, Debug)]
pub struct FormatOptions {
    pub style: Style,
    /// Spaces per nesting level.
    pub indent: usize,
    /// Target width for canonical inline rendering.
    pub width: usize,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            style: Style::Preserve,
            indent: 2,
            width: 100,
        }
    }
}

/// Format a tree.
pub fn format(tree: &SyntaxTree, options: FormatOptions) -> String {
    if has_unterminated_literal(tree) {
        return String::from(tree.source());
    }
    let step = options.indent.max(1);
    match options.style {
        Style::Preserve => reindent(tree, 0, tree.source().len(), 0, step),
        Style::Canonical => canonical(tree, step, options.width.max(20)),
    }
}

fn has_unterminated_literal(tree: &SyntaxTree) -> bool {
    tree.diagnostics.iter().any(|d| {
        matches!(
            d.code,
            DiagnosticCode::UnterminatedString
                | DiagnosticCode::UnterminatedBlockComment
                | DiagnosticCode::UnterminatedDirective
        )
    })
}

fn canonical(tree: &SyntaxTree, step: usize, width: usize) -> String {
    let source = tree.source();
    // Canonical layout starts every top-level form on its own line. A
    // top-level `#if`-like atom is an atom only because it is mid-line; at
    // column 0 it would re-lex as a directive, so keep the line layout.
    if tree
        .root
        .children
        .iter()
        .any(|node| node.is_atom() && atom_would_be_directive(node.text(source)))
    {
        return reindent(tree, 0, source.len(), 0, step);
    }
    let mut out = String::new();
    let mut cursor = 0usize;

    for node in &tree.root.children {
        let gap = Span::new(cursor, node.span.start);
        let mut emitted_comment = false;
        for comment in tree.comments_in(gap) {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str(comment.span.text(source).trim_end());
            out.push('\n');
            emitted_comment = true;
        }
        if emitted_comment || !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&render(tree, node, 0, step, width));
        out.push('\n');
        cursor = node.span.end;
    }

    for comment in tree.comments_in(Span::new(cursor, source.len())) {
        out.push_str(comment.span.text(source).trim_end());
        out.push('\n');
    }

    // Normalize the tail: exactly one newline, no trailing blank lines.
    while out.ends_with('\n') {
        out.pop();
    }
    // A bare `#\` only lexes as such at end of input: followed by a newline
    // it would become the newline character literal `#\⏎`.
    if !out.is_empty() && !ends_with_bare_char_prefix(tree) {
        out.push('\n');
    }
    out
}

fn ends_with_bare_char_prefix(tree: &SyntaxTree) -> bool {
    let source = tree.source();
    tree.tokens()
        .iter()
        .rev()
        .find(|t| !t.kind.is_trivia())
        .is_some_and(|t| t.kind == TokenKind::Atom && t.span.text(source) == "#\\")
        && source.trim_end().ends_with("#\\")
}

fn render(
    tree: &SyntaxTree,
    node: &SyntaxNode,
    indent: usize,
    step: usize,
    width: usize,
) -> String {
    let source = tree.source();
    let pad = " ".repeat(indent);

    if tree.has_comments(node.span) || has_line_directive(tree, node.span) || !well_formed(node) {
        return reindent(tree, node.span.start, node.span.end, indent, step);
    }

    if let Some(inline) = inline(node, source) {
        if indent + inline.chars().count() <= width && !inline.contains('\n') {
            let mut out = pad;
            out.push_str(&inline);
            return out;
        }
    }

    match &node.kind {
        NodeKind::List(delimiter) => {
            let (open, close) = match delimiter {
                crate::syntax::Delimiter::Paren => ('(', ')'),
                crate::syntax::Delimiter::Bracket => ('[', ']'),
            };
            if node.children.is_empty() {
                let mut out = pad;
                out.push(open);
                out.push(close);
                return out;
            }
            let inner_indent = indent + step;
            let mut out = pad;
            out.push(open);

            // Keep leading atoms on the opening line (`(allow file-read*`)
            // while they fit, then break before the first filter.
            let mut rest = &node.children[..];
            let mut first_on_line = true;
            while let Some(first) = rest.first() {
                let inline_first = inline(first, source);
                let Some(inline_first) = inline_first else {
                    break;
                };
                if inline_first.contains('\n') {
                    break;
                }
                let separator = if first_on_line { 0 } else { 1 };
                let projected = out.len() + separator + inline_first.chars().count();
                if projected > width && !first_on_line {
                    break;
                }
                if !first_on_line {
                    out.push(' ');
                }
                out.push_str(&inline_first);
                first_on_line = false;
                rest = &rest[1..];
            }
            for child in rest {
                out.push('\n');
                out.push_str(&render(tree, child, inner_indent, step, width));
            }
            out.push(close);
            out
        }
        NodeKind::Quote(kind) => {
            let mut out = pad;
            out.push_str(kind.marker());
            if let Some(child) = node.children.first() {
                push_quoted(
                    &mut out,
                    render(tree, child, indent, step, width).trim_start(),
                );
            }
            out
        }
        NodeKind::Root => {
            let mut out = pad;
            for (i, child) in node.children.iter().enumerate() {
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(render(tree, child, indent, step, width).trim_start());
            }
            out
        }
        _ => {
            let mut out = pad;
            out.push_str(node.span.text(source));
            out
        }
    }
}

/// Preprocessor directives (`#if`, `#include`, …) are only lexed as single
/// tokens at the start of a line. Moving one into an inline rendering would
/// change tokenization, so any form containing one keeps its line layout. This
/// includes `#`-words that are currently atoms because they are mid-line: after
/// reflow they would land at column 0 and re-lex as directives.
fn has_line_directive(tree: &SyntaxTree, span: Span) -> bool {
    let tokens = tree.tokens();
    let first = tokens.partition_point(|t| t.span.start < span.start);
    tokens[first..]
        .iter()
        .take_while(|t| t.span.start < span.end)
        .any(|t| {
            let text = t.span.text(tree.source());
            match t.kind {
                TokenKind::Directive => text.starts_with('#'),
                TokenKind::Atom => atom_would_be_directive(text),
                _ => false,
            }
        })
}

fn atom_would_be_directive(text: &str) -> bool {
    let Some(rest) = text.strip_prefix('#') else {
        return false;
    };
    let word: String = rest
        .chars()
        .take_while(|c| c.is_ascii_alphabetic())
        .collect();
    word.len() == rest.len() && crate::syntax::is_preprocessor_word(&word)
}

/// A list is only rendered structurally when the parser saw a matching closer.
/// Fabricating a closer for malformed or depth-recovered input would make
/// formatting non-idempotent.
fn well_formed(node: &SyntaxNode) -> bool {
    match &node.kind {
        NodeKind::List(_) => node.closed,
        _ => true,
    }
}

/// Single-line rendering, or `None` when comments prevent it.
fn inline(node: &SyntaxNode, source: &str) -> Option<String> {
    match &node.kind {
        NodeKind::Root => {
            let mut out = String::new();
            for (i, child) in node.children.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(&inline(child, source)?);
            }
            Some(out)
        }
        NodeKind::List(delimiter) => {
            if !well_formed(node) {
                return None;
            }
            let (open, close) = match delimiter {
                crate::syntax::Delimiter::Paren => ('(', ')'),
                crate::syntax::Delimiter::Bracket => ('[', ']'),
            };
            let mut out = String::new();
            out.push(open);
            for (i, child) in node.children.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                out.push_str(&inline(child, source)?);
            }
            out.push(close);
            Some(out)
        }
        NodeKind::Quote(kind) => {
            let mut out = String::new();
            out.push_str(kind.marker());
            if let Some(child) = node.children.first() {
                push_quoted(&mut out, &inline(child, source)?);
            }
            Some(out)
        }
        _ => Some(node.span.text(source).into()),
    }
}

/// Append a quoted datum after its prefix. `, @x` must keep its space:
/// joined, `,@` would lex as unquote-splicing.
fn push_quoted(out: &mut String, datum: &str) {
    if out.ends_with(',') && datum.starts_with('@') {
        out.push(' ');
    }
    out.push_str(datum);
}

/// Re-indent complete lines intersecting `[start, end)`.
///
/// Lines inside multi-line tokens (multi-line strings) are left untouched, and
/// the text after the leading whitespace is preserved exactly.
fn reindent(
    tree: &SyntaxTree,
    start: usize,
    end: usize,
    base_indent: usize,
    step: usize,
) -> String {
    let source = tree.source();
    let bytes = source.as_bytes();
    let mut line_starts = Vec::new();
    line_starts.push(0usize);
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\n' {
            line_starts.push(i + 1);
        }
    }
    let line_of = |offset: usize| -> usize {
        let offset = offset.min(source.len());
        line_starts
            .partition_point(|&s| s <= offset)
            .saturating_sub(1)
    };

    let start_line = line_of(start);
    let end_line = line_of(end.saturating_sub(1).max(start));
    if start_line >= line_starts.len() {
        return String::new();
    }

    // Freeze lines crossed by a token (multi-line string, block comment).
    let mut frozen = alloc::vec![false; line_starts.len()];
    for token in tree.tokens() {
        if token.span.is_empty() || token.kind == TokenKind::Whitespace {
            continue;
        }
        let first = line_of(token.span.start);
        let last = line_of(token.span.end.saturating_sub(1));
        for slot in frozen
            .iter_mut()
            .take(last.saturating_add(1))
            .skip(first + 1)
        {
            *slot = true;
        }
        // An atom ending in a newline (`#\` + newline, the newline character)
        // touches the next line: removing that line's indentation would let
        // its first token run into the atom.
        if token.kind == TokenKind::Atom && token.text(source).ends_with('\n') {
            if let Some(slot) = frozen.get_mut(last + 1) {
                *slot = true;
            }
        }
    }

    // Raw depth at each line start, and whether the first token is a closer.
    // Unbalanced closers can drive the raw depth negative; levels are taken
    // relative to the depth where the span starts.
    let mut depths = alloc::vec![0i64; line_starts.len()];
    let mut base_depth = None;
    let mut first_is_close = alloc::vec![false; line_starts.len()];
    let mut depth = 0i64;
    let mut tokens = tree.tokens().iter().peekable();
    let mut saw_first: Vec<bool> = alloc::vec![false; line_starts.len()];
    for line in 0..line_starts.len() {
        depths[line] = depth;
        let line_end = line_starts.get(line + 1).copied().unwrap_or(source.len());
        while let Some(token) = tokens.peek() {
            if token.span.start >= line_end {
                break;
            }
            let token = *token;
            tokens.next();
            if base_depth.is_none() && token.span.start >= start {
                base_depth = Some(depth);
            }
            if token.kind.is_trivia() {
                continue;
            }
            if !saw_first[line] {
                saw_first[line] = true;
                first_is_close[line] = token.kind.is_close();
            }
            match token.kind {
                TokenKind::OpenParen | TokenKind::OpenBracket => depth += 1,
                TokenKind::CloseParen | TokenKind::CloseBracket => depth -= 1,
                _ => {}
            }
        }
    }
    // Tokens starting exactly at a line boundary belong to the next line.
    // The loop above already assigns them by start offset, so nothing to do.

    let mut out = String::with_capacity(end.saturating_sub(start) + 64);
    for line in start_line..=end_line.min(line_starts.len().saturating_sub(1)) {
        let line_start = line_starts[line];
        let line_end = line_starts.get(line + 1).copied().unwrap_or(source.len());
        // Clamp to the requested range so text outside the span (a trailing
        // comment after the closing paren, for example) is not copied twice.
        let content_start = if line == start_line {
            start.max(line_start)
        } else {
            line_start
        };
        let content_end = if line == end_line {
            end.min(line_end)
        } else {
            line_end
        };
        let text = &source[content_start..content_end];
        if frozen[line] {
            out.push_str(text);
            continue;
        }
        let trimmed = text.trim_start_matches([' ', '\t']);
        let (body, newline) = if let Some(body) = trimmed.strip_suffix("\r\n") {
            (body, "\r\n")
        } else if let Some(body) = trimmed.strip_suffix('\n') {
            (body, "\n")
        } else {
            (trimmed, "")
        };
        // Blank lines get no indentation. A stray `\r` without `\n` is
        // whitespace too; indenting it would make the next pass, which sees
        // `\r\n` once a newline follows, disagree.
        if body.trim_matches([' ', '\t', '\r']).is_empty() {
            out.push_str(body);
            out.push_str(newline);
            continue;
        }
        // The span's first line starts at the span's own depth.
        let mut level = if line == start_line {
            0
        } else {
            (depths[line] - base_depth.unwrap_or(depth)).max(0) as usize
        };
        if first_is_close[line] {
            level = level.saturating_sub(1);
        }
        let spaces = base_indent + level * step;
        for _ in 0..spaces {
            out.push(' ');
        }
        out.push_str(body);
        out.push_str(newline);
    }
    out
}

/// Normalize only leading indentation; byte content otherwise unchanged.
pub fn reindent_source(source: &str, indent: usize) -> String {
    let tree = crate::syntax::parse(source);
    reindent(&tree, 0, source.len(), 0, indent.max(1))
}

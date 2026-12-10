//! Recursive-descent parser from tokens to the lossless CST.
//!
//! The parser is total: malformed input produces `Error` nodes and diagnostics,
//! never a panic. A depth limit keeps adversarial input from exhausting the
//! stack; the corpus maximum is 23, the limit is far above it.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use super::cst::{Delimiter, NodeKind, QuoteKind, StringKind, SyntaxNode, SyntaxTree};
use super::lexer::{lex, Token, TokenKind};
use super::span::{Diagnostic, DiagnosticCode, Severity, Span};

const MAX_DEPTH: usize = 256;

/// Parse a complete document.
pub fn parse(source: &str) -> SyntaxTree {
    let lexed = lex(source);
    let mut parser = Parser {
        source,
        tokens: lexed.tokens,
        pos: 0,
        diagnostics: lexed.diagnostics,
    };
    let root = parser.parse_root();
    SyntaxTree::new(source.into(), parser.tokens, root, parser.diagnostics)
}

struct Parser<'a> {
    source: &'a str,
    tokens: Vec<Token>,
    pos: usize,
    diagnostics: Vec<Diagnostic>,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<Token> {
        self.tokens.get(self.pos).copied()
    }

    fn skip_trivia(&mut self) {
        while let Some(t) = self.peek() {
            if t.kind.is_trivia() {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn bump(&mut self) -> Option<Token> {
        let t = self.peek()?;
        self.pos += 1;
        Some(t)
    }

    fn parse_root(&mut self) -> SyntaxNode {
        let mut children = Vec::new();
        loop {
            self.skip_trivia();
            if self.pos >= self.tokens.len() {
                break;
            }
            children.push(self.parse_node(0));
        }
        let full = Span::new(0, self.source.len());
        let mut root = SyntaxNode::new(NodeKind::Root, full);
        root.closed = children.iter().all(|child| child.closed);
        root.children = children;
        root
    }

    fn parse_node(&mut self, depth: usize) -> SyntaxNode {
        self.skip_trivia();
        let Some(token) = self.peek() else {
            // Reached only after a prefix (quote, unquote, `#;`) that has no
            // datum to apply to; the root and list loops check for EOF first.
            let at = self.source.len();
            self.diagnostics.push(Diagnostic::new(
                Severity::Error,
                DiagnosticCode::UnexpectedEof,
                "unexpected end of input",
                Span::empty(at),
            ));
            // The placeholder sits right after the prefix, so the prefix node
            // does not swallow trailing trivia (which the formatter rewrites).
            let anchor = self.significant_end().unwrap_or(at);
            return SyntaxNode::new(NodeKind::Error, Span::empty(anchor));
        };
        match token.kind {
            TokenKind::OpenParen => self.parse_list(Delimiter::Paren, depth),
            TokenKind::OpenBracket => self.parse_list(Delimiter::Bracket, depth),
            TokenKind::CloseParen | TokenKind::CloseBracket => {
                self.pos += 1;
                self.diagnostics.push(Diagnostic::new(
                    Severity::Error,
                    DiagnosticCode::UnexpectedClose,
                    "unexpected closing delimiter",
                    token.span,
                ));
                SyntaxNode::new(NodeKind::Error, token.span)
            }
            TokenKind::Str | TokenKind::Regex => {
                self.pos += 1;
                let kind = if token.kind == TokenKind::Regex {
                    StringKind::Regex
                } else {
                    StringKind::Plain
                };
                SyntaxNode::new(NodeKind::Str(kind), token.span)
            }
            TokenKind::Atom | TokenKind::Directive => {
                self.pos += 1;
                let kind = if token.kind == TokenKind::Directive {
                    NodeKind::Directive
                } else {
                    NodeKind::Atom
                };
                SyntaxNode::new(kind, token.span)
            }
            kind if is_prefix(kind) && depth >= MAX_DEPTH => self.recover_prefixes(token),
            TokenKind::Quote
            | TokenKind::QuasiQuote
            | TokenKind::Unquote
            | TokenKind::UnquoteSplicing => {
                self.pos += 1;
                let quote = match token.kind {
                    TokenKind::Quote => QuoteKind::Quote,
                    TokenKind::QuasiQuote => QuoteKind::QuasiQuote,
                    TokenKind::Unquote => QuoteKind::Unquote,
                    _ => QuoteKind::UnquoteSplicing,
                };
                let child = self.parse_node(depth + 1);
                let span = Span::new(token.span.start, child.span.end);
                let mut node = SyntaxNode::new(NodeKind::Quote(quote), span);
                node.closed = child.closed;
                node.children.push(child);
                node
            }
            TokenKind::DatumComment => {
                self.pos += 1;
                let child = self.parse_node(depth + 1);
                let span = Span::new(token.span.start, child.span.end.max(token.span.end));
                let mut node = SyntaxNode::new(NodeKind::DatumComment, span);
                node.closed = child.closed;
                node.children.push(child);
                node
            }
            TokenKind::Error => {
                self.pos += 1;
                SyntaxNode::new(NodeKind::Error, token.span)
            }
            TokenKind::Whitespace | TokenKind::LineComment | TokenKind::BlockComment => {
                // skip_trivia should have consumed these.
                self.pos += 1;
                SyntaxNode::new(NodeKind::Error, token.span)
            }
        }
    }

    /// Consume a run of too-deep prefixes without recursing. The datum they
    /// apply to becomes a sibling.
    fn recover_prefixes(&mut self, first: Token) -> SyntaxNode {
        let mut end = first.span.end;
        while let Some(t) = self.peek().filter(|t| is_prefix(t.kind)) {
            end = t.span.end;
            self.pos += 1;
            self.skip_trivia();
        }
        self.diagnostics.push(Diagnostic::new(
            Severity::Error,
            DiagnosticCode::DepthLimit,
            "nesting depth limit reached; quotes were skipped",
            first.span,
        ));
        let mut node = SyntaxNode::new(NodeKind::Error, Span::new(first.span.start, end));
        node.closed = false;
        node
    }

    /// End of the last non-trivia token consumed so far.
    fn significant_end(&self) -> Option<usize> {
        self.tokens[..self.pos]
            .iter()
            .rev()
            .find(|t| !t.kind.is_trivia())
            .map(|t| t.span.end)
    }

    fn parse_list(&mut self, delimiter: Delimiter, depth: usize) -> SyntaxNode {
        let open = match self.bump() {
            Some(t) => t,
            None => return SyntaxNode::new(NodeKind::Error, Span::empty(self.source.len())),
        };
        if depth >= MAX_DEPTH {
            self.diagnostics.push(Diagnostic::new(
                Severity::Error,
                DiagnosticCode::DepthLimit,
                "nesting depth limit reached; list contents were skipped",
                open.span,
            ));
            return self.recover_list(open, delimiter);
        }

        let mut children = Vec::new();
        let end;
        let mut closed = true;
        loop {
            self.skip_trivia();
            match self.peek() {
                None => {
                    self.diagnostics.push(Diagnostic::new(
                        Severity::Error,
                        DiagnosticCode::UnclosedList,
                        "unclosed list at end of input",
                        open.span,
                    ));
                    // End at the last significant token, not at EOF, so the
                    // list does not swallow trailing trivia.
                    end = self.significant_end().unwrap_or(open.span.end);
                    closed = false;
                    break;
                }
                Some(t) if t.kind.is_close() => {
                    self.pos += 1;
                    let matches = matches!(
                        (delimiter, t.kind),
                        (Delimiter::Paren, TokenKind::CloseParen)
                            | (Delimiter::Bracket, TokenKind::CloseBracket)
                    );
                    if !matches {
                        self.diagnostics.push(Diagnostic::new(
                            Severity::Error,
                            DiagnosticCode::UnexpectedClose,
                            "closing delimiter does not match the opening delimiter",
                            t.span,
                        ));
                        closed = false;
                    }
                    end = t.span.end;
                    break;
                }
                Some(_) => children.push(self.parse_node(depth + 1)),
            }
        }

        let mut node = SyntaxNode::new(NodeKind::List(delimiter), Span::new(open.span.start, end));
        // A list is only structurally complete when it and all its descendants
        // are; otherwise an enclosing form must keep its original layout.
        node.closed = closed && children.iter().all(|child| child.closed);
        node.children = children;
        node
    }

    /// Consume a too-deep list without recursing, keeping the token stream
    /// balanced enough to resume at the next sibling.
    fn recover_list(&mut self, open: Token, delimiter: Delimiter) -> SyntaxNode {
        let mut levels = 1usize;
        let mut end = open.span.end;
        while let Some(t) = self.bump() {
            end = t.span.end;
            if t.kind.is_open() {
                levels += 1;
            } else if t.kind.is_close() {
                levels -= 1;
                if levels == 0 {
                    break;
                }
            }
        }
        let span = Span::new(open.span.start, end);
        let mut node = SyntaxNode::new(NodeKind::List(delimiter), span);
        node.children.push(SyntaxNode::new(NodeKind::Error, span));
        node.closed = false;
        node
    }
}

/// Whether the token applies to the datum after it.
fn is_prefix(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Quote
            | TokenKind::QuasiQuote
            | TokenKind::Unquote
            | TokenKind::UnquoteSplicing
            | TokenKind::DatumComment
    )
}

/// Parse and return the token stream as a diagnostic-friendly string.
pub fn token_dump(source: &str) -> String {
    let lexed = lex(source);
    let mut out = String::new();
    for t in &lexed.tokens {
        out.push_str(t.kind.as_str());
        out.push('\t');
        let _ = write!(out, "{}", t.span.start);
        out.push('\t');
        let _ = write!(out, "{}", t.span.end);
        out.push('\t');
        out.push_str(t.span.text(source));
        out.push('\n');
    }
    out
}

//! Lossless concrete syntax tree.
//!
//! The tree deliberately omits whitespace and comments; the token stream retains
//! them, and every node carries a byte span into the original source. Printing
//! the tree therefore means printing the source, while analysis can work on
//! structure alone.

use alloc::string::String;
use alloc::vec::Vec;

use super::lexer::Token;
use super::span::Span;

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum Delimiter {
    Paren,
    Bracket,
}

impl Delimiter {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum StringKind {
    Plain,
    Regex,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
pub enum QuoteKind {
    #[strum(serialize = "'")]
    Quote,
    #[strum(serialize = "`")]
    QuasiQuote,
    #[strum(serialize = ",")]
    Unquote,
    #[strum(serialize = ",@")]
    UnquoteSplicing,
}

impl QuoteKind {
    pub fn marker(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum NodeKind {
    Root,
    List(Delimiter),
    Atom,
    Str(StringKind),
    Quote(QuoteKind),
    DatumComment,
    Directive,
    Error,
}

impl NodeKind {
    pub const fn as_str(&self) -> &'static str {
        match self {
            NodeKind::Root => "root",
            NodeKind::List(Delimiter::Paren) => "list",
            NodeKind::List(Delimiter::Bracket) => "bracket-list",
            NodeKind::Atom => "atom",
            NodeKind::Str(StringKind::Plain) => "string",
            NodeKind::Str(StringKind::Regex) => "regex",
            NodeKind::Quote(_) => "quote",
            NodeKind::DatumComment => "datum-comment",
            NodeKind::Directive => "directive",
            NodeKind::Error => "error",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct SyntaxNode {
    pub kind: NodeKind,
    pub span: Span,
    pub children: Vec<SyntaxNode>,
    /// False when a list was closed by end-of-input, a mismatched delimiter or
    /// depth-limit recovery. Such nodes are never re-rendered structurally.
    pub closed: bool,
}

impl SyntaxNode {
    pub(crate) fn new(kind: NodeKind, span: Span) -> Self {
        Self {
            kind,
            span,
            children: Vec::new(),
            closed: true,
        }
    }

    pub fn text<'a>(&self, source: &'a str) -> &'a str {
        self.span.text(source)
    }

    pub fn is_list(&self) -> bool {
        matches!(self.kind, NodeKind::List(_))
    }

    pub fn is_atom(&self) -> bool {
        matches!(self.kind, NodeKind::Atom)
    }

    /// Children that are data: every child except datum comments (`#;x`),
    /// which the language ignores.
    pub fn datums(&self) -> impl Iterator<Item = &SyntaxNode> {
        self.children
            .iter()
            .filter(|child| child.kind != NodeKind::DatumComment)
    }

    /// First datum, when the node is a non-empty list.
    pub fn head(&self) -> Option<&SyntaxNode> {
        self.datums().next()
    }

    /// First child as an atom's text.
    pub fn head_atom<'a>(&self, source: &'a str) -> Option<&'a str> {
        self.head().filter(|n| n.is_atom()).map(|n| n.text(source))
    }

    /// Depth of the subtree (1 for leaves).
    pub fn depth(&self) -> usize {
        1 + self
            .children
            .iter()
            .map(SyntaxNode::depth)
            .max()
            .unwrap_or(0)
    }

    /// Visit every node in document order.
    pub fn walk<'a>(&'a self, f: &mut impl FnMut(&'a SyntaxNode)) {
        f(self);
        for child in &self.children {
            child.walk(f);
        }
    }
}

/// A parsed document: original source, full token stream and a CST.
#[derive(Clone, Debug)]
pub struct SyntaxTree {
    source: String,
    tokens: Vec<Token>,
    pub root: SyntaxNode,
    pub diagnostics: Vec<Diagnostic>,
}

use super::span::Diagnostic;

use strum::{Display, EnumString, IntoStaticStr};

impl SyntaxTree {
    pub(crate) fn new(
        source: String,
        tokens: Vec<Token>,
        root: SyntaxNode,
        diagnostics: Vec<Diagnostic>,
    ) -> Self {
        Self {
            source,
            tokens,
            root,
            diagnostics,
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    pub fn into_source(self) -> String {
        self.source
    }

    pub fn tokens(&self) -> &[Token] {
        &self.tokens
    }

    /// Tokens whose span intersects `span`, excluding the token that merely
    /// touches the start boundary.
    pub fn tokens_in(&self, span: Span) -> impl Iterator<Item = &Token> {
        // The tokens cover the source in order, so those that end after
        // `span.start` are a suffix, and those of them that start before
        // `span.end` a prefix of that.
        let first = self.tokens.partition_point(|t| t.span.end <= span.start);
        self.tokens[first..]
            .iter()
            .take_while(move |t| t.span.start < span.end)
    }

    /// Comments inside a span, in document order.
    pub fn comments_in(&self, span: Span) -> impl Iterator<Item = &Token> {
        self.tokens_in(span).filter(|t| t.kind.is_comment())
    }

    pub fn has_comments(&self, span: Span) -> bool {
        self.comments_in(span).next().is_some()
    }

    /// Highest nesting depth in the tree.
    pub fn depth(&self) -> usize {
        self.root.depth()
    }

    pub fn errors(&self) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == super::span::Severity::Error)
    }

    pub fn has_errors(&self) -> bool {
        self.errors().next().is_some()
    }
}

/// Writes the concatenated text of every token. Because the token stream
/// covers every byte, this reproduces exactly the bytes that were parsed (the
/// lossless guarantee); `tree.to_string() == source` checks the token stream,
/// not just the stored copy. Use [`SyntaxTree::source`] for a borrowed `&str`.
impl core::fmt::Display for SyntaxTree {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for token in &self.tokens {
            f.write_str(token.text(&self.source))?;
        }
        Ok(())
    }
}

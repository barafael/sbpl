//! Syntax highlighting. The lexer only tells atoms from strings; here an atom
//! is classified by the part it plays, which its place in the tree decides.

use std::collections::HashMap;

use sbpl::ops::registry;
use sbpl::syntax::{NodeKind, SyntaxNode, SyntaxTree, TokenKind};
use sbpl::Span;
use serde::Serialize;
use strum::{EnumIter, EnumString, IntoStaticStr};

use crate::offsets::{Range, Utf16Map};

/// What a piece of text is, as the page's `t-…` CSS classes name it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, EnumIter, EnumString, IntoStaticStr)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum Class {
    /// The head of a rule.
    Allow,
    Deny,
    Delegate,
    /// An operation, or the `default` of a rule.
    Operation,
    /// The head of a filter or of a combinator such as `require-all`.
    Filter,
    /// The name in `(with name)`.
    Modifier,
    /// The head of any other form the language defines.
    Keyword,
    /// `1`, `#o644`.
    Number,
    /// `#t`, `#\a`.
    Constant,
    /// Any other atom: variables, flags, functions the profile defines.
    Atom,
    String,
    Regex,
    Comment,
    Directive,
    /// `'`, `,` and the like.
    Quote,
    Punctuation,
    Error,
}

/// Forms that are neither rules nor filters.
#[derive(EnumString)]
#[strum(serialize_all = "kebab-case")]
enum Keyword {
    And,
    Begin,
    Case,
    Cond,
    Debug,
    Define,
    DefineSyntax,
    Else,
    If,
    Import,
    Lambda,
    Let,
    #[strum(serialize = "let*")]
    LetStar,
    Letrec,
    Macro,
    Not,
    Or,
    Param,
    Quote,
    #[strum(serialize = "set!")]
    Set,
    StringAppend,
    Unless,
    Version,
    When,
    With,
}

/// Non-overlapping, in order; whitespace is left out.
pub fn highlight(source: &str) -> Vec<(Class, Span)> {
    let tree = sbpl::parse(source);
    let mut roles = Roles::default();
    roles.visit(&tree, &tree.root);
    let mut comments = roles.comments.iter().peekable();
    tree.tokens()
        .iter()
        .filter(|token| token.kind != TokenKind::Whitespace)
        .map(|token| {
            while comments.next_if(|c| c.end <= token.span.start).is_some() {}
            let class = if comments.peek().is_some_and(|c| c.start <= token.span.start) {
                Class::Comment
            } else {
                match roles.atoms.get(&token.span.start) {
                    Some(role) if token.kind == TokenKind::Atom => *role,
                    _ => class_of(token.kind, token.text(source)),
                }
            };
            (class, token.span)
        })
        .collect()
}

#[derive(Serialize)]
pub struct HighlightView {
    pub kind: Class,
    pub span: Range,
}

pub fn highlight_view(source: &str) -> Vec<HighlightView> {
    let map = Utf16Map::new(source);
    highlight(source)
        .into_iter()
        .map(|(kind, span)| HighlightView {
            kind,
            span: map.range(span),
        })
        .collect()
}

#[derive(Default)]
struct Roles {
    /// By where the atom starts.
    atoms: HashMap<usize, Class>,
    /// Datum comments with the datum they disable, in order.
    comments: Vec<Span>,
}

impl Roles {
    fn visit(&mut self, tree: &SyntaxTree, node: &SyntaxNode) {
        if node.kind == NodeKind::DatumComment {
            self.comments.push(node.span);
            return;
        }
        if let (true, Some(head)) = (node.is_list(), node.head_atom(tree.source())) {
            self.form(node, head);
        }
        for child in &node.children {
            self.visit(tree, child);
        }
    }

    fn form(&mut self, node: &SyntaxNode, head: &str) {
        let mut atoms = node.datums().filter(|n| n.is_atom());
        let Some(first) = atoms.next() else { return };
        let effect = match head {
            "allow" => Some(Class::Allow),
            "deny" => Some(Class::Deny),
            "delegate" => Some(Class::Delegate),
            _ => None,
        };
        if let Some(effect) = effect {
            self.atoms.insert(first.span.start, effect);
            for atom in atoms {
                self.atoms.insert(atom.span.start, Class::Operation);
            }
        } else if head.parse::<Keyword>().is_ok() {
            self.atoms.insert(first.span.start, Class::Keyword);
            if head == "with" {
                if let Some(name) = atoms.next() {
                    self.atoms.insert(name.span.start, Class::Modifier);
                }
            }
        } else if registry::is_known_filter(head) {
            self.atoms.insert(first.span.start, Class::Filter);
        }
    }
}

fn class_of(kind: TokenKind, text: &str) -> Class {
    match kind {
        TokenKind::Atom => atom_class(text),
        TokenKind::Str => Class::String,
        TokenKind::Regex => Class::Regex,
        TokenKind::LineComment | TokenKind::BlockComment | TokenKind::DatumComment => {
            Class::Comment
        }
        TokenKind::Directive => Class::Directive,
        TokenKind::Quote
        | TokenKind::QuasiQuote
        | TokenKind::Unquote
        | TokenKind::UnquoteSplicing => Class::Quote,
        TokenKind::OpenParen
        | TokenKind::CloseParen
        | TokenKind::OpenBracket
        | TokenKind::CloseBracket
        | TokenKind::Whitespace => Class::Punctuation,
        TokenKind::Error => Class::Error,
        // A kind added after this was written.
        _ => Class::Punctuation,
    }
}

fn atom_class(text: &str) -> Class {
    let digits = match text.strip_prefix('#') {
        Some(rest) => match rest.strip_prefix(['x', 'o', 'b', 'd']) {
            Some(digits) if digits.starts_with(|c: char| c.is_ascii_hexdigit()) => {
                return Class::Number;
            }
            _ => return Class::Constant,
        },
        None => text.strip_prefix(['-', '+']).unwrap_or(text),
    };
    if digits.starts_with(|c: char| c.is_ascii_digit()) && digits.parse::<f64>().is_ok() {
        Class::Number
    } else {
        Class::Atom
    }
}

//! Lossless syntax layer.
//!
//! [`parse`] always succeeds in the sense that it returns a tree and a
//! diagnostic list; there is no `Result` to unwrap and no input that can make it
//! panic.

mod cst;
mod lexer;
mod parser;
mod span;

pub use cst::{describe_token, Delimiter, NodeKind, QuoteKind, StringKind, SyntaxNode, SyntaxTree};
pub use lexer::{lex, tokenize, tokens_to_string, Lexed, Token, TokenKind};
pub use parser::{parse, token_dump};
pub use span::{Diagnostic, DiagnosticCode, Severity, Span};

pub(crate) use lexer::is_preprocessor_word;

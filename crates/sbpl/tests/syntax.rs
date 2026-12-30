use std::fs;
use std::path::{Path, PathBuf};

use sbpl::syntax::{DiagnosticCode, NodeKind, TokenKind};

fn edge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/edge")
}

fn edge(name: &str) -> String {
    fs::read_to_string(edge_dir().join(name)).unwrap_or_else(|err| panic!("{name}: {err}"))
}

#[test]
fn every_edge_fixture_roundtrips_and_covers_every_byte() {
    for entry in fs::read_dir(edge_dir()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        let tree = sbpl::parse(&source);
        assert_eq!(tree.to_string(), source, "to_string differs for {path:?}");

        let mut cursor = 0;
        for token in tree.tokens() {
            assert_eq!(token.span.start, cursor, "token gap in {path:?}");
            cursor = token.span.end;
        }
        assert_eq!(cursor, source.len(), "token stream too short in {path:?}");
    }
}

#[test]
fn lexes_hash_strings_as_regex_tokens() {
    let source = "(allow file-read* (regex #\"^/a\\\\.b$\"))";
    let tree = sbpl::parse(source);
    let regex: Vec<_> = tree
        .tokens()
        .iter()
        .filter(|t| t.kind == TokenKind::Regex)
        .collect();
    assert_eq!(regex.len(), 1);
    assert_eq!(regex[0].text(source), "#\"^/a\\\\.b$\"");
}

#[test]
fn lexes_directives_and_templates() {
    let source =
        "#include \"common.sb\"\n#define X 1\n#if X\n{% for d in dirs %}\n{{PATH}}\n#endif\n";
    let tree = sbpl::parse(source);
    let directives: Vec<&str> = tree
        .tokens()
        .iter()
        .filter(|t| t.kind == TokenKind::Directive)
        .map(|t| t.text(source))
        .collect();
    assert_eq!(directives.len(), 6, "{directives:?}");
    assert!(directives.iter().any(|d| d.starts_with("#include")));
    assert!(directives.iter().any(|d| d.starts_with("{%")));
    assert!(directives.iter().any(|d| d.starts_with("{{")));
}

#[test]
fn brackets_are_structural() {
    let source =
        "(allow system-fsctl (require-not (fsctl-command-regex [UNSUPPORTED](_IO \"\" 47))))";
    let tree = sbpl::parse(source);
    assert!(!tree.has_errors(), "{:?}", tree.diagnostics);
    let brackets: Vec<_> = tree
        .tokens()
        .iter()
        .filter(|t| t.kind == TokenKind::OpenBracket)
        .collect();
    assert_eq!(brackets.len(), 1);
}

#[test]
fn quote_forms_and_datum_comments_are_preserved() {
    let source = "'a `(b ,c ,@d) #;ignored #\\a #t";
    let tree = sbpl::parse(source);
    assert_eq!(tree.to_string(), source);
    let kinds: Vec<NodeKind> = tree
        .root
        .children
        .iter()
        .map(|node| node.kind.clone())
        .collect();
    assert_eq!(kinds.len(), 5);
    assert!(matches!(kinds[0], NodeKind::Quote(_)));
    assert!(matches!(kinds[1], NodeKind::Quote(_)));
    assert!(kinds.iter().any(|k| matches!(k, NodeKind::DatumComment)));
    let quasiquote = tree.root.children[1].text(source);
    assert!(quasiquote.contains(",c"));
    assert!(quasiquote.contains(",@d"));
    assert!(!tree.has_errors());
}

#[test]
fn unclosed_input_is_diagnosed_not_fatal() {
    let source = "(allow file-read* (literal \"/unclosed";
    let tree = sbpl::parse(source);
    assert!(tree.has_errors());
    assert!(tree
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::UnclosedList));
    assert_eq!(tree.to_string(), source);
}

#[test]
fn unterminated_string_becomes_error_token() {
    let source = "(allow file-read* (literal \"/abc)";
    let tree = sbpl::parse(source);
    assert!(tree
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::UnterminatedString));
    assert!(tree.tokens().iter().any(|t| t.kind == TokenKind::Error));
    assert_eq!(tree.to_string(), source);
}

#[test]
fn empty_input_is_valid() {
    let tree = sbpl::parse("");
    assert!(tree.root.children.is_empty());
    assert!(tree.diagnostics.is_empty());
    assert_eq!(tree.to_string(), "");
}

#[test]
fn crlf_is_preserved() {
    let source = edge("crlf.sbpl");
    let tree = sbpl::parse(&source);
    assert_eq!(tree.to_string(), source);
    assert!(source.contains("\r\n"));
}

#[test]
fn deep_nesting_is_bounded() {
    let mut source = String::new();
    for _ in 0..400 {
        source.push('(');
    }
    source.push('x');
    for _ in 0..400 {
        source.push(')');
    }
    let tree = sbpl::parse(&source);
    assert!(tree
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::DepthLimit));
    assert_eq!(tree.to_string(), source);
}

#[test]
fn prefix_without_datum_at_eof_is_diagnosed() {
    for source in ["'", "'\n", "`", ",", ",@", "#;", "#;\n", "(a '"] {
        let tree = sbpl::parse(source);
        assert!(tree.has_errors(), "{source:?}");
        assert!(
            tree.diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::UnexpectedEof),
            "{source:?}: {:?}",
            tree.diagnostics
        );
        assert_eq!(tree.to_string(), source, "lossless: {source:?}");
    }
}

#[test]
fn complete_input_has_no_unexpected_eof() {
    for source in ["", "'a", "#;(x) (y)", "(a ',b)"] {
        let tree = sbpl::parse(source);
        assert!(
            !tree
                .diagnostics
                .iter()
                .any(|d| d.code == DiagnosticCode::UnexpectedEof),
            "{source:?}"
        );
    }
}

/// A prefix or unclosed list at end of input ends at its last significant
/// token; trailing trivia stays outside so layout cannot leak into the node.
#[test]
fn incomplete_forms_end_at_their_last_token() {
    let source = "(allow (m #;   \n\n";
    let tree = sbpl::parse(source);
    let rule = &tree.root.children[0];
    assert!(!rule.closed);
    assert_eq!(rule.span.end, "(allow (m #;".len());
    let inner = &rule.children[1];
    let comment = &inner.children[1];
    assert_eq!(comment.kind, NodeKind::DatumComment);
    assert_eq!(comment.text(source), "#;");
    assert!(tree
        .diagnostics
        .iter()
        .any(|d| d.code == DiagnosticCode::UnexpectedEof && d.span.start == source.len()));

    let tree = sbpl::parse("(a 'x\n  ");
    assert_eq!(tree.root.children[0].text(tree.source()), "(a 'x");
}

#[test]
fn datums_skip_datum_comments() {
    let source = "(#;skipped allow #;(literal \"/x\") file-read*)";
    let tree = sbpl::parse(source);
    let list = &tree.root.children[0];
    let datums: Vec<&str> = list.datums().map(|n| n.text(source)).collect();
    assert_eq!(datums, ["allow", "file-read*"]);
    assert_eq!(list.head_atom(source), Some("allow"));
    assert!(list.is_list() && !list.children[1].is_list());
    assert!(list.children[1].is_atom() && !list.is_atom());
}

fn token_texts(source: &str) -> Vec<(TokenKind, &str)> {
    sbpl::parse(source)
        .tokens()
        .iter()
        .filter(|t| t.kind != TokenKind::Whitespace)
        .map(|t| (t.kind, t.text(source)))
        .collect()
}

/// Where one token ends and the next begins.
#[test]
fn token_boundaries() {
    use TokenKind as K;
    let cases: &[(&str, &[(TokenKind, &str)])] = &[
        (
            "#| a# b | c |#d",
            &[(K::BlockComment, "#| a# b | c |#"), (K::Atom, "d")],
        ),
        ("#\\newline x", &[(K::Atom, "#\\newline"), (K::Atom, "x")]),
        ("#\\()", &[(K::Atom, "#\\("), (K::CloseParen, ")")]),
        ("#t#f", &[(K::Atom, "#t#f")]),
        ("#if x\ny", &[(K::Directive, "#if x"), (K::Atom, "y")]),
        ("#if-x y", &[(K::Atom, "#if-x"), (K::Atom, "y")]),
        ("#if", &[(K::Directive, "#if")]),
        ("\"a\\\"b\"c", &[(K::Str, "\"a\\\"b\""), (K::Atom, "c")]),
        ("\"a\\", &[(K::Error, "\"a\\")]),
        ("\"a\\é\"", &[(K::Str, "\"a\\é\"")]),
        (
            "[a]",
            &[
                (K::OpenBracket, "["),
                (K::Atom, "a"),
                (K::CloseBracket, "]"),
            ],
        ),
        (
            "'`,,@",
            &[
                (K::Quote, "'"),
                (K::QuasiQuote, "`"),
                (K::Unquote, ","),
                (K::UnquoteSplicing, ",@"),
            ],
        ),
    ];
    for (source, expected) in cases {
        assert_eq!(token_texts(source), *expected, "{source}");
        let end = sbpl::parse(source).tokens().last().unwrap().span.end;
        assert_eq!(end, source.len(), "{source}");
    }
}

#[test]
fn token_kinds_open_and_close() {
    let opens_closes: Vec<_> = token_texts("()[]a")
        .into_iter()
        .map(|(kind, _)| (kind.is_open(), kind.is_close()))
        .collect();
    let (open, close) = ((true, false), (false, true));
    assert_eq!(opens_closes, [open, close, open, close, (false, false)]);
}

#[test]
fn tree_accessors() {
    let depth = |source: &str| sbpl::parse(source).depth();
    assert_eq!(
        [
            depth(""),
            depth("a b"),
            depth("()"),
            depth("(a)"),
            depth("a (b (c)) d")
        ],
        [1, 2, 2, 3, 4]
    );
    let source = "(a) ; c\n";
    let tree = sbpl::parse(source);
    let inside: Vec<_> = tree
        .tokens_in(sbpl::syntax::Span::new(1, 3))
        .map(|t| t.text(source))
        .collect();
    assert_eq!(inside, ["a", ")"]);
    assert_eq!(tree.into_source(), source);
}

/// Nesting of any kind is bounded, so no input overflows the stack; parsing
/// resumes after the part that is too deep.
#[test]
fn deep_nesting_is_reported_rather_than_crashing() {
    for prefix in ["'", "`", ",", ",@", "#;", "' ", "#; ; c\n", "(", "[", "('"] {
        let source = format!("{}a", prefix.repeat(100_000));
        let tree = sbpl::parse(&source);
        assert_eq!(tree.to_string(), source);
        let limit = tree
            .diagnostics
            .iter()
            .filter(|d| d.code == DiagnosticCode::DepthLimit);
        assert_eq!(limit.count(), 1, "{prefix}");
        sbpl::ops::analyze(&tree);
        for style in [
            sbpl::format::Style::Canonical,
            sbpl::format::Style::Preserve,
        ] {
            let options = sbpl::format::FormatOptions::default().with_style(style);
            let once = sbpl::format::format(&tree, &options);
            let twice = sbpl::format::format(&sbpl::parse(&once), &options);
            assert!(once == twice, "{prefix} {style:?}");
        }
    }
    for (open, close) in [("(", ")"), ("[", "]")] {
        let source = format!("{}{} (allow signal)", open.repeat(300), close.repeat(300));
        let tree = sbpl::parse(&source);
        assert_eq!(tree.root.children.len(), 2);
        assert_eq!(sbpl::ops::analyze(&tree).rules.len(), 1);
        let ok = format!("{}{}", open.repeat(200), close.repeat(200));
        assert!(!sbpl::parse(&ok).has_errors());
    }
}

#[test]
fn spans_and_diagnostics_locate_themselves() {
    use sbpl::syntax::Span;
    let span = Span::new(2, 5);
    assert_eq!((span.len(), span.is_empty()), (3, false));
    assert_eq!((Span::empty(4).len(), Span::empty(4).is_empty()), (0, true));
    assert_eq!(format!("{span:?}"), "2..5");

    let source = "a\né )";
    let tree = sbpl::parse(source);
    let diagnostic = &tree.diagnostics[0];
    assert_eq!(diagnostic.location(source), (2, 3));
    assert!(diagnostic.to_string().contains(&diagnostic.message));
}

#[test]
fn names_and_token_helpers() {
    use sbpl::syntax::Delimiter;
    assert_eq!(Delimiter::Paren.as_str(), "paren");
    assert_eq!(Delimiter::Bracket.as_str(), "bracket");
    assert_eq!(TokenKind::OpenParen.as_str(), "open-paren");
}

/// Seatbelt ends a `#"…"` at the first quote, whatever comes before it.
#[test]
fn a_backslash_does_not_escape_a_quote_in_a_regex() {
    let source = r##"(regex #"a\" #"b")"##;
    let tree = sbpl::parse(source);
    assert!(!tree.has_errors());
    let regexes: Vec<_> = tree
        .tokens()
        .iter()
        .filter(|token| token.kind == TokenKind::Regex)
        .map(|token| token.text(source))
        .collect();
    assert_eq!(regexes, [r##"#"a\""##, r##"#"b""##]);

    assert!(sbpl::parse(r##"(regex #"a\"b")"##).has_errors());
}

/// `tokens_in` finds its tokens by binary search; it must return what a scan
/// of every token would.
#[test]
fn tokens_in_is_every_token_that_overlaps() {
    for source in [
        "",
        "(allow file-read* (literal \"/a\")) ; c\n#| b |# #;x [y]\n",
        "(a \"unterminated",
        "#if X\n(b)\n#endif\n)",
    ] {
        let tree = sbpl::parse(source);
        for start in 0..=source.len() + 1 {
            for end in start..=source.len() + 1 {
                let span = sbpl::syntax::Span::new(start, end);
                let expected: Vec<_> = tree
                    .tokens()
                    .iter()
                    .filter(|t| t.span.end > span.start && t.span.start < span.end)
                    .collect();
                let found: Vec<_> = tree.tokens_in(span).collect();
                assert_eq!(found, expected, "{source:?} {start}..{end}");
            }
        }
    }
}

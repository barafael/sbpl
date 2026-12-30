use std::fs;
use std::path::{Path, PathBuf};

use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::analyze;

fn edge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/edge")
}

fn options(style: Style) -> FormatOptions {
    options_at(style, 80)
}

fn options_at(style: Style, width: usize) -> FormatOptions {
    FormatOptions::default()
        .with_style(style)
        .with_indent(2)
        .with_width(width)
}

fn non_trivia(tree: &sbpl::SyntaxTree) -> Vec<String> {
    tree.tokens()
        .iter()
        .filter(|t| !t.kind.is_trivia())
        .map(|t| t.text(tree.source()).to_string())
        .collect()
}

#[test]
fn canonical_is_idempotent_on_every_edge_fixture() {
    for entry in fs::read_dir(edge_dir()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        for width in [20, 80, 100] {
            let first = format(&sbpl::parse(&source), &options_at(Style::Canonical, width));
            let second = format(&sbpl::parse(&first), &options_at(Style::Canonical, width));
            assert_eq!(first, second, "not idempotent at width {width}: {path:?}");
        }
    }
}

#[test]
fn canonical_preserves_tokens_and_rules() {
    for entry in fs::read_dir(edge_dir()).unwrap() {
        let path = entry.unwrap().path();
        if !path.is_file() {
            continue;
        }
        let source = fs::read_to_string(&path).unwrap();
        let tree = sbpl::parse(&source);
        for width in [20, 80, 100] {
            let formatted = format(&tree, &options_at(Style::Canonical, width));
            let reparsed = sbpl::parse(&formatted);
            assert_eq!(
                non_trivia(&tree),
                non_trivia(&reparsed),
                "width {width}: {path:?}"
            );

            let before = analyze(&tree);
            let after = analyze(&reparsed);
            let mut before_rules: Vec<String> =
                before.rules.iter().map(|r| r.signature()).collect();
            let mut after_rules: Vec<String> = after.rules.iter().map(|r| r.signature()).collect();
            before_rules.sort();
            after_rules.sort();
            assert_eq!(
                before_rules, after_rules,
                "rules changed at width {width}: {path:?}"
            );
        }
    }
}

#[test]
fn midline_directive_atoms_stay_atoms() {
    let source = fs::read_to_string(edge_dir().join("midline-directive-atom.sbpl")).unwrap();
    for width in [20, 30, 100] {
        let tree = sbpl::parse(&source);
        let formatted = format(&tree, &options_at(Style::Canonical, width));
        let reparsed = sbpl::parse(&formatted);
        assert!(
            reparsed
                .tokens()
                .iter()
                .all(|token| token.kind != sbpl::TokenKind::Directive),
            "width {width}: a directive was introduced:\n{formatted}"
        );
        assert_eq!(
            non_trivia(&tree),
            non_trivia(&reparsed),
            "width {width}: tokens changed"
        );
    }
}

#[test]
fn preserve_keeps_line_breaks_and_normalizes_indentation() {
    let source = "(allow file-read*\n        (subpath \"/a\")\n)\n";
    let formatted = format(&sbpl::parse(source), &options(Style::Preserve));
    assert_eq!(formatted, "(allow file-read*\n  (subpath \"/a\")\n)\n");
}

#[test]
fn canonical_renders_long_lists_multi_line() {
    let source = "(allow file-read* (subpath \"/one/very/long/path\") (literal \"/another/very/long/path\"))";
    let formatted = format(
        &sbpl::parse(source),
        &FormatOptions::default()
            .with_style(Style::Canonical)
            .with_indent(2)
            .with_width(40),
    );
    assert!(formatted.contains('\n'));
    assert!(formatted.starts_with("(allow file-read*"));
    assert!(formatted.trim_end().ends_with("))"));
}

#[test]
fn comments_survive_canonical_formatting() {
    let source = fs::read_to_string(edge_dir().join("comments.sbpl")).unwrap();
    let formatted = format(&sbpl::parse(&source), &options(Style::Canonical));
    for comment in [
        "line comment at the top",
        "trailing comment",
        "block",
        "comment between forms",
        "another one",
    ] {
        assert!(
            formatted.contains(comment),
            "missing comment {comment:?} in:\n{formatted}"
        );
    }
}

#[test]
fn canonical_comments_stay_with_their_form() {
    let source = "; header\n\n(version 1) ; trailing\n; about deny\n(deny default)\n\n\
                  ;; about allow\n\n;; also about allow\n(allow file-read* (literal \"/a\"))\n; end\n";
    let expected = "; header\n\n(version 1) ; trailing\n\n; about deny\n(deny default)\n\n\
                    ;; about allow\n\n;; also about allow\n(allow file-read* (literal \"/a\"))\n; end\n";
    let formatted = format(&sbpl::parse(source), &options(Style::Canonical));
    assert_eq!(formatted, expected);
    let again = format(&sbpl::parse(&formatted), &options(Style::Canonical));
    assert_eq!(again, formatted);
}

#[test]
fn crlf_survives_preserve_formatting() {
    let source = fs::read_to_string(edge_dir().join("crlf.sbpl")).unwrap();
    let formatted = format(&sbpl::parse(&source), &options(Style::Preserve));
    assert_eq!(formatted.matches("\r\n").count(), 3);
}

#[test]
fn depth_limited_input_is_left_alone() {
    let source = format!("{}x{}\n", "(".repeat(300), ")".repeat(300));
    let tree = sbpl::parse(&source);
    assert!(tree.has_errors(), "expected a depth-limit diagnostic");
    let first = format(&tree, &options(Style::Canonical));
    let second = format(&sbpl::parse(&first), &options(Style::Canonical));
    assert_eq!(first, second, "depth-limited formatting is not idempotent");
    assert_eq!(first, source, "depth-limited input was rewritten");
    assert_eq!(
        non_trivia(&tree),
        non_trivia(&sbpl::parse(&first)),
        "depth-limited formatting changed tokens"
    );
}

#[test]
fn unclosed_input_is_left_alone() {
    let source = fs::read_to_string(edge_dir().join("unclosed.sbpl")).unwrap();
    let first = format(&sbpl::parse(&source), &options(Style::Canonical));
    let second = format(&sbpl::parse(&first), &options(Style::Canonical));
    assert_eq!(first, second);
    assert_eq!(first.matches("(allow").count(), 1);
}

/// More fuzz regressions live in `fixtures/fuzz/` (see `sbpl-check`).
#[test]
fn unterminated_literals_are_returned_verbatim() {
    let source = "(allow file-read*\n      (literal \"/a\n   b";
    for style in [Style::Canonical, Style::Preserve] {
        assert_eq!(format(&sbpl::parse(source), &options(style)), source);
    }
}

fn canonical_at(source: &str, width: usize) -> String {
    format(&sbpl::parse(source), &options_at(Style::Canonical, width))
}

/// A form is inlined when it fits in exactly `width` characters, not bytes.
#[test]
fn canonical_breaks_one_column_past_the_width() {
    let line = "(allow signal (literal \"/ééé\"))";
    let width = line.chars().count();
    assert_eq!(canonical_at(line, width), format!("{line}\n"));
    assert_eq!(
        canonical_at(line, width - 1).lines().count(),
        2,
        "{}",
        canonical_at(line, width - 1)
    );
    // Children pack onto the opening line up to the same limit.
    let packed = "(allow aaaaaaaaaaaaaaaa éééé";
    let source = "(allow aaaaaaaaaaaaaaaa éééé (subpath \"/aaaaaaaaaaaa\"))";
    let at = |width| {
        canonical_at(source, width)
            .lines()
            .next()
            .unwrap()
            .to_string()
    };
    assert_eq!(at(packed.chars().count()), packed);
    assert_eq!(
        at(packed.chars().count() - 1).trim_end(),
        "(allow aaaaaaaaaaaaaaaa"
    );
}

#[test]
fn canonical_breaks_inside_quotes_and_empty_lists() {
    assert_eq!(canonical_at("'( )  ` [ ]", 20), "'()\n\n`[]\n");
    assert_eq!(
        canonical_at("'(aaaaaaaaaa bbbbbbbbbb cccccccccc)", 20),
        "'(aaaaaaaaaa\n  bbbbbbbbbb\n  cccccccccc)\n"
    );
}

#[test]
fn canonical_ends_in_a_newline_unless_that_changes_the_last_token() {
    for (source, expected) in [
        ("foo", "foo\n"),
        ("(a)", "(a)\n"),
        ("\"#\\\\\"", "\"#\\\\\"\n"),
        ("(a) #\\", "(a)\n\n#\\"),
        ("", ""),
    ] {
        assert_eq!(canonical_at(source, 100), expected, "{source}");
    }
}

use std::fs;
use std::path::{Path, PathBuf};

use sbpl::format::{format, reindent_source, FormatOptions, Style};
use sbpl::ops::analyze;

fn edge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/edge")
}

fn options(style: Style) -> FormatOptions {
    FormatOptions {
        style,
        indent: 2,
        width: 80,
    }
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
        let first = format(&sbpl::parse(&source), options(Style::Canonical));
        let second = format(&sbpl::parse(&first), options(Style::Canonical));
        assert_eq!(first, second, "not idempotent: {path:?}");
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
        let formatted = format(&tree, options(Style::Canonical));
        let reparsed = sbpl::parse(&formatted);
        assert_eq!(non_trivia(&tree), non_trivia(&reparsed), "{path:?}");

        let before = analyze(&tree);
        let after = analyze(&reparsed);
        let mut before_rules: Vec<String> = before.rules.iter().map(|r| r.signature()).collect();
        let mut after_rules: Vec<String> = after.rules.iter().map(|r| r.signature()).collect();
        before_rules.sort();
        after_rules.sort();
        assert_eq!(before_rules, after_rules, "rules changed: {path:?}");
    }
}

#[test]
fn preserve_keeps_line_breaks_and_normalizes_indentation() {
    let source = "(allow file-read*\n        (subpath \"/a\")\n)\n";
    let formatted = reindent_source(source, 2);
    assert_eq!(formatted, "(allow file-read*\n  (subpath \"/a\")\n)\n");
}

#[test]
fn canonical_renders_long_lists_multi_line() {
    let source = "(allow file-read* (subpath \"/one/very/long/path\") (literal \"/another/very/long/path\"))";
    let formatted = format(
        &sbpl::parse(source),
        FormatOptions {
            style: Style::Canonical,
            indent: 2,
            width: 40,
        },
    );
    assert!(formatted.contains('\n'));
    assert!(formatted.starts_with("(allow file-read*"));
    assert!(formatted.trim_end().ends_with("))"));
}

#[test]
fn comments_survive_canonical_formatting() {
    let source = fs::read_to_string(edge_dir().join("comments.sbpl")).unwrap();
    let formatted = format(&sbpl::parse(&source), options(Style::Canonical));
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
fn crlf_survives_preserve_formatting() {
    let source = fs::read_to_string(edge_dir().join("crlf.sbpl")).unwrap();
    let formatted = format(&sbpl::parse(&source), options(Style::Preserve));
    assert_eq!(formatted.matches("\r\n").count(), 3);
}

#[test]
fn unclosed_input_is_left_alone() {
    let source = fs::read_to_string(edge_dir().join("unclosed.sbpl")).unwrap();
    let first = format(&sbpl::parse(&source), options(Style::Canonical));
    let second = format(&sbpl::parse(&first), options(Style::Canonical));
    assert_eq!(first, second);
    assert_eq!(first.matches("(allow").count(), 1);
}

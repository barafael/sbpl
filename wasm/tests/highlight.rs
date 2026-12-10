//! Syntax highlighting, as the editor and the snippets show it.

use std::fs;
use std::path::Path;

use sbpl_wasm::highlight::{highlight, Class};
use strum::IntoEnumIterator;

#[track_caller]
fn check(source: &str, expected: &[(&str, Class)]) {
    let found: Vec<_> = highlight(source)
        .into_iter()
        .map(|(class, span)| (span.text(source), class))
        .filter(|(_, class)| *class != Class::Punctuation)
        .collect();
    assert_eq!(found, expected, "{source}");
}

#[test]
fn rules() {
    use Class as C;
    check(
        "(allow file-read* signal (require-not (subpath \"/a\")) (with no-log))",
        &[
            ("allow", C::Allow),
            ("file-read*", C::Operation),
            ("signal", C::Operation),
            ("require-not", C::Filter),
            ("subpath", C::Filter),
            ("\"/a\"", C::String),
            ("with", C::Keyword),
            ("no-log", C::Modifier),
        ],
    );
    check(
        "(deny default)",
        &[("deny", C::Deny), ("default", C::Operation)],
    );
    check(
        "(delegate x)",
        &[("delegate", C::Delegate), ("x", C::Operation)],
    );
    // Only in head position.
    check(
        "allow (f allow)",
        &[("allow", C::Atom), ("f", C::Atom), ("allow", C::Atom)],
    );
    // While typing: no closing paren, then no operation.
    check("(allow sig", &[("allow", C::Allow), ("sig", C::Operation)]);
    check("(allow", &[("allow", C::Allow)]);
}

#[test]
fn other_forms_and_atoms() {
    use Class as C;
    check(
        "(define x (param \"HOME\")) (set! y -1.5)",
        &[
            ("define", C::Keyword),
            ("x", C::Atom),
            ("param", C::Keyword),
            ("\"HOME\"", C::String),
            ("set!", C::Keyword),
            ("y", C::Atom),
            ("-1.5", C::Number),
        ],
    );
    check(
        "(g #t #\\a #o644 #xff - 1a inf '#\"r\")",
        &[
            ("g", C::Atom),
            ("#t", C::Constant),
            ("#\\a", C::Constant),
            ("#o644", C::Number),
            ("#xff", C::Number),
            ("-", C::Atom),
            ("1a", C::Atom),
            ("inf", C::Atom),
            ("'", C::Quote),
            ("#\"r\"", C::Regex),
        ],
    );
}

/// A datum comment disables the whole datum after it.
#[test]
fn comments() {
    use Class as C;
    let source = "#;(allow x) (deny #;y z) ; c\n#| d |# \"e";
    let texts: Vec<_> = highlight(source)
        .into_iter()
        .filter(|(class, _)| *class == C::Comment)
        .map(|(_, span)| span.text(source))
        .collect();
    assert_eq!(
        texts,
        ["#;", "(", "allow", "x", ")", "#;", "y", "; c", "#| d |#"]
    );
    check(
        "(#;a allow #;b signal)",
        &[
            ("#;", C::Comment),
            ("a", C::Comment),
            ("allow", C::Allow),
            ("#;", C::Comment),
            ("b", C::Comment),
            ("signal", C::Operation),
        ],
    );
    check("\"e", &[("\"e", C::Error)]);
}

/// On any input: in order, disjoint, and only whitespace left out.
#[test]
fn everything_but_whitespace_is_classified() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = 0;
    for dir in ["www/examples", "fixtures/edge", "fixtures/fuzz"] {
        for entry in fs::read_dir(root.join(dir)).unwrap() {
            let path = entry.unwrap().path();
            let Ok(source) = fs::read_to_string(&path) else {
                continue;
            };
            files += 1;
            let mut at = 0;
            for (_, span) in highlight(&source) {
                assert!(at <= span.start && span.start < span.end, "{path:?}");
                let gap = &source[at..span.start];
                assert!(
                    gap.chars().all(|c| c.is_ascii_whitespace() || c == '\x0b'),
                    "{gap:?} in {path:?}"
                );
                at = span.end;
            }
        }
    }
    assert!(files > 30);
}

/// Every class has a rule in the page's style sheet.
#[test]
fn every_class_is_styled() {
    let css =
        fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../www/style.css")).unwrap();
    for class in Class::iter() {
        let name: &str = class.into();
        let styled = css.lines().any(|line| {
            line.split('{')
                .next()
                .unwrap()
                .split(',')
                .any(|selector| selector.trim() == format!(".t-{name}"))
        });
        assert!(styled, ".t-{name}");
    }
}

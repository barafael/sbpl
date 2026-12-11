use sbpl::build::{Arg, Effect, Filter, Modifier, NameError, Rule, Rules, WriteError};
use sbpl::lint::LintOptions;
use sbpl::ops::QuoteError;
use sbpl::DiagnosticCode;

fn rules(rules: impl IntoIterator<Item = Rule>) -> Rules {
    let mut out = Rules::new();
    out.extend(rules);
    out
}

#[test]
fn no_filters_is_no_rule() {
    assert_eq!(Rule::allow("process-exec").matching_any([]), None);
    assert_eq!(
        Rule::allow("process-exec")
            .unfiltered()
            .to_sbpl()
            .as_deref(),
        Ok("(allow process-exec)")
    );

    let none = rules(Rule::allow("process-exec").matching_any([]));
    assert_eq!(none.to_profile().as_deref(), Ok("(version 1)\n"));
    assert_eq!(none.to_sbpl().as_deref(), Ok(""));
}

#[test]
fn operations_listed_at_run_time() {
    let head = |operations: &[&str]| Rule::try_new(Effect::Allow, operations.to_vec());
    assert!(head(&[]).is_none());
    let rule = head(&["file-read*", "file-write*"]).unwrap();
    assert_eq!(
        rule.unfiltered().to_sbpl().unwrap(),
        "(allow file-read* file-write*)"
    );
}

#[test]
fn rules_on_one_line_or_several() {
    let rule = Rule::deny(["file-read*", "file-write*"])
        .matching_any(["/a", "/b", "/a"].map(Filter::literal))
        .unwrap()
        .with(Modifier::message("tag"))
        .with(Modifier::new("no-report", []));
    assert_eq!(
        rule.to_sbpl().as_deref(),
        Ok(
            r#"(deny file-read* file-write* (literal "/a") (literal "/b") (with message "tag") (with no-report))"#
        )
    );
    assert_eq!(
        rule.multiline().to_sbpl().as_deref(),
        Ok(r#"(deny file-read* file-write*
  (literal "/a")
  (literal "/b")
  (with message "tag")
  (with no-report))"#)
    );
}

#[test]
fn every_kind_of_argument() {
    for (filter, text) in [
        (Filter::subpath("/a\"b"), r#"(subpath "/a\"b")"#),
        (Filter::regex(r"^/a\.b$"), r##"(regex #"^/a\.b$")"##),
        (Filter::global_name("com.x"), r#"(global-name "com.x")"#),
        (Filter::new("target", [Arg::name("self")]), "(target self)"),
        (
            Filter::new("fcntl-command", [Arg::number(80), Arg::number(110)]),
            "(fcntl-command 80 110)",
        ),
        (
            Filter::new("subpath", [Arg::param("HOME")]),
            r#"(subpath (param "HOME"))"#,
        ),
        (
            Filter::new(
                "remote",
                [
                    Arg::name("unix-socket"),
                    Filter::text("path-literal", "/s").into(),
                ],
            ),
            r#"(remote unix-socket (path-literal "/s"))"#,
        ),
    ] {
        assert_eq!(filter, text);
        assert_eq!(filter.to_sbpl().as_deref(), Ok(text));
        assert!(!sbpl::parse(text).has_errors());
    }
}

#[test]
fn a_filter_equals_the_text_it_is_written_as_and_no_other() {
    assert_eq!(Filter::literal("/a"), *r#"(literal "/a")"#);
    assert_ne!(Filter::literal("/a"), *r#"(literal "/b")"#);
    assert_eq!(
        ["/a", "/b"].map(Filter::literal),
        [r#"(literal "/a")"#, r#"(literal "/b")"#]
    );
    // It cannot be written.
    assert_ne!(Filter::literal("\r"), *"(literal \"\r\")");
}

#[test]
fn combined_filters() {
    let (a, b) = (Filter::literal("/a"), Filter::literal("/b"));
    assert_eq!(a.clone().and(a.clone()), a);
    assert_eq!(
        a.clone().and(b.clone()),
        r#"(require-all (literal "/a") (literal "/b"))"#
    );
    assert_eq!(
        b.clone().or(a.clone()),
        r#"(require-any (literal "/b") (literal "/a"))"#
    );
    // One combinator does not nest another like it, but it does the other.
    let (c, d) = (Filter::literal("/c"), Filter::literal("/d"));
    assert_eq!(
        a.clone().or(b.clone()).or(c.clone().or(b.clone())),
        r#"(require-any (literal "/a") (literal "/b") (literal "/c"))"#
    );
    assert_eq!(
        a.clone().or(b.clone()).and(c.and(d)),
        r#"(require-all (require-any (literal "/a") (literal "/b")) (literal "/c") (literal "/d"))"#
    );
    assert_eq!(a.clone().except([]), a);
    assert_eq!(
        a.except([b.clone(), b]),
        r#"(require-all (literal "/a") (require-not (literal "/b")))"#
    );
}

#[test]
fn a_bad_value_anywhere_is_reported_when_writing() {
    let bad = || Filter::literal("/a\0");
    let message = Modifier::message("/a\0");
    for rule in [
        Rule::deny("signal").matching(bad()),
        Rule::deny("signal").matching(Filter::not(bad())),
        Rule::deny("signal").matching(Filter::subpath("/").except([bad()])),
        Rule::deny("signal").matching(Filter::new("remote", [bad().into()])),
        Rule::deny("signal").matching(Filter::new("subpath", [Arg::param("/a\0")])),
        Rule::deny("signal").matching(Filter::regex("/a\0")),
        Rule::deny("signal").unfiltered().with(message),
    ] {
        let expected = WriteError::Value {
            value: "/a\0".to_string(),
            source: QuoteError::ControlCharacter {
                offset: 2,
                character: '\0',
            },
        };
        assert_eq!(rule.to_sbpl(), Err(expected.clone()));
        assert_eq!(rule.clone().multiline().to_sbpl(), Err(expected.clone()));

        let mut part = rules([Rule::deny("default").unfiltered()]);
        part.append(rules([rule]));
        assert_eq!(part.to_sbpl(), Err(expected.clone()));
        assert_eq!(part.to_profile(), Err(expected));
    }
}

#[cfg(unix)]
#[test]
fn paths_are_text_if_they_are_utf8() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    assert_eq!(Filter::subpath(Path::new("/a")), r#"(subpath "/a")"#);
    let owned = [PathBuf::from("/a"), PathBuf::from("/b")];
    assert_eq!(
        owned.iter().map(Filter::subpath).collect::<Vec<_>>(),
        [r#"(subpath "/a")"#, r#"(subpath "/b")"#]
    );

    let broken = Path::new(OsStr::from_bytes(b"/a\xff"));
    assert_eq!(
        Filter::subpath(broken).to_sbpl(),
        Err(WriteError::NotUtf8 {
            value: "/a\u{fffd}".to_string()
        })
    );
}

#[test]
fn names_hold_no_syntax() {
    let with = |name: &str| {
        [
            Rule::allow(name).unfiltered(),
            Rule::allow(["signal", name]).unfiltered(),
            Rule::allow("signal").matching(Filter::new(name, [])),
            Rule::allow("signal").matching(Filter::new("target", [Arg::name(name)])),
            Rule::allow("signal")
                .unfiltered()
                .with(Modifier::new(name, [])),
        ]
        .map(|rule| rule.to_sbpl())
    };
    for name in ["file-read*", "mach-lookup", "SOCK_STREAM", "com.x", "*"] {
        for written in with(name) {
            assert!(!sbpl::parse(&written.unwrap()).has_errors());
        }
    }
    for name in [
        "",
        "a b",
        "a)",
        "(a",
        "\"a\"",
        "#x",
        "1",
        ".a",
        "a;",
        "é",
        "a\n",
        "file-read* (with no-sandbox)",
    ] {
        for written in with(name) {
            let source = NameError {
                name: name.to_string(),
            };
            assert_eq!(written, Err(WriteError::Name { source }));
        }
    }
}

#[test]
fn operations_are_named_by_any_text() {
    let names = ["file-read*".to_string(), "file-write*".to_string()];
    assert_eq!(
        Rule::deny(names.clone()).unfiltered(),
        Rule::deny(["file-read*", "file-write*"]).unfiltered()
    );
    let [read, _] = names;
    assert_eq!(
        Rule::deny(read).unfiltered(),
        Rule::deny("file-read*").unfiltered()
    );
}

#[test]
fn comments_cannot_hold_rules() {
    let mut out = rules([Rule::allow("default").unfiltered()]);
    out.comment("one\n(deny default)\r(deny signal)\n\n|# #|");
    let text = out.to_profile().unwrap();
    assert_eq!(
        text,
        "(version 1)\n(allow default)\n\n; one\n; (deny default) (deny signal)\n;\n; |# #|\n"
    );
    assert_eq!(sbpl::ops::analyze(&sbpl::parse(&text)).rules.len(), 1);
}

#[test]
fn included_text_must_parse_and_cannot_reach_the_next_rule() {
    for broken in [
        "(allow signal",
        "(allow signal))",
        "\"",
        "#|",
        "'",
        "#;",
        "#; ; x",
        "(a) #",
        "(a) \\",
        "(a) #\\",
    ] {
        let mut out = Rules::new();
        out.include(broken);
        out.push(Rule::deny("signal").unfiltered());
        match out.to_sbpl() {
            Err(WriteError::Include { source }) => assert_eq!(source.text, broken),
            Err(other) => panic!("{other:?}"),
            // Accepted, so it must leave the next rule alone.
            Ok(text) => {
                let rules = sbpl::ops::analyze(&sbpl::parse(&text)).rules;
                assert_eq!(rules.last().unwrap().signature(), "deny signal", "{text}");
            }
        }
    }

    let mut out = Rules::new();
    out.include("");
    out.include("(deny default) ; no newline");
    out.push(Rule::allow("signal").unfiltered());
    assert_eq!(
        out.to_sbpl().as_deref(),
        Ok("(deny default) ; no newline\n(allow signal)\n")
    );
}

#[test]
fn unknown_names_are_for_the_linter() {
    let text = rules([Rule::deny("file-raed*").matching(Filter::literal("/a"))])
        .to_profile()
        .unwrap();
    let codes: Vec<_> = sbpl::check(&text, &LintOptions::default())
        .into_iter()
        .map(|d| d.code)
        .collect();
    assert_eq!(codes, [DiagnosticCode::UnknownOperation]);
}

#[test]
fn a_filter_can_be_an_argument() {
    let socket = Filter::new(
        "remote",
        [
            Arg::name("unix-socket"),
            Arg::filter(Filter::text("path-literal", "/x")),
        ],
    );
    assert_eq!(socket, "(remote unix-socket (path-literal \"/x\"))");
}

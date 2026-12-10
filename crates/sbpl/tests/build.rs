use sbpl::build::{Arg, Filter, Modifier, Name, Profile, Rule};
use sbpl::lint::LintOptions;
use sbpl::ops::QuoteError;
use sbpl::DiagnosticCode;

fn literal(path: &str) -> Filter {
    Filter::literal(path).unwrap()
}

#[test]
fn no_filters_is_no_rule() {
    assert_eq!(Rule::allow("process-exec").matching_any([]), None);
    assert_eq!(
        Rule::allow("process-exec").unfiltered().to_string(),
        "(allow process-exec)"
    );

    let mut profile = Profile::new();
    profile.extend(Rule::allow("process-exec").matching_any([]));
    assert_eq!(profile.to_string(), "(version 1)\n");
}

#[test]
fn rules_on_one_line_or_several() {
    let rule = Rule::deny(["file-read*", "file-write*"])
        .matching_any([literal("/a"), literal("/b"), literal("/a")])
        .unwrap()
        .with(Modifier::message("tag").unwrap())
        .with(Modifier::new("no-report", []));
    assert_eq!(
        rule.to_string(),
        r#"(deny file-read* file-write* (literal "/a") (literal "/b") (with message "tag") (with no-report))"#
    );
    assert_eq!(
        format!("{rule:#}"),
        r#"(deny file-read* file-write*
  (literal "/a")
  (literal "/b")
  (with message "tag")
  (with no-report))"#
    );
}

#[test]
fn a_profile_breaks_rules_wider_than_100_characters() {
    for (len, lines) in [(100, 1), (101, 2)] {
        let path = "é".repeat(len - "(deny file-read* (literal \"\"))".len());
        let rule = Rule::deny("file-read*").matching(literal(&path));
        assert_eq!(rule.to_string().chars().count(), len);
        let mut profile = Profile::new();
        profile.push(rule);
        assert_eq!(profile.to_string().lines().count(), 1 + lines);
    }
}

#[test]
fn every_kind_of_argument() {
    let path = Filter::text("path-literal", "/s").unwrap();
    for (filter, text) in [
        (Filter::subpath("/a\"b").unwrap(), r#"(subpath "/a\"b")"#),
        (
            Filter::regex(r"^/a\.b$").unwrap(),
            r##"(regex #"^/a\.b$")"##,
        ),
        (
            Filter::global_name("com.x").unwrap(),
            r#"(global-name "com.x")"#,
        ),
        (Filter::new("target", [Arg::name("self")]), "(target self)"),
        (
            Filter::new("fcntl-command", [Arg::number(80), Arg::number(110)]),
            "(fcntl-command 80 110)",
        ),
        (
            Filter::new("file-mode", [Arg::octal(0o4000)]),
            "(file-mode #o4000)",
        ),
        (
            Filter::new("ioctl-command", [Arg::hex(0x8001_7472)]),
            "(ioctl-command #x80017472)",
        ),
        (
            Filter::new("subpath", [Arg::param("HOME").unwrap()]),
            r#"(subpath (param "HOME"))"#,
        ),
        (
            Filter::new("remote", [Arg::name("unix-socket"), path.into()]),
            r#"(remote unix-socket (path-literal "/s"))"#,
        ),
    ] {
        assert_eq!(filter.to_string(), text);
        assert!(!sbpl::parse(text).has_errors());
    }
}

#[test]
fn combined_filters() {
    let (a, b) = (literal("/a"), literal("/b"));
    let text = |filter: Option<Filter>| filter.map(|f| f.to_string());
    assert_eq!(Filter::all([]), None);
    assert_eq!(Filter::any([]), None);
    assert_eq!(Filter::all([a.clone(), a.clone()]), Some(a.clone()));
    assert_eq!(
        text(Filter::all([a.clone(), b.clone()])).as_deref(),
        Some(r#"(require-all (literal "/a") (literal "/b"))"#)
    );
    assert_eq!(
        text(Filter::any([b.clone(), a.clone()])).as_deref(),
        Some(r#"(require-any (literal "/b") (literal "/a"))"#)
    );
    assert_eq!(a.clone().except([]), a);
    assert_eq!(
        a.except([b.clone(), b]).to_string(),
        r#"(require-all (literal "/a") (require-not (literal "/b")))"#
    );
}

#[test]
fn values_are_refused_as_by_quote() {
    let control = |offset| {
        Err(QuoteError::ControlCharacter {
            offset,
            character: '\n',
        })
    };
    assert_eq!(Filter::literal("/a\n"), control(2));
    assert_eq!(Filter::regex("\n"), control(0));
    assert_eq!(
        Arg::param("a\n"),
        control(1).map(|_: Filter| unreachable!())
    );
    assert!(Modifier::message("\n").is_err());
}

#[test]
fn names_hold_no_syntax() {
    for name in ["file-read*", "mach-lookup", "SOCK_STREAM", "com.x", "*"] {
        assert_eq!(Name::new(name).unwrap().as_str(), name);
    }
    for name in [
        "", "a b", "a)", "(a", "\"a\"", "#x", "1", ".a", "a;", "é", "a\n",
    ] {
        let error = Name::new(name).unwrap_err();
        assert_eq!(error.name, name);
    }
    const NAME: Name = Name::from_static("file-read*");
    assert_eq!(NAME, Name::from("file-read*"));
}

#[test]
#[should_panic(expected = "not an SBPL name")]
fn a_static_name_must_be_one() {
    let _ = Rule::allow("file-read* (with no-sandbox)");
}

#[test]
fn comments_cannot_hold_rules() {
    let mut profile = Profile::allow_default();
    profile.comment("one\n(deny default)\r(deny signal)\n\n|# #|");
    assert_eq!(
        profile.to_string(),
        "(version 1)\n(allow default)\n\n; one\n; (deny default) (deny signal)\n;\n; |# #|\n"
    );
    let analysis = sbpl::ops::analyze(&sbpl::parse(&profile.to_string()));
    assert_eq!(analysis.rules.len(), 1);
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
        let mut profile = Profile::new();
        match profile.include(broken) {
            Err(error) => assert!(!error.errors.is_empty()),
            // Accepted, so it must leave the next rule alone.
            Ok(()) => {
                profile.push(Rule::deny("signal").unfiltered());
                let rules = sbpl::ops::analyze(&sbpl::parse(&profile.to_string())).rules;
                assert_eq!(
                    rules.last().unwrap().signature(),
                    "deny signal",
                    "{broken:?}"
                );
            }
        }
    }

    let error = Profile::new().include("(allow signal").unwrap_err();
    assert_eq!(
        error.to_string(),
        "the included text is not SBPL: error[parse.unclosed-list]: unclosed list at end of input"
    );

    let mut profile = Profile::new();
    profile.include("").unwrap();
    profile.include("(deny default) ; no newline").unwrap();
    profile.push(Rule::allow("signal").unfiltered());
    assert_eq!(
        profile.to_string(),
        "(version 1)\n(deny default) ; no newline\n(allow signal)\n"
    );
}

#[test]
fn unknown_names_are_for_the_linter() {
    let mut profile = Profile::default();
    profile.push(Rule::deny("file-raed*").matching(literal("/a")));
    let codes: Vec<_> = sbpl::check(&profile.to_string(), &LintOptions::default())
        .into_iter()
        .map(|d| d.code)
        .collect();
    assert_eq!(codes, [DiagnosticCode::UnknownOperation]);
}

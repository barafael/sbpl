use sbpl::lint::{lint, LintOptions};
use sbpl::ops::analyze;
use sbpl::syntax::DiagnosticCode;

fn codes(source: &str) -> Vec<DiagnosticCode> {
    let tree = sbpl::parse(source);
    let analysis = analyze(&tree);
    lint(&tree, &analysis, &LintOptions::default())
        .into_iter()
        .map(|d| d.code)
        .collect()
}

#[test]
fn clean_profile_has_no_warnings() {
    let source = r#"
(version 1)
(deny default)
(allow file-read* (subpath "/usr/lib") (literal "/etc/hosts"))
(allow mach-lookup (global-name "com.apple.system.logger"))
"#;
    let diagnostics = {
        let tree = sbpl::parse(source);
        let analysis = analyze(&tree);
        lint(&tree, &analysis, &LintOptions::default())
    };
    let warnings: Vec<_> = diagnostics
        .iter()
        .filter(|d| d.severity >= sbpl::Severity::Warning)
        .collect();
    assert!(warnings.is_empty(), "{warnings:?}");
}

#[test]
fn unknown_operations_and_filters_are_reported_with_suggestions() {
    let source = "(deny default) (allow file-reed* (subpathh \"/a\"))";
    let tree = sbpl::parse(source);
    let analysis = analyze(&tree);
    let diagnostics = lint(&tree, &analysis, &LintOptions::default());
    let unknown_operation = diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::UnknownOperation)
        .expect("unknown operation");
    assert!(unknown_operation.message.contains("file-read*"));
    let unknown_filter = diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::UnknownFilter)
        .expect("unknown filter");
    assert!(unknown_filter.message.contains("subpath"));
}

#[test]
fn paths_are_checked() {
    let source = r#"(deny default)
(allow file-read* (literal "relative/path") (subpath "~/Library"))"#;
    let codes = codes(source);
    assert!(codes.contains(&DiagnosticCode::RelativePath));
    assert!(codes.contains(&DiagnosticCode::HomePath));
}

#[test]
fn value_arguments_are_not_treated_as_paths() {
    let codes = codes(
        "(deny default)
         (allow signal (target same-sandbox))
         (allow file-read* (vnode-type DIRECTORY))",
    );
    assert!(
        !codes.contains(&DiagnosticCode::RelativePath),
        "non-path arguments were flagged: {codes:?}"
    );
}

#[test]
fn no_sandbox_is_flagged() {
    let codes = codes("(deny default) (allow (with no-sandbox) file-read*)");
    assert!(codes.contains(&DiagnosticCode::NoSandboxModifier));
}

#[test]
fn a_plain_string_regex_is_flagged_if_it_loses_a_backslash() {
    let flagged = |literal: &str| {
        codes(&format!(
            "(deny default) (allow file-read* (regex {literal}))"
        ))
        .contains(&DiagnosticCode::PlainStringRegex)
    };
    for literal in [r#""^/a\.b""#, r#""\d""#, r#""^/a\\\.b""#] {
        assert!(flagged(literal), "{literal}");
    }
    for literal in [
        r#""^/a""#,
        r#""^/a\\.b""#,
        r#""a\"b\n\x41""#,
        r##"#"^/a\.b""##,
    ] {
        assert!(!flagged(literal), "{literal}");
    }
    // Only a regex filter's string is a pattern.
    assert!(!codes(r#"(allow file-read* (literal "/a\.b"))"#)
        .contains(&DiagnosticCode::PlainStringRegex));
}

#[test]
fn long_literals_are_flagged() {
    let flagged = |open: &str, len: usize| {
        let body = format!("/{}", "a".repeat(len - 1));
        codes(&format!("(deny file-read* (regex {open}{body}\"))"))
            .contains(&DiagnosticCode::LongLiteral)
    };
    let max = sbpl::ops::MAX_LITERAL_LEN;
    for open in ["\"", "#\""] {
        assert!(!flagged(open, max), "{open}");
        assert!(flagged(open, max + 1), "{open}");
    }
}

#[test]
fn check_reports_syntax_errors_and_lints_in_order() {
    let source = "(deny defalt)\n(allow file-read*";
    let found: Vec<_> = sbpl::check(source, &LintOptions::default())
        .into_iter()
        .map(|d| d.code)
        .collect();
    use DiagnosticCode as C;
    assert_eq!(
        found,
        [
            C::UnknownOperation,
            C::UnclosedList,
            C::OperationWithoutFilters
        ]
    );
}

#[test]
fn a_code_can_be_allowed_but_an_error_cannot() {
    let options = LintOptions::default()
        .allow(DiagnosticCode::OperationWithoutFilters)
        .allow(DiagnosticCode::UnclosedList);
    let found: Vec<_> = sbpl::check("(allow file-read*) (param \"X\") (deny signal", &options)
        .into_iter()
        .map(|d| d.code)
        .collect();
    assert_eq!(
        found,
        [
            DiagnosticCode::DynamicConstruct,
            DiagnosticCode::UnclosedList
        ]
    );
    let found = sbpl::check("(param \"X\")", &options.without_info());
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn duplicate_rules_and_defaults_are_flagged() {
    let source = r#"
(deny default)
(deny default)
(allow file-read* (subpath "/a"))
(allow file-read* (subpath "/a"))
"#;
    let codes = codes(source);
    assert!(codes.contains(&DiagnosticCode::DuplicateDefault));
    assert!(codes.contains(&DiagnosticCode::DuplicateRule));
}

#[test]
fn file_allow_without_filters_is_flagged() {
    let codes = codes("(deny default) (allow file-write*)");
    assert!(codes.contains(&DiagnosticCode::OperationWithoutFilters));
}

#[test]
fn dynamic_constructs_make_analysis_partial() {
    let tree = sbpl::parse("(version 1) (import \"x.sb\") (define x (param \"HOME\"))");
    let analysis = analyze(&tree);
    assert!(!analysis.complete());
    let diagnostics = lint(&tree, &analysis, &LintOptions::default());
    let dynamic = diagnostics
        .iter()
        .filter(|d| d.code == DiagnosticCode::DynamicConstruct)
        .count();
    assert_eq!(dynamic, 3, "{diagnostics:?}");
}

#[test]
fn unsupported_markers_are_informational() {
    let source =
        "(deny default) (allow file-read* (literal \"/a\") (require-not (regex [UNSUPPORTED])))";
    let tree = sbpl::parse(source);
    let analysis = analyze(&tree);
    let diagnostics = lint(&tree, &analysis, &LintOptions::default());
    let marker = diagnostics
        .iter()
        .find(|d| d.code == DiagnosticCode::UnsupportedMarker)
        .expect("marker");
    assert_eq!(marker.severity, sbpl::Severity::Info);
}

#[test]
fn home_variable_paths_are_flagged() {
    for path in ["$HOME", "$HOME/Library", "${HOME}/Library"] {
        let source = format!("(deny default)\n(allow file-read* (subpath \"{path}\"))");
        let codes = codes(&source);
        assert_eq!(
            codes
                .iter()
                .filter(|c| **c == DiagnosticCode::HomePath)
                .count(),
            1,
            "{path}: {codes:?}"
        );
        assert!(!codes.contains(&DiagnosticCode::RelativePath), "{path}");
    }
    for path in ["$HOMEDIR/x", "$TMPDIR/x", "$(HOME)/x"] {
        let source = format!("(deny default)\n(allow file-read* (subpath \"{path}\"))");
        let codes = codes(&source);
        assert!(
            !codes.contains(&DiagnosticCode::HomePath),
            "{path}: {codes:?}"
        );
    }
}

/// Every lint on the line where it belongs, and nothing else.
#[test]
fn each_lint_fires_exactly_where_it_should() {
    use DiagnosticCode as C;
    let cases: &[(&str, &[C])] = &[
        ("(version 1)", &[]),
        ("(version 1) (version 1)", &[C::DuplicateVersion]),
        (
            "(version 1) (version 1) (version 1)",
            &[C::DuplicateVersion; 2],
        ),
        ("(allow default)", &[]),
        ("(allow default) (deny signal)", &[]),
        ("(deny default) (allow signal)", &[]),
        ("(allow default) (deny default)", &[C::ConflictingDefault]),
        ("(deny default) (deny default)", &[C::DuplicateDefault]),
        (
            "(deny default) (deny default) (deny default)",
            &[C::DuplicateDefault],
        ),
        ("(allow signal) (allow signal)", &[C::DuplicateRule]),
        ("(allow signal) (deny signal)", &[]),
        // Unfiltered file access.
        ("(allow file*)", &[C::OperationWithoutFilters]),
        ("(allow file-read-data)", &[C::OperationWithoutFilters]),
        ("(allow file-write*)", &[C::OperationWithoutFilters]),
        ("(deny file-write*)", &[]),
        ("(allow file-ioctl)", &[]),
        ("(allow mach-lookup)", &[]),
        // Literals where an operation belongs.
        ("(allow \"signal\" signal)", &[C::MissingOperation]),
        ("(allow 'signal signal)", &[C::MissingOperation]),
        // Modifiers, known in the corpus or not.
        ("(allow signal (with report))", &[]),
        ("(allow signal (with no-log))", &[]),
        ("(allow signal (with nonsense))", &[C::UnknownModifier]),
        ("(allow signal (with no-sandbox))", &[C::NoSandboxModifier]),
        // Nested filters are checked too.
        (
            "(allow file-read* (require-any (require-not (literal \"a\"))))",
            &[C::RelativePath],
        ),
        (
            "(allow file-read* (require-any (subpathh \"/a\")))",
            &[C::UnknownFilter],
        ),
        // Control characters, also inside calls.
        ("(allow file-read* (literal \"/a\\n\\t\\r\\x1bb\"))", &[]),
        (
            "(allow file-read* (literal \"/a\\0b\"))",
            &[C::ControlCharacter],
        ),
        (
            "(allow file-read* (literal (string-append \"/a\\x85b\" \"/c\")))",
            &[C::ControlCharacter],
        ),
    ];
    for (source, expected) in cases {
        let tree = sbpl::parse(source);
        let found: Vec<_> = lint(
            &tree,
            &analyze(&tree),
            &LintOptions::default().without_info(),
        )
        .into_iter()
        .map(|d| d.code)
        .filter(|code| *code != C::DynamicConstruct)
        .collect();
        assert_eq!(&found, expected, "{source}");
    }
}

#[test]
fn path_arguments_may_be_absolute_dynamic_or_variables() {
    let relative = |arg: &str| {
        codes(&format!("(allow file-read* (subpath {arg}))"))
            .contains(&DiagnosticCode::RelativePath)
    };
    for path in [
        "/a",
        "$VAR/a",
        "%d/a",
        "@x@/a",
        "{{ x }}/a",
        "{% x %}/a",
        "a{{ x }}",
        "a/${X}",
        "",
    ] {
        assert!(!relative(&format!("\"{path}\"")), "{path}");
    }
    for path in ["a", "a/b", "./a", "{x}/a"] {
        assert!(relative(&format!("\"{path}\"")), "{path}");
    }
    // A variable or a computed path is not a relative path.
    assert!(!relative("home"));
    assert!(!relative("(param \"HOME\")"));
}

#[test]
fn messages_list_suggestions_best_first() {
    let tree = sbpl::parse("(allow file-read-dat (subpth \"/a\"))");
    let messages: Vec<String> = lint(&tree, &analyze(&tree), &LintOptions::default())
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert!(
        messages[0].starts_with("unknown operation `file-read-dat` (did you mean `file-read-data`"),
        "{messages:?}"
    );
    assert!(
        messages[1].starts_with("unknown filter `subpth` (did you mean `subpath`"),
        "{messages:?}"
    );

    let tree = sbpl::parse("(allow signal signal) (allow signal)");
    let messages: Vec<String> = lint(&tree, &analyze(&tree), &LintOptions::default())
        .into_iter()
        .map(|d| d.message)
        .collect();
    assert_eq!(messages, ["duplicate rule: (allow signal)"]);
}

#[test]
fn info_is_optional() {
    let info = |source: &str, include_info| {
        let tree = sbpl::parse(source);
        let options = if include_info {
            LintOptions::default()
        } else {
            LintOptions::default().without_info()
        };
        lint(&tree, &analyze(&tree), &options).len()
    };
    assert_eq!((info("", true), info("", false)), (1, 0));
    assert_eq!(
        (info("(param \"x\")", true), info("(param \"x\")", false)),
        (1, 0)
    );
    assert_eq!(info("(deny default)", true), 0);
}

#[test]
fn several_suggestions_are_separated_by_commas() {
    let tree = sbpl::parse("(deny file-read-xata)");
    let message = &lint(&tree, &analyze(&tree), &LintOptions::default())[0].message;
    assert!(
        message.contains("(did you mean `file-read-data`, `file-read-xattr`?)"),
        "{message}"
    );
}

#[test]
fn a_conflict_points_at_the_deny_default() {
    let source = "(deny signal) (allow default) (deny default)";
    let tree = sbpl::parse(source);
    let conflict = lint(&tree, &analyze(&tree), &LintOptions::default())
        .into_iter()
        .find(|d| d.code == DiagnosticCode::ConflictingDefault)
        .unwrap();
    assert_eq!(conflict.span.text(source), "(deny default)");
}

#[test]
fn rules_that_do_not_override_an_earlier_one_are_flagged() {
    use sbpl::Severity::{Info, Warning};
    let data = "`file-read-data`: it names it more closely";
    for (source, expected) in [
        // The earlier rule names the operation more closely …
        (
            "(allow file-read-data (literal \"/a\")) (deny file-read* (subpath \"/\"))",
            Some((Warning, data)),
        ),
        (
            "(deny file-read-data (subpath \"/A/\")) (allow file* (literal \"/a/b\"))",
            Some((Info, data)),
        ),
        (
            "(deny file-read-data) (allow file-read* (regex #\"x\"))",
            Some((Info, data)),
        ),
        // … or has filters.
        (
            "(allow signal (target self)) (deny signal)",
            Some((Warning, "`signal`: it has filters")),
        ),
        // The other way around, the later rule does override it.
        (
            "(deny file-read*) (allow file-read-data (literal \"/a\"))",
            None,
        ),
        ("(deny signal) (allow signal (target self))", None),
        ("(allow signal) (deny signal)", None),
        // Or a third rule makes up for it, for all that was lost.
        (
            "(allow file-read-data) (deny file-read* (literal \"/a\")) (deny file-read-data (literal \"/a\"))",
            None,
        ),
        (
            "(allow signal (target self)) (deny signal) (deny signal (target self))",
            None,
        ),
        (
            "(allow file-read-data) (deny file-read-data) (deny file-read* (literal \"/a\"))",
            None,
        ),
        (
            "(deny file-read-data (literal \"/a\")) (allow file-read-data) (deny file-read* (literal \"/a\"))",
            Some((Info, "the `deny` rule on line 1 still decides `file-read-data`: it has filters")),
        ),
        (
            "(allow file-read-data) (deny file-read* (literal \"/a\") (literal \"/b\"))\
             (deny file-read-data (literal \"/a\"))",
            Some((Warning, data)),
        ),
        // Rules with one effect, or about something else.
        ("(deny file-read-data) (deny file-read*)", None),
        ("(deny file-read-data) (deny file-write*)", None),
        (
            "(allow file-read-data (literal \"/a\")) (deny file-read* (subpath \"/ab\"))",
            None,
        ),
        (
            "(allow file-read-data (literal \"/a\")) (deny file-read* (literal \"/a/b\"))",
            None,
        ),
        // Whether these overlap is not known.
        (
            "(allow file-read-data (regex #\"x\")) (deny file-read* (subpath \"/a\"))",
            None,
        ),
        // `default` is there to be overridden.
        ("(allow signal) (deny default)", None),
        ("(delegate signal (target self)) (deny signal)", None),
    ] {
        let options = LintOptions::default().allow(DiagnosticCode::OperationWithoutFilters);
        let found = sbpl::check(source, &options)
            .into_iter()
            .find(|d| d.code == DiagnosticCode::IneffectiveOrder);
        match expected {
            None => assert_eq!(found, None, "{source}"),
            Some((severity, message)) => {
                let found = found.expect(source);
                assert_eq!(found.severity, severity, "{source}");
                assert!(found.message.ends_with(message), "{}", found.message);
            }
        }
    }
}

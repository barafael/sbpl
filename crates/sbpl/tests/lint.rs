use sbpl::lint::{lint, LintOptions};
use sbpl::ops::analyze;
use sbpl::syntax::DiagnosticCode;

fn codes(source: &str) -> Vec<DiagnosticCode> {
    let tree = sbpl::parse(source);
    let analysis = analyze(&tree);
    lint(&tree, &analysis, LintOptions::default())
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
        lint(&tree, &analysis, LintOptions::default())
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
    let diagnostics = lint(&tree, &analysis, LintOptions::default());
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
fn regex_filter_with_plain_string_is_flagged() {
    let codes = codes(r#"(deny default) (allow file-read* (regex "^/a"))"#);
    assert!(codes.contains(&DiagnosticCode::PlainStringRegex));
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
    let diagnostics = lint(&tree, &analysis, LintOptions::default());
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
    let diagnostics = lint(&tree, &analysis, LintOptions::default());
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

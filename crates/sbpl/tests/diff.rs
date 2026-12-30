use sbpl::diff::{diff, Privilege};
use sbpl::ops::analyze;

fn compare(old: &str, new: &str) -> sbpl::diff::RuleDiff {
    diff(&analyze(&sbpl::parse(old)), &analyze(&sbpl::parse(new)))
}

#[test]
fn identical_profiles_are_unchanged() {
    let source = r#"(version 1)
(deny default)
(allow file-read* (subpath "/a"))"#;
    let result = compare(source, source);
    assert!(result.is_empty());
    assert_eq!(result.privilege, Privilege::Unchanged);
}

#[test]
fn reordering_rules_with_one_effect_is_not_a_change() {
    let old = r#"(deny default)
(allow file-read* (subpath "/a"))
(allow mach-lookup (global-name "x"))"#;
    let new = r#"(deny default)
(allow mach-lookup (global-name "x"))
(allow file-read* (subpath "/a"))"#;
    let result = compare(old, new);
    assert!(result.is_empty());
}

#[test]
fn a_combinator_of_one_filter_is_that_filter() {
    let plain = r#"(deny file-read* (subpath "/a"))"#;
    for combined in [
        r#"(deny file-read* (require-all (subpath "/a")))"#,
        r#"(deny file-read* (require-any (require-all (subpath "/a"))))"#,
    ] {
        assert!(compare(combined, plain).is_empty(), "{combined}");
    }
    for other in [
        r#"(deny file-read* (require-not (subpath "/a")))"#,
        r#"(deny file-read* (require-all (subpath "/a") (subpath "/b")))"#,
        r#"(deny file-read* (require-all (subpath "/a") (if x y)))"#,
        r#"(deny file-read* (require-all))"#,
    ] {
        assert!(!compare(other, plain).is_empty(), "{other}");
    }
}

#[test]
fn adding_an_allow_rule_increases_privilege() {
    let old = r#"(deny default)
(allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default)
(allow file-read* (subpath "/a"))
(allow file-write* (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.privilege, Privilege::Increased);
}

#[test]
fn adding_a_deny_rule_decreases_privilege() {
    let old = "(deny default)";
    let new = r#"(deny default) (deny file-write* (subpath "/etc"))"#;
    let result = compare(old, new);
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.privilege, Privilege::Decreased);
}

#[test]
fn filter_changes_are_reported_as_changed_rules() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a") (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert!(result.added.is_empty(), "{:?}", result.added);
    assert!(result.changed[0].before.filters.len() < result.changed[0].after.filters.len());
    assert_eq!(result.privilege, Privilege::Increased);
}

#[test]
fn removing_a_filter_from_an_allow_rule_decreases_privilege() {
    let old = r#"(deny default) (allow file-read* (subpath "/a") (subpath "/b"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Decreased);
}

#[test]
fn adding_a_filter_to_a_deny_rule_decreases_privilege() {
    let old = r#"(deny default) (deny file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (deny file-read* (subpath "/a") (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Decreased);
}

#[test]
fn removing_a_filter_from_a_deny_rule_increases_privilege() {
    let old = r#"(deny default) (deny file-read* (subpath "/a") (subpath "/b"))"#;
    let new = r#"(deny default) (deny file-read* (subpath "/a"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Increased);
}

#[test]
fn replacing_a_filter_is_mixed() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Mixed);
}

#[test]
fn modifier_only_change_does_not_change_privilege() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a") (with report))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Unchanged);
}

#[test]
fn no_sandbox_changes_privilege() {
    let sandboxed = r#"(deny default) (allow process-exec (literal "/bin/ls"))"#;
    let unsandboxed =
        r#"(deny default) (allow process-exec (literal "/bin/ls") (with no-sandbox))"#;
    let result = compare(sandboxed, unsandboxed);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Privilege::Increased);
    assert_eq!(
        compare(unsandboxed, sandboxed).privilege,
        Privilege::Decreased
    );
}

#[test]
fn both_increases_and_decreases_are_mixed() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow mach-lookup (global-name "x"))"#;
    let result = compare(old, new);
    assert_eq!(result.privilege, Privilege::Mixed);
}

#[test]
fn default_posture_changes_are_visible() {
    let result = compare("(deny default)", "(allow default)");
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.removed.len(), 1);
    // Removing `(deny default)` and adding `(allow default)` both loosen the
    // profile, so this is a pure increase.
    assert_eq!(result.privilege, Privilege::Increased);
}

/// A rule without filters matches everything, so its first filter narrows it
/// and losing the last one widens it.
#[test]
fn an_unfiltered_rule_is_the_widest() {
    let all = "(allow file-read*)";
    let some = "(allow file-read* (subpath \"/a\"))";
    assert_eq!(compare(all, some).privilege, Privilege::Decreased);
    assert_eq!(compare(some, all).privilege, Privilege::Increased);

    let all = "(deny file-read*)";
    let some = "(deny file-read* (subpath \"/a\"))";
    assert_eq!(compare(all, some).privilege, Privilege::Increased);
    assert_eq!(compare(some, all).privilege, Privilege::Decreased);
}

/// Between rules on one operation the last one wins.
#[test]
fn moving_a_rule_past_one_with_another_effect_is_a_change() {
    let first = "(deny signal) (allow signal mach-lookup) (delegate signal) (allow sysctl-read)";
    let last = "(allow signal mach-lookup) (delegate signal) (allow sysctl-read) (deny signal)";

    let result = compare(first, last);
    assert!(!result.is_empty());
    assert_eq!(result.unchanged, 4);
    assert_eq!(result.reordered.len(), 2);
    assert!(result
        .reordered
        .iter()
        .all(|r| r.winner.signature.is_deny()));
    assert_eq!(
        result.reordered[0].winner.span.unwrap().text(last),
        "(deny signal)"
    );
    assert_eq!(result.privilege, Privilege::Decreased);

    let result = compare(last, first);
    assert!(result
        .reordered
        .iter()
        .all(|r| r.overridden.signature.is_deny()));
    assert_eq!(result.privilege, Privilege::Increased);
}

#[test]
fn order_matters_only_between_equally_strong_rules() {
    let swap = |a: &str, b: &str| compare(&format!("{a}{b}"), &format!("{b}{a}")).privilege;
    assert_eq!(
        swap("(allow file-read*)", "(deny mach-lookup)"),
        Privilege::Unchanged
    );
    assert_eq!(
        swap("(allow file-read-data)", "(deny file-read-xattr)"),
        Privilege::Unchanged
    );
    assert_eq!(
        swap("(allow file-read*)", "(deny file-read-data)"),
        Privilege::Unchanged
    );
    assert_eq!(
        swap("(deny default)", "(allow signal)"),
        Privilege::Unchanged
    );
    assert_eq!(
        swap("(deny signal)", "(allow signal (target self))"),
        Privilege::Unchanged
    );
    assert_eq!(
        swap(
            "(deny signal (target self))",
            "(allow signal (target others))"
        ),
        Privilege::Decreased
    );
    assert_eq!(
        swap("(deny default)", "(allow default)"),
        Privilege::Decreased
    );
    assert_eq!(
        swap("(deny signal)", "(delegate signal)"),
        Privilege::Decreased
    );
    assert_eq!(
        swap("(delegate signal)", "(allow signal)"),
        Privilege::Decreased
    );
}

/// A rule that changed and moved counts for both.
#[test]
fn a_changed_rule_can_also_move() {
    let result = compare(
        "(deny file-read* (literal \"/a/x\")) (allow file-read* (subpath \"/a\"))",
        "(allow file-read* (subpath \"/a\") (subpath \"/b\")) (deny file-read* (literal \"/a/x\"))",
    );
    assert_eq!((result.changed.len(), result.reordered.len()), (1, 1));
    assert_eq!(result.privilege, Privilege::Mixed);
}

/// The first filter narrows a rule but also puts it before those without.
#[test]
fn a_first_filter_also_makes_a_rule_stronger() {
    let with = |filter: &str| format!("(allow file-read*{filter}) (deny file-read*) (deny signal)");
    let (none, one) = (with(""), with(" (subpath \"/a\")"));
    assert_eq!(compare(&none, &one).privilege, Privilege::Mixed);
    assert_eq!(compare(&one, &none).privilege, Privilege::Mixed);
}

#[test]
fn every_kind_of_change_is_counted() {
    let result = compare(
        "(allow signal) (allow file-read* (subpath \"/a\")) (allow mach-lookup) (deny mach-lookup)",
        "(allow sysctl-read) (allow process-fork) (allow file-read* (subpath \"/b\")) \
         (deny mach-lookup) (allow mach-lookup)",
    );
    let counts = (
        result.added.len(),
        result.removed.len(),
        result.changed.len(),
        result.reordered.len(),
    );
    assert_eq!(counts, (2, 1, 1, 1));
    assert_eq!(result.removed[0].signature.to_string(), "(allow signal)");
}

/// Delegating can let a request through, so it counts as a grant.
#[test]
fn delegate_rules_count_as_grants() {
    assert_eq!(
        compare("", "(delegate signal)").privilege,
        Privilege::Increased
    );
    assert_eq!(
        compare("(delegate signal)", "").privilege,
        Privilege::Decreased
    );
}

#[test]
fn a_pattern_is_the_same_however_it_is_quoted() {
    let raw = r##"(deny file-read* (regex #"^/a\.b$"))"##;
    let plain = r#"(deny file-read* (regex "^/a\\.b$"))"#;
    assert!(compare(raw, plain).is_empty());
    // Outside a regex filter, a #"…" is still a regex.
    let name = r#"(allow mach-lookup (global-name "a.b"))"#;
    let pattern = r##"(allow mach-lookup (global-name #"a.b"))"##;
    assert!(!compare(name, pattern).is_empty());
}

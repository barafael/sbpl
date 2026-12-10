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
    assert_eq!(result.privilege, Some(Privilege::Unchanged));
}

#[test]
fn reordering_rules_is_not_a_change() {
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
fn adding_an_allow_rule_increases_privilege() {
    let old = r#"(deny default)
(allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default)
(allow file-read* (subpath "/a"))
(allow file-write* (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Increased));
}

#[test]
fn adding_a_deny_rule_decreases_privilege() {
    let old = "(deny default)";
    let new = r#"(deny default) (deny file-write* (subpath "/etc"))"#;
    let result = compare(old, new);
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Decreased));
}

#[test]
fn filter_changes_are_reported_as_changed_rules() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a") (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert!(result.added.is_empty(), "{:?}", result.added);
    assert!(result.changed[0].before.filters.len() < result.changed[0].after.filters.len());
    assert_eq!(result.privilege, Some(Privilege::Increased));
}

#[test]
fn removing_a_filter_from_an_allow_rule_decreases_privilege() {
    let old = r#"(deny default) (allow file-read* (subpath "/a") (subpath "/b"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Decreased));
}

#[test]
fn adding_a_filter_to_a_deny_rule_decreases_privilege() {
    let old = r#"(deny default) (deny file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (deny file-read* (subpath "/a") (subpath "/b"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Decreased));
}

#[test]
fn removing_a_filter_from_a_deny_rule_increases_privilege() {
    let old = r#"(deny default) (deny file-read* (subpath "/a") (subpath "/b"))"#;
    let new = r#"(deny default) (deny file-read* (subpath "/a"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Increased));
}

#[test]
fn replacing_a_filter_is_mixed() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/"))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Mixed));
}

#[test]
fn modifier_only_change_does_not_change_privilege() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow file-read* (subpath "/a") (with report))"#;
    let result = compare(old, new);
    assert_eq!(result.changed.len(), 1);
    assert_eq!(result.privilege, Some(Privilege::Unchanged));
}

#[test]
fn both_increases_and_decreases_are_mixed() {
    let old = r#"(deny default) (allow file-read* (subpath "/a"))"#;
    let new = r#"(deny default) (allow mach-lookup (global-name "x"))"#;
    let result = compare(old, new);
    assert_eq!(result.privilege, Some(Privilege::Mixed));
}

#[test]
fn default_posture_changes_are_visible() {
    let result = compare("(deny default)", "(allow default)");
    assert_eq!(result.added.len(), 1);
    assert_eq!(result.removed.len(), 1);
    // Removing `(deny default)` and adding `(allow default)` both loosen the
    // profile, so this is a pure increase.
    assert_eq!(result.privilege, Some(Privilege::Increased));
}

/// A rule without filters matches everything, so its first filter narrows it
/// and losing the last one widens it.
#[test]
fn an_unfiltered_rule_is_the_widest() {
    let all = "(allow file-read*)";
    let some = "(allow file-read* (subpath \"/a\"))";
    assert_eq!(compare(all, some).privilege, Some(Privilege::Decreased));
    assert_eq!(compare(some, all).privilege, Some(Privilege::Increased));

    let all = "(deny file-read*)";
    let some = "(deny file-read* (subpath \"/a\"))";
    assert_eq!(compare(all, some).privilege, Some(Privilege::Increased));
    assert_eq!(compare(some, all).privilege, Some(Privilege::Decreased));
}

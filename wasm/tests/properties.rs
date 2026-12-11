//! Laws of the probe, and the diff's privilege direction checked against the
//! probe's verdicts: two implementations of rule semantics that must agree.

use proptest::prelude::*;
use proptest::sample::{select, Index};
use sbpl::diff::{diff, Privilege};
use sbpl::ops::{analyze, Effect};
use sbpl_check::arb::{self, Filter, Profile, Rule};
use sbpl_wasm::probe::{probe, Verdict};

/// Requests on and off the paths the generated filters name.
const SUBJECTS: &[&str] = &[
    "/", "/a", "/a/b", "/a/b/c", "/a/b/c/d", "/ab", "/d", "/d/e", "/z",
];
const REQUESTS: &[&str] = &[
    "file-read-data",
    "file-read-metadata",
    "file-read-xattr",
    "file-write-data",
    "mach-lookup",
    "signal",
];

fn requests() -> impl Iterator<Item = (&'static str, &'static str)> {
    REQUESTS
        .iter()
        .flat_map(|op| SUBJECTS.iter().map(move |subject| (*op, *subject)))
}

fn allowed(source: &str, operation: &str, subject: &str) -> bool {
    match probe(source, operation, subject).verdict {
        Verdict::Allow => true,
        Verdict::Deny | Verdict::ImplicitDeny => false,
        other => panic!("generated filters are decidable, got {other}"),
    }
}

/// One change to a profile.
#[derive(Clone, Debug)]
enum Edit {
    Insert(Rule),
    Remove,
    Move(Index),
    AddFilter(Filter),
    RemoveFilter,
    ReplaceFilter(Filter),
    ClearFilters,
    ReplaceRule(Rule),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        arb::rule(arb::matchable_filter()).prop_map(Edit::Insert),
        Just(Edit::Remove),
        any::<Index>().prop_map(Edit::Move),
        arb::matchable_filter().prop_map(Edit::AddFilter),
        Just(Edit::RemoveFilter),
        arb::matchable_filter().prop_map(Edit::ReplaceFilter),
        Just(Edit::ClearFilters),
        arb::rule(arb::matchable_filter()).prop_map(Edit::ReplaceRule),
    ]
}

fn apply(profile: &Profile, edit: Edit, at: Index) -> Profile {
    let mut out = profile.clone();
    if let Edit::Insert(rule) = edit {
        out.rules.insert(at.index(out.rules.len() + 1), rule);
        return out;
    }
    if out.rules.is_empty() {
        return out;
    }
    let i = at.index(out.rules.len());
    let filters = &mut out.rules[i].filters;
    match edit {
        Edit::Insert(_) => unreachable!("handled above"),
        Edit::Remove => drop(out.rules.remove(i)),
        Edit::Move(to) => {
            let rule = out.rules.remove(i);
            out.rules.insert(to.index(out.rules.len() + 1), rule);
        }
        Edit::AddFilter(filter) => filters.push(filter),
        Edit::RemoveFilter => drop(filters.pop()),
        Edit::ReplaceFilter(filter) => {
            if filters.pop().is_some() {
                filters.push(filter);
            }
        }
        Edit::ClearFilters => filters.clear(),
        Edit::ReplaceRule(rule) => out.rules[i] = rule,
    }
    out
}

proptest! {
    /// An `increased` profile revokes nothing, a `decreased` one grants
    /// nothing, and an `unchanged` one does neither.
    #[test]
    fn privilege_direction_agrees_with_the_probe(
        old in arb::profile(arb::matchable_filter()),
        edits in proptest::collection::vec((edit(), any::<Index>()), 1..5),
    ) {
        let new = edits
            .into_iter()
            .fold(old.clone(), |profile, (edit, at)| apply(&profile, edit, at));
        let (old, new) = (old.source(), new.source());
        let privilege = diff(&analyze(&sbpl::parse(&old)), &analyze(&sbpl::parse(&new)))
            .privilege;
        for (operation, subject) in requests() {
            let before = allowed(&old, operation, subject);
            let after = allowed(&new, operation, subject);
            let (granted, revoked) = (!before && after, before && !after);
            if matches!(privilege, Privilege::Decreased | Privilege::Unchanged) {
                prop_assert!(!granted, "{privilege} but grants {operation} {subject}:\n{old}->\n{new}");
            }
            if matches!(privilege, Privilege::Increased | Privilege::Unchanged) {
                prop_assert!(!revoked, "{privilege} but revokes {operation} {subject}:\n{old}->\n{new}");
            }
        }
    }

    /// A final rule that names the operation and matches is the strongest.
    #[test]
    fn the_last_rule_for_the_operation_decides(
        model in arb::profile(arb::filter()),
        allow in any::<bool>(),
        operation in select(REQUESTS),
        subject in select(SUBJECTS),
    ) {
        let mut model = model;
        let effect = if allow { Effect::Allow } else { Effect::Deny };
        model.rules.push(Rule {
            effect,
            operations: vec![operation],
            filters: vec![Filter::Text("literal", subject.into())],
            report: false,
        });
        let view = probe(&model.source(), operation, subject);
        prop_assert_eq!(view.verdict, if allow { Verdict::Allow } else { Verdict::Deny });
        prop_assert_eq!(view.deciding, Some(model.rules.len() - 1));
    }

    /// Layout and comments never change a verdict.
    #[test]
    fn verdicts_do_not_depend_on_layout(
        model in arb::profile(arb::filter()),
        layout in arb::commented_layout(),
        operation in select(REQUESTS),
        subject in arb::text(),
    ) {
        prop_assert_eq!(
            probe(&model.source(), operation, &subject).verdict,
            probe(&model.render(&layout), operation, &subject).verdict
        );
    }

    /// De Morgan: not-any(a, b) is all(not a, not b).
    #[test]
    fn combinators_obey_de_morgan(
        a in arb::matchable_filter(),
        b in arb::matchable_filter(),
    ) {
        let not = |filter| Filter::Combinator("require-not", vec![filter]);
        let profile = |filter| Profile {
            rules: vec![Rule {
                effect: Effect::Allow,
                operations: vec!["file-read*"],
                filters: vec![filter],
                report: false,
            }],
        }
        .source();
        let left = profile(not(Filter::Combinator("require-any", vec![a.clone(), b.clone()])));
        let right = profile(Filter::Combinator("require-all", vec![not(a), not(b)]));
        for subject in SUBJECTS {
            prop_assert_eq!(
                allowed(&left, "file-read-data", subject),
                allowed(&right, "file-read-data", subject)
            );
        }
    }
}

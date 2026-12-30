//! Structural rule diff.
//!
//! Two profiles are compared by canonical rule signatures, not by text. The
//! order of two rules decides only between rules that name the same operation
//! and both have filters or both have none (see [`crate::ops::precedence`]),
//! so a move past such a rule with another effect is a change
//! ([`Reordered`]); any other move is not. The privilege classification is deliberately coarse: it
//! describes added, removed, changed and reordered rules, and does not work
//! out which requests two filters have in common.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ops::{Analysis, Effect, Rule};
use crate::syntax::Span;

use strum::{Display, EnumString, IntoStaticStr};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[non_exhaustive]
pub struct RuleSignature {
    pub effect: Effect,
    pub default: bool,
    pub operations: Vec<String>,
    pub filters: Vec<String>,
    pub modifiers: Vec<String>,
}

impl RuleSignature {
    pub fn from_rule(rule: &Rule) -> Self {
        let mut operations: Vec<String> = rule.operations.iter().map(|o| o.name.clone()).collect();
        operations.sort();
        operations.dedup();
        let mut filters: Vec<String> = rule.filters.iter().map(|f| f.signature()).collect();
        filters.sort();
        filters.dedup();
        let mut modifiers: Vec<String> = rule.modifiers.iter().map(|m| m.signature()).collect();
        modifiers.sort();
        modifiers.dedup();
        Self {
            effect: rule.effect,
            default: rule.default,
            operations,
            filters,
            modifiers,
        }
    }

    pub fn operation_key(&self) -> String {
        let mut out = self.effect.as_str().to_string();
        if self.default {
            out.push_str(" default");
        }
        for op in &self.operations {
            out.push(' ');
            out.push_str(op);
        }
        out
    }

    pub fn is_deny(&self) -> bool {
        self.effect == Effect::Deny
    }

    /// Whether the rule has `(with no-sandbox)`.
    fn unsandboxed(&self) -> bool {
        self.modifiers
            .iter()
            .any(|m| m.split(' ').next() == Some("no-sandbox"))
    }
}

impl fmt::Display for RuleSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}", self.effect.as_str())?;
        if self.default {
            write!(f, " default")?;
        }
        for op in &self.operations {
            write!(f, " {}", op)?;
        }
        for filter in &self.filters {
            write!(f, " {}", filter)?;
        }
        for modifier in &self.modifiers {
            write!(f, " (with {})", modifier)?;
        }
        write!(f, ")")
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Privilege {
    #[default]
    Unchanged,
    Increased,
    Decreased,
    Mixed,
}

impl Privilege {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RuleChange {
    pub signature: RuleSignature,
    pub span: Option<Span>,
}

#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct ChangedRule {
    pub before: RuleSignature,
    pub after: RuleSignature,
    pub before_span: Option<Span>,
    pub after_span: Option<Span>,
}

/// Two rules, in both profiles, whose order flipped. They differ in effect,
/// name the same operation and are equally strong for it, so the order decides
/// which one wins.
/// Spans index the new source.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Reordered {
    /// Now the earlier rule; it used to override the other.
    pub overridden: RuleChange,
    /// Now the later rule, which wins where both match.
    pub winner: RuleChange,
}

#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct RuleDiff {
    pub added: Vec<RuleChange>,
    pub removed: Vec<RuleChange>,
    pub changed: Vec<ChangedRule>,
    pub reordered: Vec<Reordered>,
    pub unchanged: usize,
    pub privilege: Privilege,
}

type Signed<'a> = (RuleSignature, &'a Rule);

fn signed(analysis: &Analysis) -> Vec<Signed<'_>> {
    let sign = |rule| (RuleSignature::from_rule(rule), rule);
    analysis.rules.iter().map(sign).collect()
}

/// Compare two analyses.
pub fn diff(old: &Analysis, new: &Analysis) -> RuleDiff {
    let mut old_sigs = signed(old);
    let mut new_sigs = signed(new);
    old_sigs.sort_by(|a, b| a.0.cmp(&b.0));
    new_sigs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut removed: Vec<Signed<'_>> = Vec::new();
    let mut added: Vec<Signed<'_>> = Vec::new();
    let mut unchanged = 0usize;
    // Rules on both sides, as (old, new).
    let mut matched: Vec<(&Rule, &Rule)> = Vec::new();

    let mut i = 0;
    let mut j = 0;
    while i < old_sigs.len() && j < new_sigs.len() {
        match old_sigs[i].0.cmp(&new_sigs[j].0) {
            core::cmp::Ordering::Equal => {
                unchanged += 1;
                matched.push((old_sigs[i].1, new_sigs[j].1));
                i += 1;
                j += 1;
            }
            core::cmp::Ordering::Less => {
                removed.push(old_sigs[i].clone());
                i += 1;
            }
            core::cmp::Ordering::Greater => {
                added.push(new_sigs[j].clone());
                j += 1;
            }
        }
    }
    removed.extend(old_sigs[i..].iter().cloned());
    added.extend(new_sigs[j..].iter().cloned());

    // Pair removals and additions that share effect and operations: these are
    // filter/modifier changes rather than wholly new rules.
    let mut changed: Vec<ChangedRule> = Vec::new();
    let mut remaining_added: Vec<Signed<'_>> = Vec::new();
    for add in added {
        if let Some(index) = removed.iter().position(|(rem, _)| {
            rem.operation_key() == add.0.operation_key() && rem.default == add.0.default
        }) {
            let (before, old_rule) = removed.remove(index);
            matched.push((old_rule, add.1));
            changed.push(ChangedRule {
                before,
                after: add.0,
                before_span: Some(old_rule.span),
                after_span: Some(add.1.span),
            });
        } else {
            remaining_added.push(add);
        }
    }

    let mut increased = false;
    let mut decreased = false;
    for (signature, _) in &remaining_added {
        if signature.is_deny() {
            decreased = true;
        } else {
            increased = true;
        }
    }
    for (signature, _) in &removed {
        if signature.is_deny() {
            increased = true;
        } else {
            decreased = true;
        }
    }

    // Filter-set changes on a paired rule widen or narrow that rule. A pure
    // replacement (both added and removed) is reported as mixed.
    for change in &changed {
        let (widened, narrowed) = filter_change(&change.before.filters, &change.after.filters);
        match change.before.effect {
            Effect::Allow | Effect::Delegate => {
                increased |= widened;
                decreased |= narrowed;
                // What the rule allows then runs outside the sandbox.
                match (change.before.unsandboxed(), change.after.unsandboxed()) {
                    (false, true) => increased = true,
                    (true, false) => decreased = true,
                    _ => {}
                }
            }
            Effect::Deny => {
                decreased |= widened;
                increased |= narrowed;
            }
        }
    }

    // A rule that gains its first filter or loses its last one also becomes
    // stronger or weaker than others, in either direction.
    let opposes =
        |rule: &Rule, other: &Rule| rule.effect != other.effect && rule.names_operation_of(other);
    if matched.iter().any(|(before, after)| {
        before.filters.is_empty() != after.filters.is_empty()
            && (old.rules.iter().any(|rule| opposes(before, rule))
                || new.rules.iter().any(|rule| opposes(after, rule)))
    }) {
        increased = true;
        decreased = true;
    }

    let reordered = reordered(matched);
    for pair in &reordered {
        if rank(pair.winner.signature.effect) > rank(pair.overridden.signature.effect) {
            increased = true;
        } else {
            decreased = true;
        }
    }

    let privilege = match (increased, decreased) {
        (false, false) => Privilege::Unchanged,
        (true, false) => Privilege::Increased,
        (false, true) => Privilege::Decreased,
        (true, true) => Privilege::Mixed,
    };

    RuleDiff {
        added: remaining_added
            .into_iter()
            .map(|(signature, rule)| RuleChange {
                signature,
                span: Some(rule.span),
            })
            .collect(),
        removed: removed
            .into_iter()
            .map(|(signature, rule)| RuleChange {
                signature,
                span: Some(rule.span),
            })
            .collect(),
        changed,
        reordered,
        unchanged,
        privilege,
    }
}

/// Every pair of matched rules whose order flipped and matters.
fn reordered(mut matched: Vec<(&Rule, &Rule)>) -> Vec<Reordered> {
    matched.sort_by_key(|(_, new)| new.span);
    let change = |rule: &Rule| RuleChange {
        signature: RuleSignature::from_rule(rule),
        span: Some(rule.span),
    };
    let mut out = Vec::new();
    for (i, (old_first, first)) in matched.iter().enumerate() {
        for (old_second, second) in &matched[i + 1..] {
            if old_second.span < old_first.span
                && order_matters(first, second)
                && order_matters(old_first, old_second)
            {
                out.push(Reordered {
                    overridden: change(first),
                    winner: change(second),
                });
            }
        }
    }
    out
}

/// Whether the later one of two rules wins just because it is later.
fn order_matters(a: &Rule, b: &Rule) -> bool {
    a.effect != b.effect && a.filters.is_empty() == b.filters.is_empty() && a.names_operation_of(b)
}

/// How much an effect grants.
fn rank(effect: Effect) -> u8 {
    match effect {
        Effect::Deny => 0,
        Effect::Delegate => 1,
        Effect::Allow => 2,
    }
}

/// Whether a rule whose filters went from `before` to `after` matches more
/// requests, and whether it matches fewer. Filters are alternatives, so each
/// one widens the rule, except that a rule with none matches everything.
fn filter_change(before: &[String], after: &[String]) -> (bool, bool) {
    match (before.is_empty(), after.is_empty()) {
        (true, true) => (false, false),
        (true, false) => (false, true),
        (false, true) => (true, false),
        (false, false) => (
            after.iter().any(|filter| !before.contains(filter)),
            before.iter().any(|filter| !after.contains(filter)),
        ),
    }
}

impl RuleDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty()
            && self.removed.is_empty()
            && self.changed.is_empty()
            && self.reordered.is_empty()
    }
}

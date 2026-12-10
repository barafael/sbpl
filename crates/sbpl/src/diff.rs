//! Order-insensitive structural rule diff.
//!
//! Two profiles are compared by canonical rule signatures, not by text. A rule
//! that only moved is not a change. The privilege classification is deliberately
//! coarse: it describes rule additions, removals and filter-set changes, not
//! effective kernel access.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ops::{Analysis, Effect, Rule};
use crate::syntax::Span;

use strum::{Display, EnumString, IntoStaticStr};

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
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

    pub fn is_allow(&self) -> bool {
        self.effect == Effect::Allow
    }

    pub fn is_deny(&self) -> bool {
        self.effect == Effect::Deny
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

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Privilege {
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
pub struct RuleChange {
    pub signature: RuleSignature,
    pub span: Option<Span>,
}

#[derive(Clone, Debug)]
pub struct ChangedRule {
    pub before: RuleSignature,
    pub after: RuleSignature,
    pub before_span: Option<Span>,
    pub after_span: Option<Span>,
}

#[derive(Clone, Debug, Default)]
pub struct RuleDiff {
    pub added: Vec<RuleChange>,
    pub removed: Vec<RuleChange>,
    pub changed: Vec<ChangedRule>,
    pub unchanged: usize,
    pub privilege: Option<Privilege>,
}

/// Compare two analyses.
pub fn diff(old: &Analysis, new: &Analysis) -> RuleDiff {
    let mut old_sigs: Vec<(RuleSignature, Span)> = old
        .rules
        .iter()
        .map(|r| (RuleSignature::from_rule(r), r.span))
        .collect();
    let mut new_sigs: Vec<(RuleSignature, Span)> = new
        .rules
        .iter()
        .map(|r| (RuleSignature::from_rule(r), r.span))
        .collect();
    old_sigs.sort_by(|a, b| a.0.cmp(&b.0));
    new_sigs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut removed: Vec<(RuleSignature, Span)> = Vec::new();
    let mut added: Vec<(RuleSignature, Span)> = Vec::new();
    let mut unchanged = 0usize;

    let mut i = 0;
    let mut j = 0;
    while i < old_sigs.len() && j < new_sigs.len() {
        match old_sigs[i].0.cmp(&new_sigs[j].0) {
            core::cmp::Ordering::Equal => {
                unchanged += 1;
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
    let mut remaining_added: Vec<(RuleSignature, Span)> = Vec::new();
    for add in added {
        if let Some(index) = removed.iter().position(|(rem, _)| {
            rem.operation_key() == add.0.operation_key() && rem.default == add.0.default
        }) {
            let (before, before_span) = removed.remove(index);
            changed.push(ChangedRule {
                before,
                after: add.0,
                before_span: Some(before_span),
                after_span: Some(add.1),
            });
        } else {
            remaining_added.push(add);
        }
    }

    let mut increased = false;
    let mut decreased = false;
    for (signature, _) in &remaining_added {
        if signature.is_allow() || signature.effect == Effect::Delegate {
            increased = true;
        } else if signature.is_deny() {
            decreased = true;
        }
    }
    for (signature, _) in &removed {
        if signature.is_allow() || signature.effect == Effect::Delegate {
            decreased = true;
        } else if signature.is_deny() {
            increased = true;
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
            }
            Effect::Deny => {
                decreased |= widened;
                increased |= narrowed;
            }
        }
    }

    let privilege = match (increased, decreased) {
        (false, false) => Some(Privilege::Unchanged),
        (true, false) => Some(Privilege::Increased),
        (false, true) => Some(Privilege::Decreased),
        (true, true) => Some(Privilege::Mixed),
    };

    RuleDiff {
        added: remaining_added
            .into_iter()
            .map(|(signature, span)| RuleChange {
                signature,
                span: Some(span),
            })
            .collect(),
        removed: removed
            .into_iter()
            .map(|(signature, span)| RuleChange {
                signature,
                span: Some(span),
            })
            .collect(),
        changed,
        unchanged,
        privilege,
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
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    pub fn total_changes(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }
}

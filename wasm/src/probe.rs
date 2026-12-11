//! A static approximation of SBPL rule evaluation, for "would this be
//! allowed?" questions on the page.
//!
//! The model:
//! * a rule applies to an operation if it is a `default` rule, names the
//!   operation, or names a wildcard (`file-read*`) the operation starts with;
//! * the filters of one rule are alternatives (any may match); a rule without
//!   filters matches everything; `require-all`/`-any`/`-not` combine nested
//!   filters;
//! * of the applicable rules, the one with the greatest precedence decides (see
//!   [`sbpl::ops::precedence`]): roughly, the one that names the operation most
//!   closely; with no applicable rule the request is denied.
//!
//! Matching is three-valued: filters the probe cannot evaluate statically
//! (`(param …)` arguments, entitlements, vnode types, …) are `unknown`, and
//! an unknown rule stronger than the deciding one makes the verdict undetermined.
//! The kernel's evaluator is the authority; this is a reading aid.

use regex_lite::Regex;
use serde::Serialize;
use strum::{Display, IntoStaticStr};

use sbpl::ops::{self, Effect, Filter, Rule, Value, ValueKind};

use crate::offsets::{Range, Utf16Map};

/// Three-valued match result.
#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, Serialize)]
#[strum(serialize_all = "lowercase")]
#[serde(into = "&'static str")]
pub enum Truth {
    Yes,
    No,
    Unknown,
}

impl Truth {
    fn or(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::Yes, _) | (_, Truth::Yes) => Truth::Yes,
            (Truth::No, Truth::No) => Truth::No,
            _ => Truth::Unknown,
        }
    }

    fn and(self, other: Truth) -> Truth {
        match (self, other) {
            (Truth::No, _) | (_, Truth::No) => Truth::No,
            (Truth::Yes, Truth::Yes) => Truth::Yes,
            _ => Truth::Unknown,
        }
    }

    fn not(self) -> Truth {
        match self {
            Truth::Yes => Truth::No,
            Truth::No => Truth::Yes,
            Truth::Unknown => Truth::Unknown,
        }
    }
}

/// The page's verdict.
#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, Serialize)]
#[strum(serialize_all = "kebab-case")]
#[serde(into = "&'static str")]
pub enum Verdict {
    Allow,
    Deny,
    Delegate,
    /// No rule applies: the sandbox denies.
    ImplicitDeny,
    /// A rule the probe cannot evaluate could override the decision.
    Undetermined,
}

#[derive(Serialize)]
pub struct ProbeView {
    pub verdict: Verdict,
    /// Index into `trace` of the deciding rule.
    pub deciding: Option<usize>,
    /// What the verdict would be if every unknown filter failed to match.
    pub fallback: Verdict,
    pub operation_known: bool,
    /// The analysis saw imports, macros or computed values.
    pub partial: bool,
    pub trace: Vec<RuleTrace>,
}

#[derive(Serialize)]
pub struct RuleTrace {
    pub effect: &'static str,
    pub span: Range,
    pub signature: String,
    pub applies: bool,
    pub matches: Truth,
    pub reasons: Vec<String>,
}

pub fn probe(source: &str, operation: &str, subject: &str) -> ProbeView {
    let map = Utf16Map::new(source);
    let analysis = ops::analyze(&sbpl::parse(source));
    let trace: Vec<RuleTrace> = analysis
        .rules
        .iter()
        .map(|rule| trace_rule(rule, operation, subject, &map))
        .collect();

    // The rules that apply, weakest first. The sort is stable, so of two
    // equally strong rules the later one comes later.
    let mut order: Vec<_> = analysis
        .rules
        .iter()
        .enumerate()
        .filter_map(|(index, rule)| Some((rule.precedence(operation)?, index)))
        .collect();
    order.sort();
    let truths: Vec<(usize, Truth, Effect)> = order
        .into_iter()
        .map(|(_, index)| (index, trace[index].matches, analysis.rules[index].effect))
        .collect();

    // Walk from the strongest rule: the first certain match decides, unless
    // an unknown rule with a different effect is stronger.
    let mut deciding = None;
    let mut doubt = false;
    for (position, (index, truth, effect)) in truths.iter().enumerate().rev() {
        match truth {
            Truth::Yes => {
                deciding = Some(*index);
                break;
            }
            Truth::Unknown => {
                let differs = truths[..position]
                    .iter()
                    .rev()
                    .find(|(_, t, _)| *t == Truth::Yes)
                    .map_or(true, |(_, _, e)| e != effect);
                doubt |= differs;
            }
            Truth::No => {}
        }
    }
    let certain = deciding.map_or(Verdict::ImplicitDeny, |i| {
        verdict_of(analysis.rules[i].effect)
    });
    let verdict = if doubt {
        Verdict::Undetermined
    } else {
        certain
    };

    ProbeView {
        verdict,
        deciding,
        fallback: certain,
        operation_known: ops::registry::lookup_operation(operation).is_some(),
        partial: !analysis.complete(),
        trace,
    }
}

fn verdict_of(effect: Effect) -> Verdict {
    match effect {
        Effect::Allow => Verdict::Allow,
        Effect::Deny => Verdict::Deny,
        Effect::Delegate => Verdict::Delegate,
    }
}

fn trace_rule(rule: &Rule, operation: &str, subject: &str, map: &Utf16Map) -> RuleTrace {
    let mut reasons = Vec::new();
    let applies = rule.precedence(operation).is_some();
    let matches = if !applies {
        Truth::No
    } else if rule.filters.is_empty() {
        reasons.push("no filters: matches every request".to_string());
        Truth::Yes
    } else {
        rule.filters.iter().fold(Truth::No, |acc, filter| {
            let truth = eval_filter(filter, subject, &mut reasons);
            acc.or(truth)
        })
    };
    if !applies {
        reasons.push(if rule.operations.is_empty() {
            "no operations".to_string()
        } else {
            format!("does not cover `{operation}`")
        });
    }
    RuleTrace {
        effect: rule.effect.as_str(),
        span: map.range(rule.span),
        signature: rule.signature(),
        applies,
        matches,
        reasons,
    }
}

fn eval_filter(filter: &Filter, subject: &str, reasons: &mut Vec<String>) -> Truth {
    let name = filter.name.as_str();
    let truth = match name {
        "require-all" => filter.nested.iter().fold(Truth::Yes, |acc, f| {
            acc.and(eval_filter(f, subject, reasons))
        }),
        "require-any" => filter
            .nested
            .iter()
            .fold(Truth::No, |acc, f| acc.or(eval_filter(f, subject, reasons))),
        "require-not" => filter.nested.iter().fold(Truth::Yes, |acc, f| {
            acc.and(eval_filter(f, subject, reasons).not())
        }),
        _ => {
            let truth = filter
                .args
                .iter()
                .fold(Truth::No, |acc, arg| acc.or(eval_arg(name, arg, subject)));
            if filter.args.is_empty() {
                Truth::Unknown
            } else {
                truth
            }
        }
    };
    if !filter.is_combinator() {
        reasons.push(format!("{} → {truth}", filter.signature()));
    }
    truth
}

fn eval_arg(filter: &str, arg: &Value, subject: &str) -> Truth {
    match (&arg.kind, filter) {
        (ValueKind::Regex(pattern), _) => regex_match(&pattern.decoded, subject),
        (ValueKind::String(pattern), name) if name == "regex" || name.ends_with("-regex") => {
            regex_match(&pattern.decoded, subject)
        }
        (ValueKind::String(path), "literal") => bool_truth(subject == path.decoded),
        (ValueKind::String(path), "subpath") => bool_truth(is_subpath(subject, &path.decoded)),
        (ValueKind::String(prefix), name) if name == "prefix" || name.ends_with("-prefix") => {
            bool_truth(subject.starts_with(prefix.decoded.as_str()))
        }
        // Name filters: global-name, sysctl-name, preference-domain, …
        (ValueKind::String(name), filter) if !filter.contains("vnode") => {
            bool_truth(subject == name.decoded)
        }
        _ => Truth::Unknown,
    }
}

fn is_subpath(path: &str, root: &str) -> bool {
    let root = root.strip_suffix('/').unwrap_or(root);
    path == root
        || path
            .strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn regex_match(pattern: &str, subject: &str) -> Truth {
    match Regex::new(pattern) {
        Ok(regex) => bool_truth(regex.is_match(subject)),
        Err(_) => Truth::Unknown,
    }
}

fn bool_truth(value: bool) -> Truth {
    if value {
        Truth::Yes
    } else {
        Truth::No
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROFILE: &str = r#"(version 1)
(deny default)
(allow file-read* (subpath "/usr/lib") (literal "/etc/hosts"))
(deny file-read-data (regex #"\.secret$"))
(allow mach-lookup (global-name "com.apple.x"))
(allow file-write* (require-all (subpath "/tmp") (require-not (literal "/tmp/locked"))))
(allow network-outbound (remote unix-socket (path-literal "/var/run/x")))
"#;

    fn verdict(operation: &str, subject: &str) -> Verdict {
        probe(PROFILE, operation, subject).verdict
    }

    #[test]
    fn strongest_applicable_rule_decides() {
        assert_eq!(
            verdict("file-read-data", "/usr/lib/libz.dylib"),
            Verdict::Allow
        );
        assert_eq!(
            verdict("file-read-data", "/usr/lib/key.secret"),
            Verdict::Deny
        );
        assert_eq!(
            verdict("file-read-metadata", "/usr/lib/key.secret"),
            Verdict::Allow
        );
        assert_eq!(verdict("file-read-data", "/usr/libexec/x"), Verdict::Deny);
        assert_eq!(verdict("file-read-data", "/etc/hosts"), Verdict::Allow);
    }

    #[test]
    fn names_and_combinators() {
        assert_eq!(verdict("mach-lookup", "com.apple.x"), Verdict::Allow);
        assert_eq!(verdict("mach-lookup", "com.apple.y"), Verdict::Deny);
        assert_eq!(verdict("file-write-data", "/tmp/a"), Verdict::Allow);
        assert_eq!(verdict("file-write-data", "/tmp/locked"), Verdict::Deny);
    }

    #[test]
    fn unknown_filters_make_the_verdict_undetermined() {
        let view = probe(PROFILE, "network-outbound", "/var/run/x");
        assert_eq!(view.verdict, Verdict::Undetermined);
        assert_eq!(view.fallback, Verdict::Deny);
    }

    #[test]
    fn no_rule_means_implicit_deny() {
        assert_eq!(
            probe("(version 1)", "file-read-data", "/").verdict,
            Verdict::ImplicitDeny
        );
    }
}

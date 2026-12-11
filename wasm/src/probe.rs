//! The page's "would this be allowed?" view of [`sbpl::decide`].

use serde::Serialize;

pub use sbpl::decide::{Truth, Verdict};
use sbpl::ops;

use crate::offsets::{Range, Utf16Map};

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
    let decision = analysis.decide(operation, subject);
    let trace = decision
        .rules
        .iter()
        .map(|read| {
            let rule = read.rule;
            let reasons = if !read.applies() {
                vec![if rule.operations.is_empty() && !rule.default {
                    "no operations".to_string()
                } else {
                    format!("does not cover `{operation}`")
                }]
            } else if rule.filters.is_empty() {
                vec!["no filters: matches every request".to_string()]
            } else {
                read.filters
                    .iter()
                    .map(|f| format!("{} → {}", f.filter.signature(), f.truth))
                    .collect()
            };
            RuleTrace {
                effect: rule.effect.as_str(),
                span: map.range(rule.span),
                signature: rule.signature(),
                applies: read.applies(),
                matches: read.matches,
                reasons,
            }
        })
        .collect();
    ProbeView {
        verdict: decision.verdict,
        deciding: decision.deciding,
        fallback: decision.fallback,
        operation_known: ops::registry::lookup_operation(operation).is_some(),
        partial: !analysis.complete(),
        trace,
    }
}

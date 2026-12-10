//! Serializable views of sbpl's results. Spans are UTF-16 `[start, end)`
//! pairs so the page can index its strings directly.

use std::collections::BTreeMap;

use sbpl::diff::{RuleChange, RuleDiff};
use sbpl::format::{format, FormatOptions};
use sbpl::lint::{lint, LintOptions};
use sbpl::ops::registry::{self, Family};
use sbpl::ops::{self, Analysis, Effect, Filter, Rule};
use sbpl::syntax::{NodeKind, SyntaxNode};
use sbpl::Diagnostic;
use sbpl_check::{non_trivia, rule_signatures};
use serde::Serialize;

use crate::offsets::{Range, Utf16Map};

// ---------------------------------------------------------------------------
// document

#[derive(Serialize)]
pub struct DocumentView {
    pub stats: Stats,
    /// `tree.to_string() == source`: the token stream reproduces the input.
    pub lossless: bool,
    /// No imports, macros, conditionals or computed values.
    pub complete: bool,
    pub version: Option<String>,
    pub tokens: Vec<TokenView>,
    pub diagnostics: Vec<DiagnosticView>,
    pub rules: Vec<RuleView>,
    pub dynamics: Vec<DynamicView>,
    pub families: Vec<FamilyCount>,
    pub tree: NodeView,
}

#[derive(Serialize)]
pub struct Stats {
    pub bytes: usize,
    pub chars: u32,
    pub tokens: usize,
    pub depth: usize,
    pub forms: usize,
    pub rules: usize,
    pub operations: usize,
}

#[derive(Serialize)]
pub struct TokenView {
    pub kind: &'static str,
    pub span: Range,
}

#[derive(Serialize)]
pub struct DiagnosticView {
    pub severity: &'static str,
    pub code: &'static str,
    pub message: String,
    pub span: Range,
}

#[derive(Serialize)]
pub struct RuleView {
    pub effect: &'static str,
    pub default: bool,
    pub span: Range,
    pub signature: String,
    pub operations: Vec<OperationView>,
    pub filters: Vec<FilterView>,
    pub modifiers: Vec<ModifierView>,
}

#[derive(Serialize)]
pub struct OperationView {
    pub name: String,
    pub family: &'static str,
    pub known: bool,
    pub wildcard: bool,
    pub span: Range,
}

#[derive(Serialize)]
pub struct FilterView {
    pub name: String,
    pub known: bool,
    /// Argument kind from the corpus-mined registry, if known.
    pub kind: Option<&'static str>,
    pub args: Vec<String>,
    pub nested: Vec<FilterView>,
    pub span: Range,
}

#[derive(Serialize)]
pub struct ModifierView {
    pub name: String,
    pub args: Vec<String>,
    pub span: Range,
}

#[derive(Serialize)]
pub struct DynamicView {
    pub kind: &'static str,
    pub head: String,
    pub span: Range,
}

/// Rules per operation family and effect: the "permission map".
#[derive(Serialize)]
pub struct FamilyCount {
    pub family: &'static str,
    pub allow: usize,
    pub deny: usize,
    pub delegate: usize,
}

#[derive(Serialize)]
pub struct NodeView {
    pub kind: &'static str,
    pub span: Range,
    /// Head atom of a list, or the text of a short leaf.
    pub label: Option<String>,
    pub closed: bool,
    pub children: Vec<NodeView>,
}

pub fn document(source: &str, include_info: bool) -> DocumentView {
    let map = Utf16Map::new(source);
    let tree = sbpl::parse(source);
    let analysis = ops::analyze(&tree);
    let options = LintOptions {
        include_info,
        deny_warnings: false,
    };
    let mut diagnostics = tree.diagnostics.clone();
    diagnostics.extend(lint(&tree, &analysis, options));
    diagnostics.sort_by_key(|d| (d.span.start, d.span.end));

    DocumentView {
        stats: Stats {
            bytes: source.len(),
            chars: map.len(),
            tokens: tree.tokens().len(),
            depth: tree.depth(),
            forms: tree.root.children.len(),
            rules: analysis.rules.len(),
            operations: analysis.operation_names().count(),
        },
        lossless: tree.to_string() == source,
        complete: analysis.complete(),
        version: analysis.version.as_ref().map(|v| v.value.clone()),
        tokens: tree
            .tokens()
            .iter()
            .map(|t| TokenView {
                kind: t.kind.as_str(),
                span: map.range(t.span),
            })
            .collect(),
        diagnostics: diagnostics.iter().map(|d| diagnostic(d, &map)).collect(),
        rules: analysis.rules.iter().map(|r| rule(r, &map)).collect(),
        dynamics: analysis
            .dynamics
            .iter()
            .map(|d| DynamicView {
                kind: d.kind.as_str(),
                head: d.head.clone(),
                span: map.range(d.span),
            })
            .collect(),
        families: families(&analysis),
        tree: node(&tree.root, source, &map),
    }
}

pub fn diagnostic(d: &Diagnostic, map: &Utf16Map) -> DiagnosticView {
    DiagnosticView {
        severity: d.severity.as_str(),
        code: d.code.as_str(),
        message: d.message.clone(),
        span: map.range(d.span),
    }
}

fn rule(rule: &Rule, map: &Utf16Map) -> RuleView {
    RuleView {
        effect: rule.effect.as_str(),
        default: rule.default,
        span: map.range(rule.span),
        signature: rule.signature(),
        operations: rule
            .operations
            .iter()
            .map(|o| OperationView {
                name: o.name.clone(),
                family: o.family().as_str(),
                known: registry::lookup_operation(&o.name).is_some(),
                wildcard: o.wildcard(),
                span: map.range(o.span),
            })
            .collect(),
        filters: rule.filters.iter().map(|f| filter(f, map)).collect(),
        modifiers: rule
            .modifiers
            .iter()
            .map(|m| ModifierView {
                name: m.name.clone(),
                args: m.args.iter().map(|a| a.signature()).collect(),
                span: map.range(m.span),
            })
            .collect(),
    }
}

fn filter(filter: &Filter, map: &Utf16Map) -> FilterView {
    let info = registry::lookup_filter(&filter.name);
    FilterView {
        name: filter.name.clone(),
        known: registry::is_known_filter(&filter.name),
        kind: info.map(|i| i.kind.as_str()),
        args: filter.args.iter().map(|a| a.signature()).collect(),
        nested: filter.nested.iter().map(|f| self::filter(f, map)).collect(),
        span: map.range(filter.span),
    }
}

fn families(analysis: &Analysis) -> Vec<FamilyCount> {
    let mut counts: BTreeMap<Family, [usize; 3]> = BTreeMap::new();
    for rule in &analysis.rules {
        let slot = match rule.effect {
            Effect::Allow => 0,
            Effect::Deny => 1,
            Effect::Delegate => 2,
        };
        let mut seen: Vec<Family> = rule.operations.iter().map(|o| o.family()).collect();
        if rule.default {
            seen.push(Family::Other);
        }
        seen.sort();
        seen.dedup();
        for family in seen {
            counts.entry(family).or_default()[slot] += 1;
        }
    }
    counts
        .into_iter()
        .map(|(family, [allow, deny, delegate])| FamilyCount {
            family: family.as_str(),
            allow,
            deny,
            delegate,
        })
        .collect()
}

const LEAF_LABEL_LIMIT: usize = 48;

fn node(node: &SyntaxNode, source: &str, map: &Utf16Map) -> NodeView {
    let label = if node.is_list() {
        node.head_atom(source).map(str::to_string)
    } else if matches!(node.kind, NodeKind::Root) {
        None
    } else {
        let text = node.text(source);
        Some(if text.chars().count() > LEAF_LABEL_LIMIT {
            let cut: String = text.chars().take(LEAF_LABEL_LIMIT).collect();
            format!("{cut}…")
        } else {
            text.to_string()
        })
    };
    NodeView {
        kind: node.kind.as_str(),
        span: map.range(node.span),
        label,
        closed: node.closed,
        children: node
            .children
            .iter()
            .map(|c| self::node(c, source, map))
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// format

#[derive(Serialize)]
pub struct FormatView {
    pub output: String,
    pub changed: bool,
    /// Formatting the output again yields the output.
    pub idempotent: bool,
    /// The non-trivia token sequence `(kind, text)` is unchanged.
    pub tokens_preserved: bool,
    /// The set of rule signatures is unchanged.
    pub rules_preserved: bool,
}

pub fn format_view(source: &str, options: FormatOptions) -> FormatView {
    let tree = sbpl::parse(source);
    let output = format(&tree, options);
    let reparsed = sbpl::parse(&output);
    let again = format(&reparsed, options);
    FormatView {
        changed: output != source,
        idempotent: again == output,
        tokens_preserved: non_trivia(&tree) == non_trivia(&reparsed),
        rules_preserved: rule_signatures(&tree) == rule_signatures(&reparsed),
        output,
    }
}

// ---------------------------------------------------------------------------
// diff

#[derive(Serialize)]
pub struct DiffView {
    pub privilege: &'static str,
    /// Spans index the new source.
    pub added: Vec<ChangeView>,
    /// Spans index the old source.
    pub removed: Vec<ChangeView>,
    pub changed: Vec<ChangedView>,
    pub reordered: Vec<ReorderedView>,
    pub unchanged: usize,
}

#[derive(Serialize)]
pub struct ChangeView {
    pub signature: String,
    pub span: Option<Range>,
}

#[derive(Serialize)]
pub struct ChangedView {
    pub before: String,
    pub after: String,
    pub before_span: Option<Range>,
    pub after_span: Option<Range>,
}

/// Both spans index the new source.
#[derive(Serialize)]
pub struct ReorderedView {
    pub overridden: ChangeView,
    pub winner: ChangeView,
}

pub fn diff_view(old: &str, new: &str) -> DiffView {
    let (old_map, new_map) = (Utf16Map::new(old), Utf16Map::new(new));
    let old_analysis = ops::analyze(&sbpl::parse(old));
    let new_analysis = ops::analyze(&sbpl::parse(new));
    let RuleDiff {
        added,
        removed,
        changed,
        reordered,
        unchanged,
        privilege,
    } = sbpl::diff::diff(&old_analysis, &new_analysis);
    DiffView {
        privilege: privilege.as_str(),
        added: added
            .iter()
            .map(|c| ChangeView {
                signature: c.signature.to_string(),
                span: c.span.map(|s| new_map.range(s)),
            })
            .collect(),
        removed: removed
            .iter()
            .map(|c| ChangeView {
                signature: c.signature.to_string(),
                span: c.span.map(|s| old_map.range(s)),
            })
            .collect(),
        changed: changed
            .iter()
            .map(|c| ChangedView {
                before: c.before.to_string(),
                after: c.after.to_string(),
                before_span: c.before_span.map(|s| old_map.range(s)),
                after_span: c.after_span.map(|s| new_map.range(s)),
            })
            .collect(),
        reordered: reordered
            .iter()
            .map(|r| {
                let view = |c: &RuleChange| ChangeView {
                    signature: c.signature.to_string(),
                    span: c.span.map(|s| new_map.range(s)),
                };
                ReorderedView {
                    overridden: view(&r.overridden),
                    winner: view(&r.winner),
                }
            })
            .collect(),
        unchanged,
    }
}

// ---------------------------------------------------------------------------
// registry

#[derive(Serialize)]
pub struct RegistryView {
    pub operations: Vec<RegistryOperation>,
    pub filters: Vec<RegistryFilter>,
    pub modifiers: Vec<RegistryModifier>,
}

#[derive(Serialize)]
pub struct RegistryOperation {
    pub name: &'static str,
    pub family: &'static str,
    pub observed: u32,
    pub filters: &'static [&'static str],
}

#[derive(Serialize)]
pub struct RegistryFilter {
    pub name: &'static str,
    pub observed: u32,
    pub kind: &'static str,
}

#[derive(Serialize)]
pub struct RegistryModifier {
    pub name: &'static str,
    pub observed: u32,
}

pub fn registry_view() -> RegistryView {
    RegistryView {
        operations: registry::operations()
            .iter()
            .map(|o| RegistryOperation {
                name: o.name,
                family: registry::family_of(o.name).as_str(),
                observed: o.observed,
                filters: o.filters,
            })
            .collect(),
        filters: registry::filters()
            .iter()
            .map(|f| RegistryFilter {
                name: f.name,
                observed: f.observed,
                kind: f.kind.as_str(),
            })
            .collect(),
        modifiers: registry::modifiers()
            .iter()
            .map(|m| RegistryModifier {
                name: m.name,
                observed: m.observed,
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// quoting

#[derive(Serialize)]
pub struct QuoteView {
    /// `quote`: always succeeds, escaping control characters.
    pub quoted: String,
    /// `try_quote`: refuses control characters; `None` when it refused.
    pub strict: Option<String>,
    /// Why `try_quote` refused.
    pub strict_error: Option<QuoteErrorView>,
    pub regex: String,
    pub needs_escaping: bool,
    /// Decoding the quoted body gives the input back.
    pub roundtrip: bool,
}

#[derive(Serialize)]
pub struct QuoteErrorView {
    pub message: String,
    /// The refused character's code point.
    pub code_point: u32,
    /// UTF-16 offset of the refused character in the input.
    pub offset: u32,
}

pub fn quote_view(text: &str) -> QuoteView {
    let quoted = ops::quote(text);
    let body = &quoted[1..quoted.len() - 1];
    let (strict, strict_error) = match ops::try_quote(text) {
        Ok(quoted) => (Some(quoted), None),
        Err(err) => (
            None,
            Some(QuoteErrorView {
                message: err.to_string(),
                code_point: u32::from(err.character),
                offset: Utf16Map::new(text).offset(err.offset),
            }),
        ),
    };
    QuoteView {
        roundtrip: ops::decode_plain_body(body) == text,
        strict,
        strict_error,
        regex: ops::quote_regex(text),
        needs_escaping: ops::needs_escaping(text),
        quoted,
    }
}

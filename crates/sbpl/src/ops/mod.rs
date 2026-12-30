//! Typed, intentionally partial interpretation of operations.
//!
//! This layer understands rule forms, operations, filters, `(with …)`
//! modifiers and the filter that `(with-filter …)` adds to the rules in it.
//! It never evaluates Scheme, resolves imports, or interprets entitlements.
//! Whenever a profile uses a construct that could change the rule set at
//! runtime, the analysis is marked incomplete and the construct is recorded.

mod value;

pub mod precedence;
pub mod registry;

pub use precedence::Precedence;
pub use registry::{Family, FilterInfo, OperationInfo};
pub use value::{
    decode_plain_body, escape_regex, quote, quote_regex, QuoteError, StringValue, Value, ValueKind,
    MAX_LITERAL_LEN,
};

pub(crate) use value::{is_unknown_control, loses_a_backslash};

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::syntax::{Diagnostic, DiagnosticCode, NodeKind, Severity, Span, SyntaxNode, SyntaxTree};

use strum::{Display, EnumString, IntoStaticStr};

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, IntoStaticStr, Display, EnumString,
)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Effect {
    Allow,
    Deny,
    Delegate,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Operation {
    pub name: String,
    pub span: Span,
}

impl Operation {
    pub fn wildcard(&self) -> bool {
        self.name.ends_with('*')
    }

    pub fn family(&self) -> Family {
        registry::family_of(&self.name)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Filter {
    pub name: String,
    pub args: Vec<Value>,
    /// Nested filters for `(require-all …)`, `(require-any …)`, `(require-not …)`.
    pub nested: Vec<Filter>,
    pub span: Span,
}

impl Filter {
    pub fn is_combinator(&self) -> bool {
        registry::is_combinator(&self.name)
    }

    /// Canonical signature used by duplicate detection and diffing. One filter
    /// in a `(require-all …)` or `(require-any …)` is that filter.
    pub fn signature(&self) -> String {
        if let ("require-all" | "require-any", [], [only]) =
            (self.name.as_str(), &*self.args, &*self.nested)
        {
            return only.signature();
        }
        let mut out = String::new();
        out.push('(');
        out.push_str(&self.name);
        let pattern = registry::is_regex_filter(&self.name);
        for arg in &self.args {
            out.push(' ');
            if pattern {
                arg.write_pattern_signature(&mut out);
            } else {
                arg.write_signature(&mut out);
            }
        }
        for nested in &self.nested {
            out.push(' ');
            out.push_str(&nested.signature());
        }
        out.push(')');
        out
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Modifier {
    pub name: String,
    pub args: Vec<Value>,
    pub span: Span,
}

impl Modifier {
    pub fn signature(&self) -> String {
        let mut out = String::new();
        out.push_str(&self.name);
        for arg in &self.args {
            out.push(' ');
            arg.write_signature(&mut out);
        }
        out
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Rule {
    pub effect: Effect,
    pub default: bool,
    pub operations: Vec<Operation>,
    pub filters: Vec<Filter>,
    pub modifiers: Vec<Modifier>,
    pub span: Span,
}

/// As written, but for the layout and for how values are spelled. For
/// comparing rules there is [`Rule::signature`].
impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "({}", self.effect)?;
        if self.default {
            f.write_str(" default")?;
        }
        for op in &self.operations {
            write!(f, " {}", op.name)?;
        }
        for filter in &self.filters {
            write!(f, " {}", filter.signature())?;
        }
        for modifier in &self.modifiers {
            write!(f, " (with {})", modifier.signature())?;
        }
        f.write_str(")")
    }
}

impl Rule {
    /// Canonical, order-insensitive signature. A rule covers each of its
    /// operations, and its filters are alternatives, so neither order changes
    /// meaning.
    pub fn signature(&self) -> String {
        let mut ops: Vec<&str> = self.operations.iter().map(|o| o.name.as_str()).collect();
        ops.sort_unstable();
        ops.dedup();
        let mut filters: Vec<String> = self.filters.iter().map(Filter::signature).collect();
        filters.sort();
        filters.dedup();
        let mut modifiers: Vec<String> = self.modifiers.iter().map(Modifier::signature).collect();
        modifiers.sort();
        modifiers.dedup();

        let mut out = String::new();
        out.push_str(self.effect.as_str());
        if self.default {
            out.push_str(" default");
        }
        for op in ops {
            out.push(' ');
            out.push_str(op);
        }
        for filter in filters {
            out.push(' ');
            out.push_str(&filter);
        }
        for modifier in modifiers {
            out.push_str(" (with ");
            out.push_str(&modifier);
            out.push(')');
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
#[non_exhaustive]
pub enum DynamicKind {
    Import,
    Define,
    Lambda,
    Let,
    Param,
    Macro,
    #[strum(serialize = "set!")]
    Assignment,
    Conditional,
    StringAppend,
}

impl DynamicKind {
    pub fn as_str(self) -> &'static str {
        self.into()
    }

    fn from_head(head: &str) -> Option<Self> {
        Some(match head {
            "import" => DynamicKind::Import,
            "define" | "define-syntax" => DynamicKind::Define,
            "lambda" => DynamicKind::Lambda,
            "let" | "let*" | "letrec" => DynamicKind::Let,
            "param" => DynamicKind::Param,
            "macro" => DynamicKind::Macro,
            "set!" => DynamicKind::Assignment,
            "if" | "when" | "unless" | "cond" | "case" | "and" | "or" => DynamicKind::Conditional,
            "string-append" => DynamicKind::StringAppend,
            _ => return None,
        })
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Dynamic {
    pub kind: DynamicKind,
    pub head: String,
    pub span: Span,
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Version {
    pub value: String,
    pub span: Span,
}

/// Result of analysing a profile's operation layer.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Analysis {
    pub versions: Vec<Version>,
    pub rules: Vec<Rule>,
    pub dynamics: Vec<Dynamic>,
    pub diagnostics: Vec<Diagnostic>,
}

impl Analysis {
    fn new() -> Self {
        Self {
            versions: Vec::new(),
            rules: Vec::new(),
            dynamics: Vec::new(),
            diagnostics: Vec::new(),
        }
    }

    /// False when imports, computed values, conditionals or macros mean the
    /// static rule set may not be the effective rule set.
    pub fn complete(&self) -> bool {
        self.dynamics.is_empty()
    }

    pub fn rules_with_effect(&self, effect: Effect) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| r.effect == effect)
    }

    pub fn has_rule(&self, effect: Effect, default: bool) -> bool {
        self.rules
            .iter()
            .any(|r| r.effect == effect && r.default == default)
    }

    pub fn operation_names(&self) -> impl Iterator<Item = &str> {
        self.rules
            .iter()
            .flat_map(|r| r.operations.iter().map(|o| o.name.as_str()))
    }
}

/// Analyse a parsed tree. Never fails; malformed rules become diagnostics.
pub fn analyze(tree: &SyntaxTree) -> Analysis {
    let mut walker = Walker {
        analysis: Analysis::new(),
        seen_dynamics: BTreeSet::new(),
        guards: Vec::new(),
    };
    for node in tree.root.datums() {
        walker.walk(node, tree.source());
    }
    walker.analysis
}

/// Traversal state for [`analyze`]. `seen_dynamics` holds the spans of the
/// dynamic constructs already recorded: `walk` and `scan_dynamics` both visit
/// the bodies of `let`/conditional forms, and each construct must be reported
/// once. `guards` are the filters of the `(with-filter …)` forms around the
/// node being walked, outermost first.
struct Walker {
    analysis: Analysis,
    seen_dynamics: BTreeSet<Span>,
    guards: Vec<Filter>,
}

impl Walker {
    fn push_dynamic(&mut self, kind: DynamicKind, head: &str, span: Span) {
        if self.seen_dynamics.insert(span) {
            self.analysis.dynamics.push(Dynamic {
                kind,
                head: head.to_string(),
                span,
            });
        }
    }

    fn walk(&mut self, node: &SyntaxNode, source: &str) {
        if !node.is_list() {
            return;
        }
        let Some(head) = node.head_atom(source) else {
            return;
        };
        match head {
            "allow" | "deny" | "delegate" => {
                let (mut rule, diagnostics) = parse_rule(node, source);
                self.guard(&mut rule);
                self.analysis.rules.push(rule);
                self.analysis.diagnostics.extend(diagnostics);
                // `(param …)` and the like as arguments.
                self.scan_dynamics(node, source);
            }
            // `(with-filter filter rule …)`: each rule applies only where
            // the filter matches too.
            "with-filter" => {
                let mut body = node.datums().skip(1);
                let filter = body.next();
                match filter.and_then(|f| Some((f, f.head_atom(source)?))) {
                    Some((filter, filter_head)) if filter.is_list() => {
                        if let Some(kind) = DynamicKind::from_head(filter_head) {
                            self.push_dynamic(kind, filter_head, filter.span);
                        }
                        self.scan_dynamics(filter, source);
                        self.guards.push(parse_filter(filter, source));
                        for child in body {
                            self.walk(child, source);
                        }
                        self.guards.pop();
                    }
                    // A filter that is a variable: what the rules apply to
                    // is not known here.
                    _ => {
                        self.push_dynamic(DynamicKind::Conditional, head, node.span);
                        for child in body {
                            self.walk(child, source);
                        }
                        self.scan_dynamics(node, source);
                    }
                }
            }
            "version" => {
                let value = node
                    .datums()
                    .nth(1)
                    .map(|n| n.text(source).to_string())
                    .unwrap_or_default();
                let version = Version {
                    value,
                    span: node.span,
                };
                self.analysis.versions.push(version);
            }
            "begin" => {
                for child in node.datums().skip(1) {
                    self.walk(child, source);
                }
            }
            _ => {
                if let Some(kind) = DynamicKind::from_head(head) {
                    self.push_dynamic(kind, head, node.span);
                    if kind == DynamicKind::Conditional || kind == DynamicKind::Let {
                        for child in node.datums().skip(1) {
                            self.walk(child, source);
                        }
                    }
                    // Dynamic markers also occur inside function bodies and
                    // binding lists, which `walk` intentionally does not treat as
                    // static rules.
                    self.scan_dynamics(node, source);
                }
            }
        }
    }

    /// Add the filters of the `(with-filter …)` forms around `rule` to each of
    /// its alternatives: `(with-filter F (allow op A B))` is
    /// `(allow op (require-all F A) (require-all F B))`, and a rule without
    /// filters gets `F`.
    fn guard(&self, rule: &mut Rule) {
        let Some(innermost) = self.guards.last() else {
            return;
        };
        let all = |nested: Vec<Filter>, span: Span| Filter {
            name: "require-all".to_string(),
            args: Vec::new(),
            nested,
            span,
        };
        if rule.filters.is_empty() {
            rule.filters.push(match self.guards.as_slice() {
                [only] => only.clone(),
                guards => all(guards.to_vec(), innermost.span),
            });
            return;
        }
        for filter in &mut rule.filters {
            let span = filter.span;
            let mut nested = self.guards.clone();
            nested.push(core::mem::replace(filter, all(Vec::new(), span)));
            *filter = all(nested, span);
        }
    }

    fn scan_dynamics(&mut self, node: &SyntaxNode, source: &str) {
        for child in node.datums() {
            if !child.is_list() {
                continue;
            }
            if let Some(head) = child.head_atom(source) {
                if let Some(kind) = DynamicKind::from_head(head) {
                    self.push_dynamic(kind, head, child.span);
                }
            }
            self.scan_dynamics(child, source);
        }
    }
}

fn parse_rule(node: &SyntaxNode, source: &str) -> (Rule, Vec<Diagnostic>) {
    let head = node.head_atom(source).unwrap_or("allow");
    let effect = match head {
        "deny" => Effect::Deny,
        "delegate" => Effect::Delegate,
        _ => Effect::Allow,
    };
    let mut default = false;
    let mut operations = Vec::new();
    let mut filters = Vec::new();
    let mut modifiers = Vec::new();
    let mut diagnostics = Vec::new();

    for child in node.datums().skip(1) {
        match &child.kind {
            NodeKind::Atom => {
                let text = child.text(source);
                if text == "default" {
                    default = true;
                } else {
                    operations.push(Operation {
                        name: text.to_string(),
                        span: child.span,
                    });
                }
            }
            NodeKind::List(_) => {
                if child.head_atom(source) == Some("with") {
                    modifiers.push(parse_modifier(child, source));
                } else if child.head_atom(source).is_some() {
                    filters.push(parse_filter(child, source));
                } else {
                    diagnostics.push(Diagnostic::new(
                        Severity::Warning,
                        DiagnosticCode::MissingOperation,
                        "filter list has no atom head",
                        child.span,
                    ));
                }
            }
            NodeKind::Str(_) | NodeKind::Quote(_) => {
                diagnostics.push(Diagnostic::new(
                    Severity::Warning,
                    DiagnosticCode::MissingOperation,
                    "unexpected literal in rule; expected an operation name",
                    child.span,
                ));
            }
            _ => {}
        }
    }

    if operations.is_empty() && !default {
        diagnostics.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::EmptyRule,
            "rule has neither an operation nor `default`",
            node.span,
        ));
    }

    let rule = Rule {
        effect,
        default,
        operations,
        filters,
        modifiers,
        span: node.span,
    };
    (rule, diagnostics)
}

fn parse_modifier(node: &SyntaxNode, source: &str) -> Modifier {
    let mut args = Vec::new();
    let name = node
        .datums()
        .nth(1)
        .filter(|n| n.is_atom())
        .map(|n| n.text(source).to_string())
        .unwrap_or_default();
    for child in node.datums().skip(2) {
        args.push(value::value_from_node(child, source));
    }
    Modifier {
        name,
        args,
        span: node.span,
    }
}

fn parse_filter(node: &SyntaxNode, source: &str) -> Filter {
    let name = node.head_atom(source).unwrap_or("<list>").to_string();
    let combinator = registry::is_combinator(&name);
    let mut args = Vec::new();
    let mut nested = Vec::new();
    for child in node.datums().skip(1) {
        if combinator && child.is_list() && child.head_atom(source).is_some() {
            nested.push(parse_filter(child, source));
        } else {
            args.push(value::value_from_node(child, source));
        }
    }
    Filter {
        name,
        args,
        nested,
        span: node.span,
    }
}

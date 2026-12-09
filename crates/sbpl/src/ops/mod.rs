//! Typed, intentionally partial interpretation of operations.
//!
//! This layer understands rule forms, operations, filters and `(with …)`
//! modifiers. It never evaluates Scheme, resolves imports, or interprets
//! entitlements. Whenever a profile uses a construct that could change the rule
//! set at runtime, the analysis is marked incomplete and the construct is
//! recorded.

mod value;

pub mod registry;

pub use registry::{Family, FilterInfo, OperationInfo};
pub use value::{
    decode_plain_body, decode_regex_body, needs_escaping, quote, quote_path, quote_regex,
    try_quote, QuoteError, StringValue, Value, ValueKind,
};

use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::syntax::{Diagnostic, DiagnosticCode, NodeKind, Severity, Span, SyntaxNode, SyntaxTree};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "lowercase"))]
pub enum Effect {
    Allow,
    Deny,
    Delegate,
}

impl Effect {
    pub const fn as_str(self) -> &'static str {
        match self {
            Effect::Allow => "allow",
            Effect::Deny => "deny",
            Effect::Delegate => "delegate",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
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
pub struct Filter {
    pub name: String,
    pub args: Vec<Value>,
    /// Nested filters for `(require-all …)`, `(require-any …)`, `(require-not …)`.
    pub nested: Vec<Filter>,
    pub span: Span,
}

impl Filter {
    pub fn is_combinator(&self) -> bool {
        registry::is_combinator(&self.name) || !self.nested.is_empty()
    }

    pub fn signature(&self) -> String {
        let mut out = String::new();
        out.push('(');
        out.push_str(&self.name);
        for arg in &self.args {
            out.push(' ');
            arg.write_signature(&mut out);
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
pub struct Rule {
    pub effect: Effect,
    pub default: bool,
    pub operations: Vec<Operation>,
    pub filters: Vec<Filter>,
    pub modifiers: Vec<Modifier>,
    pub span: Span,
}

impl Rule {
    /// Canonical, order-insensitive signature. Operations and filters inside a
    /// rule are ANDed, so their order does not change meaning.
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

    /// A stable hash-free identity for diffing: effect plus operation set.
    pub fn operation_key(&self) -> String {
        let mut ops: Vec<&str> = self.operations.iter().map(|o| o.name.as_str()).collect();
        ops.sort_unstable();
        ops.dedup();
        let mut out = String::new();
        out.push_str(self.effect.as_str());
        if self.default {
            out.push_str(" default");
        }
        for op in ops {
            out.push(' ');
            out.push_str(op);
        }
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(rename_all = "kebab-case"))]
pub enum DynamicKind {
    Import,
    Define,
    Lambda,
    Let,
    Param,
    Macro,
    Assignment,
    Conditional,
    StringAppend,
}

impl DynamicKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            DynamicKind::Import => "import",
            DynamicKind::Define => "define",
            DynamicKind::Lambda => "lambda",
            DynamicKind::Let => "let",
            DynamicKind::Param => "param",
            DynamicKind::Macro => "macro",
            DynamicKind::Assignment => "set!",
            DynamicKind::Conditional => "conditional",
            DynamicKind::StringAppend => "string-append",
        }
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
pub struct Dynamic {
    pub kind: DynamicKind,
    pub head: String,
    pub span: Span,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Version {
    pub value: String,
    pub span: Span,
}

/// Result of analysing a profile's operation layer.
#[derive(Clone, Debug)]
pub struct Analysis {
    pub version: Option<Version>,
    pub versions: Vec<Version>,
    pub rules: Vec<Rule>,
    pub dynamics: Vec<Dynamic>,
    pub diagnostics: Vec<Diagnostic>,
}

impl Analysis {
    fn new() -> Self {
        Self {
            version: None,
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

    pub fn dynamic_of(&self, kind: DynamicKind) -> impl Iterator<Item = &Dynamic> {
        self.dynamics.iter().filter(move |d| d.kind == kind)
    }
}

/// Analyse a parsed tree. Never fails; malformed rules become diagnostics.
pub fn analyze(tree: &SyntaxTree) -> Analysis {
    let mut walker = Walker {
        analysis: Analysis::new(),
        seen_dynamics: BTreeSet::new(),
    };
    for node in &tree.root.children {
        walker.walk(node, tree.source());
    }
    walker.analysis
}

/// Traversal state for [`analyze`]. `seen_dynamics` holds the spans of the
/// dynamic constructs already recorded: `walk` and `scan_dynamics` both visit
/// the bodies of `let`/conditional forms, and each construct must be reported
/// once.
struct Walker {
    analysis: Analysis,
    seen_dynamics: BTreeSet<Span>,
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
                let (rule, diagnostics) = parse_rule(node, source);
                self.analysis.rules.push(rule);
                self.analysis.diagnostics.extend(diagnostics);
            }
            "version" => {
                let value = node
                    .children
                    .get(1)
                    .map(|n| n.text(source).to_string())
                    .unwrap_or_default();
                let version = Version {
                    value,
                    span: node.span,
                };
                if self.analysis.version.is_none() {
                    self.analysis.version = Some(version.clone());
                }
                self.analysis.versions.push(version);
            }
            "begin" => {
                for child in &node.children[1..] {
                    self.walk(child, source);
                }
            }
            _ => {
                if let Some(kind) = DynamicKind::from_head(head) {
                    self.push_dynamic(kind, head, node.span);
                    if kind == DynamicKind::Conditional || kind == DynamicKind::Let {
                        for child in &node.children[1..] {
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

    fn scan_dynamics(&mut self, node: &SyntaxNode, source: &str) {
        for child in &node.children {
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

    for child in &node.children[1..] {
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
        .children
        .get(1)
        .filter(|n| n.is_atom())
        .map(|n| n.text(source).to_string())
        .unwrap_or_default();
    for child in node.children.iter().skip(2) {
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
    for child in &node.children[1..] {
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

/// Render a rule's occurrence for humans, using canonical quoting.
pub fn render_rule(rule: &Rule) -> String {
    let mut out = String::new();
    out.push('(');
    out.push_str(rule.effect.as_str());
    if rule.default {
        out.push_str(" default");
    }
    for op in &rule.operations {
        out.push(' ');
        out.push_str(&op.name);
    }
    for filter in &rule.filters {
        out.push(' ');
        out.push_str(&filter.signature());
    }
    for modifier in &rule.modifiers {
        let _ = write!(out, " (with {})", modifier.signature());
    }
    out.push(')');
    out
}

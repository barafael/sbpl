//! Operations-only lints.
//!
//! Every check here is something a text tool can honestly know. There are no
//! claims about entitlements or whether `sandbox-exec` will accept a profile,
//! and the only one about the kernel is which rule wins
//! ([`crate::ops::precedence`]).

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ops::{is_unknown_control, loses_a_backslash};
use crate::ops::{
    registry, Analysis, Effect, Filter, Rule, StringValue, Value, ValueKind, MAX_LITERAL_LEN,
};
use crate::syntax::{Diagnostic, DiagnosticCode, Severity, Span, SyntaxTree};

/// What [`lint`] and [`check`] report.
///
/// ```
/// use sbpl::lint::LintOptions;
/// use sbpl::DiagnosticCode;
///
/// // This profile allows every read on purpose.
/// let options = LintOptions::default()
///     .without_info()
///     .allow(DiagnosticCode::OperationWithoutFilters);
/// assert!(sbpl::check("(deny default) (allow file-read*)", &options).is_empty());
/// ```
#[derive(Clone, Debug, Default)]
pub struct LintOptions {
    without_info: bool,
    allowed: BTreeSet<DiagnosticCode>,
}

impl LintOptions {
    /// Leave out [`Severity::Info`] (dynamic constructs, empty profiles).
    #[must_use]
    pub fn without_info(mut self) -> Self {
        self.without_info = true;
        self
    }

    /// Do not report `code`. Errors cannot be allowed.
    #[must_use]
    pub fn allow(mut self, code: DiagnosticCode) -> Self {
        self.allowed.insert(code);
        self
    }

    fn reports(&self, diagnostic: &Diagnostic) -> bool {
        match diagnostic.severity {
            Severity::Error => true,
            Severity::Info if self.without_info => false,
            _ => !self.allowed.contains(&diagnostic.code),
        }
    }
}

/// Everything wrong with a profile: its syntax errors and its lints, in
/// source order.
pub fn check(source: &str, options: &LintOptions) -> Vec<Diagnostic> {
    let tree = crate::parse(source);
    let analysis = crate::ops::analyze(&tree);
    let mut out = tree.diagnostics.clone();
    out.extend(lint(&tree, &analysis, options));
    out.retain(|diagnostic| options.reports(diagnostic));
    sort(&mut out);
    out
}

fn sort(diagnostics: &mut Vec<Diagnostic>) {
    diagnostics.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then(a.span.end.cmp(&b.span.end))
            .then(a.code.cmp(&b.code))
    });
    diagnostics.dedup_by(|a, b| a.span == b.span && a.code == b.code && a.message == b.message);
}

/// Lint a parsed profile and its operation analysis. The tree's syntax errors
/// are not included; [`check`] reports both.
pub fn lint(tree: &SyntaxTree, analysis: &Analysis, options: &LintOptions) -> Vec<Diagnostic> {
    let source = tree.source();
    let mut out: Vec<Diagnostic> = Vec::new();
    out.extend(analysis.diagnostics.iter().cloned());

    let mut duplicate_defaults: Vec<(crate::ops::Effect, usize)> = Vec::new();
    for rule in &analysis.rules {
        if rule.default {
            if let Some(entry) = duplicate_defaults
                .iter_mut()
                .find(|(e, _)| *e == rule.effect)
            {
                entry.1 += 1;
                if entry.1 == 2 {
                    out.push(Diagnostic::new(
                        Severity::Warning,
                        DiagnosticCode::DuplicateDefault,
                        alloc::format!("more than one `({} default)` rule", rule.effect.as_str()),
                        rule.span,
                    ));
                }
            } else {
                duplicate_defaults.push((rule.effect, 1));
            }
        }

        check_rule(rule, &mut out);
    }

    for version in analysis.versions.iter().skip(1) {
        out.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::DuplicateVersion,
            "duplicate `(version …)` form; only the first is used by the tool",
            version.span,
        ));
    }

    if analysis.has_rule(crate::ops::Effect::Allow, true)
        && analysis.has_rule(crate::ops::Effect::Deny, true)
    {
        if let Some(rule) = analysis
            .rules
            .iter()
            .find(|r| r.default && r.effect == crate::ops::Effect::Deny)
        {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::ConflictingDefault,
                "profile declares both `(allow default)` and `(deny default)`",
                rule.span,
            ));
        }
    }

    for dynamic in &analysis.dynamics {
        out.push(Diagnostic::new(
            Severity::Info,
            DiagnosticCode::DynamicConstruct,
            alloc::format!("`{}` makes static operation analysis partial", dynamic.head),
            dynamic.span,
        ));
    }

    // Duplicate rules by canonical signature.
    let mut seen: Vec<String> = Vec::new();
    for rule in &analysis.rules {
        if rule.default {
            continue;
        }
        let signature = rule.signature();
        if seen.contains(&signature) {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::DuplicateRule,
                alloc::format!("duplicate rule: {rule}"),
                rule.span,
            ));
        } else {
            seen.push(signature);
        }
    }

    check_order(&analysis.rules, source, &mut out);

    // Corpus extraction markers are worth surfacing, but they are not syntax
    // errors: `[UNSUPPORTED]` survives in extracted profiles.
    let mut unsupported_reported = false;
    tree.root.walk(&mut |node| {
        if node.is_atom() && node.text(source).contains("UNSUPPORTED") && !unsupported_reported {
            unsupported_reported = true;
            out.push(Diagnostic::new(
                Severity::Info,
                DiagnosticCode::UnsupportedMarker,
                "profile contains an `[UNSUPPORTED]` extraction marker",
                node.span,
            ));
        }
    });

    if analysis.rules.is_empty() && analysis.dynamics.is_empty() {
        out.push(Diagnostic::new(
            Severity::Info,
            DiagnosticCode::EmptyProfile,
            "no allow/deny/delegate rules found",
            crate::syntax::Span::new(0, source.len().min(1)),
        ));
    }

    out.retain(|diagnostic| options.reports(diagnostic));
    sort(&mut out);
    out
}

fn check_rule(rule: &Rule, out: &mut Vec<Diagnostic>) {
    for operation in &rule.operations {
        if registry::lookup_operation(&operation.name).is_none() {
            let suggestions = registry::suggest_operation(&operation.name, 3);
            let message = if suggestions.is_empty() {
                alloc::format!("unknown operation `{}`", operation.name)
            } else {
                alloc::format!(
                    "unknown operation `{}` (did you mean {}?)",
                    operation.name,
                    display_suggestions(&suggestions)
                )
            };
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::UnknownOperation,
                message,
                operation.span,
            ));
        }
    }

    if rule.effect == crate::ops::Effect::Allow
        && rule.filters.is_empty()
        && rule.operations.iter().any(|op| {
            op.name == "file*"
                || op.name.starts_with("file-read")
                || op.name.starts_with("file-write")
        })
    {
        out.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::OperationWithoutFilters,
            "allow rule grants file access without any path filter",
            rule.span,
        ));
    }

    for filter in &rule.filters {
        check_filter(filter, out);
    }

    for modifier in &rule.modifiers {
        if modifier.name == "no-sandbox" {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::NoSandboxModifier,
                "`(with no-sandbox)` disables the sandbox",
                modifier.span,
            ));
        } else if !registry::is_known_modifier(&modifier.name) {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::UnknownModifier,
                alloc::format!("unknown modifier `{}`", modifier.name),
                modifier.span,
            ));
        }
    }
}

/// Rules that look like they override an earlier one, but do not, because the
/// earlier one names the operation more closely or is the one with filters.
/// Says so only where both surely match some request, and no rule that
/// beats the earlier one makes up for it.
fn check_order(rules: &[Rule], source: &str, out: &mut Vec<Diagnostic>) {
    for (index, later) in rules.iter().enumerate() {
        // `default` is there to be overridden.
        if later.default || later.effect == Effect::Delegate {
            continue;
        }
        let winner = rules[..index].iter().enumerate().find_map(|(at, earlier)| {
            if earlier.effect == later.effect || earlier.effect == Effect::Delegate {
                return None;
            }
            let lost = lost_filters(earlier, later)?;
            let operation = earlier.operations.iter().find(|operation| {
                let strength = later.precedence(&operation.name);
                let winning = earlier.precedence(&operation.name);
                let makes_up = |(position, rule): (usize, &Rule)| {
                    rule.effect == later.effect
                        && (rule.precedence(&operation.name), position) > (winning, at)
                        && (rule.filters.is_empty()
                            || lost.iter().all(|lost| {
                                let lost = lost.signature();
                                rule.filters.iter().any(|f| f.signature() == lost)
                            }))
                };
                strength.is_some() && winning > strength && !rules.iter().enumerate().any(makes_up)
            })?;
            Some((earlier, operation))
        });
        let Some((earlier, operation)) = winner else {
            continue;
        };
        // A `deny` without effect leaves something open.
        let severity = match later.effect {
            Effect::Deny => Severity::Warning,
            Effect::Allow | Effect::Delegate => Severity::Info,
        };
        out.push(Diagnostic::new(
            severity,
            DiagnosticCode::IneffectiveOrder,
            alloc::format!(
                "the `{}` rule on line {} still decides `{}`: it {}",
                earlier.effect,
                earlier.span.line_col(source).0,
                operation.name,
                if later.operations.iter().any(|op| op.name == operation.name) {
                    "has filters"
                } else {
                    "names it more closely"
                },
            ),
            later.span,
        ));
    }
}

/// What `later` surely has in common with `earlier`, as filters; `None` if
/// that is nothing. Empty if it is everything.
fn lost_filters<'a>(earlier: &'a Rule, later: &'a Rule) -> Option<Vec<&'a Filter>> {
    if later.filters.is_empty() {
        return Some(earlier.filters.iter().collect());
    }
    if earlier.filters.is_empty() {
        return Some(later.filters.iter().collect());
    }
    let overlaps = |b: &&Filter| {
        let mut earlier = earlier.filters.iter();
        earlier.any(|a| paths_overlap(a, b).unwrap_or(false))
    };
    let lost: Vec<_> = later.filters.iter().filter(overlaps).collect();
    (!lost.is_empty()).then_some(lost)
}

/// Whether two `literal` or `subpath` filters have a path in common.
fn paths_overlap(a: &Filter, b: &Filter) -> Option<bool> {
    /// The path, and whether what is below it counts too.
    fn path(filter: &Filter) -> Option<(String, bool)> {
        let subpath = match filter.name.as_str() {
            "literal" => false,
            "subpath" => true,
            _ => return None,
        };
        match filter.args.as_slice() {
            [Value {
                kind: ValueKind::String(path),
                ..
            }] => {
                // Seatbelt ignores case.
                let path = path.decoded.trim_end_matches('/').to_ascii_lowercase();
                Some((path, subpath))
            }
            _ => None,
        }
    }
    let ((a, a_subpath), (b, b_subpath)) = (path(a)?, path(b)?);
    let below = |path: &str, root: &str| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    Some(a == b || (a_subpath && below(&b, &a)) || (b_subpath && below(&a, &b)))
}

fn check_filter(filter: &Filter, out: &mut Vec<Diagnostic>) {
    for nested in &filter.nested {
        check_filter(nested, out);
    }

    if !filter.is_combinator() && registry::lookup_filter(&filter.name).is_none() {
        let suggestions = registry::suggest_filter(&filter.name, 3);
        let message = if suggestions.is_empty() {
            alloc::format!("unknown filter `{}`", filter.name)
        } else {
            alloc::format!(
                "unknown filter `{}` (did you mean {}?)",
                filter.name,
                display_suggestions(&suggestions)
            )
        };
        out.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::UnknownFilter,
            message,
            filter.span,
        ));
    }

    if registry::is_regex_filter(&filter.name) {
        for arg in &filter.args {
            let ValueKind::String(string) = &arg.kind else {
                continue;
            };
            let body = string.raw.trim_matches('"');
            if loses_a_backslash(body) {
                out.push(Diagnostic::new(
                    Severity::Warning,
                    DiagnosticCode::PlainStringRegex,
                    "a plain string drops the backslash of an escape like `\\.`; write `#\"…\"` or double it",
                    arg.span,
                ));
            }
        }
    }

    if registry::is_path_filter(&filter.name) {
        for arg in &filter.args {
            // An atom is a variable: its value is not known here.
            if matches!(arg.kind, ValueKind::Atom(_)) {
                continue;
            }
            let Some(text) = arg.as_str() else { continue };
            if text.is_empty() {
                continue;
            }
            if is_home_relative(text) {
                out.push(Diagnostic::new(
                    Severity::Warning,
                    DiagnosticCode::HomePath,
                    "SBPL does not expand `~` or `$HOME`; use an absolute path or `(param …)`",
                    arg.span,
                ));
            } else if !is_absolute_or_dynamic(text) {
                out.push(Diagnostic::new(
                    Severity::Warning,
                    DiagnosticCode::RelativePath,
                    alloc::format!("relative path `{}` in a path filter", text),
                    arg.span,
                ));
            }
        }
    }

    for arg in &filter.args {
        check_value(arg, out);
    }
}

/// `~…`, `$HOME`, `${HOME}` and their `/…` forms. Other `$VAR` text stays
/// dynamic: SBPL leaves it to the embedding program.
fn is_home_relative(text: &str) -> bool {
    if text.starts_with('~') {
        return true;
    }
    ["$HOME", "${HOME}"].iter().any(|var| {
        text.strip_prefix(var)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    })
}

fn check_length(string: &StringValue, span: Span, out: &mut Vec<Diagnostic>) {
    let len = string.decoded.len();
    if len > MAX_LITERAL_LEN {
        out.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::LongLiteral,
            alloc::format!(
                "literal of {len} bytes; libsandbox rejects ones over {MAX_LITERAL_LEN}"
            ),
            span,
        ));
    }
}

fn check_value(value: &Value, out: &mut Vec<Diagnostic>) {
    match &value.kind {
        ValueKind::String(s) => {
            check_length(s, value.span, out);
            if s.decoded.chars().any(is_unknown_control) {
                out.push(Diagnostic::new(
                    Severity::Warning,
                    DiagnosticCode::ControlCharacter,
                    "string contains a control character",
                    value.span,
                ));
            }
        }
        ValueKind::Call { items, .. } | ValueKind::List(items) => {
            for item in items {
                check_value(item, out);
            }
        }
        ValueKind::Quote { value, .. } => check_value(value, out),
        ValueKind::Regex(s) => check_length(s, value.span, out),
        ValueKind::Atom(_) | ValueKind::Other(_) => {}
    }
}

fn is_absolute_or_dynamic(text: &str) -> bool {
    text.starts_with('/')
        || text.starts_with('$')
        || text.starts_with('%')
        || text.starts_with('@')
        || text.starts_with("{%")
        || text.contains("{{")
        || text.contains("${")
}

fn display_suggestions(suggestions: &[&str]) -> String {
    let mut out = String::new();
    for (i, suggestion) in suggestions.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        let _ = write!(out, "`{}`", suggestion);
    }
    out
}

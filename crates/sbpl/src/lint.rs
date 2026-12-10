//! Operations-only lints.
//!
//! Every check here is something a text tool can honestly know. There are no
//! claims about kernel behaviour, entitlements, or whether `sandbox-exec` will
//! accept a profile.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ops::{registry, Analysis, Filter, Rule, Value, ValueKind};
use crate::syntax::{Diagnostic, DiagnosticCode, Severity, SyntaxTree};

#[derive(Clone, Copy, Debug)]
pub struct LintOptions {
    /// Emit informational diagnostics (dynamic constructs, empty profiles).
    pub include_info: bool,
    /// Treat warnings as errors (the CLI maps this to an exit code).
    pub deny_warnings: bool,
}

impl Default for LintOptions {
    fn default() -> Self {
        Self {
            include_info: true,
            deny_warnings: false,
        }
    }
}

/// Lint a parsed profile and its operation analysis.
pub fn lint(tree: &SyntaxTree, analysis: &Analysis, options: LintOptions) -> Vec<Diagnostic> {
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

    if analysis.versions.len() > 1 {
        for version in analysis.versions.iter().skip(1) {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::DuplicateVersion,
                "duplicate `(version …)` form; only the first is used by the tool",
                version.span,
            ));
        }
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

    if options.include_info {
        for dynamic in &analysis.dynamics {
            out.push(Diagnostic::new(
                Severity::Info,
                DiagnosticCode::DynamicConstruct,
                alloc::format!("`{}` makes static operation analysis partial", dynamic.head),
                dynamic.span,
            ));
        }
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
                alloc::format!("duplicate rule: {}", crate::ops::render_rule(rule)),
                rule.span,
            ));
        } else {
            seen.push(signature);
        }
    }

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

    if analysis.rules.is_empty() && analysis.dynamics.is_empty() && options.include_info {
        out.push(Diagnostic::new(
            Severity::Info,
            DiagnosticCode::EmptyProfile,
            "no allow/deny/delegate rules found",
            crate::syntax::Span::new(0, source.len().min(1)),
        ));
    }

    out.sort_by(|a, b| {
        a.span
            .start
            .cmp(&b.span.start)
            .then(a.span.end.cmp(&b.span.end))
            .then(a.code.cmp(&b.code))
    });
    out.dedup_by(|a, b| a.span == b.span && a.code == b.code && a.message == b.message);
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

    if registry::is_regex_filter(&filter.name) && filter.args.iter().any(|a| a.is_plain_string()) {
        out.push(Diagnostic::new(
            Severity::Warning,
            DiagnosticCode::PlainStringRegex,
            alloc::format!(
                "`{}` expects a `#\"…\"` regex literal, not a plain string",
                filter.name
            ),
            filter.span,
        ));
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

fn check_value(value: &Value, out: &mut Vec<Diagnostic>) {
    match &value.kind {
        ValueKind::String(s) => {
            if s.decoded.chars().any(|c| c.is_control()) {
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
        ValueKind::Regex(_) | ValueKind::Atom(_) | ValueKind::Other(_) => {}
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

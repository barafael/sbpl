//! Operations-only lints.
//!
//! Every check here is something a text tool can honestly know. There are no
//! claims about entitlements or whether `sandbox-exec` will accept a profile,
//! and the only one about the kernel is which rule wins
//! ([`crate::ops::precedence`]).

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::ops::{is_unknown_control, loses_a_backslash};
use crate::ops::{
    registry, Analysis, Effect, Filter, Precedence, Rule, StringValue, Value, ValueKind,
    MAX_LITERAL_LEN,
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
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for rule in &analysis.rules {
        if rule.default {
            continue;
        }
        if !seen.insert(rule.signature()) {
            out.push(Diagnostic::new(
                Severity::Warning,
                DiagnosticCode::DuplicateRule,
                alloc::format!("duplicate rule: {rule}"),
                rule.span,
            ));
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
    let mut order = Order::new(rules);
    for (index, later) in rules.iter().enumerate() {
        // `default` is there to be overridden.
        if later.default || later.effect == Effect::Delegate {
            continue;
        }
        let winner = rules[..index].iter().enumerate().find_map(|(at, earlier)| {
            if earlier.effect == later.effect || earlier.effect == Effect::Delegate {
                return None;
            }
            let mut lost = None;
            let operation = earlier.operations.iter().find(|operation| {
                let strength = later.precedence(&operation.name);
                let winning = earlier.precedence(&operation.name);
                if strength.is_none() || winning <= strength {
                    return false;
                }
                let Some(lost) = lost.get_or_insert_with(|| order.lost(at, index)) else {
                    return false;
                };
                // Whether a rule that beats the earlier one makes up for all
                // that was lost.
                let strongest = order.strongest(later.effect, &operation.name, lost);
                !strongest.is_some_and(|strongest| strongest > (winning, at))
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

/// How strong a rule is for an operation, with its position to break ties.
type Strength = (Option<Precedence>, usize);

/// What [`check_order`] asks about the rules, computed once or remembered:
/// asking each pair of rules about all the others is cubic.
struct Order<'a> {
    rules: &'a [Rule],
    /// For each rule, a number for each of its filters' signatures, in order:
    /// equal signatures, equal numbers.
    numbers: Vec<Vec<usize>>,
    /// The same, sorted and without repeats.
    sorted: Vec<Vec<usize>>,
    /// For each rule, the paths of its `literal` and `subpath` filters, in
    /// order.
    paths: Vec<Vec<Option<(String, bool)>>>,
    /// The rules with each effect and filter.
    having: BTreeMap<(Effect, usize), Vec<usize>>,
    /// The rules with each effect and no filters.
    unfiltered: BTreeMap<Effect, Vec<usize>>,
    /// The strongest of those for an operation.
    strongest_unfiltered: BTreeMap<(Effect, String), Option<Strength>>,
    /// The strongest rule with an effect for an operation, among those with
    /// all of some filters or none.
    strongest: BTreeMap<(Effect, String, Vec<usize>), Option<Strength>>,
}

impl<'a> Order<'a> {
    fn new(rules: &'a [Rule]) -> Self {
        let mut signatures = BTreeMap::new();
        let numbers: Vec<Vec<usize>> = rules
            .iter()
            .map(|rule| {
                rule.filters
                    .iter()
                    .map(|filter| {
                        let next = signatures.len();
                        *signatures.entry(filter.signature()).or_insert(next)
                    })
                    .collect()
            })
            .collect();
        let mut having: BTreeMap<_, Vec<usize>> = BTreeMap::new();
        let mut unfiltered: BTreeMap<_, Vec<usize>> = BTreeMap::new();
        let mut sorted = Vec::with_capacity(rules.len());
        for (index, (rule, numbers)) in rules.iter().zip(&numbers).enumerate() {
            let mut own = numbers.clone();
            own.sort_unstable();
            own.dedup();
            if own.is_empty() {
                unfiltered.entry(rule.effect).or_default().push(index);
            }
            for &number in &own {
                having.entry((rule.effect, number)).or_default().push(index);
            }
            sorted.push(own);
        }
        let paths = rules
            .iter()
            .map(|rule| rule.filters.iter().map(path).collect())
            .collect();
        Order {
            rules,
            numbers,
            sorted,
            paths,
            having,
            unfiltered,
            strongest_unfiltered: BTreeMap::new(),
            strongest: BTreeMap::new(),
        }
    }

    /// What `later` surely has in common with `earlier`, as filters, sorted;
    /// `None` if that is nothing. Empty if it is everything.
    fn lost(&self, earlier: usize, later: usize) -> Option<Vec<usize>> {
        if self.rules[later].filters.is_empty() {
            return Some(self.sorted[earlier].clone());
        }
        if self.rules[earlier].filters.is_empty() {
            return Some(self.sorted[later].clone());
        }
        let mut lost: Vec<usize> = self.paths[later]
            .iter()
            .zip(&self.numbers[later])
            .filter(|(path, _)| {
                path.as_ref().is_some_and(|b| {
                    let mut earlier = self.paths[earlier].iter().flatten();
                    earlier.any(|a| paths_overlap(a, b))
                })
            })
            .map(|(_, &number)| number)
            .collect();
        lost.sort_unstable();
        lost.dedup();
        (!lost.is_empty()).then_some(lost)
    }

    /// The strongest rule with `effect` for `operation` among those that
    /// have all the filters in `lost` (sorted) or none.
    fn strongest(&mut self, effect: Effect, operation: &str, lost: &[usize]) -> Option<Strength> {
        let key = (effect, String::from(operation), lost.to_vec());
        if let Some(&strongest) = self.strongest.get(&key) {
            return strongest;
        }
        let strength = |rule: usize| (self.rules[rule].precedence(operation), rule);
        let strongest = if lost.is_empty() {
            (0..self.rules.len())
                .filter(|&rule| self.rules[rule].effect == effect)
                .map(strength)
                .max()
        } else {
            // Those with all of `lost` are among those with the rarest of it.
            let rarest = lost
                .iter()
                .map(|&number| {
                    self.having
                        .get(&(effect, number))
                        .map_or(&[][..], Vec::as_slice)
                })
                .min_by_key(|rules| rules.len())
                .unwrap_or_default();
            let filtered = rarest
                .iter()
                .copied()
                .filter(|&rule| {
                    let own = &self.sorted[rule];
                    lost.iter().all(|number| own.binary_search(number).is_ok())
                })
                .map(strength)
                .max();
            let unfiltered = match self
                .strongest_unfiltered
                .get(&(effect, String::from(operation)))
            {
                Some(&strongest) => strongest,
                None => {
                    let rules = self.unfiltered.get(&effect).map_or(&[][..], Vec::as_slice);
                    let strongest = rules.iter().copied().map(strength).max();
                    self.strongest_unfiltered
                        .insert((effect, String::from(operation)), strongest);
                    strongest
                }
            };
            filtered.max(unfiltered)
        };
        self.strongest.insert(key, strongest);
        strongest
    }
}

/// The path of a `literal` or `subpath` filter, and whether what is below it
/// counts too.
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

/// Whether two `literal` or `subpath` paths have a path in common.
fn paths_overlap((a, a_subpath): &(String, bool), (b, b_subpath): &(String, bool)) -> bool {
    let below = |path: &str, root: &str| {
        path.strip_prefix(root)
            .is_some_and(|rest| rest.starts_with('/'))
    };
    a == b || (*a_subpath && below(b, a)) || (*b_subpath && below(a, b))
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

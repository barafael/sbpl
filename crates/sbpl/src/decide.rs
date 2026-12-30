//! Which rule decides a request, read from the profile without running it.
//!
//! [`Analysis::decide`] asks: would `operation` on `subject` (a path, or a name
//! such as a Mach service) be allowed?
//!
//! * A rule covers an operation if it is a `default` rule, names it, or names
//!   a wildcard (`file-read*`) it starts with.
//! * The filters of one rule are alternatives; a rule without filters matches
//!   every request. `require-all`, `require-any` and `require-not` combine
//!   nested filters.
//! * Of the rules that match, the one with the greatest
//!   [`Precedence`] decides. If none matches, the
//!   request is denied.
//! * Paths match in any case, as on macOS 15 and 26, even on a volume where
//!   case counts. Names match exactly.
//!
//! Matching has three outcomes: a filter whose argument is not known before
//! the profile runs (`(param …)`, vnode types, …), or that tests something
//! other than the subject (entitlements, sandbox extensions, paths below the
//! home directory, …), matches [`Truth::Unknown`]. An unknown rule stronger
//! than the deciding one makes the verdict [`Verdict::Undetermined`]. Regex
//! filters are evaluated with the `regex` feature, and are unknown without
//! it.
//!
//! The kernel is the authority: this is a reading aid. A profile that is not
//! [complete](Analysis::complete) may have rules this cannot see.

use alloc::string::String;
use alloc::vec::Vec;

use strum::{Display, IntoStaticStr};

use crate::ops::{registry, Analysis, Effect, Filter, Precedence, Rule, Value, ValueKind};

/// Whether a filter or rule matches a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display)]
#[strum(serialize_all = "lowercase")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Truth {
    Yes,
    No,
    /// It depends on something the profile only knows when it runs.
    Unknown,
}

impl Truth {
    pub fn as_str(self) -> &'static str {
        self.into()
    }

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

impl From<bool> for Truth {
    fn from(value: bool) -> Self {
        if value {
            Truth::Yes
        } else {
            Truth::No
        }
    }
}

/// What a profile does with a request.
#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
#[non_exhaustive]
pub enum Verdict {
    Allow,
    Deny,
    Delegate,
    /// No rule matches, so the request is denied.
    ImplicitDeny,
    /// A rule that cannot be evaluated could decide differently.
    Undetermined,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

impl From<Effect> for Verdict {
    fn from(effect: Effect) -> Self {
        match effect {
            Effect::Allow => Verdict::Allow,
            Effect::Deny => Verdict::Deny,
            Effect::Delegate => Verdict::Delegate,
        }
    }
}

/// The answer of [`Analysis::decide`], with how each rule was read.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Decision<'a> {
    pub verdict: Verdict,
    /// The verdict if every unknown filter failed to match. Equal to
    /// `verdict` unless that is [`Verdict::Undetermined`].
    pub fallback: Verdict,
    /// Index into `rules` (and the analysis's rules) of the deciding rule.
    pub deciding: Option<usize>,
    /// One for each rule of the analysis, in the same order.
    pub rules: Vec<RuleMatch<'a>>,
}

/// How one rule was read for a request.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RuleMatch<'a> {
    pub rule: &'a Rule,
    /// `None` if the rule does not cover the operation.
    pub precedence: Option<Precedence>,
    /// [`Truth::No`] if the rule does not cover the operation.
    pub matches: Truth,
    /// Each filter that is not a combinator, as it was evaluated, nested ones
    /// included. Empty if the rule does not cover the operation.
    pub filters: Vec<FilterMatch<'a>>,
}

impl RuleMatch<'_> {
    /// Whether the rule covers the operation.
    pub fn applies(&self) -> bool {
        self.precedence.is_some()
    }
}

/// How one filter was read for a request.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct FilterMatch<'a> {
    pub filter: &'a Filter,
    pub truth: Truth,
}

impl Analysis {
    /// Would `operation` on `subject` be allowed? `subject` is a path for file
    /// operations, a name for others (`mach-lookup`, `sysctl-read`, …).
    ///
    /// ```
    /// use sbpl::decide::Verdict;
    ///
    /// let tree = sbpl::parse(
    ///     r#"(deny default) (allow file-read* (subpath "/usr")) (deny file-read-data (literal "/usr/key"))"#,
    /// );
    /// let analysis = sbpl::ops::analyze(&tree);
    /// assert_eq!(analysis.decide("file-read-data", "/usr/lib").verdict, Verdict::Allow);
    /// let decision = analysis.decide("file-read-data", "/usr/key");
    /// assert_eq!(decision.verdict, Verdict::Deny);
    /// assert_eq!(decision.deciding, Some(2));
    /// ```
    pub fn decide(&self, operation: &str, subject: &str) -> Decision<'_> {
        let rules: Vec<RuleMatch<'_>> = self
            .rules
            .iter()
            .map(|rule| read_rule(rule, operation, subject))
            .collect();

        // The rules that apply, weakest first. The sort is stable, so of two
        // equally strong rules the later one comes later.
        let mut order: Vec<(Precedence, usize)> = rules
            .iter()
            .enumerate()
            .filter_map(|(index, read)| Some((read.precedence?, index)))
            .collect();
        order.sort();

        // From the strongest rule: the first certain match decides, unless an
        // unknown rule with another effect is stronger.
        let mut deciding = None;
        let mut doubt = false;
        for (position, &(_, index)) in order.iter().enumerate().rev() {
            match rules[index].matches {
                Truth::Yes => {
                    deciding = Some(index);
                    break;
                }
                Truth::Unknown => {
                    let effect = self.rules[index].effect;
                    let below = order[..position]
                        .iter()
                        .rev()
                        .find(|&&(_, i)| rules[i].matches == Truth::Yes);
                    doubt |= below.map_or(true, |&(_, i)| self.rules[i].effect != effect);
                }
                Truth::No => {}
            }
        }
        let fallback = deciding.map_or(Verdict::ImplicitDeny, |i| self.rules[i].effect.into());
        Decision {
            verdict: if doubt {
                Verdict::Undetermined
            } else {
                fallback
            },
            fallback,
            deciding,
            rules,
        }
    }
}

fn read_rule<'a>(rule: &'a Rule, operation: &str, subject: &str) -> RuleMatch<'a> {
    let precedence = rule.precedence(operation);
    let mut filters = Vec::new();
    let matches = if precedence.is_none() {
        Truth::No
    } else if rule.filters.is_empty() {
        Truth::Yes
    } else {
        rule.filters.iter().fold(Truth::No, |acc, filter| {
            acc.or(read_filter(filter, subject, &mut filters))
        })
    };
    RuleMatch {
        rule,
        precedence,
        matches,
        filters,
    }
}

fn read_filter<'a>(filter: &'a Filter, subject: &str, out: &mut Vec<FilterMatch<'a>>) -> Truth {
    let mut nested = |combine: fn(Truth, Truth) -> Truth, start: Truth, negate: bool| {
        filter.nested.iter().fold(start, |acc, f| {
            let truth = read_filter(f, subject, out);
            combine(acc, if negate { truth.not() } else { truth })
        })
    };
    let truth = match filter.name.as_str() {
        "require-all" => nested(Truth::and, Truth::Yes, false),
        "require-any" => nested(Truth::or, Truth::No, false),
        "require-not" => nested(Truth::and, Truth::Yes, true),
        _ if filter.args.is_empty() => Truth::Unknown,
        name => filter
            .args
            .iter()
            .fold(Truth::No, |acc, arg| acc.or(read_arg(name, arg, subject))),
    };
    if !filter.is_combinator() {
        out.push(FilterMatch { filter, truth });
    }
    truth
}

fn read_arg(filter: &str, arg: &Value, subject: &str) -> Truth {
    if !reads_subject(filter) {
        return Truth::Unknown;
    }
    match (&arg.kind, filter) {
        (ValueKind::Regex(pattern), name) => regex_match(name, &pattern.decoded, subject),
        (ValueKind::String(pattern), name) if registry::is_regex_filter(name) => {
            regex_match(name, &pattern.decoded, subject)
        }
        (ValueKind::String(path), "subpath") => path_match(&path.decoded, subject, is_subpath),
        (ValueKind::String(prefix), name) if name == "prefix" || name.ends_with("-prefix") => {
            let matches = |root: &str, subject: &str| subject.starts_with(root);
            if is_path_filter(name) {
                path_match(&prefix.decoded, subject, matches)
            } else {
                matches(&prefix.decoded, subject).into()
            }
        }
        (ValueKind::String(path), name) if is_path_filter(name) => {
            path_match(&path.decoded, subject, |path, subject| path == subject)
        }
        // Name filters: global-name, sysctl-name, preference-domain, …
        (ValueKind::String(name), filter) if !filter.contains("vnode") => {
            (subject == name.decoded).into()
        }
        _ => Truth::Unknown,
    }
}

/// Whether `filter` tests the subject itself: an absolute path for the path
/// filters, a name for the name filters, and their `-prefix` and `-regex`
/// forms. Any other filter tests what only the running profile knows: an
/// entitlement, a sandbox extension, the signing identity, or a path below
/// the home directory or a mount point (`home-subpath`,
/// `mount-relative-regex`, …).
fn reads_subject(filter: &str) -> bool {
    let base = filter
        .strip_suffix("-prefix")
        .or_else(|| filter.strip_suffix("-regex"))
        .unwrap_or(filter);
    matches!(
        base,
        "literal"
            | "subpath"
            | "prefix"
            | "regex"
            | "path"
            | "process-path"
            | "global-name"
            | "local-name"
            | "xpc-service-name"
            | "sysctl-name"
            | "preference-domain"
            | "ipc-posix-name"
            | "iokit-user-client-class"
            | "iokit-registry-entry-class"
            | "right-name"
            | "notification-name"
            | "appleevent-destination"
            | "nvram-variable"
            | "kext-bundle-id"
    )
}

fn is_path_filter(name: &str) -> bool {
    registry::is_path_filter(name) || matches!(name, "prefix" | "regex")
}

fn is_subpath(root: &str, path: &str) -> bool {
    let root = root.strip_suffix('/').unwrap_or(root);
    path.strip_prefix(root)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// Seatbelt ignores case in paths, on any volume. It seems to fold other
/// letters too (`É` is `é`), but how far is not known, so a match that takes
/// that is unknown.
fn path_match(rule: &str, subject: &str, matches: impl Fn(&str, &str) -> bool) -> Truth {
    let ascii = str::to_ascii_lowercase;
    if matches(&ascii(rule), &ascii(subject)) {
        return Truth::Yes;
    }
    if [rule, subject].into_iter().any(has_loose_accent)
        || matches(&ascii(&fold(rule)), &ascii(&fold(subject)))
    {
        return Truth::Unknown;
    }
    Truth::No
}

/// `text` with every letter outside ASCII without case: `É` is `é`, and `ß` is
/// `ss`.
fn fold(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            out.extend(c.to_uppercase().flat_map(char::to_lowercase));
        }
    }
    out
}

/// Whether `text` has an accent that is a character of its own, after its
/// letter. Telling which letter with an accent that is takes large tables.
fn has_loose_accent(text: &str) -> bool {
    text.contains(|c| matches!(c, '\u{300}'..='\u{36f}'))
}

#[cfg(feature = "regex")]
fn regex_match(filter: &str, pattern: &str, subject: &str) -> Truth {
    let path = is_path_filter(filter);
    let matches = |pattern: &str, subject: &str| {
        let regex = regex_lite::RegexBuilder::new(pattern)
            .case_insensitive(path)
            .dot_matches_new_line(true)
            .build();
        regex.ok().map(|regex| regex.is_match(subject))
    };
    match matches(pattern, subject) {
        Some(true) => Truth::Yes,
        Some(false) if !path => Truth::No,
        Some(false)
            if ![pattern, subject].into_iter().any(has_loose_accent)
                && matches(&fold(pattern), &fold(subject)) == Some(false) =>
        {
            Truth::No
        }
        _ => Truth::Unknown,
    }
}

#[cfg(not(feature = "regex"))]
fn regex_match(_filter: &str, _pattern: &str, _subject: &str) -> Truth {
    Truth::Unknown
}

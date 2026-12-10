//! Writing profiles.
//!
//! The crate takes care of *how* a rule is written; which rules a profile
//! has, and in what order, stays with the caller. Three mistakes that text
//! makes easy are hard to make here:
//!
//! * **A forgotten filter.** A rule without filters applies to everything,
//!   so a list of paths that happens to be empty turns `allow` into "allow
//!   all". [`RuleHead::matching_any`] writes no rule for an empty list;
//!   applying to everything takes [`RuleHead::unfiltered`].
//! * **A forgotten escape.** Values go in raw and are quoted here, or refused
//!   with a [`QuoteError`].
//! * **Broken text.** [`Profile::include`] takes existing SBPL only if it
//!   parses.
//!
//! Rules are written in the order they are added, since the last rule that
//! matches a request decides it.
//!
//! ```
//! use sbpl::build::{Filter, Profile, Rule};
//!
//! let readable = ["/usr/lib", "/System"];
//! let runnable: [&str; 0] = [];
//!
//! let mut profile = Profile::deny_default();
//! profile.push(Rule::allow("sysctl-read").unfiltered());
//! profile.extend(Rule::allow(["file-read*", "file-test-existence"]).matching_any(
//!     readable.into_iter().map(Filter::subpath).collect::<Result<Vec<_>, _>>()?,
//! ));
//! // Nothing may run, so there is no rule.
//! profile.extend(Rule::allow("process-exec").matching_any(
//!     runnable.into_iter().map(Filter::literal).collect::<Result<Vec<_>, _>>()?,
//! ));
//!
//! assert_eq!(
//!     profile.to_string(),
//!     r#"(version 1)
//! (deny default)
//! (allow sysctl-read)
//! (allow file-read* file-test-existence (subpath "/usr/lib") (subpath "/System"))
//! "#
//! );
//! # Ok::<(), sbpl::ops::QuoteError>(())
//! ```

use alloc::borrow::Cow;
use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::ops::{quote, quote_regex, Effect, QuoteError};
use crate::syntax::{parse, Diagnostic, Severity};

/// The widest rule a [`Profile`] writes on one line, in characters.
const WIDTH: usize = 100;

// ---------------------------------------------------------------------------
// names

/// The name of an operation, a filter or a modifier.
///
/// Any name with the right characters is accepted; whether `sbpl` knows it is
/// for the linter to say. A `&'static str` converts, and panics if it is not
/// a name, as it is part of the program. Text from elsewhere goes through
/// [`Name::new`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Name(Cow<'static, str>);

/// Text that cannot be a [`Name`].
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[error("{name:?} is not an SBPL name")]
pub struct NameError {
    pub name: String,
}

const fn is_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if !(bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'-' | b'*' | b'_' | b'.')) {
            return false;
        }
        i += 1;
    }
    !bytes.is_empty() && !bytes[0].is_ascii_digit() && bytes[0] != b'.'
}

impl Name {
    pub fn new(name: &str) -> Result<Self, NameError> {
        if is_name(name) {
            Ok(Self(Cow::Owned(name.to_string())))
        } else {
            Err(NameError {
                name: name.to_string(),
            })
        }
    }

    /// A name known when compiling.
    ///
    /// # Panics
    ///
    /// If `name` is not a name. In a `const` that is a compile error.
    #[must_use]
    pub const fn from_static(name: &'static str) -> Self {
        assert!(is_name(name), "not an SBPL name");
        Self(Cow::Borrowed(name))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl From<&'static str> for Name {
    /// # Panics
    ///
    /// If `name` is not a name.
    fn from(name: &'static str) -> Self {
        Self::from_static(name)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One operation or several: a `&'static str`, a [`Name`], or an array of
/// either.
pub trait Operations: sealed::Sealed {
    #[doc(hidden)]
    fn into_names(self) -> Vec<Name>;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for &'static str {}
    impl Sealed for super::Name {}
    impl<T: Into<super::Name>, const N: usize> Sealed for [T; N] {}
}

impl Operations for &'static str {
    fn into_names(self) -> Vec<Name> {
        [self].into_names()
    }
}

impl Operations for Name {
    fn into_names(self) -> Vec<Name> {
        [self].into_names()
    }
}

impl<T: Into<Name>, const N: usize> Operations for [T; N] {
    fn into_names(self) -> Vec<Name> {
        const { assert!(N > 0, "a rule needs an operation") };
        self.into_iter().map(Into::into).collect()
    }
}

// ---------------------------------------------------------------------------
// filters

/// An argument of a [`Filter`] or a [`Modifier`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Arg(String);

impl Arg {
    /// `"text"`
    pub fn string(text: impl AsRef<str>) -> Result<Self, QuoteError> {
        quote(text.as_ref()).map(Self)
    }

    /// `#"pattern"`
    pub fn regex(pattern: impl AsRef<str>) -> Result<Self, QuoteError> {
        quote_regex(pattern.as_ref()).map(Self)
    }

    /// `(param "name")`: a value given when the profile is applied.
    pub fn param(name: impl AsRef<str>) -> Result<Self, QuoteError> {
        Ok(Self(format!("(param {})", quote(name.as_ref())?)))
    }

    /// A bare word, like `self` in `(target self)`.
    pub fn name(name: impl Into<Name>) -> Self {
        Self(name.into().to_string())
    }

    /// `80`
    #[must_use]
    pub fn number(number: u64) -> Self {
        Self(number.to_string())
    }

    /// `#o4000`
    #[must_use]
    pub fn octal(number: u64) -> Self {
        Self(format!("#o{number:o}"))
    }

    /// `#x80017472`
    #[must_use]
    pub fn hex(number: u64) -> Self {
        Self(format!("#x{number:x}"))
    }
}

impl From<Filter> for Arg {
    /// A filter inside another, like `(path-literal "/x")` in
    /// `(remote unix-socket (path-literal "/x"))`.
    fn from(filter: Filter) -> Self {
        Self(filter.0)
    }
}

/// What a rule applies to, like `(subpath "/usr/lib")`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Filter(String);

impl Filter {
    /// `(name arg …)`, for any filter.
    pub fn new(name: impl Into<Name>, args: impl IntoIterator<Item = Arg>) -> Self {
        Self(call(&name.into().0, args.into_iter().map(|arg| arg.0)))
    }

    /// `(name "text")`, for any filter that takes one string.
    pub fn text(name: impl Into<Name>, text: impl AsRef<str>) -> Result<Self, QuoteError> {
        Ok(Self::new(name, [Arg::string(text)?]))
    }

    /// `(literal "path")`: exactly this path.
    pub fn literal(path: impl AsRef<str>) -> Result<Self, QuoteError> {
        Self::text("literal", path)
    }

    /// `(subpath "path")`: this path and everything below it.
    pub fn subpath(path: impl AsRef<str>) -> Result<Self, QuoteError> {
        Self::text("subpath", path)
    }

    /// `(regex #"pattern")`: the paths this pattern matches.
    pub fn regex(pattern: impl AsRef<str>) -> Result<Self, QuoteError> {
        Ok(Self::new("regex", [Arg::regex(pattern)?]))
    }

    /// `(global-name "service")`: a Mach service.
    pub fn global_name(service: impl AsRef<str>) -> Result<Self, QuoteError> {
        Self::text("global-name", service)
    }

    /// `(require-all …)`: what all of `filters` match. `None` if there are
    /// none.
    #[must_use]
    pub fn all(filters: impl IntoIterator<Item = Filter>) -> Option<Self> {
        Self::combine("require-all", filters)
    }

    /// `(require-any …)`: what one of `filters` matches. `None` if there are
    /// none.
    #[must_use]
    pub fn any(filters: impl IntoIterator<Item = Filter>) -> Option<Self> {
        Self::combine("require-any", filters)
    }

    /// `(require-not filter)`: what `filter` does not match.
    // Named like its siblings and the form it writes; `!filter` would read worse.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn not(filter: Filter) -> Self {
        Self(call("require-not", [filter.0]))
    }

    /// What this filter matches and none of `exceptions` does. Without
    /// exceptions, that is this filter.
    #[must_use]
    pub fn except(self, exceptions: impl IntoIterator<Item = Filter>) -> Self {
        let nots = unique(exceptions).into_iter().map(Self::not);
        let mut filters: Vec<String> = nots.map(|not| not.0).collect();
        if filters.is_empty() {
            return self;
        }
        filters.insert(0, self.0);
        Self(call("require-all", filters))
    }

    fn combine(name: &str, filters: impl IntoIterator<Item = Filter>) -> Option<Self> {
        let mut filters = unique(filters);
        match filters.len() {
            0 => None,
            1 => filters.pop(),
            _ => Some(Self(call(name, filters.into_iter().map(|f| f.0)))),
        }
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `(name part …)`
fn call(name: &str, parts: impl IntoIterator<Item = String>) -> String {
    let mut out = format!("({name}");
    for part in parts {
        out.push(' ');
        out.push_str(&part);
    }
    out.push(')');
    out
}

/// `filters` with each one once, in order of first appearance.
fn unique(filters: impl IntoIterator<Item = Filter>) -> Vec<Filter> {
    let mut seen = BTreeSet::new();
    filters
        .into_iter()
        .filter(|filter| seen.insert(filter.clone()))
        .collect()
}

// ---------------------------------------------------------------------------
// rules

/// A modifier of a rule, like `(with message "…")`.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Modifier(String);

impl Modifier {
    /// `(with name arg …)`
    pub fn new(name: impl Into<Name>, args: impl IntoIterator<Item = Arg>) -> Self {
        let name = name.into().to_string();
        let parts = [name].into_iter().chain(args.into_iter().map(|arg| arg.0));
        Self(call("with", parts))
    }

    /// `(with message "text")`: what a violation logs.
    pub fn message(text: impl AsRef<str>) -> Result<Self, QuoteError> {
        Ok(Self::new("message", [Arg::string(text)?]))
    }
}

impl fmt::Display for Modifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The start of a rule, which still needs to be told what it applies to.
#[derive(Clone, Debug)]
#[must_use = "a rule needs `matching`, `matching_any` or `unfiltered`"]
pub struct RuleHead {
    effect: Effect,
    operations: Vec<Name>,
}

impl RuleHead {
    /// A rule for what `filter` matches.
    #[must_use]
    pub fn matching(self, filter: Filter) -> Rule {
        self.rule(alloc::vec![filter])
    }

    /// A rule for what any of `filters` matches, each written once. `None`
    /// if there are no filters: without one, the rule would apply to
    /// everything.
    #[must_use]
    pub fn matching_any(self, filters: impl IntoIterator<Item = Filter>) -> Option<Rule> {
        let filters = unique(filters);
        (!filters.is_empty()).then(|| self.rule(filters))
    }

    /// A rule for every use of its operations.
    #[must_use]
    pub fn unfiltered(self) -> Rule {
        self.rule(Vec::new())
    }

    fn rule(self, filters: Vec<Filter>) -> Rule {
        Rule {
            effect: self.effect,
            operations: self.operations,
            filters,
            modifiers: Vec::new(),
        }
    }
}

/// One rule, like `(allow file-read* (subpath "/usr/lib"))`.
///
/// `{}` writes it on one line, and `{:#}` with a line for each filter and
/// modifier.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    effect: Effect,
    operations: Vec<Name>,
    filters: Vec<Filter>,
    modifiers: Vec<Modifier>,
}

impl Rule {
    /// Starts an `allow` rule.
    ///
    /// # Panics
    ///
    /// If one of `operations` is a `&'static str` that is not a [`Name`].
    pub fn allow(operations: impl Operations) -> RuleHead {
        Self::new(Effect::Allow, operations)
    }

    /// Starts a `deny` rule.
    ///
    /// # Panics
    ///
    /// As [`Rule::allow`].
    pub fn deny(operations: impl Operations) -> RuleHead {
        Self::new(Effect::Deny, operations)
    }

    /// Starts a rule of the given effect.
    ///
    /// # Panics
    ///
    /// As [`Rule::allow`].
    // The head is where a rule starts; only it can finish one.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(effect: Effect, operations: impl Operations) -> RuleHead {
        RuleHead {
            effect,
            operations: operations.into_names(),
        }
    }

    /// This rule with one more modifier.
    #[must_use]
    pub fn with(mut self, modifier: Modifier) -> Self {
        self.modifiers.push(modifier);
        self
    }
}

impl fmt::Display for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let gap = if f.alternate() { "\n  " } else { " " };
        write!(f, "({}", self.effect)?;
        for operation in &self.operations {
            write!(f, " {operation}")?;
        }
        for filter in &self.filters {
            write!(f, "{gap}{filter}")?;
        }
        for modifier in &self.modifiers {
            write!(f, "{gap}{modifier}")?;
        }
        f.write_str(")")
    }
}

// ---------------------------------------------------------------------------
// profiles

#[derive(Clone, Debug)]
enum Item {
    Rule(Rule),
    /// Text that ends in a newline.
    Text(String),
}

/// Existing SBPL that [`Profile::include`] refused.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[error("the included text is not SBPL: {}", .errors.first().map(ToString::to_string).unwrap_or_default())]
pub struct IncludeError {
    /// What is wrong, with spans into the refused text.
    pub errors: Vec<Diagnostic>,
}

/// A whole profile. `to_string` gives its text.
#[derive(Clone, Debug)]
pub struct Profile {
    items: Vec<Item>,
}

impl Default for Profile {
    fn default() -> Self {
        Self::new()
    }
}

impl Profile {
    /// `(version 1)` and nothing else. Without a default rule, requests that
    /// no rule matches are denied.
    #[must_use]
    pub fn new() -> Self {
        Self {
            items: alloc::vec![Item::Text("(version 1)\n".to_string())],
        }
    }

    /// Denies what no later rule allows.
    #[must_use]
    pub fn deny_default() -> Self {
        let mut profile = Self::new();
        profile.push(Rule::deny("default").unfiltered());
        profile
    }

    /// Allows what no later rule denies.
    #[must_use]
    pub fn allow_default() -> Self {
        let mut profile = Self::new();
        profile.push(Rule::allow("default").unfiltered());
        profile
    }

    /// Adds a rule, which overrides the ones before it. To add the result of
    /// [`RuleHead::matching_any`], use [`Extend::extend`].
    pub fn push(&mut self, rule: Rule) {
        self.items.push(Item::Rule(rule));
    }

    /// Adds a blank line and a `;` comment.
    pub fn comment(&mut self, text: &str) {
        let mut out = String::from("\n");
        for line in text.lines() {
            let line: String = line
                .chars()
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            out.push_str(format!("; {line}").trim_end());
            out.push('\n');
        }
        self.items.push(Item::Text(out));
    }

    /// Adds SBPL that already exists, such as a baseline, as it is.
    pub fn include(&mut self, source: &str) -> Result<(), IncludeError> {
        let errors: Vec<Diagnostic> = parse(source)
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .collect();
        if !errors.is_empty() {
            return Err(IncludeError { errors });
        }
        let mut text = source.to_string();
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        self.items.push(Item::Text(text));
        Ok(())
    }
}

impl Extend<Rule> for Profile {
    fn extend<T: IntoIterator<Item = Rule>>(&mut self, rules: T) {
        self.items.extend(rules.into_iter().map(Item::Rule));
    }
}

impl fmt::Display for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for item in &self.items {
            match item {
                Item::Text(text) => f.write_str(text)?,
                Item::Rule(rule) => {
                    let line = rule.to_string();
                    if line.chars().count() <= WIDTH {
                        writeln!(f, "{line}")?;
                    } else {
                        writeln!(f, "{rule:#}")?;
                    }
                }
            }
        }
        Ok(())
    }
}

//! Writing profiles.
//!
//! The crate takes care of *how* a rule is written; which rules there are,
//! and in what order, stays with the caller. Three mistakes that text makes
//! easy are hard to make here:
//!
//! * **A forgotten filter.** A rule without filters applies to everything,
//!   so a list of paths that happens to be empty turns `allow` into "allow
//!   all". [`RuleHead::matching_any`] makes no rule of an empty list;
//!   applying to everything takes [`RuleHead::unfiltered`].
//! * **A forgotten escape.** Values go in raw and are quoted here.
//! * **Broken text.** [`Rules::include`] takes existing SBPL only if it
//!   parses.
//!
//! There are two ways for something not to work. A list that turns out empty
//! makes no rule, so it gives `None`. And a value or name that cannot be
//! written is reported by [`Rules::to_profile`], so no text comes out of a
//! profile with one in it.
//!
//! Rules are written in the order they are added. Which of two rules wins is
//! only partly a matter of order: see [`crate::ops::precedence`].
//!
//! ```
//! use sbpl::build::{Filter, Rule, Rules};
//!
//! let readable = ["/usr/lib", "/System"];
//! let runnable: [&str; 0] = [];
//!
//! let mut rules = Rules::new();
//! rules.push(Rule::deny("default").unfiltered());
//! rules.push(Rule::allow("sysctl-read").unfiltered());
//! rules.extend(
//!     Rule::allow(["file-read*", "file-test-existence"])
//!         .matching_any(readable.map(Filter::subpath)),
//! );
//! // Nothing may run, so there is no rule.
//! rules.extend(Rule::allow("process-exec").matching_any(runnable.map(Filter::literal)));
//!
//! assert_eq!(
//!     rules.to_profile()?,
//!     r#"(version 1)
//! (deny default)
//! (allow sysctl-read)
//! (allow file-read* file-test-existence (subpath "/usr/lib") (subpath "/System"))
//! "#
//! );
//! # Ok::<(), sbpl::build::WriteError>(())
//! ```

pub use crate::ops::Effect;
use alloc::collections::BTreeSet;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::ops::{quote, quote_regex, QuoteError};
use crate::syntax::{parse, Diagnostic, Severity};

// ---------------------------------------------------------------------------
// errors

/// Why rules cannot be written.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WriteError {
    /// A value that no literal can hold.
    #[error("{value:?} cannot be written in a profile")]
    Value { value: String, source: QuoteError },
    /// A name with characters that names do not have.
    #[error("a rule has an invalid name")]
    Name {
        #[from]
        source: NameError,
    },
    /// A path that is not UTF-8, shown with replacement characters.
    #[error("{value:?} is not UTF-8")]
    NotUtf8 { value: String },
    /// Text given to [`Rules::include`] that is not SBPL.
    #[error("included text is not SBPL")]
    Include {
        #[from]
        source: IncludeError,
    },
}

/// Syntax errors in text given to [`Rules::include`].
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[error("{first}")]
pub struct IncludeError {
    /// The first error. Its span points into the included text.
    pub first: Diagnostic,
    /// The included text.
    pub text: String,
}

// ---------------------------------------------------------------------------
// names

/// The name of an operation, a filter or a modifier.
///
/// Any name with the right characters can be written; whether `sbpl` knows it
/// is for the linter to say.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Name(String);

/// Text that cannot be a [`Name`].
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
#[error("{name:?} is not an SBPL name")]
pub struct NameError {
    pub name: String,
}

impl Name {
    fn write(&self, out: &mut String) -> Result<(), NameError> {
        let starts_well = self
            .0
            .starts_with(|c: char| !c.is_ascii_digit() && c != '.');
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '*' | '_' | '.');
        if !starts_well || !self.0.chars().all(is_name) {
            return Err(NameError {
                name: self.0.clone(),
            });
        }
        out.push_str(&self.0);
        Ok(())
    }
}

impl From<&str> for Name {
    fn from(name: &str) -> Self {
        Self(name.to_string())
    }
}

impl From<String> for Name {
    fn from(name: String) -> Self {
        Self(name)
    }
}

/// One operation or several: a `&str`, a `String`, a [`Name`], or an array of
/// one of them. For a list made at run time there is [`Rule::try_new`].
pub trait Operations: sealed::Sealed {
    #[doc(hidden)]
    fn into_names(self) -> Vec<Name>;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for &str {}
    impl Sealed for alloc::string::String {}
    impl Sealed for super::Name {}
    impl<T: Into<super::Name>, const N: usize> Sealed for [T; N] {}

    pub trait Text {}
    impl Text for str {}
    impl Text for alloc::string::String {}
    #[cfg(feature = "std")]
    impl Text for std::path::Path {}
    #[cfg(feature = "std")]
    impl Text for std::path::PathBuf {}
    impl<T: Text + ?Sized> Text for &T {}
}

impl Operations for String {
    fn into_names(self) -> Vec<Name> {
        [self].into_names()
    }
}

impl Operations for &str {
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

/// Text that goes into a literal: `str`, `String`, and, with the feature
/// `std`, `Path` and `PathBuf`, or a reference to one.
pub trait Text: sealed::Text {
    #[doc(hidden)]
    fn to_value(&self) -> TextValue;
}

/// A [`Text`] on its way into a literal.
#[doc(hidden)]
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum TextValue {
    Utf8(String),
    NotUtf8(String),
}

impl TextValue {
    fn quoted(&self, quote: fn(&str) -> Result<String, QuoteError>) -> Result<String, WriteError> {
        match self {
            Self::Utf8(text) => quote(text).map_err(|source| WriteError::Value {
                value: text.clone(),
                source,
            }),
            Self::NotUtf8(value) => Err(WriteError::NotUtf8 {
                value: value.clone(),
            }),
        }
    }
}

impl Text for str {
    fn to_value(&self) -> TextValue {
        TextValue::Utf8(self.to_string())
    }
}

impl Text for String {
    fn to_value(&self) -> TextValue {
        TextValue::Utf8(self.clone())
    }
}

#[cfg(feature = "std")]
impl Text for std::path::Path {
    fn to_value(&self) -> TextValue {
        match self.to_str() {
            Some(text) => TextValue::Utf8(text.to_string()),
            None => TextValue::NotUtf8(self.to_string_lossy().into_owned()),
        }
    }
}

#[cfg(feature = "std")]
impl Text for std::path::PathBuf {
    fn to_value(&self) -> TextValue {
        self.as_path().to_value()
    }
}

impl<T: Text + ?Sized> Text for &T {
    fn to_value(&self) -> TextValue {
        (**self).to_value()
    }
}

/// An argument of a [`Filter`] or a [`Modifier`].
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Arg(ArgKind);

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum ArgKind {
    String(TextValue),
    Regex(TextValue),
    Param(TextValue),
    Name(Name),
    Number(u64),
    Filter(Filter),
}

impl Arg {
    /// `"text"`
    pub fn string(text: impl Text) -> Self {
        Self(ArgKind::String(text.to_value()))
    }

    /// `#"pattern"`
    pub fn regex(pattern: impl Text) -> Self {
        Self(ArgKind::Regex(pattern.to_value()))
    }

    /// `(param "name")`: a value given when the profile is applied.
    pub fn param(name: impl Text) -> Self {
        Self(ArgKind::Param(name.to_value()))
    }

    /// A bare word, like `self` in `(target self)`.
    pub fn name(name: impl Into<Name>) -> Self {
        Self(ArgKind::Name(name.into()))
    }

    /// `80`
    #[must_use]
    pub fn number(number: u64) -> Self {
        Self(ArgKind::Number(number))
    }

    /// A filter inside another, like `(path-literal "/x")` in
    /// `(remote unix-socket (path-literal "/x"))`. Also `Arg::from(filter)`.
    #[must_use]
    pub fn filter(filter: Filter) -> Self {
        Self(ArgKind::Filter(filter))
    }

    fn write(&self, out: &mut String) -> Result<(), WriteError> {
        let text = match &self.0 {
            ArgKind::String(value) => value.quoted(quote)?,
            ArgKind::Regex(value) => value.quoted(quote_regex)?,
            ArgKind::Param(name) => alloc::format!("(param {})", name.quoted(quote)?),
            ArgKind::Name(name) => return Ok(name.write(out)?),
            ArgKind::Number(number) => number.to_string(),
            ArgKind::Filter(filter) => return filter.write(out),
        };
        out.push_str(&text);
        Ok(())
    }
}

impl From<Filter> for Arg {
    /// A filter inside another, like `(path-literal "/x")` in
    /// `(remote unix-socket (path-literal "/x"))`.
    fn from(filter: Filter) -> Self {
        Self(ArgKind::Filter(filter))
    }
}

/// ` arg` for each of `args`, and `)`.
fn write_args(args: &[Arg], out: &mut String) -> Result<(), WriteError> {
    for arg in args {
        out.push(' ');
        arg.write(out)?;
    }
    out.push(')');
    Ok(())
}

/// What a rule applies to, like `(subpath "/usr/lib")`.
/// Seatbelt ignores case in paths, even on a volume where case counts: there,
/// an `allow` for `/a` also covers `/A`.
///
/// Equal to a `str` if that is how it is written, so that a test can say
/// what it expects.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Filter {
    name: Name,
    args: Vec<Arg>,
}

impl Filter {
    /// `(name arg …)`, for any filter.
    pub fn new(name: impl Into<Name>, args: impl IntoIterator<Item = Arg>) -> Self {
        Self {
            name: name.into(),
            args: args.into_iter().collect(),
        }
    }

    /// `(name "text")`, for any filter that takes one string.
    pub fn text(name: impl Into<Name>, text: impl Text) -> Self {
        Self::new(name, [Arg::string(text)])
    }

    /// `(literal "path")`: exactly this path.
    pub fn literal(path: impl Text) -> Self {
        Self::text("literal", path)
    }

    /// `(subpath "path")`: this path and everything below it.
    pub fn subpath(path: impl Text) -> Self {
        Self::text("subpath", path)
    }

    /// `(regex #"pattern")`: the paths this pattern matches.
    pub fn regex(pattern: impl Text) -> Self {
        Self::new("regex", [Arg::regex(pattern)])
    }

    /// `(global-name "service")`: a Mach service.
    pub fn global_name(service: impl Text) -> Self {
        Self::text("global-name", service)
    }

    /// `(require-all …)`: what both filters match. To combine a list, reduce
    /// it: an empty one gives `None`.
    ///
    /// ```
    /// use sbpl::build::Filter;
    ///
    /// let paths = ["/a", "/b", "/c"].map(Filter::subpath);
    /// let any = paths.into_iter().reduce(Filter::or).unwrap();
    /// assert_eq!(any, r#"(require-any (subpath "/a") (subpath "/b") (subpath "/c"))"#);
    /// ```
    #[must_use]
    pub fn and(self, other: Filter) -> Self {
        self.combine("require-all", other)
    }

    /// `(require-any …)`: what one of the filters matches.
    #[must_use]
    pub fn or(self, other: Filter) -> Self {
        self.combine("require-any", other)
    }

    /// `(require-not …)`: what this filter does not match.
    // Named like its siblings and the form it writes; `!filter` would read worse.
    #[allow(clippy::should_implement_trait)]
    #[must_use]
    pub fn not(self) -> Self {
        Self::new("require-not", [self.into()])
    }

    /// What this filter matches and none of `exceptions` does. Without
    /// exceptions, that is this filter.
    #[must_use]
    pub fn except(self, exceptions: impl IntoIterator<Item = Filter>) -> Self {
        exceptions.into_iter().map(Self::not).fold(self, Self::and)
    }

    /// One combinator of both filters, each once, without nesting another of
    /// the same name.
    fn combine(self, combinator: &'static str, other: Filter) -> Self {
        let name = Name::from(combinator);
        let mut args: Vec<Arg> = Vec::new();
        for filter in [self, other] {
            let parts = if filter.name == name {
                filter.args
            } else {
                alloc::vec![filter.into()]
            };
            for part in parts {
                if !args.contains(&part) {
                    args.push(part);
                }
            }
        }
        match args.as_slice() {
            [Arg(ArgKind::Filter(only))] => only.clone(),
            _ => Self { name, args },
        }
    }

    /// This filter as SBPL.
    pub fn to_sbpl(&self) -> Result<String, WriteError> {
        let mut out = String::new();
        self.write(&mut out)?;
        Ok(out)
    }

    fn write(&self, out: &mut String) -> Result<(), WriteError> {
        out.push('(');
        self.name.write(out)?;
        write_args(&self.args, out)
    }
}

impl PartialEq<str> for Filter {
    fn eq(&self, text: &str) -> bool {
        self.to_sbpl().is_ok_and(|filter| filter == text)
    }
}

impl PartialEq<&str> for Filter {
    fn eq(&self, text: &&str) -> bool {
        *self == **text
    }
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
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Modifier {
    name: Name,
    args: Vec<Arg>,
}

impl Modifier {
    /// `(with name arg …)`
    pub fn new(name: impl Into<Name>, args: impl IntoIterator<Item = Arg>) -> Self {
        Self {
            name: name.into(),
            args: args.into_iter().collect(),
        }
    }

    /// `(with message "text")`: what a violation logs.
    pub fn message(text: impl Text) -> Self {
        Self::new("message", [Arg::string(text)])
    }

    fn write(&self, out: &mut String) -> Result<(), WriteError> {
        out.push_str("(with ");
        self.name.write(out)?;
        write_args(&self.args, out)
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
            multiline: false,
        }
    }
}

/// One rule, like `(allow file-read* (subpath "/usr/lib"))`.
///
/// It is written on one line, unless [`multiline`](Self::multiline). For any
/// other layout there is [`format`](crate::format).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    effect: Effect,
    operations: Vec<Name>,
    filters: Vec<Filter>,
    modifiers: Vec<Modifier>,
    multiline: bool,
}

impl Rule {
    /// Starts an `allow` rule.
    pub fn allow(operations: impl Operations) -> RuleHead {
        Self::new(Effect::Allow, operations)
    }

    /// Starts a `deny` rule.
    pub fn deny(operations: impl Operations) -> RuleHead {
        Self::new(Effect::Deny, operations)
    }

    /// Starts a rule of the given effect.
    // The head is where a rule starts; only it can finish one.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(effect: Effect, operations: impl Operations) -> RuleHead {
        RuleHead {
            effect,
            operations: operations.into_names(),
        }
    }

    /// Starts a rule for a list of operations that is made at run time.
    /// `None` if there are none: a rule needs one.
    #[must_use]
    pub fn try_new<T: Into<Name>>(
        effect: Effect,
        operations: impl IntoIterator<Item = T>,
    ) -> Option<RuleHead> {
        let operations: Vec<Name> = operations.into_iter().map(Into::into).collect();
        (!operations.is_empty()).then_some(RuleHead { effect, operations })
    }

    /// This rule with one more modifier.
    #[must_use]
    pub fn with(mut self, modifier: Modifier) -> Self {
        self.modifiers.push(modifier);
        self
    }

    /// This rule with a line for each filter and modifier, below its
    /// operations.
    #[must_use]
    pub fn multiline(mut self) -> Self {
        self.multiline = true;
        self
    }

    /// This rule as SBPL.
    pub fn to_sbpl(&self) -> Result<String, WriteError> {
        let gap = if self.multiline { "\n  " } else { " " };
        let mut out = String::from("(");
        out.push_str(self.effect.into());
        for operation in &self.operations {
            out.push(' ');
            operation.write(&mut out)?;
        }
        for filter in &self.filters {
            out.push_str(gap);
            filter.write(&mut out)?;
        }
        for modifier in &self.modifiers {
            out.push_str(gap);
            modifier.write(&mut out)?;
        }
        out.push(')');
        Ok(out)
    }
}

#[derive(Clone, Debug)]
enum Item {
    Rule(Rule),
    Comment(String),
    Include(String),
}

/// Rules in order, with comments between them: a profile, or a part of one.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    items: Vec<Item>,
}

impl Rules {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds a rule, which overrides the ones before it that are equally strong
    /// (see [`crate::ops::precedence`]). To add the result of
    /// [`RuleHead::matching_any`], use [`Extend::extend`].
    pub fn push(&mut self, rule: Rule) {
        self.items.push(Item::Rule(rule));
    }

    /// Adds all of `other`, after what is here.
    pub fn append(&mut self, other: Rules) {
        self.items.extend(other.items);
    }

    /// Adds a blank line and a `;` comment.
    pub fn comment(&mut self, text: &str) {
        self.items.push(Item::Comment(text.to_string()));
    }

    /// Adds SBPL that already exists, such as a baseline, as it is.
    pub fn include(&mut self, text: &str) {
        self.items.push(Item::Include(text.to_string()));
    }

    /// These rules as a whole profile: `(version 1)` and
    /// [`to_sbpl`](Self::to_sbpl).
    pub fn to_profile(&self) -> Result<String, WriteError> {
        Ok(String::from("(version 1)\n") + &self.to_sbpl()?)
    }

    /// These rules as SBPL, without a `(version 1)`.
    pub fn to_sbpl(&self) -> Result<String, WriteError> {
        let mut out = String::new();
        for item in &self.items {
            match item {
                Item::Rule(rule) => {
                    out.push_str(&rule.to_sbpl()?);
                    out.push('\n');
                }
                Item::Comment(text) => write_comment(text, &mut out),
                Item::Include(text) => {
                    check_include(text)?;
                    out.push_str(text);
                    if !text.is_empty() && !text.ends_with('\n') {
                        out.push('\n');
                    }
                }
            }
        }
        Ok(out)
    }
}

fn write_comment(text: &str, out: &mut String) {
    out.push('\n');
    for line in text.lines() {
        let start = out.len();
        out.push_str("; ");
        out.extend(line.chars().map(|c| if c.is_control() { ' ' } else { c }));
        out.truncate(start + out[start..].trim_end().len());
        out.push('\n');
    }
}

fn check_include(text: &str) -> Result<(), IncludeError> {
    let first = parse(text)
        .diagnostics
        .into_iter()
        .find(|diagnostic| diagnostic.severity == Severity::Error);
    match first {
        None => Ok(()),
        Some(first) => Err(IncludeError {
            first,
            text: text.to_string(),
        }),
    }
}

impl Extend<Rule> for Rules {
    fn extend<T: IntoIterator<Item = Rule>>(&mut self, rules: T) {
        self.items.extend(rules.into_iter().map(Item::Rule));
    }
}

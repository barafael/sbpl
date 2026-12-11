//! Proptest strategies for well-formed profiles.
//!
//! Text mutation ([`crate::mutate`]) explores malformed input but cannot know
//! what an input means. A [`Profile`] here is a model: tests compare what
//! sbpl makes of the rendered text with the model it was rendered from, and
//! one model can be rendered under many [`Layout`]s.

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::{select, subsequence};
use sbpl::ops::Effect;

/// Operations used by generated rules. A small pool, so rules overlap.
pub const OPERATIONS: &[&str] = &[
    "file*",
    "file-read*",
    "file-read-data",
    "file-read-metadata",
    "file-write*",
    "mach-lookup",
];

/// Paths used by [`matchable_filter`]; nested, so filters overlap.
pub const PATHS: &[&str] = &["/a", "/a/b", "/a/b/c", "/ab", "/d"];

/// Any text as a string literal. `sbpl::ops::quote` refuses control
/// characters, which a parser still has to cope with.
fn string_literal(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Any pattern as a regex literal, without the quotes it cannot hold.
fn regex_literal(pattern: &str) -> String {
    format!("#\"{}\"", pattern.replace('"', ""))
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Filter {
    /// `(name "value")`
    Text(&'static str, String),
    /// `(regex #"pattern")`
    Regex(String),
    /// `(require-all …)` and friends
    Combinator(&'static str, Vec<Filter>),
}

impl Filter {
    pub fn name(&self) -> &'static str {
        match self {
            Filter::Text(name, _) | Filter::Combinator(name, _) => name,
            Filter::Regex(_) => "regex",
        }
    }

    fn tokens(&self, out: &mut Vec<String>) {
        out.extend(["(".into(), self.name().into()]);
        match self {
            Filter::Text(_, value) => out.push(string_literal(value)),
            Filter::Regex(pattern) => out.push(regex_literal(pattern)),
            Filter::Combinator(_, filters) => filters.iter().for_each(|f| f.tokens(out)),
        }
        out.push(")".into());
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    pub effect: Effect,
    /// Empty for a `default` rule.
    pub operations: Vec<&'static str>,
    pub filters: Vec<Filter>,
    /// Has a `(with report)` modifier.
    pub report: bool,
}

impl Rule {
    pub fn is_default(&self) -> bool {
        self.operations.is_empty()
    }

    fn tokens(&self, out: &mut Vec<String>) {
        out.extend(["(".into(), self.effect.as_str().into()]);
        if self.is_default() {
            out.push("default".into());
        }
        out.extend(self.operations.iter().map(ToString::to_string));
        self.filters.iter().for_each(|f| f.tokens(out));
        if self.report {
            out.extend(["(", "with", "report", ")"].map(String::from));
        }
        out.push(")".into());
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Profile {
    pub rules: Vec<Rule>,
}

impl Profile {
    /// Plain one-line-per-rule text.
    pub fn source(&self) -> String {
        self.rules
            .iter()
            .map(|rule| {
                let mut tokens = Vec::new();
                rule.tokens(&mut tokens);
                tokens.join(" ") + "\n"
            })
            .collect()
    }

    /// The same tokens under another layout.
    pub fn render(&self, layout: &Layout) -> String {
        let mut tokens = vec!["(".to_string(), "version".into(), "1".into(), ")".into()];
        self.rules.iter().for_each(|rule| rule.tokens(&mut tokens));
        let mut out = String::new();
        for (token, gap) in tokens.iter().zip(layout.0.iter().cycle()) {
            out.push_str(token);
            out.push_str(gap);
        }
        out
    }
}

/// The gaps between tokens, used cyclically.
#[derive(Clone, Debug)]
pub struct Layout(pub Vec<&'static str>);

const BLANK_GAPS: &[&str] = &[" ", "  ", "\n", "\r\n", "\t", "\n\n   ", " \n"];
const COMMENT_GAPS: &[&str] = &[
    " ; note (\n",
    " #| block \" |# ",
    " #| two\n lines |#\n",
    " #;skipped ",
    " #;(allow \"x\") ",
];

/// Layouts of whitespace only.
pub fn blank_layout() -> impl Strategy<Value = Layout> {
    vec(select(BLANK_GAPS), 1..40).prop_map(Layout)
}

/// Layouts that also hold line, block and datum comments.
pub fn commented_layout() -> impl Strategy<Value = Layout> {
    vec(
        prop_oneof![4 => select(BLANK_GAPS), 1 => select(COMMENT_GAPS)],
        1..40,
    )
    .prop_map(Layout)
}

/// Text heavy in the characters quoting cares about.
pub fn text() -> impl Strategy<Value = String> {
    let special = select(
        "\\\";#()x0n7f\n\r\t\0\u{1}\u{1b}\u{7f} é😀"
            .chars()
            .collect::<Vec<_>>(),
    );
    vec(prop_oneof![3 => special, 1 => any::<char>()], 0..24)
        .prop_map(|chars| chars.into_iter().collect())
}

fn combinator(leaf: impl Strategy<Value = Filter> + 'static) -> impl Strategy<Value = Filter> {
    leaf.prop_recursive(3, 12, 3, |inner| {
        let name = select(&["require-all", "require-any", "require-not"][..]);
        (name, vec(inner, 1..4)).prop_map(|(name, mut filters)| {
            if name == "require-not" {
                filters.truncate(1);
            }
            Filter::Combinator(name, filters)
        })
    })
}

/// Filters with arbitrary string arguments, for the syntax layer.
pub fn filter() -> impl Strategy<Value = Filter> {
    combinator(prop_oneof![
        (select(&["literal", "subpath", "global-name"][..]), text())
            .prop_map(|(name, value)| Filter::Text(name, value)),
        text().prop_map(Filter::Regex),
    ])
}

/// Filters over [`PATHS`], which a static evaluator can decide.
pub fn matchable_filter() -> impl Strategy<Value = Filter> {
    combinator(
        (select(&["literal", "subpath"][..]), select(PATHS))
            .prop_map(|(name, path)| Filter::Text(name, path.into())),
    )
}

/// Rules whose filters come from `filter`; about one in five is a `default`.
pub fn rule(filter: impl Strategy<Value = Filter>) -> impl Strategy<Value = Rule> {
    (
        select(&[Effect::Allow, Effect::Deny][..]),
        prop_oneof![
            1 => Just(Vec::new()),
            4 => subsequence(OPERATIONS, 1..=2),
        ],
        vec(filter, 0..4),
        any::<bool>(),
    )
        .prop_map(|(effect, operations, filters, report)| Rule {
            effect,
            filters: if operations.is_empty() {
                Vec::new()
            } else {
                filters
            },
            operations,
            report,
        })
}

pub fn profile(filter: impl Strategy<Value = Filter>) -> impl Strategy<Value = Profile> {
    vec(rule(filter), 0..7).prop_map(|rules| Profile { rules })
}

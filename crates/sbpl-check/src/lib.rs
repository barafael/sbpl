//! Invariant checks, mutation fuzzing and test-case shrinking for `sbpl`.
//!
//! One source of truth for the properties every input must keep, shared by
//! the regression tests, `xtask fuzz` and the browser playground:
//!
//! * [`check`] tests one input against every [`Invariant`] under every
//!   formatter [`Setting`];
//! * [`mutate`] derives fuzz case `case` of campaign `seed` from a source,
//!   deterministically, so any failure can be rebuilt from its numbers;
//! * [`shrink`] reduces a failing input while a predicate still holds.

#[cfg(feature = "proptest")]
pub mod arb;

use std::fmt;

use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::{self, Rule};
use sbpl::SyntaxTree;
use strum::{Display, EnumIter, IntoEnumIterator, IntoStaticStr};

/// A property every input must keep.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, IntoStaticStr, Display, EnumIter,
)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
pub enum Invariant {
    /// The token stream reproduces the input byte for byte.
    Lossless,
    /// Formatting the formatted output changes nothing.
    Idempotent,
    /// Formatting keeps the non-trivia `(kind, text)` token sequence.
    TokensPreserved,
    /// Formatting keeps the set of rule signatures.
    RulesPreserved,
}

/// Formatter options an invariant was checked under; shown as `canonical@20`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Setting {
    pub style: Style,
    pub width: usize,
}

impl Setting {
    /// The indent every check uses; indentation width cannot change tokens.
    pub const INDENT: usize = 2;
    /// A narrow width that forces breaking, and the default width.
    pub const WIDTHS: [usize; 2] = [20, 100];

    /// Every setting [`check`] tries.
    pub fn all() -> impl Iterator<Item = Setting> {
        Style::iter().flat_map(|style| Self::WIDTHS.map(|width| Setting { style, width }))
    }

    pub fn options(self) -> FormatOptions {
        FormatOptions::default()
            .with_style(self.style)
            .with_indent(Self::INDENT)
            .with_width(self.width)
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.style, self.width)
    }
}

#[cfg(feature = "serde")]
impl serde::Serialize for Setting {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// One broken invariant; `setting` is `None` for [`Invariant::Lossless`].
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Violation {
    pub invariant: Invariant,
    pub setting: Option<Setting>,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.setting {
            Some(setting) => write!(f, "{}[{setting}]", self.invariant),
            None => write!(f, "{}", self.invariant),
        }
    }
}

/// The non-trivia token sequence as `(kind, text)` pairs.
pub fn non_trivia(tree: &SyntaxTree) -> Vec<(&'static str, &str)> {
    tree.tokens()
        .iter()
        .filter(|t| !t.kind.is_trivia())
        .map(|t| (t.kind.as_str(), t.text(tree.source())))
        .collect()
}

/// Sorted rule signatures: what a profile grants, independent of layout.
pub fn rule_signatures(tree: &SyntaxTree) -> Vec<String> {
    let mut signatures: Vec<String> = ops::analyze(tree)
        .rules
        .iter()
        .map(Rule::signature)
        .collect();
    signatures.sort();
    signatures
}

/// Check every invariant on one input; empty when it is fine.
pub fn check(source: &str) -> Vec<Violation> {
    let mut violations = Vec::new();
    let tree = sbpl::parse(source);
    if tree.to_string() != source {
        violations.push(Violation {
            invariant: Invariant::Lossless,
            setting: None,
        });
    }
    let expected = Expected::of(&tree);
    for setting in Setting::all() {
        violations.extend(
            expected
                .broken(setting.options())
                .into_iter()
                .map(|invariant| Violation {
                    invariant,
                    setting: Some(setting),
                }),
        );
    }
    violations
}

/// The formatter invariants broken under one set of options (any indent
/// and width, not only the [`Setting`]s [`check`] tries).
pub fn format_invariants(tree: &SyntaxTree, options: FormatOptions) -> Vec<Invariant> {
    Expected::of(tree).broken(options)
}

/// What formatting must keep, computed once per input.
struct Expected<'a> {
    tree: &'a SyntaxTree,
    tokens: Vec<(&'static str, &'a str)>,
    rules: Vec<String>,
}

impl<'a> Expected<'a> {
    fn of(tree: &'a SyntaxTree) -> Self {
        Expected {
            tree,
            tokens: non_trivia(tree),
            rules: rule_signatures(tree),
        }
    }

    fn broken(&self, options: FormatOptions) -> Vec<Invariant> {
        let mut broken = Vec::new();
        let output = format(self.tree, &options);
        let reparsed = sbpl::parse(&output);
        if format(&reparsed, &options) != output {
            broken.push(Invariant::Idempotent);
        }
        if non_trivia(&reparsed) != self.tokens {
            broken.push(Invariant::TokensPreserved);
        }
        if rule_signatures(&reparsed) != self.rules {
            broken.push(Invariant::RulesPreserved);
        }
        broken
    }
}

/// A fuzz case that broke at least one invariant.
#[derive(Clone, PartialEq, Eq, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub struct Failure {
    pub case: u32,
    pub input: String,
    pub violations: Vec<Violation>,
}

/// Run fuzz cases `cases` of campaign `seed` over `source`.
pub fn run(source: &str, seed: u64, cases: std::ops::Range<u32>) -> Vec<Failure> {
    cases
        .filter_map(|case| {
            let input = mutate(source, seed, case);
            let violations = check(&input);
            (!violations.is_empty()).then_some(Failure {
                case,
                input,
                violations,
            })
        })
        .collect()
}

/// Fragments that stress the lexer and parser: delimiters, literal
/// openers, comments, directives, prefixes and odd characters.
pub const FRAGMENTS: &[&str] = &[
    "(",
    ")",
    "[",
    "]",
    "\"",
    "#\"",
    "\\",
    "\\\"",
    ";",
    "#|",
    "|#",
    "#;",
    "'",
    "`",
    ",",
    ",@",
    "@",
    "\n",
    "\r\n",
    "\r",
    "\t",
    " ",
    "#if FOO\n",
    "#endif\n",
    "#include \"x.sb\"\n",
    "{%",
    "%}",
    "{{",
    "}}",
    "\u{0}",
    "\u{1}",
    "é",
    "😀",
    "\u{7f}",
    "#t",
    "#f",
    "#\\a",
    "#\\",
    "default",
    "*",
    "(allow file-read* (subpath \"/x\"))",
    "(deny default)",
    "(with report)",
    "(require-not (literal \"/a\"))",
    "(require-any (literal \"/a\") #;(literal \"/b\"))",
    "(param \"HOME\")",
    "(version 1)",
    "[UNSUPPORTED]",
];

/// SplitMix64: tiny, seedable, good enough to spread mutations.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            // The remainder is below `n`, so it fits in `usize`.
            (self.next() % n as u64) as usize
        }
    }
}

/// The input of case `case` of campaign `seed`: 1–4 random edits (delete,
/// duplicate, truncate, insert a [`FRAGMENTS`] entry) at char boundaries.
pub fn mutate(source: &str, seed: u64, case: u32) -> String {
    let mut rng = Rng(seed ^ (u64::from(case) << 32 | u64::from(case)));
    let mut text = source.to_string();
    let edits = 1 + rng.below(4);
    for _ in 0..edits {
        let boundaries: Vec<usize> = text
            .char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(text.len()))
            .collect();
        let at = boundaries[rng.below(boundaries.len())];
        let to = boundaries[rng.below(boundaries.len())];
        let (from, to) = (at.min(to), at.max(to));
        // Keep removed and duplicated spans short so inputs stay recognisable.
        let to = boundaries
            .iter()
            .copied()
            .filter(|&b| b >= from && b <= to)
            .take(1 + rng.below(24))
            .last()
            .unwrap_or(from);
        match rng.below(5) {
            0 => text.replace_range(from..to, ""),
            1 => {
                let piece = text[from..to].to_string();
                text.insert_str(to, &piece);
            }
            2 => text.truncate(at),
            _ => text.insert_str(at, FRAGMENTS[rng.below(FRAGMENTS.len())]),
        }
    }
    text
}

/// Remove chunks of `input`, halving the chunk size down to one char, while
/// `keep` still holds; returns a local minimum. `keep(input)` must hold.
pub fn shrink(input: &str, mut keep: impl FnMut(&str) -> bool) -> String {
    let mut text = input.to_string();
    let mut chunk = text.chars().count().div_ceil(2).max(1);
    loop {
        let mut removed = false;
        let mut start = 0; // in chars
        while start < text.chars().count() {
            let candidate: String = text
                .chars()
                .take(start)
                .chain(text.chars().skip(start + chunk))
                .collect();
            if keep(&candidate) {
                text = candidate;
                removed = true;
            } else {
                start += chunk;
            }
        }
        if chunk == 1 && !removed {
            return text;
        }
        if !removed {
            chunk = chunk.div_ceil(2);
        }
    }
}

/// [`shrink`] while `invariant` is still broken (under any setting).
pub fn shrink_violation(input: &str, invariant: Invariant) -> String {
    shrink(input, |text| {
        check(text).iter().any(|v| v.invariant == invariant)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mutations_are_deterministic_and_valid_utf8() {
        let source = "(version 1)\n(allow file-read* (subpath \"/é\"))\n";
        for case in 0..500 {
            assert_eq!(mutate(source, 7, case), mutate(source, 7, case));
        }
        assert_ne!(mutate(source, 7, 1), mutate(source, 8, 1));
    }

    #[test]
    fn shrink_finds_a_minimal_input() {
        let small = shrink("abcXdefXghi", |t| t.matches('X').count() == 2);
        assert_eq!(small, "XX");
        let small = shrink("é😀x", |t| t.contains('😀'));
        assert_eq!(small, "😀");
    }

    #[test]
    fn settings_cover_every_style_and_width() {
        let names: Vec<String> = Setting::all().map(|s| s.to_string()).collect();
        assert_eq!(
            names,
            [
                "preserve@20",
                "preserve@100",
                "canonical@20",
                "canonical@100"
            ]
        );
    }

    #[test]
    fn violations_render_with_their_setting() {
        let v = Violation {
            invariant: Invariant::RulesPreserved,
            setting: Some(Setting {
                style: Style::Canonical,
                width: 20,
            }),
        };
        assert_eq!(v.to_string(), "rules-preserved[canonical@20]");
    }
}

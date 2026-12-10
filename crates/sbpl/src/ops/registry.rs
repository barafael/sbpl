//! Operation, filter and modifier vocabulary.
//!
//! The table is mined from the corpus by `xtask mine-corpus` and checked in as
//! `registry_data.rs`, so the library needs neither a TOML parser nor runtime
//! file access. Every entry records how often it was observed; nothing is
//! presented as an authoritative Apple list.

use alloc::vec::Vec;

use strum::{Display, EnumString, IntoStaticStr};

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, IntoStaticStr, Display, EnumString,
)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
#[non_exhaustive]
pub enum Family {
    File,
    Mach,
    Ipc,
    Iokit,
    Sysctl,
    Syscall,
    Process,
    Network,
    System,
    Other,
}

impl Family {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

/// Argument shape of a filter.
#[derive(Clone, Copy, PartialEq, Eq, Debug, IntoStaticStr, Display, EnumString)]
#[strum(serialize_all = "kebab-case")]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
#[cfg_attr(feature = "serde", serde(into = "&'static str"))]
#[non_exhaustive]
pub enum ArgKind {
    String,
    Regex,
    Path,
    Bool,
    Int,
    Expr,
    Unknown,
}

impl ArgKind {
    pub fn as_str(self) -> &'static str {
        self.into()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OperationInfo {
    pub name: &'static str,
    /// Number of rules in the corpus that used this operation.
    pub observed: u32,
    /// Filters observed together with this operation, sorted.
    pub filters: &'static [&'static str],
}

#[derive(Clone, Copy, Debug)]
pub struct FilterInfo {
    pub name: &'static str,
    pub observed: u32,
    pub kind: ArgKind,
}

#[derive(Clone, Copy, Debug)]
pub struct ModifierInfo {
    pub name: &'static str,
    pub observed: u32,
}

include!("registry_data.rs");

/// Operations that other tools know and the corpus does not use. Sorted.
static UNSEEN_OPERATIONS: &[OperationInfo] = &[OperationInfo {
    name: "load-unsigned-code",
    observed: 0,
    filters: &[],
}];

/// Look an operation up in the mined table, then among the unseen ones.
pub fn lookup_operation(name: &str) -> Option<&'static OperationInfo> {
    [OPERATIONS, UNSEEN_OPERATIONS]
        .into_iter()
        .find_map(|table| {
            table
                .binary_search_by(|info| info.name.cmp(name))
                .ok()
                .map(|index| &table[index])
        })
}

pub fn lookup_filter(name: &str) -> Option<&'static FilterInfo> {
    FILTERS
        .binary_search_by(|info| info.name.cmp(name))
        .ok()
        .map(|index| &FILTERS[index])
}

pub fn lookup_modifier(name: &str) -> Option<&'static ModifierInfo> {
    MODIFIERS
        .binary_search_by(|info| info.name.cmp(name))
        .ok()
        .map(|index| &MODIFIERS[index])
}

/// Filters whose arguments are filesystem paths.
pub fn is_path_filter(name: &str) -> bool {
    matches!(
        name,
        "literal"
            | "literal-prefix"
            | "subpath"
            | "subpath-prefix"
            | "path"
            | "home-literal"
            | "home-subpath"
            | "process-path"
    )
}

/// Filters whose name says the argument is a regular expression.
pub fn is_regex_filter(name: &str) -> bool {
    name == "regex" || name.ends_with("-regex")
}

pub fn is_combinator(name: &str) -> bool {
    matches!(name, "require-all" | "require-any" | "require-not")
}

/// Modifiers that are known even when the corpus does not contain them.
pub fn is_known_modifier(name: &str) -> bool {
    lookup_modifier(name).is_some()
        || matches!(
            name,
            "no-sandbox" | "message" | "report" | "no-log" | "kill" | "send-signal"
        )
}

pub fn is_known_filter(name: &str) -> bool {
    lookup_filter(name).is_some() || is_combinator(name)
}

/// Coarse family from the operation name. Names are stable prefixes in SBPL;
/// the mapping is deliberately conservative and returns [`Family::Other`] when
/// unsure.
pub fn family_of(name: &str) -> Family {
    let base = name.strip_suffix('*').unwrap_or(name);
    if base == "file" || base.starts_with("file-") {
        Family::File
    } else if base == "mach" || base.starts_with("mach-") {
        Family::Mach
    } else if base.starts_with("ipc") {
        Family::Ipc
    } else if base.starts_with("iokit") {
        Family::Iokit
    } else if base.starts_with("sysctl") {
        Family::Sysctl
    } else if base.starts_with("syscall") {
        Family::Syscall
    } else if base.starts_with("process") {
        Family::Process
    } else if base.starts_with("network") || base.starts_with("socket") {
        Family::Network
    } else if base.starts_with("system") {
        Family::System
    } else {
        Family::Other
    }
}

/// All operations, for `sbpl ops --list`.
pub fn operations() -> &'static [OperationInfo] {
    OPERATIONS
}

pub fn filters() -> &'static [FilterInfo] {
    FILTERS
}

pub fn modifiers() -> &'static [ModifierInfo] {
    MODIFIERS
}

/// Suggest up to `limit` known names within edit distance 2.
pub fn suggest_operation(name: &str, limit: usize) -> Vec<&'static str> {
    suggest(name, OPERATIONS.iter().map(|i| i.name), limit)
}

pub fn suggest_filter(name: &str, limit: usize) -> Vec<&'static str> {
    suggest(name, FILTERS.iter().map(|i| i.name), limit)
}

fn suggest<'a>(
    name: &str,
    candidates: impl Iterator<Item = &'a str>,
    limit: usize,
) -> Vec<&'a str> {
    let mut scored: Vec<(usize, &'a str)> = Vec::new();
    for candidate in candidates {
        let distance = edit_distance(name, candidate, 3);
        if distance <= 2 {
            scored.push((distance, candidate));
        }
    }
    scored.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    scored
        .into_iter()
        .take(limit)
        .map(|(_, name)| name)
        .collect()
}

/// Bounded Levenshtein distance; `limit` keeps the table small.
fn edit_distance(a: &str, b: &str, limit: usize) -> usize {
    let a: Vec<char> = a.chars().take(64).collect();
    let b: Vec<char> = b.chars().take(64).collect();
    if a.len().abs_diff(b.len()) > limit {
        return limit + 1;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = alloc::vec![0usize; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        let mut row_min = current[0];
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            let insertion = current[j] + 1;
            let deletion = previous[j + 1] + 1;
            current[j + 1] = substitution.min(insertion).min(deletion);
            row_min = row_min.min(current[j + 1]);
        }
        if row_min > limit {
            return limit + 1;
        }
        core::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

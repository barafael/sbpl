//! Which rule decides a request.
//!
//! The order of two rules matters less than it seems:
//!
//! 1. A rule that names the operation more closely goes first:
//!    `file-read-data`, then `file-read*`, then `file*`, then `default`.
//! 2. Of rules that name it equally closely, one with filters goes first.
//! 3. Of those that are equal in both, the last one goes first.
//!
//! The first rule that matches the request decides it.
//!
//! This was measured on macOS 15 and 26, for reading and writing files:
//! `scripts/seatbelt-order.sh` in the repository asks a real Seatbelt. That
//! other operations do the same, and that a wildcard covers just the
//! operations that start like it, is an assumption.

use super::Rule;

/// How strong a [`Rule`] is for one operation; see
/// [`Rule::precedence`](super::Rule::precedence).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Precedence {
    closeness: usize,
    filtered: bool,
}

impl Rule {
    /// How strong this rule is for `operation`, or `None` if it does not
    /// cover it. Of the rules that match a request, the greatest decides,
    /// and the last one of equals.
    ///
    /// ```
    /// let tree = sbpl::parse("(allow file-read-data) (deny file-read*)");
    /// let rules = sbpl::ops::analyze(&tree).rules;
    /// assert!(rules[0].precedence("file-read-data") > rules[1].precedence("file-read-data"));
    /// assert_eq!(rules[0].precedence("file-read-xattr"), None);
    /// ```
    #[must_use]
    pub fn precedence(&self, operation: &str) -> Option<Precedence> {
        let named = self
            .operations
            .iter()
            .filter_map(|op| {
                if op.name == operation {
                    return Some(usize::MAX);
                }
                let prefix = op.name.strip_suffix('*')?;
                operation.starts_with(prefix).then_some(op.name.len())
            })
            .max();
        Some(Precedence {
            closeness: named.or(self.default.then_some(0))?,
            filtered: !self.filters.is_empty(),
        })
    }

    /// Whether an operation, or `default`, is named by both rules. Only then
    /// can their order matter.
    pub(crate) fn names_operation_of(&self, other: &Rule) -> bool {
        (self.default && other.default)
            || self
                .operations
                .iter()
                .any(|a| other.operations.iter().any(|b| a.name == b.name))
    }
}

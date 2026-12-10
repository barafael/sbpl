//! In-browser mutation fuzzing: a batch wrapper around `sbpl_check`.
//!
//! Each case is a deterministic function of `(seed, case)`, so a case that
//! traps the module (a panic aborts the wasm instance) can be rebuilt with
//! [`sbpl_check::mutate`] after the page reloads the module.

use serde::Serialize;
use strum::IntoEnumIterator;

pub use sbpl_check::{check, mutate, Failure, Invariant, Violation};

#[derive(Serialize)]
pub struct FuzzBatch {
    pub checked: u32,
    pub failures: Vec<Failure>,
    /// Every invariant that was checked, for the page's legend.
    pub invariants: Vec<Invariant>,
}

/// Run cases `start..start + count` of the campaign `seed` over `source`.
pub fn run(source: &str, seed: u64, start: u32, count: u32) -> FuzzBatch {
    let end = start.saturating_add(count);
    FuzzBatch {
        checked: end - start,
        failures: sbpl_check::run(source, seed, start..end),
        invariants: Invariant::iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batches_report_every_invariant_and_their_size() {
        let batch = run("(version 1)\n(allow file-read*)\n", 3, 10, 25);
        assert_eq!(batch.checked, 25);
        assert_eq!(batch.invariants.len(), 4);
        assert!(batch.failures.is_empty());
        let batch = run("", 3, u32::MAX - 1, 10);
        assert_eq!(batch.checked, 1);
    }
}

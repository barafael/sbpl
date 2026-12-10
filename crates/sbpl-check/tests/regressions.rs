//! Every fuzz regression and edge fixture keeps every invariant.

use std::path::Path;

fn check_dir(dir: &str) -> usize {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(dir);
    let mut checked = 0;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "md") {
            continue;
        }
        let Ok(source) = std::fs::read_to_string(&path) else {
            continue;
        };
        checked += 1;
        let violations = sbpl_check::check(&source);
        if !violations.is_empty() {
            let what: Vec<String> = violations.iter().map(ToString::to_string).collect();
            failures.push(format!("{}: {}", path.display(), what.join(", ")));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    checked
}

#[test]
fn fuzz_regressions_keep_every_invariant() {
    assert!(check_dir("fuzz") >= 20);
}

#[test]
fn edge_fixtures_keep_every_invariant() {
    assert!(check_dir("edge") > 0);
}

#[test]
fn corpus_lite_keeps_every_invariant() {
    assert!(check_dir("corpus-lite") > 0);
}

/// Quick campaign over the edge fixtures; `xtask fuzz` runs longer ones.
#[test]
fn short_campaign_over_edge_fixtures_finds_nothing() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/edge");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let source = std::fs::read_to_string(&path).unwrap();
        let failures = sbpl_check::run(&source, 0x5b91, 0..40);
        assert!(
            failures.is_empty(),
            "{}: case {} {:?}",
            path.display(),
            failures[0].case,
            failures[0].input
        );
    }
}

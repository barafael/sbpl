//! Golden tests: every subcommand on every edge fixture, compared with a
//! checked-in transcript (exit code, stdout, stderr).
//!
//! After an intended output change, regenerate with
//! `SBPL_BLESS=1 cargo test -p sbpl-cli --test golden` and review the diff.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn edge_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/edge")
}

fn golden_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

/// Run the CLI inside the fixture directory, so paths in the output are
/// the bare file names and transcripts do not depend on the checkout.
fn transcript(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_sbpl"))
        .args(args)
        .current_dir(edge_dir())
        .output()
        .unwrap();
    format!(
        "$ sbpl {}\nexit: {}\n--- stdout\n{}--- stderr\n{}",
        args.join(" "),
        output
            .status
            .code()
            .map_or("signal".into(), |c| c.to_string()),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    )
}

const MODES: &[(&str, &[&str])] = &[
    ("sexp", &["parse", "--sexp"]),
    ("tokens", &["parse", "--tokens"]),
    ("lint", &["lint", "--format", "json"]),
    ("fmt-preserve", &["fmt", "--style", "preserve"]),
    (
        "fmt-canonical",
        &["fmt", "--style", "canonical", "--width", "60"],
    ),
    ("explain", &["explain", "--json"]),
];

#[test]
fn every_subcommand_matches_its_transcript() {
    let bless = std::env::var_os("SBPL_BLESS").is_some();
    let mut fixtures: Vec<String> = fs::read_dir(edge_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    fixtures.sort();
    fs::create_dir_all(golden_dir()).unwrap();

    let mut expected_files = Vec::new();
    let mut mismatches = Vec::new();
    for fixture in &fixtures {
        for (mode, args) in MODES {
            let mut argv = args.to_vec();
            argv.push(fixture);
            let actual = transcript(&argv);
            let name = format!("{fixture}.{mode}.txt");
            let path = golden_dir().join(&name);
            expected_files.push(name);
            if bless {
                fs::write(&path, &actual).unwrap();
                continue;
            }
            match fs::read_to_string(&path) {
                Ok(expected) if expected == actual => {}
                Ok(expected) => mismatches.push(format!(
                    "{}: differs\n{}",
                    path.display(),
                    first_difference(&expected, &actual)
                )),
                Err(_) => mismatches.push(format!("{}: missing", path.display())),
            }
        }
    }

    // A golden file without a fixture is stale.
    for entry in fs::read_dir(golden_dir()).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if !expected_files.contains(&name) {
            if bless {
                fs::remove_file(golden_dir().join(&name)).unwrap();
            } else {
                mismatches.push(format!("{name}: stale golden file"));
            }
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} golden mismatches (bless with SBPL_BLESS=1):\n{}",
        mismatches.len(),
        mismatches.join("\n")
    );
}

fn first_difference(expected: &str, actual: &str) -> String {
    for (i, (e, a)) in expected.lines().zip(actual.lines()).enumerate() {
        if e != a {
            return format!("line {}:\n  expected: {e}\n  actual:   {a}", i + 1);
        }
    }
    format!(
        "length: expected {} lines, actual {}",
        expected.lines().count(),
        actual.lines().count()
    )
}

/// Formatting output, fed back through `fmt --check`, is already formatted.
#[test]
fn formatted_output_passes_check() {
    for style in ["preserve", "canonical"] {
        for entry in fs::read_dir(edge_dir()).unwrap() {
            let path = entry.unwrap().path();
            let formatted = Command::new(env!("CARGO_BIN_EXE_sbpl"))
                .args(["fmt", "--style", style])
                .arg(&path)
                .output()
                .unwrap();
            assert!(formatted.status.success(), "{path:?}");
            let dir = std::env::temp_dir().join(format!("sbpl-golden-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let file = dir.join(path.file_name().unwrap());
            fs::write(&file, &formatted.stdout).unwrap();
            let check = Command::new(env!("CARGO_BIN_EXE_sbpl"))
                .args(["fmt", "--check", "--style", style])
                .arg(&file)
                .output()
                .unwrap();
            assert!(
                check.status.success(),
                "{style}: {path:?} not stable under fmt --check: {}",
                String::from_utf8_lossy(&check.stderr)
            );
            fs::remove_dir_all(&dir).unwrap();
        }
    }
}

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use sbpl::format::{format, FormatOptions, Style};
use sbpl::ops::analyze;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures")
}

fn corpus_lite_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(fixtures().join("corpus-lite")).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn rule_signatures(source: &str) -> Vec<String> {
    let mut signatures: Vec<String> = analyze(&sbpl::parse(source))
        .rules
        .iter()
        .map(|rule| rule.signature())
        .collect();
    signatures.sort();
    signatures
}

#[test]
fn corpus_lite_roundtrips_and_formats_idempotently() {
    let files = corpus_lite_files();
    assert!(files.len() >= 100, "fixture set is suspiciously small");
    let options = FormatOptions::default()
        .with_style(Style::Canonical)
        .with_indent(2)
        .with_width(100);
    for path in &files {
        let bytes = fs::read(path).unwrap();
        let source = String::from_utf8(bytes).unwrap();
        let tree = sbpl::parse(&source);
        assert_eq!(tree.to_string(), source, "{path:?}");

        let first = format(&tree, &options);
        let second = format(&sbpl::parse(&first), &options);
        assert_eq!(first, second, "canonical fmt not idempotent: {path:?}");
        assert_eq!(
            rule_signatures(&source),
            rule_signatures(&first),
            "canonical fmt changed rules: {path:?}"
        );
    }
}

#[test]
fn fixture_manifest_matches_files() {
    let manifest = fs::read_to_string(fixtures().join("SOURCES.tsv")).unwrap();
    let mut rows = 0usize;
    for (index, line) in manifest.lines().enumerate() {
        if index == 0 {
            continue;
        }
        let columns: Vec<&str> = line.split('\t').collect();
        assert_eq!(columns.len(), 7, "bad row: {line}");
        let fixture = columns[0];
        let license = columns[4];
        assert!(
            matches!(license, "MIT" | "Apache-2.0" | "BSD-3-Clause"),
            "{fixture}: unexpected license {license}"
        );
        let bytes = fs::read(fixtures().join("corpus-lite").join(fixture)).unwrap();
        let digest = sha256_hex(&bytes);
        assert_eq!(digest, columns[3], "{fixture}: sha256 mismatch");
        rows += 1;
    }
    assert_eq!(rows, corpus_lite_files().len());
}

#[test]
fn full_corpus_when_configured() {
    let Ok(root) = std::env::var("SBPL_CORPUS_DIR") else {
        eprintln!("SBPL_CORPUS_DIR not set; skipping full-corpus test");
        return;
    };
    let root = PathBuf::from(root);
    let mut files = Vec::new();
    collect(&root, &mut files);
    files.sort();
    assert!(!files.is_empty(), "no files under {}", root.display());

    let options = FormatOptions::default()
        .with_style(Style::Canonical)
        .with_indent(2)
        .with_width(100);
    let mut counts: BTreeMap<&'static str, usize> = BTreeMap::new();
    for path in &files {
        let Ok(source) = fs::read_to_string(path) else {
            continue;
        };
        let tree = sbpl::parse(&source);
        assert_eq!(tree.to_string(), source, "{path:?}");
        let canonical = format(&tree, &options);
        let again = format(&sbpl::parse(&canonical), &options);
        assert_eq!(again, canonical, "fmt not idempotent: {path:?}");
        for diagnostic in &tree.diagnostics {
            *counts.entry(diagnostic.code.as_str()).or_default() += 1;
        }
        let _ = analyze(&tree);
    }
    eprintln!(
        "full corpus: {} files, diagnostics: {counts:?}",
        files.len()
    );
}

fn collect(dir: &Path, files: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, files);
        } else if path.is_file() {
            files.push(path);
        }
    }
}

// Small dependency-free SHA-256 so the fixture manifest can be verified in a
// test without pulling a hashing crate.
fn sha256_hex(input: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = input.to_vec();
    let bit_len = (message.len() as u64) * 8;
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in message.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = state;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let temp1 = a[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let temp2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(temp1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = temp1.wrapping_add(temp2);
        }
        for i in 0..8 {
            state[i] = state[i].wrapping_add(a[i]);
        }
    }
    let mut out = String::with_capacity(64);
    for word in state {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

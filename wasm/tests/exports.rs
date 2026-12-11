//! System tests of the views the playground renders: every example and edge
//! fixture through every view, checked as the JSON the page receives.

use std::fs;
use std::path::{Path, PathBuf};

use sbpl::format::{FormatOptions, Style};
use sbpl_wasm::probe::{probe, Verdict};
use sbpl_wasm::view;
use serde_json::Value;
use strum::IntoEnumIterator;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn example(name: &str) -> String {
    fs::read_to_string(root().join("www/examples").join(name)).unwrap()
}

/// Every example the page offers plus every edge fixture.
fn inputs() -> Vec<(PathBuf, String)> {
    let mut out = Vec::new();
    for dir in ["www/examples", "fixtures/edge", "fixtures/fuzz"] {
        for entry in fs::read_dir(root().join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "json" || e == "md") {
                continue;
            }
            if let Ok(source) = fs::read_to_string(&path) {
                out.push((path, source));
            }
        }
    }
    assert!(out.len() > 30);
    out
}

fn utf16_len(source: &str) -> u64 {
    source.encode_utf16().count() as u64
}

/// Collect every `"span"`-like `[start, end]` pair in a JSON value.
fn spans(value: &Value, out: &mut Vec<(u64, u64)>) {
    match value {
        Value::Object(map) => {
            for (key, v) in map {
                if key == "span" || key.ends_with("_span") {
                    if let Some([a, b]) = v.as_array().map(Vec::as_slice) {
                        out.push((a.as_u64().unwrap(), b.as_u64().unwrap()));
                        continue;
                    }
                }
                spans(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| spans(v, out)),
        _ => {}
    }
}

#[test]
fn document_view_spans_are_utf16_and_in_bounds() {
    for (path, source) in inputs() {
        let json = serde_json::to_value(view::document(&source, true)).unwrap();
        let len = utf16_len(&source);
        let mut all = Vec::new();
        spans(&json, &mut all);
        for (start, end) in all {
            assert!(
                start <= end && end <= len,
                "{path:?}: span {start}..{end} of {len}"
            );
        }
        // Tokens tile the source exactly: the editor overlay relies on it.
        let mut cursor = 0;
        for token in json["tokens"].as_array().unwrap() {
            assert_eq!(token["span"][0].as_u64().unwrap(), cursor, "{path:?}");
            cursor = token["span"][1].as_u64().unwrap();
        }
        assert_eq!(cursor, len, "{path:?}");
        assert_eq!(
            json["tree"]["span"],
            serde_json::json!([0, len]),
            "{path:?}"
        );
        assert_eq!(json["lossless"], true, "{path:?}");
        assert_eq!(json["stats"]["chars"].as_u64().unwrap(), len, "{path:?}");
    }
}

#[test]
fn document_view_has_the_keys_the_page_reads() {
    let json = serde_json::to_value(view::document(&example("app-sandbox.sb"), false)).unwrap();
    for key in [
        "stats",
        "lossless",
        "complete",
        "version",
        "tokens",
        "diagnostics",
        "rules",
        "dynamics",
        "families",
        "tree",
    ] {
        assert!(json.get(key).is_some(), "missing {key}");
    }
    let diagnostic = &json["diagnostics"][0];
    for key in ["severity", "code", "message", "span"] {
        assert!(diagnostic.get(key).is_some(), "diagnostic lacks {key}");
    }
    let rule = &json["rules"][0];
    for key in [
        "effect",
        "default",
        "span",
        "signature",
        "operations",
        "filters",
        "modifiers",
    ] {
        assert!(rule.get(key).is_some(), "rule lacks {key}");
    }
}

#[test]
fn emoji_offsets_count_utf16_units() {
    let source = "(allow file-read* (literal \"/😀/é\"))\n(allow nope)";
    let json = serde_json::to_value(view::document(source, false)).unwrap();
    let second = &json["rules"][1]["span"];
    let start = source.find("(allow nope)").unwrap();
    let expected = source[..start].encode_utf16().count() as u64;
    assert_eq!(second[0].as_u64().unwrap(), expected);
    assert_eq!(
        expected,
        start as u64 - 3,
        "😀 is 4 bytes / 2 units, é 2 / 1"
    );
}

fn codes(name: &str) -> Vec<String> {
    view::document(&example(name), false)
        .diagnostics
        .iter()
        .map(|d| d.code.to_string())
        .collect()
}

#[test]
fn examples_show_what_their_comments_promise() {
    let app = codes("app-sandbox.sb");
    for code in [
        "lint.home-path",
        "lint.plain-string-regex",
        "ops.unknown-operation",
    ] {
        assert!(
            app.iter().any(|c| c == code),
            "app-sandbox lacks {code}: {app:?}"
        );
    }

    let renderer = view::document(&example("renderer.sb"), false);
    assert!(!renderer.complete);
    assert!(renderer.dynamics.len() >= 5);

    let broken = view::document(&example("broken.sb"), false);
    assert!(broken.diagnostics.iter().any(|d| d.severity == "error"));
    assert!(broken.lossless);

    assert!(codes("formatting-mess.sb").is_empty());
}

#[test]
fn format_view_keeps_every_invariant_on_every_input() {
    for (path, source) in inputs() {
        for style in Style::iter() {
            for width in [20, 60, 100] {
                let options = FormatOptions::default()
                    .with_style(style)
                    .with_indent(2)
                    .with_width(width);
                let view = view::format_view(&source, options);
                assert!(view.idempotent, "{path:?} {style}@{width}");
                assert!(view.tokens_preserved, "{path:?} {style}@{width}");
                assert!(view.rules_preserved, "{path:?} {style}@{width}");
            }
        }
    }
}

#[test]
fn formatting_mess_changes_and_settles() {
    let source = example("formatting-mess.sb");
    let options = FormatOptions::default()
        .with_style(Style::Canonical)
        .with_indent(2)
        .with_width(80);
    let first = view::format_view(&source, options);
    assert!(first.changed);
    let second = view::format_view(&first.output, options);
    assert!(!second.changed);
}

#[test]
fn diff_of_the_examples_increases_privilege() {
    let json = serde_json::to_value(view::diff_view(
        &example("diff-before.sb"),
        &example("diff-after.sb"),
    ))
    .unwrap();
    assert_eq!(json["privilege"], "increased");
    assert_eq!(json["added"].as_array().unwrap().len(), 1);
    assert_eq!(json["removed"][0]["signature"], "(deny network*)");
    assert_eq!(json["changed"].as_array().unwrap().len(), 2);
    assert_eq!(json["unchanged"], 2);

    let same = view::diff_view(&example("diff-before.sb"), &example("diff-before.sb"));
    assert!(same.added.is_empty() && same.removed.is_empty() && same.changed.is_empty());
}

#[test]
fn probe_answers_the_app_sandbox_questions() {
    let source = example("app-sandbox.sb");
    let cases = [
        (
            "file-read-data",
            "/usr/lib/libSystem.B.dylib",
            Verdict::Allow,
        ),
        ("file-read-metadata", "/anything", Verdict::Allow),
        ("file-write-data", "/private/tmp/scratch", Verdict::Allow),
        // `(deny default)` decides once the require-not excludes the file.
        ("file-write-data", "/private/tmp/notes.lock", Verdict::Deny),
        ("file-write-data", "/etc/passwd", Verdict::Deny),
        ("mach-lookup", "com.apple.lsd.mapdb", Verdict::Allow),
        // The allow rule misspells the operation (`mach-lokup`).
        (
            "mach-lookup",
            "com.apple.windowserver.active",
            Verdict::Deny,
        ),
        ("sysctl-read", "kern.osversion", Verdict::Allow),
    ];
    for (operation, subject, expected) in cases {
        let view = probe(&source, operation, subject);
        assert_eq!(view.verdict, expected, "{operation} {subject}");
        if let Some(index) = view.deciding {
            assert!(view.trace[index].applies);
        }
    }
}

#[test]
fn probe_is_undetermined_on_parameters() {
    let view = probe(
        &example("renderer.sb"),
        "file-read-data",
        "/Applications/X.app/a",
    );
    assert!(view.partial);
    assert_eq!(view.verdict, Verdict::Undetermined);
}

#[test]
fn quote_view_shows_literals_or_why_not() {
    let json = serde_json::to_value(view::quote_view("a\u{85}")).unwrap();
    for literal in ["string", "regex", "verbatim"] {
        assert_eq!(json[literal]["text"], Value::Null);
        assert_eq!(json[literal]["error"], "control character U+0085 at byte 1");
    }

    let json = serde_json::to_value(view::quote_view(r#"say "hi" \."#)).unwrap();
    assert_eq!(json["string"]["text"], r#""say \"hi\" \\.""#);
    assert_eq!(json["regex"]["text"], r#""say \"hi\" \\.""#);
    assert_eq!(json["verbatim"]["text"], r#""say \"hi\" \\\\\\.""#);
    assert_eq!(json["string"]["error"], Value::Null);
}

#[test]
fn registry_names_are_unique() {
    let registry = view::registry_view();
    assert!(registry.operations.len() > 100);
    let mut names: Vec<&str> = registry.operations.iter().map(|o| o.name).collect();
    names.sort_unstable();
    names.dedup();
    assert_eq!(names.len(), registry.operations.len());
    assert!(registry.filters.iter().any(|f| f.name == "subpath"));
}

#[test]
fn fuzz_batch_serializes_failures_for_the_page() {
    // An input nothing breaks: the batch is empty but complete.
    let batch = sbpl_wasm::fuzz::run(&example("app-sandbox.sb"), 1, 0, 30);
    let json = serde_json::to_value(&batch).unwrap();
    assert_eq!(json["checked"], 30);
    assert_eq!(json["failures"], serde_json::json!([]));
    assert_eq!(
        json["invariants"],
        serde_json::json!([
            "lossless",
            "idempotent",
            "tokens-preserved",
            "rules-preserved"
        ])
    );
    // A failure's shape, as the page renders it.
    let failure = sbpl_check::Failure {
        case: 4,
        input: "(".into(),
        violations: vec![sbpl_check::Violation {
            invariant: sbpl_check::Invariant::Idempotent,
            setting: sbpl_check::Setting::all().next(),
        }],
    };
    assert_eq!(
        serde_json::to_value(failure).unwrap(),
        serde_json::json!({
            "case": 4,
            "input": "(",
            "violations": [{"invariant": "idempotent", "setting": "preserve@20"}]
        })
    );
}

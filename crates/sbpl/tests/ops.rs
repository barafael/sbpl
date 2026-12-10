use sbpl::ops::registry::ArgKind;
use sbpl::ops::{
    analyze, decode_plain_body, decode_regex_body, quote, quote_regex, try_quote, DynamicKind,
    Effect, Family, ValueKind,
};

const PROFILE: &str = r#"
(version 1)
(deny default)
(allow file-read*
  (subpath "/usr/lib")
  (literal "/etc/hosts"))
(allow (with message "before") mach-lookup (global-name "com.apple.x"))
(allow file-write* (subpath "/tmp") (with report))
(delegate (with report) file-read-data (literal "/d"))
(import "base.sb")
(define home (param "HOME"))
(define (read-path s) (string-append home "/" s))
"#;

#[test]
fn extracts_rules_operations_filters_and_modifiers() {
    let tree = sbpl::parse(PROFILE);
    let analysis = analyze(&tree);
    assert_eq!(analysis.rules.len(), 5);
    assert!(analysis.has_rule(Effect::Deny, true));
    assert!(!analysis.complete());

    let first = &analysis.rules[1];
    assert_eq!(first.effect, Effect::Allow);
    assert_eq!(first.operations.len(), 1);
    assert_eq!(first.operations[0].name, "file-read*");
    assert_eq!(first.operations[0].family(), Family::File);
    assert_eq!(first.filters.len(), 2);
    assert_eq!(first.filters[0].name, "subpath");
    assert_eq!(first.modifiers.len(), 0);

    let before = &analysis.rules[2];
    assert_eq!(before.modifiers[0].name, "message");
    assert_eq!(before.operations[0].name, "mach-lookup");

    let after = &analysis.rules[3];
    assert_eq!(after.modifiers[0].name, "report");

    let delegate = &analysis.rules[4];
    assert_eq!(delegate.effect, Effect::Delegate);

    assert_eq!(analysis.version.as_ref().unwrap().value, "1");
    assert!(analysis
        .dynamics
        .iter()
        .any(|d| d.kind == DynamicKind::Import));
    assert!(analysis
        .dynamics
        .iter()
        .any(|d| d.kind == DynamicKind::Define));
    assert!(analysis
        .dynamics
        .iter()
        .any(|d| d.kind == DynamicKind::Param));
}

#[test]
fn nested_combinators_are_preserved() {
    let source = r#"(deny default)
(allow file-read* (require-all (subpath "/a") (require-not (literal "/b"))))"#;
    let analysis = analyze(&sbpl::parse(source));
    let filter = &analysis.rules[1].filters[0];
    assert_eq!(filter.name, "require-all");
    assert_eq!(filter.nested.len(), 2);
    assert_eq!(filter.nested[1].name, "require-not");
    assert_eq!(filter.nested[1].nested[0].name, "literal");
    assert!(filter.signature().contains("(subpath \"/a\")"));
}

#[test]
fn default_rules_and_empty_rules_are_distinguished() {
    let analysis = analyze(&sbpl::parse("(deny default) (allow)"));
    assert!(analysis.rules[0].default);
    assert_eq!(analysis.rules[0].operations.len(), 0);
    assert!(analysis
        .diagnostics
        .iter()
        .any(|d| d.code == sbpl::DiagnosticCode::EmptyRule));
}

#[test]
fn signature_is_order_insensitive_within_a_rule() {
    let a = analyze(&sbpl::parse(
        r#"(allow file-read* (subpath "/a") (literal "/b"))"#,
    ));
    let b = analyze(&sbpl::parse(
        r#"(allow file-read* (literal "/b") (subpath "/a"))"#,
    ));
    assert_eq!(a.rules[0].signature(), b.rules[0].signature());
}

#[test]
fn string_values_keep_raw_and_decoded_forms() {
    let analysis = analyze(&sbpl::parse(
        r#"(allow file-read* (literal "/a\tb") (regex #"^/a\.b$"))"#,
    ));
    let filters = &analysis.rules[0].filters;
    let ValueKind::String(plain) = &filters[0].args[0].kind else {
        panic!("expected plain string")
    };
    assert_eq!(plain.decoded, "/a\tb");
    assert_eq!(plain.raw, "\"/a\\tb\"");
    let ValueKind::Regex(regex) = &filters[1].args[0].kind else {
        panic!("expected regex")
    };
    assert_eq!(regex.decoded, "^/a\\.b$");
}

#[test]
fn canonical_quoting_roundtrips() {
    for sample in [
        "",
        "plain",
        "with \"quotes\"",
        "back\\slash",
        "tab\tnewline\n",
        "ünïcode",
    ] {
        let quoted = quote(sample);
        let body = quoted
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap();
        assert_eq!(decode_plain_body(body), sample, "sample: {sample:?}");
    }
}

#[test]
fn try_quote_rejects_control_characters() {
    assert!(try_quote("ok").is_ok());
    let error = try_quote("bell\u{7}").unwrap_err();
    assert_eq!(error.character, '\u{7}');
}

#[test]
fn regex_quoting_doubles_backslashes() {
    assert_eq!(quote_regex("^/a\\.b$"), "#\"^/a\\\\.b$\"");
    let body = quote_regex("^/a\\.b$")
        .strip_prefix("#\"")
        .and_then(|s| s.strip_suffix('"'))
        .unwrap()
        .to_string();
    assert_eq!(decode_regex_body(&body), "^/a\\.b$");
}

#[test]
fn registry_contains_corpus_operations() {
    for name in ["file-read*", "file-write*", "mach-lookup", "global-name"] {
        // `global-name` is a filter, not an operation.
        if name == "global-name" {
            assert!(sbpl::ops::registry::lookup_filter(name).is_some());
            continue;
        }
        assert!(
            sbpl::ops::registry::lookup_operation(name).is_some(),
            "missing operation {name}"
        );
    }
    assert_eq!(
        sbpl::ops::registry::lookup_filter("target").unwrap().kind,
        ArgKind::Int
    );
    assert_eq!(
        sbpl::ops::registry::lookup_filter("vnode-type")
            .unwrap()
            .kind,
        ArgKind::String
    );
    assert_eq!(sbpl::ops::registry::family_of("file-read*"), Family::File);
    assert_eq!(sbpl::ops::registry::family_of("mach-lookup"), Family::Mach);
    assert_eq!(
        sbpl::ops::registry::family_of("ipc-posix-shm*"),
        Family::Ipc
    );
}

#[test]
fn dynamic_constructs_are_reported_once() {
    let source = r#"(let ((v (param "HOME"))) (when c (import "y.sb")))"#;
    let analysis = analyze(&sbpl::parse(source));
    let kinds: Vec<_> = analysis.dynamics.iter().map(|d| d.head.as_str()).collect();
    assert_eq!(kinds, ["let", "when", "import", "param"]);

    let mut spans: Vec<_> = analysis.dynamics.iter().map(|d| d.span).collect();
    spans.sort();
    spans.dedup();
    assert_eq!(spans.len(), analysis.dynamics.len());
}

#[test]
fn nested_dynamics_in_fixture_profile_have_no_duplicates() {
    let analysis = analyze(&sbpl::parse(PROFILE));
    let mut keys: Vec<_> = analysis
        .dynamics
        .iter()
        .map(|d| (d.head.clone(), d.span))
        .collect();
    let total = keys.len();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), total);
}

fn quoted_body(text: &str) -> String {
    let quoted = quote(text);
    quoted[1..quoted.len() - 1].to_string()
}

#[test]
fn control_characters_roundtrip_through_hex_escapes() {
    for code in (0x00..=0x1f).chain([0x7f]) {
        let ch = char::from_u32(code).unwrap();
        for sample in [
            format!("{ch}"),
            format!("a{ch}b"),
            format!("{ch};"),
            format!("{ch}41"),
        ] {
            assert_eq!(
                decode_plain_body(&quoted_body(&sample)),
                sample,
                "code {code:#04x}, sample {sample:?}"
            );
        }
    }
}

#[test]
fn hex_escapes_decode_with_optional_terminator() {
    assert_eq!(decode_plain_body("\\x41"), "A");
    assert_eq!(decode_plain_body("\\x41;"), "A");
    assert_eq!(decode_plain_body("\\x41;;"), "A;");
    assert_eq!(decode_plain_body("\\x7f"), "\u{7f}");
    assert_eq!(decode_plain_body("\\x4"), "x4");
    assert_eq!(decode_plain_body("\\x"), "x");
    assert_eq!(decode_plain_body("\\xg1"), "xg1");
    assert_eq!(decode_plain_body("\\x4é"), "x4é");
    assert_eq!(decode_regex_body("\\x41"), "\\x41");
}

/// `#;` comments out the next datum; the analysis must not see it.
#[test]
fn datum_comments_are_not_rule_parts() {
    let source = "(#;x allow #;network* file-read* #;(literal \"/x\") (subpath \"/a\" #;\"/b\") #;(with report))\n\
                  (#;(version 2) version 1)";
    let analysis = analyze(&sbpl::parse(source));
    assert_eq!(analysis.rules.len(), 1);
    let rule = &analysis.rules[0];
    assert_eq!(rule.effect, Effect::Allow);
    let names: Vec<&str> = rule.operations.iter().map(|o| o.name.as_str()).collect();
    assert_eq!(names, ["file-read*"]);
    assert_eq!(rule.filters.len(), 1);
    assert_eq!(rule.filters[0].args.len(), 1);
    assert!(rule.modifiers.is_empty());
    assert_eq!(rule.signature(), "allow file-read* (subpath \"/a\")");
    assert_eq!(
        analysis.version.as_ref().map(|v| v.value.as_str()),
        Some("1")
    );
}

#[test]
fn dynamic_constructs_are_recognised_by_head() {
    use DynamicKind as K;
    for (head, kind) in [
        ("import", K::Import),
        ("define", K::Define),
        ("define-syntax", K::Define),
        ("lambda", K::Lambda),
        ("let*", K::Let),
        ("param", K::Param),
        ("macro", K::Macro),
        ("set!", K::Assignment),
        ("when", K::Conditional),
        ("string-append", K::StringAppend),
    ] {
        let analysis = analyze(&sbpl::parse(&format!("({head} x)")));
        let kinds: Vec<_> = analysis.dynamics.iter().map(|d| d.kind).collect();
        assert_eq!(kinds, [kind], "{head}");
        assert_eq!(analysis.dynamic_of(kind).count(), 1);
        let other = if kind == K::Import { K::Let } else { K::Import };
        assert_eq!(analysis.dynamic_of(other).count(), 0);
    }
}

#[test]
fn rules_inside_begin_count() {
    let analysis = analyze(&sbpl::parse("(begin (allow signal) (begin (deny signal)))"));
    assert_eq!(analysis.rules.len(), 2);
    assert!(analysis.complete());
}

#[test]
fn signatures_render_every_kind_of_value() {
    let source = "(allow sysctl-read signal signal \
        (foo \"a\\\"b\" #\"x.y\" atom 'q (call 1 (2 3)) () (\"s\" \"t\") (require-not (literal \"/z\"))) \
        (with message \"m\" 4))";
    let analysis = analyze(&sbpl::parse(source));
    let rule = &analysis.rules[0];
    assert_eq!(
        rule.signature(),
        "allow signal sysctl-read \
         (foo \"a\\\"b\" #\"x.y\" atom 'q (call 1 (2 3)) () (\"s\" \"t\") (require-not (literal \"/z\"))) \
         (with message \"m\" 4)"
    );
    assert_eq!(rule.modifiers[0].signature(), "message \"m\" 4");
    let args = &rule.filters[0].args;
    assert_eq!(args[4].signature(), "(call 1 (2 3))");
    let strings: Vec<_> = args.iter().map(|a| a.as_str()).collect();
    assert_eq!(
        strings[..5],
        [Some("a\"b"), Some("x.y"), Some("atom"), None, None]
    );
    assert_eq!(args.iter().filter(|a| a.is_regex()).count(), 1);
    assert_eq!(args.iter().filter(|a| a.is_plain_string()).count(), 1);
    assert_eq!(
        sbpl::ops::render_rule(rule).split(" (foo").next(),
        Some("(allow sysctl-read signal signal")
    );
}

#[test]
fn wildcards_and_combinators_are_told_apart() {
    let analysis = analyze(&sbpl::parse(
        "(allow file-read* signal (require-any (literal \"/a\")) (literal \"/b\"))",
    ));
    let rule = &analysis.rules[0];
    let wildcards: Vec<_> = rule.operations.iter().map(|o| o.wildcard()).collect();
    assert_eq!(wildcards, [true, false]);
    let combinators: Vec<_> = rule.filters.iter().map(|f| f.is_combinator()).collect();
    assert_eq!(combinators, [true, false]);
}

#[test]
fn quoting_helpers_agree_on_what_needs_escaping() {
    use sbpl::ops::{needs_escaping, quote_path};
    for (text, quoted) in [
        ("", "\"\""),
        ("/a b;é", "\"/a b;é\""),
        ("\"", "\"\\\"\""),
        ("\\", "\"\\\\\""),
    ] {
        assert_eq!(quote(text), quoted);
        assert_eq!(quote_path(text).as_deref(), Ok(quoted));
        assert_eq!(
            needs_escaping(text),
            quoted.len() > text.len() + 2,
            "{text:?}"
        );
    }
    for control in ('\0'..' ').chain(['\u{7f}']) {
        let text = control.to_string();
        assert!(needs_escaping(&text));
        assert!(quote(&text).starts_with("\"\\"), "{control:?} is escaped");
        assert_eq!(quote_path(&text).unwrap_err().character, control);
    }
    assert!(!needs_escaping("\u{80}"));
}

#[test]
fn registry_lookups_and_families() {
    use sbpl::ops::registry as reg;
    assert!(!reg::filters().is_empty() && !reg::modifiers().is_empty());
    for modifier in reg::modifiers() {
        assert!(reg::is_known_modifier(modifier.name));
        assert!(reg::lookup_modifier(modifier.name).is_some_and(|m| m.name == modifier.name));
    }
    assert!(reg::is_known_modifier("send-signal"));
    assert!(!reg::is_known_modifier("nonsense"));
    for name in ["subpath", "require-any"] {
        assert!(reg::is_known_filter(name), "{name}");
    }
    assert!(!reg::is_known_filter("nonsense"));
    for (name, family) in [
        ("file*", Family::File),
        ("file-read*", Family::File),
        ("mach*", Family::Mach),
        ("mach-lookup", Family::Mach),
        ("ipc-posix-shm", Family::Ipc),
        ("iokit-open", Family::Iokit),
        ("sysctl*", Family::Sysctl),
        ("syscall-unix", Family::Syscall),
        ("process-fork", Family::Process),
        ("network*", Family::Network),
        ("socket-option-set", Family::Network),
        ("system-socket", Family::System),
        ("filesystem", Family::Other),
        ("signal", Family::Other),
    ] {
        assert_eq!(reg::family_of(name), family, "{name}");
    }
}

/// Suggestions are the known names within two edits, nearest first.
#[test]
fn suggestions_are_bounded_by_edit_distance() {
    use sbpl::ops::registry::{suggest_filter, suggest_operation};
    for typo in [
        "mach-lookup",   // exact
        "mach-lookupx",  // insertion
        "mach-lokup",    // deletion
        "mach-lookap",   // substitution
        "mahc-lookup",   // transposition: two edits
        "xxmach-lookup", // two insertions
        "ch-lookup",     // two deletions
    ] {
        assert_eq!(suggest_operation(typo, 1), ["mach-lookup"], "{typo}");
    }
    for far in ["xxxmach-lookup", "h-lookup", "xxxh-lookup", ""] {
        assert!(!suggest_operation(far, 9).contains(&"mach-lookup"), "{far}");
    }
    assert_eq!(suggest_filter("subpth", 1), ["subpath"]);
    assert!(
        suggest_operation("file-read-dat", 9).len() >= suggest_operation("file-read-dat", 1).len()
    );
}

//! `Analysis::decide` on small profiles. `seatbelt.rs` holds what real Macs
//! answered.

use sbpl::decide::Verdict;

struct Answer {
    verdict: Verdict,
    fallback: Verdict,
}

fn decide(source: &str, operation: &str, subject: &str) -> Answer {
    let analysis = sbpl::ops::analyze(&sbpl::parse(source));
    let decision = analysis.decide(operation, subject);
    Answer {
        verdict: decision.verdict,
        fallback: decision.fallback,
    }
}

const PROFILE: &str = r#"(version 1)
(deny default)
(allow file-read* (subpath "/usr/lib") (literal "/etc/hosts"))
(deny file-read-data (regex #"\.secret$"))
(allow mach-lookup (global-name "com.apple.x"))
(allow file-write* (require-all (subpath "/tmp") (require-not (literal "/tmp/locked"))))
(allow network-outbound (remote unix-socket (path-literal "/var/run/x")))
"#;

fn verdict(operation: &str, subject: &str) -> Verdict {
    decide(PROFILE, operation, subject).verdict
}

#[cfg(feature = "regex")]
#[test]
fn strongest_applicable_rule_decides() {
    assert_eq!(
        verdict("file-read-data", "/usr/lib/libz.dylib"),
        Verdict::Allow
    );
    assert_eq!(
        verdict("file-read-data", "/usr/lib/key.secret"),
        Verdict::Deny
    );
    assert_eq!(
        verdict("file-read-metadata", "/usr/lib/key.secret"),
        Verdict::Allow
    );
    assert_eq!(verdict("file-read-data", "/usr/libexec/x"), Verdict::Deny);
    assert_eq!(verdict("file-read-data", "/etc/hosts"), Verdict::Allow);
}

#[test]
fn case_counts_in_names_but_not_in_paths() {
    let verdict =
        |filter: &str, subject: &str| decide(&format!("(allow x {filter})"), "x", subject).verdict;
    use Verdict::{Allow, ImplicitDeny, Undetermined};
    for (filter, subject, expected) in [
        (r#"(literal "/a/B")"#, "/A/b", Allow),
        (r#"(subpath "/a/B/")"#, "/A/b/c", Allow),
        (r#"(subpath "/a/B")"#, "/A/bc", ImplicitDeny),
        (r#"(prefix "/a/B")"#, "/A/bc", Allow),
        #[cfg(feature = "regex")]
        (r##"(regex #"^/a/[B]$")"##, "/A/b", Allow),
        #[cfg(feature = "regex")]
        (r##"(regex #"^/a.b$")"##, "/a\nb", Allow),
        (r#"(global-name "com.x")"#, "com.X", ImplicitDeny),
        #[cfg(feature = "regex")]
        (r##"(global-name-regex #"com.x")"##, "com.X", ImplicitDeny),
        // Outside ASCII it is not known well enough.
        (r#"(literal "/é")"#, "/é", Allow),
        (r#"(literal "/é")"#, "/É", Undetermined),
        (r#"(literal "/é")"#, "/e\u{301}", Undetermined),
        (r#"(subpath "/STRASSE")"#, "/straße/a", Undetermined),
        #[cfg(feature = "regex")]
        (r##"(regex #"/é$")"##, "/É", Undetermined),
        (r#"(literal "/é")"#, "/è", ImplicitDeny),
        #[cfg(feature = "regex")]
        (r##"(regex #"/é$")"##, "/è", ImplicitDeny),
    ] {
        assert_eq!(verdict(filter, subject), expected, "{filter} {subject}");
    }
}

#[test]
fn names_and_combinators() {
    assert_eq!(verdict("mach-lookup", "com.apple.x"), Verdict::Allow);
    assert_eq!(verdict("mach-lookup", "com.apple.y"), Verdict::Deny);
    assert_eq!(verdict("file-write-data", "/tmp/a"), Verdict::Allow);
    assert_eq!(verdict("file-write-data", "/tmp/locked"), Verdict::Deny);
}

#[test]
fn unknown_filters_make_the_verdict_undetermined() {
    let view = decide(PROFILE, "network-outbound", "/var/run/x");
    assert_eq!(view.verdict, Verdict::Undetermined);
    assert_eq!(view.fallback, Verdict::Deny);
}

#[test]
fn no_rule_means_implicit_deny() {
    assert_eq!(
        decide("(version 1)", "file-read-data", "/").verdict,
        Verdict::ImplicitDeny
    );
}

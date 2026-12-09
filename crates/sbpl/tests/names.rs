//! String forms of public enums: strum derives, docs and parsing agree.

use std::str::FromStr;

use sbpl::diff::Privilege;
use sbpl::ops::registry::{ArgKind, Family};
use sbpl::ops::{try_quote, DynamicKind, Effect};
use sbpl::syntax::{DiagnosticCode, QuoteKind, Severity, TokenKind};
use strum::IntoEnumIterator;

#[test]
fn every_diagnostic_code_is_documented_and_parses_back() {
    let docs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/diagnostics.md"),
    )
    .unwrap();
    for code in DiagnosticCode::iter() {
        let name = code.as_str();
        assert_eq!(code.to_string(), name);
        assert_eq!(DiagnosticCode::from_str(name), Ok(code));
        assert!(
            docs.contains(&format!("`{name}`")),
            "{name} missing from docs"
        );
    }
}

#[test]
fn string_forms_match_the_published_names() {
    assert_eq!(Severity::Warning.as_str(), "warning");
    assert_eq!(TokenKind::Str.as_str(), "string");
    assert_eq!(TokenKind::QuasiQuote.as_str(), "quasiquote");
    assert_eq!(TokenKind::UnquoteSplicing.as_str(), "unquote-splicing");
    assert_eq!(QuoteKind::UnquoteSplicing.marker(), ",@");
    assert_eq!(Family::Iokit.as_str(), "iokit");
    assert_eq!(ArgKind::Int.as_str(), "int");
    assert_eq!(Effect::Delegate.as_str(), "delegate");
    assert_eq!(DynamicKind::Assignment.as_str(), "set!");
    assert_eq!(DynamicKind::StringAppend.as_str(), "string-append");
    assert_eq!(Privilege::Mixed.to_string(), "mixed");
    assert_eq!(Effect::from_str("deny"), Ok(Effect::Deny));
}

#[test]
fn quote_error_is_an_error_with_a_message() {
    let err = try_quote("a\u{7}").unwrap_err();
    let as_error: &dyn std::error::Error = &err;
    assert_eq!(as_error.to_string(), "control character U+0007 at byte 1");
}

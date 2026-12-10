//! WebAssembly bindings to [sbpl](https://github.com/barafael/sbpl), for the
//! online playground.
//!
//! Every export returns JSON text that the page parses; spans in it are
//! UTF-16 `[start, end)` pairs. The views and checks are plain functions in
//! the modules, so native tests run them without a browser.

pub mod fuzz;
pub mod highlight;
pub mod offsets;
pub mod probe;
pub mod view;

use std::error::Error as _;
use std::str::FromStr;

use sbpl::format::{FormatOptions, Style};
use serde::Serialize;
use wasm_bindgen::prelude::*;

#[derive(Debug, thiserror::Error)]
pub enum PlaygroundError {
    #[error("unknown format style `{name}`")]
    Style {
        name: String,
        #[source]
        source: strum::ParseError,
    },
    #[error("cannot serialize the result")]
    Serialize(#[from] serde_json::Error),
}

/// The error and its source chain, as the message of a JS `Error`.
/// (wasm-bindgen's blanket `From<E: Error>` would keep only the outer message.)
fn js_error(err: PlaygroundError) -> JsError {
    let mut message = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    JsError::new(&message)
}

fn json(value: &impl Serialize) -> Result<String, JsError> {
    serde_json::to_string(value)
        .map_err(PlaygroundError::from)
        .map_err(js_error)
}

#[wasm_bindgen(start)]
pub fn start() {
    console_error_panic_hook::set_once();
}

/// Crate versions, for the footer.
#[wasm_bindgen]
pub fn version() -> String {
    sbpl::VERSION.to_string()
}

/// Tokens, CST, diagnostics (syntax + lint), rules and statistics.
#[wasm_bindgen]
pub fn analyze(source: &str, include_info: bool) -> Result<String, JsError> {
    json(&view::document(source, include_info))
}

/// Syntax classes, as `[{ kind, span }]`.
#[wasm_bindgen]
pub fn highlight(source: &str) -> Result<String, JsError> {
    json(&highlight::highlight_view(source))
}

/// Format with the given style, plus the formatter's invariants on this input.
#[wasm_bindgen]
pub fn format(source: &str, style: &str, indent: u32, width: u32) -> Result<String, JsError> {
    let style = Style::from_str(style)
        .map_err(|source| PlaygroundError::Style {
            name: style.to_string(),
            source,
        })
        .map_err(js_error)?;
    let options = FormatOptions {
        style,
        indent: indent.clamp(1, 16) as usize,
        width: width.max(1) as usize,
    };
    json(&view::format_view(source, options))
}

/// Rule-level diff and privilege direction.
#[wasm_bindgen]
pub fn diff(old: &str, new: &str) -> Result<String, JsError> {
    json(&view::diff_view(old, new))
}

/// Would `operation` on `subject` (a path or a name) be allowed?
#[wasm_bindgen]
pub fn probe(source: &str, operation: &str, subject: &str) -> Result<String, JsError> {
    json(&probe::probe(source, operation, subject))
}

/// The corpus-mined operation, filter and modifier registry.
#[wasm_bindgen]
pub fn registry() -> Result<String, JsError> {
    json(&view::registry_view())
}

/// Quote text as an SBPL string and regex literal.
#[wasm_bindgen]
pub fn quote(text: &str) -> Result<String, JsError> {
    json(&view::quote_view(text))
}

/// Decode the body of a string (`regex = false`) or regex literal.
#[wasm_bindgen]
pub fn decode(body: &str, regex: bool) -> String {
    if regex {
        sbpl::ops::decode_regex_body(body)
    } else {
        sbpl::ops::decode_plain_body(body)
    }
}

/// Run fuzz cases `start..start + count` of campaign `seed`.
#[wasm_bindgen]
pub fn fuzz(source: &str, seed: u64, start: u32, count: u32) -> Result<String, JsError> {
    json(&fuzz::run(source, seed, start, count))
}

/// The input of one fuzz case, to recover a case that trapped the module.
#[wasm_bindgen]
pub fn fuzz_input(source: &str, seed: u64, case: u32) -> String {
    fuzz::mutate(source, seed, case)
}

/// Invariant violations of one input (empty when it is fine).
#[wasm_bindgen]
pub fn check(source: &str) -> Result<String, JsError> {
    json(&fuzz::check(source))
}

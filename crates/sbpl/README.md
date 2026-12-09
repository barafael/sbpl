# sbpl (library)

Lossless syntax and operation toolkit for Apple Sandbox Profile Language.

```rust
use sbpl::{format::{format, FormatOptions, Style}, lint::{lint, LintOptions}, ops, parse};

let source = std::fs::read_to_string("profile.sb")?;
let tree = parse(&source);

// 1. Lossless syntax.
assert_eq!(tree.to_string(), source);
for diagnostic in &tree.diagnostics {
    eprintln!("{} at {:?}", diagnostic.message, diagnostic.span);
}

// 2. Typed operations (never evaluates Scheme).
let analysis = ops::analyze(&tree);
println!("{} rules, complete = {}", analysis.rules.len(), analysis.complete());
for rule in &analysis.rules {
    println!("{}", ops::render_rule(rule));
}

// 3. Lint and format.
let diagnostics = lint(&tree, &analysis, LintOptions::default());
let canonical = format(&tree, FormatOptions { style: Style::Canonical, indent: 2, width: 100 });
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Modules

| module | purpose |
| --- | --- |
| `syntax` | lexer, lossless CST, recursive-descent parser, spans, diagnostics |
| `ops` | rules, operations, filters, modifiers, values, registry, analysis |
| `lint` | stable diagnostic codes for operations and common mistakes |
| `format` | `preserve` and `canonical` styles |
| `diff` | order-insensitive structural rule diff |

## Guarantees

* **Total lexer/parser.** Any UTF-8 input is accepted; malformed input yields
  diagnostics and error nodes, not panics.
* **Byte-for-byte round-trip.** Every byte is in exactly one token and
  `SyntaxTree`'s `Display` (`to_string()`) concatenates tokens.
* **No evaluation.** `(param …)`, `(string-append …)`, `(import …)`, `define`,
  `lambda`, `let`, conditionals and macros are recorded as dynamic. Analysis is
  then explicitly marked incomplete.
* **No `unsafe`.** The crate is `#![forbid(unsafe_code)]`.
* **`no_std + alloc`.** Default feature `std` is not required by the library.

## Features

| feature | default | effect |
| --- | --- | --- |
| `std` | yes | `std::error::Error` for error types via `thiserror`/`strum`; the core types are `core`/`alloc` only |
| `serde` | no | derives `serde::Serialize` for spans, tokens, diagnostics; enums serialize as their `as_str()` strings |

```sh
cargo build -p sbpl --no-default-features
cargo build -p sbpl --no-default-features --features serde
```

## Registry

`ops::registry` exposes operation and filter metadata mined from the corpus.
Each entry carries an `observed` count and, for operations, the filters seen
with it. This is corpus evidence, not a specification of `libsandbox`
behaviour. Unknown names parse successfully and produce lint warnings.

`registry_data.rs` is generated:

```sh
cargo run -p xtask -- mine-corpus
```

## Scope

The crate does not resolve includes, expand macros, render templates, validate
regular expressions or claim that a profile is secure. See the workspace
README for the full scope and the corpus validation story.

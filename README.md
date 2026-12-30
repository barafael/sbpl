# sbpl

A Rust syntax toolkit for **Apple Sandbox Profile Language (SBPL)**, the
Scheme-like language used by `sandboxd` / `libsandbox` on macOS and iOS.

The project has two layers and one rule: **never invent semantics**.

* **Syntax layer** — a total, lossless lexer and concrete syntax tree. Any
  string parses without panicking, every byte belongs to exactly one token, and
  `tree.to_string()` reproduces the input exactly.
* **Operations layer** — typed rules (`allow` / `deny` / `delegate`), operations,
  filters and `(with …)` modifiers, plus analysis, linting, formatting and
  structural diffing. A rule inside `(with-filter F …)` gets `F` as part of each
  of its filters. It never evaluates Scheme and marks profiles with
  `import`, `define`, `param`, `string-append`, conditionals or macros as
  *partial*.

```text
sbpl/
├── crates/
│   ├── sbpl/        library: lexer, CST, parser, ops, lint, format, diff
│   ├── sbpl-cli/    binary `sbpl`
│   ├── sbpl-check/  invariant checks, mutation fuzzing, shrinking (tests)
│   └── xtask/       corpus census, validation, registry mining, fuzzing
├── wasm/            WebAssembly bindings for the playground
├── www/             the playground page and its tests
├── fixtures/        edge cases, fuzz regressions, license-clean corpus subset
├── docs/            reference grammar and notes
└── scripts/         CI and playground helpers
```

## Playground

`www/` is a static page over the library compiled to WebAssembly. Paste or
pick a profile and see its diagnostics with squiggles, the rules and a
per-family permission map, the lossless syntax tree, formatter output (with
its invariants checked live), a rule-level diff with privilege direction, a
"would this be allowed?" probe, string quoting, the mined registry, and an
in-browser mutation fuzzer running in a worker. The URL hash holds the
profile, so a link reproduces what you see.

```sh
scripts/build-playground.sh        # wasm32 build + wasm-bindgen into www/pkg
python3 -m http.server -d www      # any static server; open localhost:8000
```

The build needs the `wasm32-unknown-unknown` target and `wasm-bindgen-cli` at
the version `wasm/Cargo.toml` pins; `wasm-opt`, when installed, shrinks the
module. `.github/workflows/pages.yml` builds, tests and deploys it.

## Quick start (library)

```toml
[dependencies]
sbpl = "0.2"
```

```rust
use sbpl::{ops, parse};

let source = r#"
(version 1)
(deny default)
(allow file-read* (subpath "/usr/lib"))
"#;

let tree = parse(source);
assert_eq!(tree.to_string(), source);          // lossless
assert!(!tree.has_errors());

let analysis = ops::analyze(&tree);
assert_eq!(analysis.rules.len(), 2);
assert!(analysis.has_rule(ops::Effect::Deny, true));
assert!(analysis.complete());              // no dynamic constructs

for rule in &analysis.rules {
    println!("{}", ops::render_rule(rule));
}
```

The library depends only on `strum` (enum names) and `thiserror` (error
types), both without their default features. `serde` support for spans, token
kinds and diagnostics is behind the `serde` feature; enums serialize to the same
strings as their `as_str()`/`Display` forms (e.g. `"lex.unterminated-string"`).
The crate builds with `no_std + alloc` on Rust 1.81+:

```sh
cargo build -p sbpl --no-default-features
cargo build -p sbpl --no-default-features --features serde
```

## Quick start (CLI)

```sh
cargo install sbpl-cli
```

```sh
sbpl parse profile.sb                 # human summary
sbpl parse --json profile.sb          # sbpl.parse/1
sbpl parse --sexp profile.sb          # CST as an s-expression
sbpl parse --tokens profile.sb        # lossless token dump (TSV)

sbpl fmt profile.sb                   # preserve layout, normalize indentation
sbpl fmt --style canonical profile.sb # deterministic renderer
sbpl fmt --check --style canonical profile.sb  # exit 1 if it would change
sbpl fmt --write profile.sb

sbpl lint profile.sb                  # text diagnostics
sbpl lint --format json profile.sb    # sbpl.lint/1
sbpl lint --deny-warnings profile.sb  # warnings fail the run

sbpl explain --json profile.sb        # sbpl.analyze/1
sbpl diff old.sb new.sb               # structural, rule by rule
sbpl ops --list                       # mined operation registry
sbpl ops --lookup file-read*
sbpl ops --unregistered profile.sb

find . -name '*.sb' | sbpl batch --mode lint   # NDJSON, one process
```

Exit codes are stable: `0` clean, `1` diagnostics or changes, `2` usage or I/O
error, `141` output closed (as `head` does), the status of a program `SIGPIPE`
ends. Machine-readable output always includes a `schema` string
(`sbpl.parse/1`, `sbpl.analyze/1`, `sbpl.lint/1`, `sbpl.diff/1`,
`sbpl.format/1`, `sbpl.ops/1`, `sbpl.batch/1`).

`fmt --check` treats “not formatted” as a change. With no files, commands read
stdin; a path of `-` also means stdin.

## What “lossless” means

`sbpl::parse` returns a `SyntaxTree` with:

* the original `source` and a `Token` for every byte — including whitespace and
  comments;
* `SyntaxNode`s with byte spans for forms, lists, atoms, strings, regexes,
  quote markers, datum comments and directives;
* non-fatal `Diagnostic`s for malformed input.

`tree.to_string()` concatenates token text, so round-tripping is independent of
tree shape. Error recovery produces `Error` nodes instead of failing, which is
why the corpus can be parsed exhaustively even though a few extracted files are
intentionally invalid.

The parser has a depth cap (256). The deepest corpus file is 23.

## What the registry is (and is not)

`crates/sbpl/src/ops/registry_data.rs` is generated by
`cargo run -p xtask -- mine-corpus` from the corpus. For each operation and
filter it records the observed frequency and the filters seen with that
operation. This is **evidence**, not a specification:

* `observed` counts occurrences in the corpus, not kernel support.
* Filter/operation pairings are not exhaustive or authoritative.
* Names come from profiles across macOS/iOS versions and from tools that
  generate SBPL; some are project-specific.
* Unknown names are lint warnings, never parse errors.

`libsandbox` remains the authority for runtime behaviour. The toolkit does not
claim to model it.

## Formatting

* `preserve` (default) keeps the author's line breaks and only normalizes
  leading indentation. Lines inside multi-line tokens (strings, block
  comments) are left untouched.
* `canonical` is a deterministic renderer that is idempotent and
  token-preserving. Forms containing comments, and malformed forms, fall back
  to line-preserving layout so comments cannot be lost.

The formatter never evaluates or rewrites values; it only changes layout.
Formatting is checked by `xtask check-corpus` for token and rule preservation.

## Diffing

`diff` compares canonical rule signatures. The order of two rules
decides only if they name the same operation and both have filters or both have
none, so only a move past such a rule with another effect is reported as
reordered (`sbpl::ops::precedence` says which rule wins). It reports added,
removed, changed and reordered rules and a coarse privilege direction
(`increased`, `decreased`, `mixed`, `unchanged`). Filter-set changes on a paired
rule count toward the direction, and so does an `allow` rule gaining or losing
`(with no-sandbox)`; a pure replacement is `mixed`. This is a
review aid, not a kernel-semantics proof.

## Corpus and fixtures

The full corpus is kept outside this repository (15,318 unique documents,
~346 MB, 37 repositories). It is used for:

* mining the operation/filter registry;
* the exhaustive round-trip, parser-totality and formatter-idempotence gate.

`fixtures/corpus-lite/` contains 120 byte-identical, license-clean files with
provenance in `fixtures/SOURCES.tsv`, plus hand-written edge cases in
`fixtures/edge/`. See `fixtures/README.md`.

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p sbpl --no-default-features

# Corpus tools (--corpus defaults to $SBPL_CORPUS_DIR, then /home/rafael/sbpl-corpus/files)
cargo run -p xtask -- census
cargo run -p xtask -- check-corpus
cargo run -p xtask -- mine-corpus
cargo run -p xtask -- check-corpus --skip-fmt   # faster, syntax only

# Full-corpus test, gated by an environment variable
SBPL_CORPUS_DIR=/home/rafael/sbpl-corpus/files cargo test -p sbpl --test corpus

# Mutation fuzzing (sbpl-check): lossless, idempotent, token- and
# rule-preserving under every formatter setting; --save shrinks failures
cargo run --release -p xtask -- fuzz --seed 7 --cases 2000 --save fixtures/fuzz

# The playground: wasm crate tests, build, Node tests, headless Chromium
scripts/test-playground.sh

# Everything above that runs without the corpus
scripts/ci.sh

# Mutation testing: which changes to the library would no test notice?
# Copies the tree into $TMPDIR, so point that at a disk rather than a tmpfs
cargo mutants -p sbpl --test-package sbpl,sbpl-check,sbpl-cli -j 2
```

Test layers, from small to large:

* unit and integration tests per crate (`cargo test --workspace`);
* `fixtures/fuzz/`: every minimised fuzz failure, checked against every
  invariant by `crates/sbpl-check/tests/regressions.rs`;
* property tests over generated profiles (`crates/sbpl-check/tests/properties.rs`,
  `wasm/tests/properties.rs`): what a profile means has to survive printing,
  parsing, formatting and diffing (`PROPTEST_CASES=20000` digs deeper);
* CLI transcripts: every subcommand on every edge fixture
  (`crates/sbpl-cli/tests/golden/`; `SBPL_BLESS=1` regenerates them);
* `wasm/tests/highlight.rs`: the syntax classes the page colours code by;
* `wasm/tests/exports.rs`: every playground view on every example and
  fixture, as the JSON the page reads;
* `www/tests/*.test.mjs` (`node --test`): page helpers and the shipped
  module;
* `www/tests/e2e.mjs`: browser scenarios over the DevTools protocol, with no
  dependencies (`SBPL_E2E_SHOTS=DIR` saves a screenshot per scenario).

`xtask check-corpus` verifies, for every file:

1. the token stream covers each byte exactly once;
2. `to_string()` is byte-identical;
3. analysis never panics;
4. `canonical` and `preserve` are idempotent;
5. formatting preserves the non-trivia token sequence and the rule set.

## Scope and non-goals

* No Scheme interpreter, macro expansion, include resolution or template
  rendering.
* No claim that the registry is complete or that a profile is secure.
* No normalization pass over the corpus and no canonical fixtures beyond the
  formatter styles.
* No `unsafe` (`#![forbid(unsafe_code)]`).

## License

MIT OR Apache-2.0.

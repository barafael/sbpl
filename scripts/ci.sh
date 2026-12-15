#!/usr/bin/env bash
# Local CI for the sbpl workspace.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# The library must remain usable without std, with and without serde.
cargo build -p sbpl --no-default-features
cargo test -p sbpl --no-default-features
cargo build -p sbpl --no-default-features --features serde
cargo test -p sbpl --no-default-features --features serde

# A short mutation-fuzzing campaign over the fixtures (sbpl-check's tests
# hold the regressions; `xtask fuzz --cases N --seed S` runs longer ones).
cargo run -q --release -p xtask -- fuzz --cases 100

# The playground: wasm crate, page helpers, shipped module, browser.
if command -v wasm-bindgen >/dev/null && command -v node >/dev/null; then
    scripts/test-playground.sh
else
    echo "wasm-bindgen or node not found; skipping the playground tests"
fi

# The exhaustive corpus gate is opt-in because the corpus is not vendored.
# Release mode: debug takes about thirty minutes.
if [[ -n "${SBPL_CORPUS_DIR:-}" ]]; then
    cargo run -q --release -p xtask -- check-corpus --corpus "$SBPL_CORPUS_DIR"
else
    echo "SBPL_CORPUS_DIR not set; skipping xtask check-corpus"
fi

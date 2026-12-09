#!/usr/bin/env bash
# Local CI for the sbpl workspace.
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# The library must remain usable without std, with and without serde.
cargo build -p sbpl --no-default-features
cargo build -p sbpl --no-default-features --features serde

# The exhaustive corpus gate is opt-in because the corpus is not vendored.
if [[ -n "${SBPL_CORPUS_DIR:-}" ]]; then
    cargo run -p xtask -- check-corpus --corpus "$SBPL_CORPUS_DIR"
else
    echo "SBPL_CORPUS_DIR not set; skipping xtask check-corpus"
fi

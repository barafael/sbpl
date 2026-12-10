#!/usr/bin/env bash
# Test the playground: native tests of the wasm crate, a fresh wasm build,
# Node tests of the page helpers and the shipped module, and headless
# browser scenarios. The browser step is skipped when no Chromium is found
# (set CHROME=/path/to/chrome to choose one).
set -euo pipefail
cd "$(dirname "$0")/.."

cargo fmt --manifest-path wasm/Cargo.toml -- --check
cargo clippy --manifest-path wasm/Cargo.toml --all-targets -- -D warnings
cargo test --manifest-path wasm/Cargo.toml

scripts/build-playground.sh
node --test 'www/tests/*.test.mjs'

if [[ -n "${CHROME:-}" ]] || command -v chromium >/dev/null || command -v chromium-browser >/dev/null \
    || command -v google-chrome >/dev/null || command -v google-chrome-stable >/dev/null; then
    node www/tests/e2e.mjs
else
    echo "no Chromium found; skipping browser tests"
fi

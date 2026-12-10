#!/usr/bin/env bash
# Build the playground's WebAssembly module into www/pkg.
#
#   scripts/build-playground.sh
#
# The Node tests (www/tests) load the same files, so they test what ships.
# Needs the wasm32-unknown-unknown target and wasm-bindgen-cli at exactly the
# version wasm/Cargo.toml pins.
set -euo pipefail
cd "$(dirname "$0")/.."

pinned=$(sed -n 's/^wasm-bindgen = "=\(.*\)"/\1/p' wasm/Cargo.toml)
if ! command -v wasm-bindgen >/dev/null; then
    echo "wasm-bindgen not found; install it with: cargo install wasm-bindgen-cli --version $pinned" >&2
    exit 1
fi
have=$(wasm-bindgen --version | awk '{print $2}')
if [[ "$have" != "$pinned" ]]; then
    echo "wasm-bindgen $have does not match the pinned $pinned" >&2
    exit 1
fi

cargo build --manifest-path wasm/Cargo.toml --release --target wasm32-unknown-unknown
wasm=wasm/target/wasm32-unknown-unknown/release/sbpl_wasm.wasm
rm -rf www/pkg
wasm-bindgen --target web --no-typescript --out-dir www/pkg "$wasm"
# Optional: binaryen shrinks the module by ~40%.
if command -v wasm-opt >/dev/null; then
    wasm-opt -Os --strip-debug --strip-producers www/pkg/sbpl_wasm_bg.wasm -o www/pkg/sbpl_wasm_bg.wasm
fi

ls -l www/pkg/*.wasm

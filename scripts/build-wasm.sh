#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
rustup target add wasm32-unknown-unknown
cargo install wasm-pack --locked
wasm-pack build crates/julyses-wasm --target web --out-dir ../../browser/pkg --out-name julyses_wasm

#!/bin/sh
# Builds target/wasm32-wasip1/release/wasm_tcp_stats.wasm.
#
# Needs a Rust toolchain with the wasm32-wasip1 target:
#   rustup target add wasm32-wasip1
# RUST_HOME, when set, points at a self-contained rustup install
# (RUSTUP_HOME=$RUST_HOME/rustup, CARGO_HOME=$RUST_HOME/cargo), e.g. one made
# with: sh rustup-init.sh -y --no-modify-path --profile minimal --target wasm32-wasip1
set -eu
cd "$(dirname "$0")"
if [ -n "${RUST_HOME:-}" ]; then
	export RUSTUP_HOME="$RUST_HOME/rustup" CARGO_HOME="$RUST_HOME/cargo"
	PATH="$CARGO_HOME/bin:$PATH"
fi
cargo build --target wasm32-wasip1 --release
wasm=target/wasm32-wasip1/release/wasm_tcp_stats.wasm
echo "built $wasm"
sha256sum "$wasm"

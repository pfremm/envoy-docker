#!/bin/sh
# Builds target/release/libheader.so, the dynamic module of a catalog entry
# with module: header, and prints its path, sha256 and the newest glibc
# symbol version it needs. "./build.sh test" runs the unit tests instead.
#
# Needs a Rust toolchain and libclang (bindgen generates the SDK's bindings
# to Envoy's ABI header): on Debian/Ubuntu, apt-get install clang
# libclang-dev. LIBCLANG_PATH (a directory holding libclang.so) and
# BINDGEN_EXTRA_CLANG_ARGS (e.g. "-I$(gcc -print-file-name=include)" when
# libclang cannot find stddef.h) are passed through to bindgen.
# RUST_HOME, when set, points at a self-contained rustup install
# (RUSTUP_HOME=$RUST_HOME/rustup, CARGO_HOME=$RUST_HOME/cargo).
#
# ENVOY_VERSION, when set, must equal the SDK tag in Cargo.toml.
#
# Build on the glibc of the Envoy image or an older one: the official
# envoyproxy/envoy image is Ubuntu 22.04 (glibc 2.35). A module built on a
# newer distro may need symbols that glibc lacks, and Envoy then reports it
# as "not found in any search path".
set -eu
cd "$(dirname "$0")"
if [ -n "${RUST_HOME:-}" ]; then
	export RUSTUP_HOME="$RUST_HOME/rustup" CARGO_HOME="$RUST_HOME/cargo"
	PATH="$CARGO_HOME/bin:$PATH"
fi
. ./envoy-version.sh
if [ "${1:-}" = test ]; then
	exec cargo test --locked
fi
cargo build --release --locked
so=target/release/libheader.so
echo "built $so for Envoy $ENVOY_VERSION"
sha256sum "$so"
glibc=$(grep -ao 'GLIBC_[0-9][0-9.]*' "$so" | sort -uV | tail -n 1)
echo "needs glibc >= ${glibc#GLIBC_} (envoyproxy/envoy:v$ENVOY_VERSION has 2.35)"

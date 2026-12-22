# Sourced by build.sh and smoke.sh: sets ENVOY_VERSION to the Envoy release
# the module is built for, the tag of the SDK in Cargo.toml (its single
# source), and fails when ENVOY_VERSION is already set to another version.
sdk_version=$(sed -n 's/^envoy-proxy-dynamic-modules-rust-sdk = .*tag = "v\([0-9][0-9.]*\)".*/\1/p' Cargo.toml)
if [ -z "$sdk_version" ]; then
	echo "Cargo.toml: no envoy-proxy-dynamic-modules-rust-sdk dependency with tag = \"vX.Y.Z\"" >&2
	exit 1
fi
if [ -n "${ENVOY_VERSION:-}" ] && [ "${ENVOY_VERSION#v}" != "$sdk_version" ]; then
	echo "ENVOY_VERSION=${ENVOY_VERSION#v} but Cargo.toml builds against the Envoy v$sdk_version SDK:" >&2
	echo "  a module only works with the exact Envoy version whose SDK it was built against." >&2
	echo "  Set tag = \"v${ENVOY_VERSION#v}\" in Cargo.toml, run cargo update -p envoy-proxy-dynamic-modules-rust-sdk" >&2
	echo "  and update the Makefile's ENVOY_VERSION." >&2
	exit 1
fi
ENVOY_VERSION=$sdk_version

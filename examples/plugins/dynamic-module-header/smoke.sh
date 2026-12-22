#!/bin/sh
# Smoke-tests target/release/libheader.so (./build.sh first) in a real
# Envoy on loopback, configured the way envoy-control-plane configures a
# dynamic_module plugin: the filter installed disabled, wrapped in
# match_delegate, enabled per route by an empty ExtensionWithMatcherPerRoute,
# with a route's config in route metadata. It asserts that the header is
# added on the enabled route, carries the override on the override route,
# falls back to the default on a route with an invalid override, and is
# absent on a plain route. Exits non-zero on any failure; Envoy is always
# stopped.
#
# ENVOY_BIN is the Envoy binary to use; it must be exactly ENVOY_VERSION
# (Cargo.toml's SDK tag). Unset, the official release binary is downloaded
# into .envoy/ and its sha256 verified (known for 1.37.0 on x86_64; set
# ENVOY_SHA256 for anything else).
set -eu
cd "$(dirname "$0")"
. ./envoy-version.sh

so=target/release/libheader.so
if [ ! -f "$so" ]; then
	echo "$so not found: run ./build.sh first" >&2
	exit 1
fi

if [ -z "${ENVOY_BIN:-}" ]; then
	arch=$(uname -m)
	case "$arch" in
	x86_64) asset=envoy-$ENVOY_VERSION-linux-x86_64 ;;
	aarch64 | arm64) asset=envoy-$ENVOY_VERSION-linux-aarch_64 ;;
	*)
		echo "no Envoy release binary for $arch: set ENVOY_BIN" >&2
		exit 1
		;;
	esac
	sum=${ENVOY_SHA256:-}
	if [ -z "$sum" ] && [ "$asset" = envoy-1.37.0-linux-x86_64 ]; then
		sum=0a5729ee4e980d346ebcee80f18e7efe5232b91141bb4c776ec3adcca786e60c
	fi
	if [ -z "$sum" ]; then
		echo "no known sha256 for $asset: set ENVOY_SHA256 (or ENVOY_BIN)" >&2
		exit 1
	fi
	ENVOY_BIN=.envoy/$asset
	if ! echo "$sum  $ENVOY_BIN" | sha256sum -c --status 2>/dev/null; then
		mkdir -p .envoy
		echo "downloading $asset"
		curl -fsSL --retry 3 -o "$ENVOY_BIN.tmp" "https://github.com/envoyproxy/envoy/releases/download/v$ENVOY_VERSION/$asset"
		if ! echo "$sum  $ENVOY_BIN.tmp" | sha256sum -c --status; then
			echo "$asset: sha256 mismatch (want $sum)" >&2
			rm -f "$ENVOY_BIN.tmp"
			exit 1
		fi
		chmod +x "$ENVOY_BIN.tmp"
		mv "$ENVOY_BIN.tmp" "$ENVOY_BIN"
	fi
fi
# "<commit>/1.37.0/Clean/RELEASE/BoringSSL": the module only works with
# that exact version.
if ! "$ENVOY_BIN" --version | grep -q "/$ENVOY_VERSION/"; then
	echo "$ENVOY_BIN is not Envoy $ENVOY_VERSION: $("$ENVOY_BIN" --version | tr -s '\n' ' ')" >&2
	exit 1
fi

work=$(mktemp -d)
pid=
cleanup() {
	if [ -n "$pid" ]; then
		kill "$pid" 2>/dev/null || true
		wait "$pid" 2>/dev/null || true
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

# One route per case; the filter's name and metadata namespace are the
# control plane's (envoy.filters.http.dynamic_modules.<plugin>,
# envoy-control-plane.dynamic_modules/<filter_name>).
cat >"$work/bootstrap.yaml" <<'YAML'
static_resources:
  listeners:
  - name: smoke
    address: {socket_address: {address: 127.0.0.1, port_value: 0}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: smoke
          http_filters:
          - name: envoy.filters.http.dynamic_modules.banner
            disabled: true
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher
              extension_config:
                name: envoy.filters.http.dynamic_modules
                typed_config:
                  "@type": type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter
                  dynamic_module_config: {name: header}
                  filter_name: banner
                  filter_config:
                    "@type": type.googleapis.com/google.protobuf.StringValue
                    value: '{"header":"x-banner","value":"default"}'
          - name: envoy.filters.http.router
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router
          route_config:
            virtual_hosts:
            - name: smoke
              domains: ["*"]
              routes:
              - match: {path: /enabled}
                direct_response: {status: 200, body: {inline_string: enabled}}
                typed_per_filter_config:
                  envoy.filters.http.dynamic_modules.banner:
                    "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcherPerRoute
              - match: {path: /override}
                direct_response: {status: 200, body: {inline_string: override}}
                metadata:
                  filter_metadata:
                    envoy-control-plane.dynamic_modules:
                      banner: '{"header":"x-banner","value":"route"}'
                typed_per_filter_config:
                  envoy.filters.http.dynamic_modules.banner:
                    "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcherPerRoute
              - match: {path: /invalid-override}
                direct_response: {status: 200, body: {inline_string: invalid}}
                metadata:
                  filter_metadata:
                    envoy-control-plane.dynamic_modules:
                      banner: '{"header":"bad header","value":"x"}'
                typed_per_filter_config:
                  envoy.filters.http.dynamic_modules.banner:
                    "@type": type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcherPerRoute
              - match: {path: /plain}
                direct_response: {status: 200, body: {inline_string: plain}}
admin:
  address: {socket_address: {address: 127.0.0.1, port_value: 0}}
YAML

ENVOY_DYNAMIC_MODULES_SEARCH_PATH=$(pwd)/target/release \
	"$ENVOY_BIN" -c "$work/bootstrap.yaml" --disable-hot-restart --use-dynamic-base-id \
	--admin-address-path "$work/admin" --log-level warn --component-log-level dynamic_modules:info \
	>"$work/envoy.log" 2>&1 &
pid=$!

fail() {
	echo "FAIL: $*" >&2
	echo "--- envoy log:" >&2
	cat "$work/envoy.log" >&2
	exit 1
}

# Wait for the admin address, then for the listener's bound port.
port=
i=0
while [ $i -lt 100 ]; do
	kill -0 "$pid" 2>/dev/null || fail "envoy exited"
	if [ -s "$work/admin" ]; then
		port=$(curl -fsS "http://$(cat "$work/admin")/listeners" 2>/dev/null | sed -n 's/^smoke::127\.0\.0\.1:\([0-9][0-9]*\)$/\1/p')
		[ -n "$port" ] && break
	fi
	i=$((i + 1))
	sleep 0.1
done
[ -n "$port" ] || fail "envoy did not start listening"

# header PATH: the x-banner value of PATH's response ("" when absent).
header() {
	curl -fsS -o /dev/null -D - "http://127.0.0.1:$port$1" | tr -d '\r' | sed -n 's/^x-banner: //Ip'
}
expect() {
	got=$(header "$1") || fail "GET $1 failed"
	[ "$got" = "$2" ] || fail "GET $1: x-banner is '$got', want '$2'"
	echo "ok: GET $1 -> x-banner: '$got'"
}
expect /enabled default
expect /override route
expect /invalid-override default
expect /plain ""
grep -q "ignoring the route's config" "$work/envoy.log" || fail "the invalid override was not logged"
echo "smoke test passed: $so in Envoy $ENVOY_VERSION ($ENVOY_BIN)"

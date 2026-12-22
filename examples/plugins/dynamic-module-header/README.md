# dynamic-module-header: example Envoy dynamic module

A minimal Rust [Envoy dynamic module](https://www.envoyproxy.io/docs/envoy/v1.37.0/intro/arch_overview/advanced/dynamic_modules)
(a native HTTP filter, `libheader.so`) for envoy-control-plane's plugin
catalog. It adds one response header whose name and value come from its
config:

```json
{"header": "x-banner", "value": "hello"}
```

> **Security: a dynamic module is native code running unsandboxed inside the
> Envoy process**, with access to all of its memory: TLS private keys, SSO
> secrets, every request and response. A bug or a panic in it crashes Envoy.
> Envoy checks neither a signature nor a digest: mount the module directory
> read-only and only from a build you trust. Prefer a Wasm plugin unless you
> need native code. See [docs/LABELS.md "Dynamic modules (native code)"](../../../docs/LABELS.md#dynamic-modules-native-code).

It honors the per-route config contract: the catalog's default config is the
filter config (parsed and validated once; an invalid one is refused, which
Envoy reports as `Failed to initialize dynamic module` and keeps the previous
config). A router's merged config (the default with its `plugin.config` label
merged over it) is a JSON string the control plane writes to route metadata
`filter_metadata["envoy-control-plane.dynamic_modules"][<filter_name>]`; the
module reads it with the SDK's `get_metadata_string(Route, namespace,
filter_name)`. The key is the **filter_name** (the catalog's `filter_name`,
default the plugin name), because that is the name Envoy passes the module;
it never learns the plugin name. An override that does not parse or validate
is logged and the catalog default is used. Nothing on the request path can
panic.

## Build

```sh
sudo apt-get install clang libclang-dev   # bindgen needs libclang
make build                                # ./build.sh: cargo build --release --locked
make test                                 # cargo test: the config validation
make smoke                                # run it in a real Envoy 1.37.0
```

`build.sh` prints the module's path (`target/release/libheader.so`), its
sha256 and the newest glibc symbol version it needs. `RUST_HOME=/path/to/rust
./build.sh` uses a self-contained rustup install (`$RUST_HOME/rustup`,
`$RUST_HOME/cargo`). `LIBCLANG_PATH` (the directory holding `libclang.so`) and
`BINDGEN_EXTRA_CLANG_ARGS` (e.g. `-I$(gcc -print-file-name=include)` when
libclang cannot find `stddef.h`) are passed through to bindgen. CI builds with
Rust 1.98.1.

**glibc**: the official `envoyproxy/envoy` image is Ubuntu 22.04 (glibc 2.35).
Build on Ubuntu 22.04 or an older glibc, not on a newer distro: a module
needing a newer `GLIBC_x.y` symbol cannot load, and Envoy reports it exactly
like a missing file (`libheader.so not found in any search path`).

`smoke.sh` uses `ENVOY_BIN`, or downloads the official
`envoy-1.37.0-linux-x86_64` release binary into `.envoy/` (sha256 verified),
and checks it is exactly Envoy 1.37.0. It starts Envoy on loopback with a
static bootstrap configured like the control plane does (the filter disabled
and wrapped in `match_delegate`, enabled per route, a route config in
metadata) and asserts with curl: the default header on the enabled route,
the override on the override route, the default (and a log line) on a route
with an invalid override, and no header on a plain route.

The Envoy version is single-sourced: `Cargo.toml` pins the SDK to tag
`v1.37.0` (and `Cargo.lock` to its commit), the Makefile's `ENVOY_VERSION`
must match, and `build.sh`/`smoke.sh` fail when `ENVOY_VERSION` is set to
anything else.

## Use

Mount the directory holding `libheader.so` read-only into the Envoy container
and point `ENVOY_DYNAMIC_MODULES_SEARCH_PATH` at it. Envoy finds a module by
name only: `$ENVOY_DYNAMIC_MODULES_SEARCH_PATH/lib<module>.so` (one directory;
Envoy's working directory when unset), then the dynamic linker's standard
paths. Pin the Envoy image to the exact version (`envoyproxy/envoy:v1.37.0`,
not `v1.37-latest`).

```yaml
# docker-compose.yml
services:
  envoy:
    image: envoyproxy/envoy:v1.37.0
    environment:
      ENVOY_DYNAMIC_MODULES_SEARCH_PATH: /etc/envoy/modules
    volumes:
      - ./modules:/etc/envoy/modules:ro
  envoy-control-plane:
    environment:
      ENVOY_VERSION: "1.37.0"
      PLUGINS_CONFIG_PATH: /etc/envoy-control-plane/plugins.yaml
```

```yaml
# plugins.yaml (PLUGINS_CONFIG_PATH)
plugins:
  - name: banner
    kind: dynamic_module
    module: header              # libheader.so
    envoy_version: "1.37.0"     # must equal ENVOY_VERSION
    failure_mode: closed        # 500 on its routes while the module cannot load
    config: {header: x-banner, value: default}
```

```yaml
# container labels: enable it on a router, with a per-router override
envoy.http.routers.app.middlewares: banner
envoy.http.middlewares.banner.plugin.name: banner
envoy.http.middlewares.banner.plugin.config: '{"value":"app"}'
```

## Upgrading the module

Envoy keeps a loaded library for as long as any config uses it: replacing
`libheader.so` (even by a rename) and pushing the config again keeps running
the **old** code, and overwriting the file in place (it is mmapped by the
running Envoy) can crash Envoy. To roll out new code without a restart, build
it under a new name and switch the catalog entry to it:

1. Set `[lib] name = "header_v2"` in `Cargo.toml` and build: `libheader_v2.so`.
2. Copy it into the module directory next to the old one.
3. Change the entry to `module: header_v2`. The control plane only sends a
   new ECDS resource: Envoy swaps the filter in place, with no listener
   change and no failed request.
4. Remove `libheader.so` once nothing uses it (or at the next Envoy restart).

An Envoy restart also picks up new code under the same name.

## Moving to another Envoy version

A module only works with the exact Envoy version whose SDK it was built
against. Envoy 1.37.0 refuses a module built for another ABI (reported as
`not found in any search path`); from 1.37.1 on Envoy only logs a warning
("Dynamic module ABI version ... is deprecated") and loads it anyway, though
the ABI changed between 1.37.0 and 1.37.1, so a mismatched module may
misbehave or crash Envoy. To move to Envoy X.Y.Z:

1. Set `tag = "vX.Y.Z"` in `Cargo.toml`, run `cargo update -p
   envoy-proxy-dynamic-modules-rust-sdk`, set the Makefile's `ENVOY_VERSION`
   (and the smoke test's Envoy sha256 via `ENVOY_SHA256`), adapt the code to
   SDK changes, and build under a new module name (see above).
2. Set `envoy_version: "X.Y.Z"` on the entry and `ENVOY_VERSION=X.Y.Z` on the
   control plane, and run Envoy `vX.Y.Z` with the new module mounted. While
   they disagree the control plane rejects the entry (and its routers), and
   it logs an error for every Envoy reporting another version than
   `ENVOY_VERSION`.

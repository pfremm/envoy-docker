# wasm-header: example proxy-wasm plugin

A minimal Rust [proxy-wasm](https://github.com/proxy-wasm/proxy-wasm-rust-sdk)
HTTP plugin for envoy-control-plane's plugin catalog. It adds one response
header whose name and value come from its config:

```json
{"header": "x-plugin-test", "value": "hello"}
```

It honors the per-route config contract (see docs/LABELS.md "Plugins (Wasm, ext_proc)"):
a router's merged config, written by the control plane to route metadata
`filter_metadata["envoy-control-plane.plugins"][<plugin name>]`, wins over the
catalog default passed as the plugin configuration.

## Build

```sh
rustup target add wasm32-wasip1   # once
./build.sh                        # cargo build --target wasm32-wasip1 --release
```

`RUST_HOME=/path/to/rust ./build.sh` uses a self-contained rustup install
(`$RUST_HOME/rustup`, `$RUST_HOME/cargo`) instead of the one on `PATH`. The
module is `target/wasm32-wasip1/release/wasm_header.wasm`; `build.sh` prints
its sha256 for a `url` source.

## Use

```yaml
# plugins.yaml (PLUGINS_CONFIG_PATH)
plugins:
  - name: wasm-header
    kind: wasm
    source: {path: /etc/envoy/plugins/wasm_header.wasm}   # mounted into Envoy
    config: {header: x-plugin-test, value: default}
```

```yaml
# container labels
envoy.http.routers.app.middlewares: banner
envoy.http.middlewares.banner.plugin.name: wasm-header
envoy.http.middlewares.banner.plugin.config: '{"value":"app"}'
```

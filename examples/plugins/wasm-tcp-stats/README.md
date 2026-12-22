# wasm-tcp-stats: example proxy-wasm network plugin

A minimal Rust [proxy-wasm](https://github.com/proxy-wasm/proxy-wasm-rust-sdk)
NETWORK (TCP) plugin for envoy-control-plane's plugin catalog. It never
changes or delays traffic. It counts each connection's bytes in both
directions and, when the connection ends, logs one info line:

```
wasm-tcp-stats: tag=db source=10.0.0.5:51234 sni=mail.example.com rx=123 tx=456
```

`rx` is the bytes received from the client, `tx` the bytes sent to it, `sni`
the TLS server name the client asked for (`-` without one; characters other
than `[A-Za-z0-9.-_*]` are logged as `?`). It also counts into
`tcp_stats.<tag>.connections`, `tcp_stats.<tag>.rx_bytes` and
`tcp_stats.<tag>.tx_bytes`, which Envoy shows as
`wasmcustom.tcp_stats.<tag>.*`. A tag's counters are defined on first use;
after 256 distinct tags in a Wasm VM, connections with a new tag are counted
under the default config's tag (the log line keeps the connection's tag).

Its config names the tag, `^[a-z0-9_-]{1,32}$`, default `tcp`; other fields
are refused:

```json
{"tag": "db"}
```

One plugin instance serves every TCP router using the plugin, so the plugin
configuration is only the catalog entry's default `config`. Config
precedence, per connection (resolved when it opens):

1. the router's merged config: when a router has a `plugin.config` label,
   envoy-control-plane sets the catalog's default config with the label merged
   over it (a JSON object string) as connection filter state, from an earlier
   filter in the router's chain, under the key
   `envoy-control-plane.plugins.<plugin name>`. The plugin reads property
   `["filter_state", "envoy-control-plane.plugins.<plugin name>"]`, its own
   name being property `["plugin_name"]`;
2. the plugin configuration (the catalog entry's default `config`).

An invalid default config is logged and refused, so Envoy rejects the plugin
update. An invalid router config only logs one warning per connection, and
that connection uses the default config: a label must never be able to make
Envoy refuse the plugin's config, which would block updates for every other
router.

## Build

```sh
rustup target add wasm32-wasip1   # once
./build.sh                        # cargo build --target wasm32-wasip1 --release
cargo test                        # unit tests of the config, tags and log line, native
```

`RUST_HOME=/path/to/rust ./build.sh` uses a self-contained rustup install
(`$RUST_HOME/rustup`, `$RUST_HOME/cargo`) instead of the one on `PATH`. The
module is `target/wasm32-wasip1/release/wasm_tcp_stats.wasm`; `build.sh`
prints its sha256 for a `url` source.

## Use

```yaml
# plugins.yaml (PLUGINS_CONFIG_PATH)
plugins:
  - name: tcp-stats
    kind: wasm
    layer: network
    source: {path: /etc/envoy/plugins/wasm_tcp_stats.wasm}   # mounted into Envoy
    failure_mode: open
    config: {tag: tcp}
```

```yaml
# container labels
envoy.tcp.routers.db.middlewares: dbstats
envoy.tcp.middlewares.dbstats.plugin.name: tcp-stats
envoy.tcp.middlewares.dbstats.plugin.config: '{"tag":"db"}'
```

Router `db`'s connections then carry filter state
`envoy-control-plane.plugins.tcp-stats` = `{"tag":"db"}` and count into
`wasmcustom.tcp_stats.db.*`; those of routers using `tcp-stats` without a
`plugin.config` label count into `wasmcustom.tcp_stats.tcp.*`.

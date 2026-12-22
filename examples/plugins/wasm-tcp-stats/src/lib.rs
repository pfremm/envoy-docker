//! wasm-tcp-stats: a minimal proxy-wasm NETWORK (TCP) plugin for
//! envoy-docker's plugin catalog. It never changes or delays traffic; it
//! counts each connection's bytes in both directions and, when the
//! connection ends, logs one info line:
//!
//!   wasm-tcp-stats: tag=db source=10.0.0.5:51234 sni=mail.example.com rx=123 tx=456
//!
//! rx is the bytes from the client, tx the bytes to it; sni is "-" without
//! one. It also counts into tcp_stats.<tag>.connections, .rx_bytes and
//! .tx_bytes (Envoy shows them as wasmcustom.tcp_stats.<tag>.*), defining
//! each tag's counters on first use, for at most 256 tags per VM (later
//! tags are counted under the default config's tag). Config: {"tag": "db"}
//! (default "tcp").
//!
//! One plugin instance serves every TCP router using the plugin, so the
//! plugin configuration is only the catalog entry's default config.
//! Config precedence, per connection (resolved in on_new_connection):
//!  1. the router's merged config, which envoy-docker sets as connection
//!     filter state (key "envoy-control-plane.plugins.<plugin name>", a JSON
//!     object string; the plugin name is property ["plugin_name"]) with an
//!     earlier filter in the chain when the router has a plugin.config label:
//!     the catalog's default config with the label merged over it;
//!  2. the plugin configuration (the catalog entry's default config).
//!
//! An invalid default config is refused (on_configure returns false). An
//! invalid router config is logged once per connection as a warning and the
//! default used instead: a label must never make Envoy refuse the plugin's
//! config, which would block updates for every other router.

// Natively only the tests use it.
#[cfg_attr(not(target_arch = "wasm32"), allow(dead_code))]
mod config;

#[cfg(target_arch = "wasm32")]
mod filter;

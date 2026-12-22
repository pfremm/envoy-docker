//! The proxy-wasm contexts. Only built for wasm32: the hostcalls are Wasm
//! imports and proxy_wasm::main! defines a `main` symbol, which would clash
//! with the native test harness.

use std::cell::RefCell;
use std::rc::Rc;

use proxy_wasm::hostcalls;
use proxy_wasm::traits::{Context, RootContext, StreamContext};
use proxy_wasm::types::{Action, ContextType, LogLevel, MetricType, PeerType};

use crate::config::{filter_state_key, sanitize_sni, stats_line, Config, Tags};

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root::new()) });
}}

/// A tag's counters.
struct Counters {
    connections: Option<u32>,
    rx_bytes: Option<u32>,
    tx_bytes: Option<u32>,
}

impl Counters {
    fn define(tag: &str) -> Rc<Counters> {
        let define = |name: &str| {
            let name = format!("tcp_stats.{tag}.{name}");
            match hostcalls::define_metric(MetricType::Counter, &name) {
                Ok(id) => Some(id),
                Err(status) => {
                    log(
                        LogLevel::Error,
                        &format!("wasm-tcp-stats: cannot define {name}: {status:?}"),
                    );
                    None
                }
            }
        };
        Rc::new(Counters {
            connections: define("connections"),
            rx_bytes: define("rx_bytes"),
            tx_bytes: define("tx_bytes"),
        })
    }
}

fn increment(metric: Option<u32>, by: usize) {
    if let Some(id) = metric {
        if by > 0 {
            hostcalls::increment_metric(id, by as i64).ok();
        }
    }
}

fn log(level: LogLevel, msg: &str) {
    hostcalls::log(level, msg).ok();
}

/// A property's value; None when absent or unreadable. (Context's
/// get_property panics on a hostcall failure, so the hostcall is used.)
fn property(path: Vec<&str>) -> Option<Vec<u8>> {
    hostcalls::get_property(path)
        .ok()
        .flatten()
        .filter(|v| !v.is_empty())
}

/// One root serves every TCP router using the plugin.
struct Root {
    /// The plugin configuration (the catalog entry's default config).
    default: Option<Rc<Config>>,
    /// The filter state key of the routers' merged configs; None when the
    /// plugin name is unknown.
    key: Option<Rc<str>>,
    tags: Rc<RefCell<Tags<Rc<Counters>>>>,
}

impl Root {
    fn new() -> Root {
        Root {
            default: None,
            key: None,
            tags: Rc::new(RefCell::new(Tags::new())),
        }
    }
}

impl Context for Root {}

impl RootContext for Root {
    fn on_configure(&mut self, _size: usize) -> bool {
        let raw = self.get_plugin_configuration().unwrap_or_default();
        match Config::parse(&raw) {
            Ok(c) => {
                self.default = Some(Rc::new(c));
                self.key = property(vec!["plugin_name"])
                    .map(|name| filter_state_key(&String::from_utf8_lossy(&name)).into());
                if self.key.is_none() {
                    log(
                        LogLevel::Warn,
                        "wasm-tcp-stats: no plugin name, so no router configs: using the default config only",
                    );
                }
                true
            }
            Err(err) => {
                log(
                    LogLevel::Error,
                    &format!("wasm-tcp-stats: refusing the plugin configuration: {err}"),
                );
                false
            }
        }
    }

    fn create_stream_context(&self, _context_id: u32) -> Option<Box<dyn StreamContext>> {
        Some(Box::new(Conn {
            default: self.default.clone()?,
            key: self.key.clone(),
            tags: self.tags.clone(),
            tag: None,
            counters: None,
            source: None,
            sni: None,
            rx: 0,
            tx: 0,
            logged: false,
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::StreamContext)
    }
}

struct Conn {
    default: Rc<Config>,
    key: Option<Rc<str>>,
    tags: Rc<RefCell<Tags<Rc<Counters>>>>,
    /// The effective config's tag and its counters, once resolved.
    tag: Option<String>,
    counters: Option<Rc<Counters>>,
    source: Option<Vec<u8>>,
    sni: Option<Vec<u8>>,
    rx: u64,
    tx: u64,
    logged: bool,
}

impl Conn {
    /// Reads the properties not read yet, while the connection is alive:
    /// they may be gone once it is closed.
    fn read_properties(&mut self) {
        if self.source.is_none() {
            self.source = property(vec!["source", "address"]);
        }
        if self.sni.is_none() {
            self.sni = property(vec!["connection", "requested_server_name"]);
        }
    }

    fn source(&self) -> String {
        match &self.source {
            Some(s) => String::from_utf8_lossy(s).into_owned(),
            None => "-".into(),
        }
    }

    /// Resolves the effective config, once: the router's merged config
    /// from filter state, else the default. An invalid router config is
    /// logged (once, as this runs once) and the default used.
    fn resolve(&mut self) -> Rc<Counters> {
        if let Some(c) = &self.counters {
            return c.clone();
        }
        let router = self
            .key
            .as_deref()
            .and_then(|key| property(vec!["filter_state", key]));
        let (config, err) = Config::resolve(router.as_deref(), &self.default);
        if let Some(err) = err {
            log(
                LogLevel::Warn,
                &format!(
                    "wasm-tcp-stats: source={} invalid router config in filter state {}: {err}; using the default config",
                    self.source(),
                    self.key.as_deref().unwrap_or_default(),
                ),
            );
        }
        let counters = self
            .tags
            .borrow_mut()
            .get(&config.tag, &self.default.tag, Counters::define);
        self.tag = Some(config.tag);
        self.counters = Some(counters.clone());
        counters
    }

    /// Logs the connection's line, once.
    fn finish(&mut self) {
        if self.logged {
            return;
        }
        self.logged = true;
        self.read_properties();
        self.resolve();
        let sni = sanitize_sni(self.sni.as_deref().unwrap_or_default());
        log(
            LogLevel::Info,
            &stats_line(
                self.tag.as_deref().unwrap_or_default(),
                &self.source(),
                &sni,
                self.rx,
                self.tx,
            ),
        );
    }
}

impl Context for Conn {}

// Envoy passes the length of the buffer it hands the filter as data_size
// (the SDK forwards it unchanged). That buffer holds only new data as long
// as the filters after this one consume it, as tcp_proxy does; a later
// filter that stopped iteration without draining would make Envoy hand the
// same bytes again with the next read, and they would be counted twice.
// This filter always continues, so it never causes that itself.
impl StreamContext for Conn {
    fn on_new_connection(&mut self) -> Action {
        self.read_properties();
        increment(self.resolve().connections, 1);
        Action::Continue
    }

    fn on_downstream_data(&mut self, data_size: usize, _end_of_stream: bool) -> Action {
        self.rx += data_size as u64;
        increment(self.resolve().rx_bytes, data_size);
        self.read_properties();
        Action::Continue
    }

    fn on_upstream_data(&mut self, data_size: usize, _end_of_stream: bool) -> Action {
        self.tx += data_size as u64;
        increment(self.resolve().tx_bytes, data_size);
        Action::Continue
    }

    // Envoy ends a Wasm network filter's context when the downstream
    // connection closes (local or remote close event): it calls
    // on_downstream_close, then on_done, on_log and on_delete, once. An
    // upstream close alone (seen as end_of_stream on upstream data) ends
    // nothing until the downstream closes too. The line is written at the
    // first of those callbacks; on_log is a fallback.
    fn on_downstream_close(&mut self, _peer_type: PeerType) {
        self.finish();
    }

    fn on_log(&mut self) {
        self.finish();
    }
}

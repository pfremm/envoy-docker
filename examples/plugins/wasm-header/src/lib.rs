//! wasm-header: a minimal proxy-wasm HTTP plugin for envoy-docker's plugin
//! catalog. It adds one response header whose name and value come from the
//! plugin config: {"header": "x-plugin-test", "value": "hello"}.
//!
//! Config precedence, per request:
//!  1. the route's merged config, which envoy-docker writes to route metadata
//!     (filter_metadata["envoy-control-plane.plugins"][<plugin name>], a JSON string)
//!     when a router enables the plugin: the catalog's default config with
//!     the router's plugin.config label merged over it;
//!  2. the plugin configuration (the catalog entry's default config).

use proxy_wasm::traits::{Context, HttpContext, RootContext};
use proxy_wasm::types::{Action, ContextType, LogLevel};
use serde::Deserialize;

const METADATA_NAMESPACE: &str = "envoy-control-plane.plugins";

#[derive(Clone, Debug, Default, Deserialize)]
struct Config {
    #[serde(default)]
    header: String,
    #[serde(default)]
    value: String,
}

impl Config {
    fn parse(bytes: &[u8]) -> Option<Config> {
        serde_json::from_slice(bytes).ok()
    }
}

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| -> Box<dyn RootContext> { Box::new(Root::default()) });
}}

#[derive(Default)]
struct Root {
    config: Config,
}

impl Context for Root {}

impl RootContext for Root {
    fn on_configure(&mut self, _size: usize) -> bool {
        match self.get_plugin_configuration() {
            Some(bytes) => match Config::parse(&bytes) {
                Some(c) => {
                    self.config = c;
                    true
                }
                None => {
                    proxy_wasm::hostcalls::log(LogLevel::Error, "wasm-header: plugin configuration is not valid JSON").ok();
                    false
                }
            },
            None => true,
        }
    }

    fn create_http_context(&self, _context_id: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Filter { defaults: self.config.clone() }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

struct Filter {
    defaults: Config,
}

impl Filter {
    /// The route's merged config from route metadata, if any.
    fn route_config(&self) -> Option<Config> {
        let name = self.get_property(vec!["plugin_name"])?;
        let name = String::from_utf8(name).ok()?;
        let raw = self.get_property(vec![
            "xds",
            "route_metadata",
            "filter_metadata",
            METADATA_NAMESPACE,
            &name,
        ])?;
        Config::parse(&raw)
    }
}

impl Context for Filter {}

impl HttpContext for Filter {
    fn on_http_response_headers(&mut self, _num_headers: usize, _end_of_stream: bool) -> Action {
        let cfg = self.route_config().unwrap_or_else(|| self.defaults.clone());
        if !cfg.header.is_empty() {
            self.set_http_response_header(&cfg.header, Some(&cfg.value));
        }
        Action::Continue
    }
}

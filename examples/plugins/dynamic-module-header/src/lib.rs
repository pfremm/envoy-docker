//! header: an example Envoy dynamic module (native HTTP filter) for
//! envoy-control-plane's plugin catalog. It adds one response header whose
//! name and value come from its config, `{"header": "x-banner", "value":
//! "hello"}`.
//!
//! The module runs inside the Envoy process: a panic or a crash here takes
//! Envoy down, so nothing on the request path may unwrap, expect or panic.
//!
//! Per-route contract (docs/LABELS.md "Dynamic modules"): the catalog's
//! default config is the filter config, parsed once when Envoy creates the
//! filter config (refusing it NACKs the update, so the previous config
//! keeps serving). A router's merged config (the catalog default with its
//! plugin.config label merged over it) is a JSON string in route metadata,
//! namespace `envoy-control-plane.dynamic_modules`, key = the filter_name
//! Envoy passes the module. An invalid one is logged and the catalog
//! default is used.

use std::sync::Arc;

use envoy_proxy_dynamic_modules_rust_sdk::*;

mod config;

use config::HeaderConfig;

/// The route metadata namespace carrying the routers' merged configs.
const METADATA_NAMESPACE: &str = "envoy-control-plane.dynamic_modules";

declare_init_functions!(init, new_http_filter_config_fn);

/// Called once when Envoy loads the library.
fn init() -> bool {
    true
}

/// Called (on Envoy's main thread) for each filter config: returning None
/// refuses it, which Envoy reports as "Failed to initialize dynamic module".
fn new_http_filter_config_fn<EC: EnvoyHttpFilterConfig, EHF: EnvoyHttpFilter>(
    _envoy: &mut EC,
    filter_name: &str,
    filter_config: &[u8],
) -> Option<Box<dyn HttpFilterConfig<EHF>>> {
    match HeaderConfig::parse(filter_config) {
        Ok(default) => Some(Box::new(FilterConfig {
            filter_name: Arc::from(filter_name),
            default: Arc::new(default),
        })),
        Err(err) => {
            envoy_log_error!("header filter {filter_name}: refusing its config: {err}");
            None
        }
    }
}

/// A validated filter config, shared by every stream's filter.
struct FilterConfig {
    filter_name: Arc<str>,
    default: Arc<HeaderConfig>,
}

impl<EHF: EnvoyHttpFilter> HttpFilterConfig<EHF> for FilterConfig {
    fn new_http_filter(&self, _envoy: &mut EHF) -> Box<dyn HttpFilter<EHF>> {
        Box::new(Filter {
            filter_name: Arc::clone(&self.filter_name),
            default: Arc::clone(&self.default),
        })
    }
}

/// One stream's filter.
struct Filter {
    filter_name: Arc<str>,
    default: Arc<HeaderConfig>,
}

impl Filter {
    /// The route's config: its metadata override when present and valid,
    /// else the catalog default.
    fn route_config<EHF: EnvoyHttpFilter>(&self, envoy: &EHF) -> Arc<HeaderConfig> {
        let Some(raw) = envoy.get_metadata_string(
            abi::envoy_dynamic_module_type_metadata_source::Route,
            METADATA_NAMESPACE,
            &self.filter_name,
        ) else {
            return Arc::clone(&self.default);
        };
        match HeaderConfig::parse(raw.as_slice()) {
            Ok(c) => Arc::new(c),
            Err(err) => {
                envoy_log_warn!(
                    "header filter {}: ignoring the route's config ({err}), using the default",
                    self.filter_name
                );
                Arc::clone(&self.default)
            }
        }
    }
}

impl<EHF: EnvoyHttpFilter> HttpFilter<EHF> for Filter {
    fn on_response_headers(
        &mut self,
        envoy: &mut EHF,
        _end_of_stream: bool,
    ) -> abi::envoy_dynamic_module_type_on_http_filter_response_headers_status {
        let c = self.route_config(envoy);
        envoy.set_response_header(&c.header, c.value.as_bytes());
        abi::envoy_dynamic_module_type_on_http_filter_response_headers_status::Continue
    }
}

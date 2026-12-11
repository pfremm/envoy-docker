# Traefik parity capability matrix

This control plane deliberately keeps the `envoy.*` label namespace. The
entries below describe behavior rather than claiming wire-compatible
`traefik.*` labels.

| Capability | Status | Notes |
| --- | --- | --- |
| HTTP named entrypoints | Supported | Operator-configured via `HTTP_ENTRYPOINTS`; labels only select existing listeners. |
| HTTP default entrypoint list | Supported | `HTTP_DEFAULT_ENTRYPOINTS` publishes omitted routers on every listed entrypoint; singular `HTTP_DEFAULT_ENTRYPOINT` is a compatibility alias. |
| HTTP/TCP listener collision validation | Supported | Shared ports, including default HTTP/HTTPS ports, are rejected during startup. |
| HTTP router priority/conflicts | Supported | Conflicts are non-fatal; the deterministic explicit-priority, specificity, then router-name order selects a winner. |
| TCP HostSNI exact/catch-all | Supported | Exact SNI and `*`, raw TCP, TLS passthrough, and explicit conflict validation are covered by tests. |
| Retry attempts | Supported | `attempts` counts the initial request; Envoy receives `attempts-1` retries. Values are positive and incomplete policies are rejected. |
| Per-router tracing | Supported | Route-level sampling and operation-name overrides are emitted when configured. |
| Per-router access logging | Supported | Every HTTP connection manager logs per `ACCESS_LOG_MODE` (`opt-in` default, `all`, `off`) to `ACCESS_LOG_PATH` (stdout default, stderr or a file in the Envoy container) as `ACCESS_LOG_FORMAT` (`text`/`json`); `.accesslog=true\|false` opts a router in/out via route metadata and a CEL filter, so toggling it changes only RDS. Fixed field set: no credentials, cookies or query strings. TCP routers are not logged. |
| Docker service/network replicas | Supported | Compatible definitions merge endpoints deterministically; conflicting service shape/network definitions are rejected without dropping unrelated routers. |
| Docker weighted services | Supported | Indexed definitions are sorted and validated; cycles and malformed children are isolated to referencing routers. |
| Listener-stable middleware changes | Supported | The HTTPS filter chain is fixed; routers using middlewares or SSO change only RDS/CDS/EDS, so open connections (WebSockets included) are not drained. Remaining listener triggers: operator config, `ipstrategy`, a new non-default `compress` setting, a new `basicauth.headerfield`. |
| Mixed BasicAuth / compress coverage | Supported | BasicAuth, compression and gRPC-Web apply only to routes that reference them; routes with different compress settings or BasicAuth header fields coexist. |
| Docker health status filtering | Supported | Containers whose HEALTHCHECK is `starting` or `unhealthy` contribute no endpoints (HTTP services, legacy routers, TCP services); their labels still define routers/services. A service with no healthy replica keeps its route with an empty endpoint set (HTTP 503, TCP close), unlike Traefik's default `allowEmptyServices=false`. Only EDS changes on a health flip. Per-container opt-out: `envoy.docker.ignorehealth=true`. |
| Docker event-driven reload | Supported | Only lifecycle actions (start, die, stop, kill, destroy, rename, update, pause, unpause, health_status) rescan; healthcheck `exec_*` events are ignored. Bursts are debounced (`DOCKER_EVENT_DEBOUNCE`, default 300ms, capped at 10x) and `RESYNC_INTERVAL` remains as a fallback. |
| Snapshot versioning | Supported | Versions are a content hash of the resources; unchanged rebuilds are not re-pushed to Envoy. |
| Path normalization | Supported | Every generated HTTP connection manager sets `normalize_path`, `merge_slashes` and `path_with_escaped_slashes_action` (`PATH_ESCAPED_SLASHES_ACTION`, default `unescape_and_redirect`), so `//admin`, `/%61dmin`, `/x/../admin` and `/admin%2F...` cannot slip past a path-scoped router's policies onto a catch-all router. `keep_unchanged` is a documented unsafe opt-out. |
| Request header limits | Supported | Underscore header names are dropped (`HEADERS_WITH_UNDERSCORES_ACTION`), `REQUEST_HEADERS_TIMEOUT` (default 10s) answers header trickling with 408, `MAX_REQUEST_HEADERS_KB` (60) and `MAX_REQUEST_HEADERS_COUNT` (100) are explicit. Operator env only. |
| Downstream TLS policy | Supported | TLS 1.2-1.3 (`TLS_MIN_VERSION=1.3` for 1.3 only); TLS 1.2 limited to `TLS_CIPHER_SUITES` (default Mozilla intermediate ECDHE+AEAD), validated at startup. TLS 1.3 suites are not configurable in Envoy/BoringSSL. Upstream TLS unchanged. |
| HSTS | Supported | Global policy from `HSTS_MAX_AGE`/`HSTS_INCLUDE_SUBDOMAINS`/`HSTS_PRELOAD` (default `max-age=31536000; includeSubDomains`, `HSTS_MAX_AGE=0` off) on every HTTPS response, local replies included; per-router `headers.stsseconds`/`stsincludesubdomains`/`stspreload` (Traefik names) takes precedence, an upstream's own header wins over both, never two headers, never on the plain-HTTP redirect. `forcestsheader` is not supported. |
| xDS mTLS | Supported | Opt-in: `XDS_TLS_CERT_FILE`/`XDS_TLS_KEY_FILE`/`XDS_TLS_CLIENT_CA_FILE` (all or none, partial is a startup error) require a client certificate from the CA on the xDS gRPC port (TLS 1.2+, `h2`); files are validated at startup and re-read on change without a restart, a bad reload keeps the last good material. Envoy uses `envoy/bootstrap-mtls.yaml.tmpl`. Default stays plaintext with a startup warning. |
| Envoy admin binding | Supported | Both bootstrap templates bind admin to `127.0.0.1`; the example compose no longer publishes `9901`. Reach it from Envoy's network namespace (`docker run --rm --network container:<envoy> curlimages/curl`; the stock image has no curl) — see LABELS.md "Envoy admin"; exposing it is a deliberate template edit. |
| Docker socket proxy / non-root | Supported | Only `GET /_ping`, `/containers/json` and `/events` are used. The example compose reaches Docker through `tecnativa/docker-socket-proxy` on an internal network via `DOCKER_HOST`, and runs the control plane as `65532:65532`, read-only, all capabilities dropped. The image default stays root for direct socket mounts. |
| Plain named HTTP entrypoints | Not supported | Named HTTP listeners terminate TLS; the legacy HTTP port remains redirect-only. |
| Native `traefik.*` labels | Not supported | Use the documented `envoy.*` namespace. |

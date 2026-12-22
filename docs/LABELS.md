# Envoy label reference

This control plane reads routing intent from two places: Docker container
labels and an optional static YAML file. This document is the reference for
both.

## Docker labels

A container is only considered for routing when it opts in:

| Label | Required | Meaning |
| --- | --- | --- |
| `envoy.enable` | yes | Set to `"true"` to include the container. Any other value (or absence) means the container is ignored entirely. |
| `envoy.docker.ignorehealth` | no | Set to `"true"` to publish this container's endpoints even while its Docker HEALTHCHECK is `starting` or `unhealthy`. See [Docker HEALTHCHECK status](#docker-healthcheck-status). |

Each router is a group of labels sharing the prefix
`envoy.http.routers.<name>.`, where `<name>` is an arbitrary router
identifier (e.g. `web`, `admin`, `api`). A single container may define any
number of routers.

### Per-router fields

| Label | Required | Meaning |
| --- | --- | --- |
| `envoy.http.routers.<name>.subdomain` | yes | The subdomain this router serves. The legacy (no-rule) virtual host is named `<subdomain>.<baseDomain>`. |
| `envoy.http.routers.<name>.port` | legacy only | Compatibility shorthand for an implicit per-router service with one backend port (`1-65535`). Required when `service` is omitted. |
| `envoy.http.routers.<name>.service` | named service only | Selects `envoy.http.services.<service>`. Service references are resolved after every label has been parsed, so definition order does not matter. |
| `envoy.http.routers.<name>.network` | no | The Docker network to resolve the container's IP on. When omitted, the `DOCKER_NETWORK` environment variable is used. Named service definitions use the network of a referencing router on that container, falling back to `DOCKER_NETWORK`. |
| `envoy.http.routers.<name>.rule` | no | A routing rule in the rule DSL (below). When absent the router is a legacy catch-all for its subdomain. |
| `envoy.http.routers.<name>.priority` | no | An explicit integer priority that overrides rule-specificity ordering. See [Precedence](#precedence). |
| `envoy.http.routers.<name>.middlewares` | no | Ordered comma/escape list of named HTTP middleware. See [HTTP middleware](#http-middleware). |
| `envoy.http.routers.<name>.timeout` | no | Total upstream request timeout as a Go duration (`30s`, `500ms`). `0s` disables Envoy's route timeout. |
| `envoy.http.routers.<name>.idletimeout` | no | Per-route stream idle timeout as a Go duration. `0s` disables it. Unset uses Envoy's 5m default; see [Protocol support](#protocol-support-http2-http3-websockets) for long-lived streams. |
| `envoy.http.routers.<name>.websocket` | no | `true`\|`false`. WebSocket upgrades are proxied by default; `false` makes Envoy reject `Upgrade: websocket` requests to this router with 403 (ordinary requests are unaffected). See [Protocol support](#protocol-support-http2-http3-websockets). |
| `envoy.http.routers.<name>.retries.attempts` | no | Positive total attempt count, including the initial request. Envoy receives `attempts-1` retries; `1` means no retry. |
| `envoy.http.routers.<name>.retries.pertrytimeout` | no | Positive timeout for each try. |
| `envoy.http.routers.<name>.retries.retryon` | no | Envoy retry conditions, for example `5xx,reset,connect-failure`. |
| `envoy.http.routers.<name>.entrypoints` | no | Comma/escape list of HTTP entrypoint names (daemon-configured, see [HTTP entrypoints](#http-entrypoints)). Omitted means the default HTTP/HTTPS entrypoints (legacy behavior). |
| `envoy.http.routers.<name>.accesslog` | no | `true`\|`false`. See [Observability hooks](#observability-hooks). |
| `envoy.http.routers.<name>.tracing` | no | `true`\|`false`. See [Observability hooks](#observability-hooks). |
| `envoy.http.routers.<name>.tracing.operationname` | no | Per-route span name. See [Observability hooks](#observability-hooks). |
| `envoy.http.routers.<name>.sso` | no | Name of an operator SSO profile (`SSO_CONFIG_PATH`). Puts the router's whole virtual host behind OAuth SSO. See [SSO](#sso-oauth2--jwt). |

Any other `envoy.http.routers.<name>.*` field is ignored.

### Validation and failure isolation

Validation happens per router, so one broken router never takes down the
rest of a container's routers:

- A router with an invalid `port` (non-integer or out of range) or an
  invalid `priority` (non-integer) is rejected **on its own**, with an
  actionable warning naming the field and the offending value. Sibling
  routers are unaffected.
- A router missing its `subdomain` or `port` is rejected on its own.
- A label that cannot be attributed to a single router (e.g. an empty
  router name) is a structural error and causes the whole container to be
  skipped.

### Example

```yaml
labels:
  envoy.enable: "true"
  # Legacy router: serves myapp.example.com, catch-all prefix.
  envoy.http.routers.web.subdomain: myapp
  envoy.http.routers.web.port: "8080"
  # Rule-based router on the same container, higher priority.
  envoy.http.routers.api.subdomain: myapp
  envoy.http.routers.api.port: "8081"
  envoy.http.routers.api.rule: "Host(myapp.example.com) && PathPrefix(/api) && Method(GET)"
  envoy.http.routers.api.priority: "10"
```

### Named HTTP services

Named services are modeled independently from routers. A router selects one
with `envoy.http.routers.<router>.service=<service>`. Definitions may appear on
a different container and are resolved only after all enabled containers have
been parsed. An unknown, invalid, or cyclic service rejects only routers that
reference it; sibling routers continue to be published.

A direct load-balancer service defines one or more indexed ports. Each port
creates an endpoint at the defining container's IP, and scaled containers with
the same compatible service definition contribute additional endpoints:

```yaml
labels:
  envoy.enable: "true"
  envoy.http.routers.web.subdomain: myapp
  envoy.http.routers.web.service: app-backend
  envoy.http.services.app-backend.loadbalancer.servers.0.port: "8080"
  envoy.http.services.app-backend.loadbalancer.servers.1.port: "8081"
```

`envoy.http.services.<service>.loadbalancer.port` is accepted as single-port
service sugar. The older router-level `.port` remains the compatibility path
for an implicit service when the router omits `.service`.

#### Active health checks, passive outliers, and protocol

| Label suffix after `envoy.http.services.<service>.` | Meaning |
| --- | --- |
| `loadbalancer.healthcheck.path` | HTTP health-check path; must begin with `/`. |
| `loadbalancer.healthcheck.interval` | Check interval (default `10s`). |
| `loadbalancer.healthcheck.timeout` | Check timeout (default `2s`). |
| `loadbalancer.healthcheck.unhealthythreshold` | Consecutive failures (default `3`). |
| `loadbalancer.healthcheck.healthythreshold` | Consecutive successes (default `1`). |
| `loadbalancer.outlier.consecutive5xx` | Consecutive 5xx responses before passive ejection. |
| `loadbalancer.outlier.interval` | Ejection analysis interval. |
| `loadbalancer.outlier.baseejectiontime` | Base ejection duration. |
| `loadbalancer.outlier.maxejectionpercent` | Maximum percentage ejected (`0-100`). |
| `loadbalancer.protocol` | `http1` (default), `http2`, `grpc`, or `https`. `grpc` enables HTTP/2; `https` enables upstream TLS with system-CA verification and automatic SNI/SAN validation against the request authority. |

Durations use Go syntax such as `250ms`, `10s`, or `2m`. Unknown policy
fields and malformed values invalidate only that named service. A service
cannot contain both direct servers and weighted children.

These are Envoy's own checks. Independently, a container's Docker
HEALTHCHECK decides whether it contributes endpoints at all; see
[Docker HEALTHCHECK status](#docker-healthcheck-status).

#### Sticky cookie

`loadbalancer.sticky.cookie.name` enables ring-hash affinity. Optional fields
are `secure`, `httponly`, `samesite` (`lax`, `strict`, or `none`), and `ttl`.
`SameSite=None` requires `secure=true`. Sticky cookies are rejected for `grpc`
services, where cookie affinity is not meaningful.

#### Weighted services

A weighted service composes direct services by index:

```yaml
labels:
  envoy.http.services.rollout.weighted.services.0.name: stable
  envoy.http.services.rollout.weighted.services.0.weight: "90"
  envoy.http.services.rollout.weighted.services.1.name: canary
  envoy.http.services.rollout.weighted.services.1.weight: "10"
```

Every indexed entry requires both `.name` and a positive `.weight`. Nested
weighted services are flattened deterministically; duplicate leaf weights are
combined. Weighted services cannot define leaf-only protocol, health, outlier,
or sticky policy, and cannot include a sticky child. Unknown children,
overflow, and direct or indirect cycles invalidate the referencing weighted
service and only its routers.

### Docker HEALTHCHECK status

A container whose Docker health status is `starting` or `unhealthy`
contributes **no endpoints**: not to named HTTP services, not to legacy
port-only routers (router `.port` without `.service`), and not to
[TCP named services](#tcp-named-services). Containers without a
HEALTHCHECK and `healthy` containers are unaffected. This matches
Traefik's Docker provider, which also skips containers that are not
healthy.

The status is read from the container list Docker already returns on each
rescan (the `Status` column, e.g. `Up 3 seconds (health: starting)`); no
extra inspect call is made per container. Health changes take effect on
the next rescan, which a `health_status` event triggers (see
[Docker events and config reload](#docker-events-and-config-reload)).

Only the endpoints are dropped. The container's labels still define its
routers, services and middlewares, and still take part in replica conflict
detection exactly as before. When every replica behind a service is
starting or unhealthy, the router and its cluster are **kept** with an empty
endpoint set:

- HTTP requests get `503` (`no healthy upstream`) from Envoy;
- TCP connections are accepted and then closed.

As soon as a replica turns healthy its endpoint is published again. Only
the endpoint (EDS) resources change when health flips; clusters, routes and
listeners stay identical, so open connections are not drained.

To publish a container regardless of its health (for example a HEALTHCHECK
that only gates an unrelated sidecar function), opt out per container:

```yaml
labels:
  envoy.enable: "true"
  envoy.docker.ignorehealth: "true"
```

The label is container-scoped because health is a container property and
legacy and TCP routers have no service to attach it to. It accepts the same
boolean values as other boolean labels (`true`/`false`, `1`/`0`, ...). An
invalid value logs a warning and is treated as not set: the container's
endpoints are still filtered by health, and no router is rejected.

Skipped endpoints are logged at debug level with the container name and
its Docker status.

### HTTP middleware

A router references a named, ordered chain with:

```yaml
envoy.http.routers.web.middlewares: strip-api,internal-prefix,security-headers,cors
```

Definitions use `envoy.http.middlewares.<name>.<type>.*`. A name must define
exactly one type. References are resolved after every enabled container has
been parsed, so definitions may be on another container and label order does
not matter. Unknown, invalid, conflicting, or multi-type definitions reject
only routers that reference them. Middleware execution follows the router
list from left to right; definitions and emitted header keys are sorted where
map iteration would otherwise make xDS nondeterministic. A chain can contain
at most one redirect, and it must be last because redirect is a terminal route
action. `replacepathregex` is compiled through Envoy's native RE2 rewrite; to
avoid silently changing regex semantics, a chain containing it cannot contain
another path rewrite or redirect (headers and CORS may still accompany it).
When CORS is composed with other middleware it must be last: request filters
run in listed order and response filters unwind in reverse order, matching a
standard middleware stack. Unsupported orderings reject only that router.

| Type | Fields |
| --- | --- |
| `redirectscheme` | `scheme` (required), `port` (`1-65535`, optional), `permanent` (default `false`; 302 when false, 301 when true) |
| `redirectregex` | `regex`, `replacement` (required), `permanent` (default `false`) |
| `stripprefix` | `prefixes` (required list) |
| `addprefix` | `prefix` (required path beginning with `/`) |
| `replacepath` | `path` (required path beginning with `/`) |
| `replacepathregex` | `regex`, `replacement` (required) |
| `headers` | `request.<header>`, `response.<header>`, `removerequest`, `removeresponse`, `stsseconds` (positive integer), `stsincludesubdomains`, `stspreload` (see [HSTS](#hsts)) |
| `cors` | `alloworigins` (required list), `allowmethods`, `allowheaders`, `exposeheaders`, `maxage`, `allowcredentials` |
| `basicauth` | `users` (required `user:htpasswd-hash` list), `realm`, `headerfield`, `removeheader` |
| `forwardauth` | `address` (required HTTP(S) URL or host/port), `trustforwardheader`, `authrequestheaders`, `authresponseheaders`, `authresponseheaderregex`, `tls.insecure`, `tls.servername` |
| `ipallowlist` | `sourcerange` (required CIDR/IP list), `ipstrategy.depth`, `ipstrategy.excludedips` |
| `ipdenylist` | `sourcerange` (required CIDR/IP list), `ipstrategy.depth`, `ipstrategy.excludedips` |
| `ratelimit` | `average`, `burst`, `period` (all required; `period` must be at least `50ms`) |
| `compress` | `minresponsebytes`, `contenttypes` (list), `excludedcontenttypes` (list), `disableonetagheader` |
| `retry` | `attempts` (required positive integer), `pertrytimeout` (required positive duration, e.g. `500ms` or `10s`; zero and negative values are rejected), `retryon` (required Envoy retry conditions) |
| `circuitbreaker` | `maxconnections`, `maxpendingrequests`, `maxrequests`, `maxretries` (at least one required) |
| `buffering` | `maxrequestbytes` (required); `maxresponsebytes`, `memrequestbytes`, `memresponsebytes` and `retryexpression` are rejected |
| `errors` | `status` (required list of codes/ranges like `404,500-599`), `service` (required), `query` (path, optional) |
| `grpcweb` | `enabled` (must be `true`; omit the middleware if you don't want gRPC-Web) |
| `plugin` | `name` (required: an HTTP-layer plugin the operator declared in the [plugin catalog](#plugins-wasm-ext_proc); TCP routers use [TCP middlewares](#tcp-middlewares) for network plugins), `config` (optional JSON object: merged over a wasm or dynamic_module entry's default config; for an ext_proc entry only `{"processing_mode": {...}}` overrides) |

#### Resilience and protocol middleware

**Compression** uses Envoy's native compressor filter, which every HTTPS
listener carries disabled (see [Fixed HTTPS filter chain](#fixed-https-filter-chain));
a route with a `compress` middleware enables it, and only that route's
responses are compressed. gzip is always installed, and brotli is installed
alongside it when `COMPRESSION_BROTLI_ENABLED` is not explicitly set to false
(default true; the go-control-plane API this control plane is built against
always carries the brotli compressor proto, but the actual deployed Envoy
binary must also have been built with the brotli extension — the standard
`envoyproxy/envoy` image does, minimal/alpine variants may not, hence the
override). `minresponsebytes`, `contenttypes`, and `disableonetagheader` are
wired to the filter's response-direction config, which Envoy only accepts on
the listener (`CompressorPerRoute` can only toggle the filter). A `compress`
middleware with none of them set uses the default gzip/brotli pair every
listener already has. Each distinct non-default combination gets its own
disabled gzip/brotli pair (`envoy.filters.http.compressor.gzip.<hash>`), which
routes with exactly those settings enable; routes with different settings no
longer conflict. The first router using a new non-default combination (or
the removal of the last one) therefore changes the listener; default settings
never do. `excludedcontenttypes` has no Envoy equivalent (the compressor
filter only exposes an allow-list) and is rejected at model validation.

**gRPC-Web** uses Envoy's native `grpc_web` filter, positioned before CORS in
the filter chain (gRPC-Web must translate the browser request before CORS
preflight logic runs). `grpc_web` has no per-route config, so it is wrapped
in Envoy's `match_delegate` filter (`ExtensionWithMatcher`), installed
disabled on every HTTPS listener and enabled by routes with a `grpcweb`
middleware; other routes on the listener never see gRPC-Web translation. A route with `grpcweb` must select a named HTTP
service configured with `loadbalancer.protocol=grpc` or `http2`; a legacy
port-only route or an http1/https-protocol service is rejected, since the
grpc_web filter's framing translation only round-trips over an HTTP/2
upstream.

**Circuit breakers** are cluster-scoped in Envoy but this middleware is
per-route, so the xDS layer derives deterministic cluster variants when
routes sharing one base cluster (a legacy route's own cluster, or a single
non-weighted named service) request different policies, and deduplicates
identical policies onto one shared variant. When every route sharing a base
cluster requests the identical policy, it is applied directly to the base
cluster with no variant. Variant cluster names are a deterministic
`<base>~cb-c<maxconnections>-p<maxpending>-r<maxrequests>-t<maxretries>`
suffix, so identical policies always produce identical cluster names.
`circuitbreaker` middleware cannot be combined with a route selecting a
weighted service, since a weighted service has no single base cluster to
vary; such a router is rejected (skipped with a warning) at snapshot build
time.

**Error pages** use Envoy's native `custom_response` filter, installed
disabled on every HTTPS listener and enabled by routes with an `errors`
middleware, with the actual matching/redirect behavior entirely in that
per-route config:
a matcher over the configured status codes/ranges (using Envoy's status
class matcher for a `NxxN` pattern spanning a full class, exact-code
matchers otherwise) redirects internally (via `redirect_policy`) to a
synthetic virtual host for the named `errors.service`. `errors.service` must
resolve to a named HTTP service (`envoy.http.services.<name>.*`), otherwise
the router using that middleware is rejected. A router that serves an
`errors.service` target while carrying its own `errors` middleware is
rejected too (no recursive error handling); routers that merely point their
error pages at that service keep working.

**Retry** policies are per-route and fully implemented via
`RouteAction.RetryPolicy`. `attempts` is the total number of tries, so Envoy's
`num_retries` is `attempts-1`; middleware retry overrides router-level retry
defaults when present.

**Buffering** is per-route and implemented for `maxrequestbytes` only; Envoy's
buffer filter does not expose `maxresponsebytes`, `memrequestbytes`,
`memresponsebytes`, or retry-expression at the per-route level. Unsupported
settings are rejected at model validation rather than silently ignored. Every
HTTPS filter chain carries two disabled filters just before the router:
Envoy's buffer filter and a small Lua size guard
(`envoy.filters.http.lua.buffer_limit`) right after it. Each buffered route
enables both with its own limit, so other routes, including WebSocket ones,
are not affected. A buffered route holds the request body
until it is complete and answers `413 Payload Too Large` (`text/plain` body
`Payload Too Large`) when the body is larger than `maxrequestbytes`:

- A body that arrives in several pieces (every HTTP/1.1 body, and HTTP/2
  bodies sent in more than one DATA frame) is rejected by the buffer filter
  as soon as more than `maxrequestbytes` have arrived, so Envoy never holds
  much more than the limit (the limit plus the chunk that crossed it).
- An HTTP/2 body that arrives complete in a single DATA frame with
  END_STREAM (up to 16 KiB) passes through Envoy's buffer filter without
  being checked. The Lua guard catches it: it rejects a `Content-Length`
  above the limit and then checks the actual body size, so this works with
  or without a `Content-Length` header. Verified against Envoy 1.37 with a
  raw HTTP/2 client sending one 2048-byte DATA frame without
  `Content-Length` to a 1024-byte route: `413`.

No body larger than the limit reaches the upstream; no gap is known to
remain. One limitation: a declared `Content-Length` above the limit is not
rejected before the body is read. The buffer filter holds the headers until
the body is complete, so the guard (which must run after it, see below)
only sees the request once the limit is exceeded or the body is complete.
The upstream is never contacted, and Envoy stops reading once the limit is
crossed (live: a 20000-byte HTTP/2 POST to a 1024-byte route was rejected
after its first 16 KiB frame). The guard runs after the buffer filter because
the buffer filter is what raises the per-request buffer limit to
`maxrequestbytes`. Running first, the guard would have to read the body
under Envoy's default 1 MiB limit, and routes allowing more than 1 MiB would
reject larger bodies. Requests without a body (`GET`) are not held.
Buffered routes also have WebSocket upgrades turned off (see "WebSockets and
middleware" below).

Regexes are validated when labels are parsed. Invalid expressions never reach
xDS. Regexes (`redirectregex.regex`, `replacepathregex.regex`,
`forwardauth.authresponseheaderregex`) must also stay within Envoy's RE2
program size limit of 100 (the default `re2.max_program_size.error_level`);
larger ones, such as long counted repetitions like `(abc|def){40}`, are
rejected at validation using a conservative size estimate, and only the
routers using that middleware are rejected. Unicode classes (`\p{...}`,
`\P{...}`, `\pL`) must use RE2's case-sensitive names: the one- and
two-letter general categories (`\p{L}`, `\p{Lu}`, `\pN`), script names
(`\p{Greek}`, `\p{Han}`) or `\p{Any}`, optionally negated as `\p{^Greek}`.
Aliases newer Go versions accept, such as `\p{Letter}`, `\p{ASCII}`,
`\p{Cn}`, `\p{LC}` or lowercase `\p{greek}`, are rejected at validation
because Envoy's RE2 does not support them; in a forwardauth regex, which
`envoy --mode validate` does not compile, such a class would otherwise crash
Envoy on the first request through the route. Replacements accept Go/Traefik
capture references (`$1` or `${1}`), which are translated to Envoy's RE2
substitution form; `$$` emits a literal dollar. In Docker Compose YAML,
double the dollar again (`$$1` in the Compose source) so interpolation
delivers `$1` to the container label. Header names are
case-insensitive and canonicalized to lowercase.
Pseudo-headers such as `:authority`, and syntactically invalid HTTP field
names, are rejected rather than mutated.

#### List syntax

List-valued fields and the router `middlewares` chain accept comma-separated
values. A literal comma is written `\,`; a literal backslash is written `\\`.
Whitespace surrounding each item is trimmed. Empty items, unsupported escapes,
and a dangling backslash are errors. For example:

```yaml
envoy.http.middlewares.strip.stripprefix.prefixes: '/api\,/literal,/v1'
```

is the two-item list `/api,/literal` and `/v1`.

As an alternative, middleware list fields accept numeric indexed labels. The
indices are sorted numerically and need not be contiguous:

```yaml
envoy.http.middlewares.site-cors.cors.alloworigins.2: https://app.example.com
envoy.http.middlewares.site-cors.cors.alloworigins.10: https://admin.example.com
envoy.http.middlewares.site-cors.cors.allowmethods: GET,POST,OPTIONS
```

Do not combine a base list label and indexed labels for the same field.
Indexed syntax is accepted for every list field, including `prefixes`,
header/CORS lists, `users`, auth header lists, `sourcerange`, and
`ipstrategy.excludedips`. Docker
label maps cannot repeat an identical key, so indexing is the repeated-value
form.

#### Security middleware

Basic auth credentials are emitted only into Envoy's sensitive xDS data source
and are redacted from control-plane diagnostics. The pinned Envoy native
`basic_auth` filter currently accepts only Apache htpasswd `{SHA}` entries, so
other algorithms are rejected during model validation before xDS publication.
In Compose interpolation, any literal dollar in a future/alternate Envoy build's
supported hash must be doubled (`$2y$...` becomes `$$2y$$...` in YAML). `headerfield`
forwards the authenticated username to that upstream header. `removeheader`
removes `Authorization` only after authentication succeeds. A custom `realm`
is applied to 401 responses by a pre-auth response-only Lua filter.

Forward auth is fail-closed: an auth-server denial, error, or timeout does not
reach the upstream. Checks have a fixed two-second upper bound and use an
explicit static auth cluster. `authresponseheaders` and its regex variant copy
successful auth response headers into the upstream request. Header names in
`authrequestheaders` and `authresponseheaders` are case-insensitive (`X-User`
and `x-user` are equivalent). `authresponseheaderregex` patterns are matched
as written against the lowercased header name, so `^X-User$` never matches;
write lowercase patterns or prefix them with `(?i)`. Enabling
`trustforwardheader` deliberately forwards existing `X-Forwarded-*` identity
headers to the auth service; only do this behind a proxy that overwrites or
sanitizes those headers. An `http://` address selects plaintext. HTTPS verifies
the system CA and upstream identity by default; `tls.insecure=true` keeps TLS
but disables certificate verification and must not be used across an untrusted
network. `tls.servername` overrides the TLS SNI name. A path in the auth
address is emitted as Envoy's authorization path prefix; query strings and
fragments are rejected because Envoy HTTP ext_authz cannot represent them
without silently changing the request.

BasicAuth and ForwardAuth are both selective: only routes with the
middleware are authenticated, and other routes on the same listener stay
public (verified live on Envoy 1.37: a basicauth route answers 401 without
and 200 with credentials while a sibling route answers 200). Every HTTPS
listener carries `basic_auth` and `ext_authz` disabled; a route enables
`basic_auth` with its own user list (`BasicAuthPerRoute.users` replaces the
listener's inert placeholder user) and `ext_authz` with its own auth service
(the per-route `check_settings` replace the listener's placeholder service,
which is never contacted). A route without the middleware carries no
per-route config, so the filter does not run for it. `headerfield`
(`forward_username_header`) only exists on the listener-level BasicAuth
config, so routes without it share the default `basic_auth` instance and each
distinct header name (case-insensitive) gets its own disabled instance
(`envoy.filters.http.basic_auth.header.<name>`); the first router using a new
header name changes the listener.

IP allow/deny rules use only Envoy's direct downstream peer by default, so a
client-supplied `X-Forwarded-For` cannot bypass them. `ipstrategy.depth=N`
explicitly trusts N right-most proxy hops. `ipstrategy.excludedips` instead
configures those CIDRs as trusted proxy hops; depth and excluded IPs are
mutually exclusive. Both modes trust forwarding metadata and are spoofable if
the direct peer is not a controlled proxy. Because original-IP detection is an
HTTP-listener property applied to every HTTPS listener, routes that opt into
XFF must agree on one strategy. On a conflict the strategy used by the most
routers wins (a tie goes to the strategy of the router whose route key, i.e.
subdomain, sorts first); routers with any other strategy are rejected and
logged rather than silently weakened, and the rest of the configuration still
publishes. Routers matching on the direct peer (no `ipstrategy`) never
conflict.

Each ForwardAuth middleware gets one auth cluster (`auth-<name>`, non
`[A-Za-z0-9-]` characters replaced by `_`). If middlewares mapping to the same
cluster disagree on `address`/`tls.*`, the setting used by the most routers
wins (ties go to the router whose route key sorts first) and the other routers
are rejected; a router whose auth cluster name would collide with an
application route's cluster is rejected too.

Rate limiting uses Envoy's native local token bucket. `burst` is the bucket
capacity; `average` tokens are refilled each `period`. Buckets are per route
and local to one Envoy proxy process. They are not distributed/global limits,
so N replicas permit roughly N times the configured aggregate rate.

Security filters have unavoidable Envoy filter-phase ordering: local rate
limit, realm response hook, basic auth, and IP RBAC run first; request
mutation follows, then forward auth sees the final path and headers,
BasicAuth credential removal runs after all auth checks, and CORS/routing
finish the chain. Order is preserved within the mutation family and response
mutations unwind in reverse. Security types cannot be arbitrarily interleaved
per route because Envoy's HTTP filter chain order is set on the listener;
the fixed phase order is deterministic and documented rather than inferred
from map iteration.

#### Fixed HTTPS filter chain

Envoy drains every connection on a listener whose configuration changes,
WebSockets and other long-lived streams included (after `--drain-time-s`).
Route configuration (RDS) updates, by contrast, apply in place. So every
HTTPS listener (the default one and each named entrypoint) carries the same
fixed, ordered HTTP filter chain no matter which middlewares routers use:

1. `envoy.filters.http.header_mutation.hsts` (the global HSTS policy; only
   when it is on, see [HSTS](#hsts)), then
   `envoy.filters.http.header_mutation.hsts_route` (a router's own
   `headers.stsseconds` policy), then the `pre_auth`
   [plugins](#plugins-wasm-ext_proc) (`envoy.filters.http.wasm.<name>`,
   `envoy.filters.http.ext_proc.<name>` or
   `envoy.filters.http.dynamic_modules.<name>`, sorted by name)
2. one `envoy.filters.http.oauth2.<profile>` per browser SSO profile
   (sorted), `envoy.filters.http.jwt_authn`, and
   `envoy.filters.http.rbac.sso_clients` when a profile sets
   `allowed_client_ids` — only when SSO profiles are configured (see
   [SSO](#sso-oauth2--jwt))
3. `envoy.filters.http.local_ratelimit`
4. `envoy.filters.http.lua.basic_auth_realm`
5. `envoy.filters.http.basic_auth`, then one
   `envoy.filters.http.basic_auth.header.<name>` per `headerfield` in use
6. `envoy.filters.http.rbac` (IP allow/deny)
7. `envoy.filters.http.lua` (request/response mutations; always enabled, a
   no-op without a per-route program)
8. `envoy.filters.http.ext_authz`
9. `envoy.filters.http.lua.basic_auth_remove`, then the `post_auth`
   [plugins](#plugins-wasm-ext_proc)
10. `envoy.filters.http.grpc_web` (wrapped in `match_delegate`)
11. `envoy.filters.http.compressor.gzip` and `.brotli`, then one pair per
    non-default `compress` setting in use
12. `envoy.filters.http.custom_response`
13. `envoy.filters.http.cors` (always enabled; a no-op without a per-route
    policy)
14. `envoy.filters.http.buffer`, `envoy.filters.http.lua.buffer_limit`, then
    the `pre_router` [plugins](#plugins-wasm-ext_proc)
15. `envoy.filters.http.router`

Every filter except the global HSTS filter, mutation, CORS and the router is installed with
`disabled: true`. A route enables exactly the filters its middleware chain
(or SSO profile) needs by carrying their per-route config in
`typed_per_filter_config`; Envoy runs a listener-disabled filter for a route
that has such a config. Filters without a per-route config type in Envoy
1.37 (`grpc_web`, `oauth2`, `wasm`) are wrapped in `match_delegate`, whose (empty)
`ExtensionWithMatcherPerRoute` enables them. The listener-level configs of
the disabled filters are fixed placeholders that never depend on labels (no
rate-limit bucket, no RBAC rules, an inert BasicAuth user, an ext_authz
service that is never contacted, a pass-through custom_response). Plugin
filters carry no config at all: theirs is delivered separately over ECDS
([Plugin config delivery](#plugin-config-delivery-ecds)).

As a result, adding or removing a router (or a container) that uses
`compress` (default settings), `grpcweb`, `buffering`, `errors`,
`forwardauth`, `basicauth` (without a new `headerfield`), `ratelimit`,
`ipallowlist`/`ipdenylist` (without `ipstrategy`), `headers` (including
`stsseconds`), path and
redirect middlewares, `cors`, `retry`, `circuitbreaker`, `plugin` (with or
without a `config` override), or an SSO opt-in
leaves every Listener resource byte-identical: only RDS, CDS and EDS change,
and open connections, including WebSockets, are kept. The remaining
listener-change triggers are:

- **Operator configuration:** ports and entrypoints, the certificate secret
  and SDS cluster names, `COMPRESSION_BROTLI_ENABLED`, the
  [front-door hardening](#front-door-hardening) variables, the
  [access-log](#access-logging) variables, the SSO
  profile file (adding, removing or editing a profile rebuilds the SSO
  filters), and the [plugin catalog](#plugins-wasm-ext_proc): adding or
  removing an HTTP-layer plugin, or changing its `name`, `kind`, `phase` or
  `failure_mode`. Every other plugin edit (module, `sha256`, `config`,
  `vm_id`, `root_id`, ext_proc service, timeouts, modes, mutation rules) only
  changes ECDS ([Plugin config delivery](#plugin-config-delivery-ecds)).
  [Network plugins](#network-tcp-plugins) never change an HTTP listener;
  they only change the filter chains of the TCP routers using them.
- **`ipstrategy`** (XFF trust depth or trusted CIDRs): original-IP detection
  (`xff_num_trusted_hops`, `use_remote_address`, the XFF original-IP
  extension) is an HTTP connection manager setting with no per-route
  equivalent. The first router with an `ipstrategy`, or the removal of the
  last one, changes the listener.
- **A new non-default `compress` setting** (`minresponsebytes`,
  `contenttypes`, `disableonetagheader`) or the removal of its last user:
  Envoy 1.37's `CompressorPerRoute` cannot override these, so each distinct
  setting is a separate filter instance.
- **A new `basicauth.headerfield` name** or the removal of its last user:
  `forward_username_header` is listener-level only, so each distinct name is
  a separate `basic_auth` instance.

Every generated resource is serialized deterministically, so republishing
unchanged configuration (each docker event and `RESYNC_INTERVAL`) never
looks like a change to Envoy.

#### Complete mutation example

```yaml
labels:
  envoy.enable: "true"
  envoy.http.routers.web.subdomain: myapp
  envoy.http.routers.web.port: "8080"
  envoy.http.routers.web.middlewares: strip-api,add-internal,response-headers,site-cors
  envoy.http.middlewares.strip-api.stripprefix.prefixes: /api,/v1
  envoy.http.middlewares.add-internal.addprefix.prefix: /internal
  envoy.http.middlewares.response-headers.headers.request.X-Forwarded-App: myapp
  envoy.http.middlewares.response-headers.headers.response.X-Content-Type-Options: nosniff
  envoy.http.middlewares.response-headers.headers.removeresponse: Server,X-Powered-By
  envoy.http.middlewares.site-cors.cors.alloworigins.0: https://app.example.com
  envoy.http.middlewares.site-cors.cors.allowmethods: GET,POST,OPTIONS
  envoy.http.middlewares.site-cors.cors.allowheaders: Content-Type,Authorization
  envoy.http.middlewares.site-cors.cors.exposeheaders: X-Request-ID
  envoy.http.middlewares.site-cors.cors.maxage: "600"
  envoy.http.middlewares.site-cors.cors.allowcredentials: "true"
```

Routers without a `middlewares` label retain their existing route action and
request/response behavior.

## The rule DSL

A rule is a boolean expression over matcher atoms.

### Grammar

```
expr    := term ( '||' term )*
term    := factor ( '&&' factor )*
factor  := '!' factor | '(' expr ')' | matcher
matcher := Host | Path | PathPrefix | Headers | Method | Query | ClientIP
```

- `&&` binds tighter than `||`.
- `!` is unary negation.
- Parentheses group sub-expressions.
- Multiple values inside a single matcher are ORed together.

### Matchers

| Matcher | Form | Meaning |
| --- | --- | --- |
| `Host` | `Host(a.com, b.com)` | The request `Host` header equals one of the listed hosts. |
| `Path` | `Path(/api, /v1)` | The request path equals one of the listed paths. |
| `PathPrefix` | `PathPrefix(/api, /admin)` | The request path starts with one of the listed prefixes. |
| `Headers` | `Headers(name, value, ...)` | Pairs of header name/value; each listed pair must match. |
| `Method` | `Method(GET, POST)` | The HTTP method equals one of the listed methods. |
| `Query` | `Query(name)` or `Query(name, value)` | Presence of a query parameter, or exact match of a parameter value. |
| `ClientIP` | `ClientIP(10.0.0.0/8, 192.168.1.1)` | The client source IP is in one of the listed CIDRs. |

### Translatability

`ClientIP` and negation on non-header matchers cannot be expressed as an
Envoy route match. When a rule uses them, that specific route is **skipped
with an actionable warning** (naming the matcher and the rule); the rest of
the host's routes are unaffected.

## Precedence

Within one virtual host, Envoy evaluates routes top-to-bottom and the first
match wins. The control plane orders routes with a deterministic precedence
(`model.SortByPrecedence`):

1. **Explicit priority** — a router with a `priority` label sorts before
   one without, and a higher value sorts before a lower one.
2. **Rule specificity** — a longer (more specific) rule expression sorts
   before a shorter one, so a narrow rule is not shadowed by a broad
   `PathPrefix(/)`.
3. **Router name** — a stable alphabetical tie-breaker.

### Several routers on one subdomain

Distinct routers (different router label names) may share one subdomain.
Every one of them is preserved through discovery and reaches the precedence
evaluation above — the control plane never discards a router before its rule
has been considered. They are emitted into a **single** virtual host for that
host (one domain must be claimed by exactly one virtual host; Envoy rejects a
route configuration with duplicate domains), ordered by the precedence rules,
so a narrow `PathPrefix(/admin)` router is evaluated before a broad
`Host(...)` router on the same subdomain and neither shadows the other.

Each such router gets its own Envoy cluster and endpoint assignment, so it
keeps its own backend: the subdomain's highest-precedence router keeps the
legacy cluster name (the subdomain itself) and every other router sharing
that subdomain gets `<subdomain>#<router>`. Single-router subdomains — the
common case — are completely unchanged.

Two containers advertising the **same router name** on the same subdomain are
still replicas of one router and merge into a multi-endpoint route (round
robin), matching Traefik's behavior for a scaled compose service. Only a
genuinely incompatible redefinition of that one router (same name, different
rule/service/policy) resolves by precedence, since there is no second router
to preserve.

A rule-based route is served by the virtual host of its rule's first
`Host(...)` atom. A legacy (no-rule) route keeps its own
`<subdomain>.<baseDomain>` virtual host **in every configuration**, so legacy
subdomains stay isolated from each other even when rule-based routes exist.
When any rule-based route exists, legacy routes are additionally carried in a
catch-all virtual host with domain `*`; each catch-all copy is constrained to
its own `<subdomain>.<baseDomain>` authority, so a request that matches no
rule-based host still reaches *its own* legacy route, while a request for an
entirely unknown host matches nothing (404) instead of being routed to an
arbitrary legacy backend. A legacy route whose host is also claimed by a
rule-based virtual host joins that virtual host and is ordered by the shared
precedence rules above. With no rule-based routes at all, the configuration
is exactly the legacy shape (one virtual host per subdomain, no catch-all).

## Docker events and config reload

The control plane rescans every container on the Docker socket and rebuilds
the whole Envoy configuration (Docker routes merged with the static routes
loaded at startup, plus the SSO profiles and the [plugin catalog](#plugins-wasm-ext_proc), which are re-read on each build):

- **at startup**, immediately;
- **after relevant container events.** Only the container actions `start`,
  `die`, `stop`, `kill`, `destroy`, `rename`, `update`, `pause`, `unpause`
  and `health_status` (e.g. `health_status: unhealthy`) trigger a rescan.
  They are requested as a server-side filter on the event stream and
  checked again client-side. `health_status` events are what add or remove
  a container's endpoints when its HEALTHCHECK result changes (see
  [Docker HEALTHCHECK status](#docker-healthcheck-status)). Other events,
  notably the `exec_create`/`exec_start`/`exec_die` events every healthcheck emits, are
  ignored (logged at debug level only);
- **every `RESYNC_INTERVAL`** (a Go duration, default `30s`), as a fallback
  for missed events. It must be positive: the periodic resync cannot be
  turned off, and `0`, negative or unparseable values are rejected at
  startup.

Relevant events are coalesced by a trailing debounce of
`DOCKER_EVENT_DEBOUNCE` (a Go duration, default `300ms`): the first event
starts the window, and each further event within it restarts the window.
So that continuous churn cannot defer an update forever, the rescan runs
at most 10x `DOCKER_EVENT_DEBOUNCE` (3s at the default) after the first
event of a burst. `DOCKER_EVENT_DEBOUNCE=0` disables debouncing: every
relevant event rescans immediately. Negative or unparseable values are
rejected at startup. A `RESYNC_INTERVAL` tick that fires while a debounced
rescan is pending runs immediately and replaces it.

**Snapshot version.** The xDS snapshot version is a hash of its content:
the first 16 hex characters of a sha256 over every resource, ordered by
type URL and then resource name, each serialized deterministically. A
rebuild that produces exactly the same resources (a resync with no change,
or an event that changed nothing routable) is not re-sent to Envoy; only a
changed configuration logs `published snapshot` and is pushed. The info
page shows the current hash as its snapshot version and refreshes on every
successful build.

## Static YAML config

For non-Docker backends, routes can be declared in a YAML file (path from
the `STATIC_CONFIG_PATH` environment variable; empty means none). On a
subdomain collision, a static route wins over a Docker-discovered one.

**Hot reload.** Edits apply without a restart. The control plane watches the
file's parent directory (not the file itself), so an in-place write, an
atomic replace (write a temp file, rename it over), an editor's save dance
and a Kubernetes ConfigMap `..data` symlink swap are all seen; when the path
is a symlink into another directory, that directory is watched too. Bursts
of events are debounced (250ms). As a fallback the file is also re-checked
on every docker scan (each docker event and every `RESYNC_INTERVAL`), which
covers mounts where file system notifications never fire. A change triggers
a normal snapshot rebuild; unchanged content (same bytes) is a no-op, and a
rebuild that produces the same resources is not re-pushed to Envoy.

- A broken file **at startup** is still fatal: the control plane exits
  (see [Static config validation](#static-config-validation)).
- A broken, unreadable or deleted file **on reload** keeps the last good
  routes. It logs `static config reload failed, keeping last good config`
  at error level (once per distinct error, not on every resync), sets
  `envoy_cp_static_config_last_reload_success` to `0`, and adds a `file`
  kind row to the info page / [`/api/state`](#info-state) rejections
  (origin: the path; message:
  `reload failed, keeping last good config: <error>`). Once the file is
  fixed it reloads automatically and the row disappears.
- While static routes are live, a reload of a file with no `routers` list
  (empty, whitespace or comments only, or `routers:` with no value) is such
  a failed reload, not "no routes": an in-place write truncates the file
  before writing it, and a reload landing in between must not drop every
  route. To remove all static routes, write `routers: []` (or unset
  `STATIC_CONFIG_PATH`). An in-place write can still briefly show this
  error until the write completes; an atomic replace never does.
- Per-router rejections (`rejecting static router`) are re-evaluated on
  every successful reload.

**Docker single-file bind mounts.** A bind mount of a single file
(`./static.yaml:/etc/envoy-cp/static.yaml:ro`) pins the file's inode: an
editor or tool that saves by renaming a new file over it on the host leaves
the container seeing the old content until a restart. Mount the directory
instead (`./static:/etc/envoy-cp/static:ro`, with
`STATIC_CONFIG_PATH=/etc/envoy-cp/static/routes.yaml`) for reliable reloads.
In-place writes to a single-file mount are picked up, at worst on the next
resync.

```yaml
routers:
  - subdomain: external
    port: 8080
    addresses:
      - 203.0.113.10
      - 203.0.113.11
```

Without `protocol`, Envoy talks plain HTTP to the backend. That is true even
on port `443`: a backend that serves HTTPS needs `protocol: https` (see
[HTTPS upstreams](#https-upstreams)).

### Static router fields

| Field | Required | Meaning |
| --- | --- | --- |
| `subdomain` | yes | The subdomain this router serves (`<subdomain>.<BASE_DOMAIN>`). `"@"` (quoted: a bare `@` is not valid YAML) serves the apex `<BASE_DOMAIN>` itself. Must be unique within the file. |
| `port` | yes | Backend port, used for every address. |
| `addresses` | yes | List of backend addresses (at least one). Requests are load-balanced round-robin across them. |
| `protocol` | no | `http` (default) or `https`, case-insensitive. `https` makes Envoy connect to the backend over TLS. |
| `tls.insecure_skip_verify` | no | `true`\|`false`, default `false`. Only valid with `protocol: https`. `true` accepts any backend certificate. |
| `sso` | no | Name of an operator SSO profile (`SSO_CONFIG_PATH`), the static equivalent of the `.sso` router label. Puts the router's whole virtual host behind OAuth SSO. See [Static routes with SSO](#static-routes-with-sso). |

`tls` is a mapping. `insecure_skip_verify` is its only key for now.

Static routes without `sso` are public and never inherit SSO: the SSO
filters are disabled on the listener, and routes in a route configuration
that has SSO routers also carry explicit disabled `oauth2`/`jwt_authn`
overrides. A request that matches no route gets a plain 404 (the SSO filters
only run on routes of opted-in hosts).

### Static routes with SSO

`sso: <profile>` opts a static router into an SSO profile exactly like the
`envoy.http.routers.<name>.sso` label does for a Docker router: the same
oauth2/jwt_authn filters, per-route requirements, callback routes, HSTS and
IdP clusters (see [SSO](#sso-oauth2--jwt)). It combines freely with
`protocol: https`, `tls` and `subdomain: "@"`; the upstream cluster and its
TLS settings are unchanged by `sso`.

```yaml
routers:
  - subdomain: dns
    port: 443
    addresses:
      - 192.168.1.53
    protocol: https
    tls:
      insecure_skip_verify: true
    sso: cognito
```

The profile is checked when the snapshot is built, not when the file is
read. If `SSO_CONFIG_PATH` is unset, the SSO file failed to load, or the
profile is unknown or invalid, **only that router is rejected** (dropped,
never served public) and logged at warning level (`skipping router: sso
profile cannot be applied`, with `source=static`, its `origin` and
`subdomain`); every other router still loads. An `sso` value that is not a
string (a mapping or a list) rejects the router when the file is read (see
[Static config validation](#static-config-validation)).

### Apex BASE_DOMAIN

`subdomain: "@"` (DNS-zone style) makes the router serve the apex
`<BASE_DOMAIN>` exactly, for example `nas2.example.com` itself rather than
`<subdomain>.nas2.example.com`. Everything else behaves as for any other
subdomain; with `protocol: https` the upstream SNI is `<BASE_DOMAIN>`. The
listener certificate (`CERT_SECRET_NAME`) must cover the apex: a
`*.<BASE_DOMAIN>` wildcard alone does not.

```yaml
routers:
  - subdomain: "@"
    port: 443
    addresses:
      - 192.168.1.10
    protocol: https
    tls:
      insecure_skip_verify: true
```

`"@"` is only meant for the static file; a Docker router label `.subdomain=@` is not
supported (it would resolve to the apex too, through the same host helper,
never to `@.<BASE_DOMAIN>`).

### HTTPS upstreams

With `protocol: https`, the router's cluster opens TLS to the backend:

- **SNI** is the route's public host, `<subdomain>.<BASE_DOMAIN>` (for
  example `nas.example.com`), or `<BASE_DOMAIN>` for `subdomain: "@"`. The backend's own address is not used as SNI.
- **Verification (default).** The backend's certificate chain is verified
  against the system CA bundle, `/etc/ssl/certs/ca-certificates.crt`. Only the
  chain is checked: Envoy does **not** check that the certificate's hostname
  or SAN matches the SNI or the backend address. Any certificate issued by a
  trusted CA is accepted.
- **`insecure_skip_verify: true`** accepts any certificate, including
  self-signed and expired ones. Envoy has no field by that name: the router
  gets a validation context with no trusted CA and
  `trust_chain_verification: ACCEPT_UNTRUSTED`.
- A backend CA cannot be configured yet. There is no field for a custom CA
  file, so a privately signed backend has two options: get its CA into the
  system bundle of the Envoy image, or use `insecure_skip_verify: true`.

`tls: {}` and `tls: {insecure_skip_verify: false}` are the same as omitting
`tls`: verification stays on.

When verification fails (for example, a self-signed backend without
`insecure_skip_verify`), the TLS handshake fails. Envoy then answers the client
with `503` and a body like
`upstream connect error or disconnect/reset before headers. ... TLS_error ...`.
The router is still configured; it just cannot reach its backend.

### Static config validation

Errors are either per-router or fatal for the whole file:

- **Rejects only that router:** an unsupported `protocol` (anything but
  `http`/`https`) or a non-string one, a `tls` block on a router whose
  protocol is `http` (explicit or default), a `tls` value that is not a
  mapping, an unknown key inside `tls`, an `insecure_skip_verify` that is
  not a boolean, and an `sso` that is a mapping or a list. The router is left out and logged at error level
  (`rejecting static router`, with its `origin` as `<path>[<index>]`, its
  `subdomain` and the reason). The other routers in the file still load.
- **Fatal for the whole file** (at startup the control plane does not
  start; on a reload the last good routes are kept, see
  [Hot reload](#static-yaml-config)): an
  unreadable file, a YAML syntax error, a router that is not a mapping, a
  missing `subdomain`, a missing `port` or one of the wrong type, missing or
  empty `addresses`, and duplicate subdomains. A rejected router still claims
  its subdomain, so a duplicate of a rejected router is also fatal.

### Static HTTPS examples

A self-signed HTTPS backend, such as the TrueNAS web UI:

```yaml
routers:
  - subdomain: nas
    port: 443
    addresses:
      - 192.168.1.10
    protocol: https
    tls:
      insecure_skip_verify: true
```

Without the `tls` block, this router returns `503` (upstream connect error),
because TrueNAS's self-signed certificate does not chain to the system CA
bundle.

A backend with a publicly trusted certificate (for example, from Let's
Encrypt) keeps verification on:

```yaml
routers:
  - subdomain: status
    port: 443
    addresses:
      - 203.0.113.20
    protocol: https
```

### Security note: `insecure_skip_verify`

Verification is on by default for every `protocol: https` router. Skipping
it is opt-in per router and only affects that router.

With `insecure_skip_verify: true`, anything that can intercept traffic between
Envoy and the backend can present its own certificate and read or change the
traffic: there is no protection against a man-in-the-middle on that hop. Use it
only when that network path is trusted, such as a LAN or a host-local backend.
Custom backend CAs are not supported yet. Until they are, the only way to
verify a privately signed backend is to add its CA to the Envoy image's
system bundle.

Even with verification on, the hostname is not checked (see above). Any
certificate from a publicly trusted CA is accepted, so verification protects
against untrusted certificates, not against a different holder of a trusted
one.

## HTTP entrypoints

`envoy.http.routers.<name>.entrypoints` accepts a comma/escape-separated list
of HTTP entrypoint names. Like TCP entrypoints, an HTTP entrypoint's name and
port are pure daemon/operator configuration (`HTTP_ENTRYPOINTS=name=port,...`
and, optionally, `HTTP_DEFAULT_ENTRYPOINT=name` in the control plane's own
environment) — a container label can only *select* among entrypoints the
operator already configured, never bind a new host socket of its own. This is
the same trust boundary as TCP: untrusted container labels never get to open
a listener that wasn't already provisioned by whoever runs the control plane.

A router with no `.entrypoints` label is served on the ordered list in
`HTTP_DEFAULT_ENTRYPOINTS` when set (comma-separated, for example
`public,internal`), or the compatibility alias `HTTP_DEFAULT_ENTRYPOINT`,
 or otherwise on the always-present legacy default entrypoint. Every name in
that list must already exist in `HTTP_ENTRYPOINTS`; labels cannot create
listeners. The list is intentional: an omitted router entrypoint is published
on every configured default, not just the first one.
That default entrypoint keeps the legacy resource names (`http_listener`,
`https_listener`, `https_routes`) so upgrading the control plane binary never
renames or disrupts a router that never asked for a named entrypoint. Each
extra configured entrypoint gets its own TLS listener (`https_listener__<ep>`)
on its configured port, serving its own RDS route configuration
(`https_routes__<ep>`); a router naming multiple entrypoints is published,
unmodified, on every one of them. A router naming an entrypoint the daemon
did not configure is skipped on that entrypoint with a warning naming the
valid entrypoints (it still publishes on any valid entrypoints it also
names), exactly like the TCP case: labels are untrusted input, so one bad
`.entrypoints` value never blocks config updates for other containers. The
default `https_routes` route configuration is always published — even with
zero routes — because the default `https_listener` always references it.

Unlike TCP entrypoints (which carry either a raw or TLS-passthrough chain and
never terminate TLS), every HTTP entrypoint listener — default or named — is
a TLS-terminating listener sharing the same certificate/SDS configuration;
there is currently no way to publish a router on a plain-HTTP-only named
entrypoint (the always-present `HTTP_PORT` listener still exists solely to
redirect to HTTPS, exactly as before).

```yaml
labels:
  envoy.enable: "true"
  # Legacy router: served on the default HTTP/HTTPS entrypoints, unchanged.
  envoy.http.routers.web.subdomain: myapp
  envoy.http.routers.web.port: "8080"

  # Served only on a dedicated "admin" entrypoint, e.g. bound to a private
  # network interface by the operator's HTTP_ENTRYPOINTS configuration.
  envoy.http.routers.admin.subdomain: admin
  envoy.http.routers.admin.port: "9090"
  envoy.http.routers.admin.entrypoints: admin
```

With `HTTP_ENTRYPOINTS=admin=8444` in the control plane's environment: `web`
keeps serving `myapp.example.com` on the default `HTTP_PORT`/`HTTPS_PORT`
pair exactly as it always did, and `admin` additionally gets its own TLS
listener on `8444` serving only `admin.example.com`.

## Front-door hardening

Every generated HTTP connection manager (each HTTPS listener, default and
named entrypoints alike, and the plain-HTTP redirect listener) and every
HTTPS listener's TLS context share one set of hardening settings. They are
**operator settings**, read from the control plane's own environment at
startup (an invalid value is a startup error); container labels and the
static YAML file cannot change them. Changing one changes the Listener
resources, so Envoy drains open connections on the affected listeners.

| Variable | Default | Values |
| --- | --- | --- |
| `PATH_ESCAPED_SLASHES_ACTION` | `unescape_and_redirect` | `unescape_and_redirect`, `reject_request`, `unescape_and_forward`, `keep_unchanged` (case-insensitive) |
| `HEADERS_WITH_UNDERSCORES_ACTION` | `drop_header` | `drop_header`, `reject_request`, `allow` (case-insensitive) |
| `REQUEST_HEADERS_TIMEOUT` | `10s` | Go duration; `0` disables; negative is an error |
| `MAX_REQUEST_HEADERS_KB` | `60` | `1`-`8192` (Envoy's own default, now explicit) |
| `MAX_REQUEST_HEADERS_COUNT` | `100` | `>= 1` |
| `TLS_MIN_VERSION` | `1.2` | `1.2`, `1.3` (the maximum is always TLS 1.3) |
| `TLS_CIPHER_SUITES` | Mozilla "intermediate" (below) | comma-separated BoringSSL TLS 1.2 names |
| `HSTS_MAX_AGE` | `31536000` | seconds, `>= 0`; `0` turns the global policy off |
| `HSTS_INCLUDE_SUBDOMAINS` | `true` | bool |
| `HSTS_PRELOAD` | `false` | bool; requires `HSTS_MAX_AGE >= 31536000` and `HSTS_INCLUDE_SUBDOMAINS=true` |

The same connection managers' access log is configured the same way, from
`ACCESS_LOG_MODE` (default `opt-in`), `ACCESS_LOG_PATH` (default `stdout`)
and `ACCESS_LOG_FORMAT` (default `text`); see
[Access logging](#access-logging). Their HTTPS connection managers' tracing
comes from `TRACING_OTLP_ENDPOINT` / `TRACING_OTLP_CLUSTER` (default unset:
off), `TRACING_SERVICE_NAME` (default `envoy`) and `TRACING_SAMPLING`
(default `100`); see [Tracing](#tracing). The control plane's own Prometheus endpoint
(`METRICS_ENABLED`, `METRICS_PORT`) is described in
[Control-plane metrics](#metrics).

### Path normalization

Envoy matches routes, and so applies per-route policies (`ipallowlist`,
`ipdenylist`, `forwardauth`, `basicauth`, SSO), on the request path. Without
normalization `//admin`, `/%61dmin`, `/./admin` or `/x/../admin` miss a
`PathPrefix(/admin)` router, fall through to a catch-all router on the same
host, and reach an upstream that resolves them to `/admin` — bypassing the
policy. Every connection manager therefore sets:

- `normalize_path: true`: RFC 3986 normalization (dot segments resolved,
  percent-encoded unreserved characters decoded), so `/%61dmin` and
  `/x/../admin` become `/admin`;
- `merge_slashes: true`: `//admin` becomes `/admin`;
- `path_with_escaped_slashes_action` (`PATH_ESCAPED_SLASHES_ACTION`):
  escaped slashes (`%2F`, `%5C`, either case) are not touched by RFC 3986
  normalization. The default, `unescape_and_redirect`, answers such a
  request with a redirect (307) to the unescaped path instead of forwarding
  the ambiguous one, so the request that is eventually routed and
  policy-checked is exactly the path the upstream sees; browsers and most
  clients follow it transparently. `reject_request` (400) closes the bypass
  as well, but breaks every client that legitimately sends `%2F`.
  `unescape_and_forward` forwards the unescaped path. **`keep_unchanged` is
  an unsafe opt-out** for applications that need a literal `%2F` (e.g.
  GitLab-style APIs with URL-encoded project paths): it re-opens the
  encoded-slash bypass for path-scoped policies on every router of the
  listener.

The normalized path is also what the upstream receives.

### Request header limits

- `headers_with_underscores_action` (`HEADERS_WITH_UNDERSCORES_ACTION`):
  header names containing `_` are dropped by default. CGI/WSGI-style
  upstreams fold `X_Forwarded_For` and `X-Forwarded-For` into the same
  variable, so an underscore variant can smuggle a value past a proxy that
  only sanitized the dashed name. Dropping (nginx's default as well) closes
  that without failing the request the way `reject_request` would; `allow`
  restores the old pass-through.
- `request_headers_timeout` (`REQUEST_HEADERS_TIMEOUT`): a client that has
  not sent its complete request headers within this time gets a 408 and the
  connection is closed (slowloris-style header trickling).
- `max_request_headers_kb` (`MAX_REQUEST_HEADERS_KB`) and
  `common_http_protocol_options.max_headers_count`
  (`MAX_REQUEST_HEADERS_COUNT`) bound the request headers' size and count.

WebSocket upgrades, the XFF/original-IP settings, the SSO local reply
configuration and every other connection manager setting are unchanged.

### TLS policy

HTTPS listeners accept TLS 1.2 and 1.3 by default (`TLS_MIN_VERSION=1.3` for
TLS 1.3 only). TLS 1.2 is limited to `TLS_CIPHER_SUITES`, by default
Mozilla's "intermediate" ECDHE + AEAD list:
`ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`,
`ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`,
`ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`. Names are
validated at startup against the TLS 1.2 suites Envoy 1.37's BoringSSL
accepts: the six above plus `ECDHE-ECDSA-AES128-SHA`, `ECDHE-RSA-AES128-SHA`,
`ECDHE-ECDSA-AES256-SHA`, `ECDHE-RSA-AES256-SHA`, `AES128-GCM-SHA256`,
`AES256-GCM-SHA384`, `AES128-SHA` and `AES256-SHA` (3DES is deliberately
not offered). TLS 1.3 suites are not configurable in Envoy/BoringSSL; naming
one (e.g. `TLS_AES_128_GCM_SHA256`) is an error. Upstream (backend) TLS is
not affected.

### HSTS

The global policy (`HSTS_MAX_AGE`, `HSTS_INCLUDE_SUBDOMAINS`,
`HSTS_PRELOAD`) defaults to `max-age=31536000; includeSubDomains`, the header
every HTTPS response has carried so far; `HSTS_MAX_AGE=0` turns it off
(except that SSO profiles keep it on, see [SSO](#sso-oauth2--jwt)). A router
can set its own policy with Traefik-compatible fields on a `headers`
middleware:

```yaml
envoy.http.routers.app.middlewares: app-hsts
envoy.http.middlewares.app-hsts.headers.stsseconds: "63072000"
envoy.http.middlewares.app-hsts.headers.stsincludesubdomains: "true"
envoy.http.middlewares.app-hsts.headers.stspreload: "true"
```

`stsseconds` must be a positive integer; `stsincludesubdomains` and
`stspreload` need `stsseconds`, and `stspreload` also needs
`stsseconds >= 31536000` and `stsincludesubdomains` (the preload list's
requirements). An invalid value, or two middlewares in one chain that both
set `stsseconds`, rejects only the routers using them. `forcestsheader` is
not supported (the header is only ever sent over HTTPS).

Precedence, highest first, and a response never carries two
`Strict-Transport-Security` headers:

1. the upstream's own `Strict-Transport-Security` header;
2. the router's `headers.stsseconds` policy;
3. the global policy.

Both policies are added by `header_mutation` filters at the front of every
HTTPS listener's filter chain with `ADD_IF_ABSENT` (route-level
`response_headers_to_add` would miss Envoy's own local replies, and with
override semantics would clobber the upstream's header).
`envoy.filters.http.header_mutation.hsts` carries the global policy and is
installed only when it is on; `envoy.filters.http.header_mutation.hsts_route`
is always installed, disabled, and a router with `stsseconds` enables it with
its policy (so adding such a router changes only RDS, never the listener).
Response filters run in reverse chain order, so the per-router filter (second)
adds its header before the global one (first) looks, and the global filter
then finds the header present. Being first in the chain, both see every
response, including the local replies of oauth2, RBAC (`ipallowlist`),
`ext_authz` (`forwardauth`), `basicauth` and requests that match no route.
The plain-HTTP redirect listener never sends HSTS.

## Deployment lockdown

Three operator-side surfaces sit next to the routed traffic: the xDS gRPC
port Envoy fetches its configuration from, Envoy's admin interface, and the
control plane's access to the Docker API. `docker-compose.example.yml`
locks the last two down by default and carries commented-out wiring for
the first.

### xDS mTLS

By default the xDS port (`XDS_PORT`, 18000) is plaintext and
unauthenticated: anything on the `proxy` network can connect and read the
whole configuration (routes, upstream addresses, SSO profile wiring). The
startup log says so (`xds transport mode=plaintext`, warn level). Keep the
port on a trusted network, or turn on mutual TLS, so that only an Envoy
holding a client certificate from your CA is served:

| Variable (control plane) | Meaning |
| --- | --- |
| `XDS_TLS_CERT_FILE` | PEM server certificate (chain) presented to Envoy |
| `XDS_TLS_KEY_FILE` | PEM private key of that certificate |
| `XDS_TLS_CLIENT_CA_FILE` | PEM bundle (at least one certificate) client certificates must chain to |

Set all three for mTLS (`xds transport mode=mtls` in the log), or none for
plaintext. Any other combination is a startup error naming the missing
variables: there is deliberately no server-TLS-only mode, since the point
is authenticating Envoy. The server requires TLS 1.2 or later, ALPN `h2`
and a client certificate that verifies against the CA bundle (and is valid
for client authentication); plaintext clients and clients without, or with
a foreign, certificate are rejected during the handshake.

Envoy needs the matching bootstrap. `envoy/bootstrap.yaml.tmpl` stays the
plaintext template; `envoy/bootstrap-mtls.yaml.tmpl` is identical except
for a TLS `transport_socket` on `xds_cluster` (a test fails if the two
drift apart). It adds four placeholders, named for the Envoy side:

| Placeholder (Envoy) | Meaning |
| --- | --- |
| `${XDS_SERVER_NAME}` | SNI sent to the control plane, and the DNS SAN its server certificate must carry (exact match), e.g. `envoy-control-plane` |
| `${XDS_CLIENT_CERT_FILE}` | Envoy's PEM client certificate |
| `${XDS_CLIENT_KEY_FILE}` | Envoy's PEM client key |
| `${XDS_CA_FILE}` | PEM CA bundle the control plane's server certificate must chain to |

The example compose entrypoint substitutes these four too (harmless for the
plaintext template, which has none of them) and picks the template from
`BOOTSTRAP_TEMPLATE`; uncomment the `XDS_*` lines and mounts on both
services to switch.

Creating a dedicated CA, a server certificate for the `envoy-control-plane`
service name and a client certificate for Envoy:

```sh
mkdir -p secrets/xds/control-plane secrets/xds/envoy && cd secrets/xds

# CA (keep ca.key offline; only ca.crt is distributed)
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout ca.key -out ca.crt -days 3650 -subj "/CN=envoy-docker xDS CA"

# Control-plane server certificate, SAN DNS:envoy-control-plane
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout control-plane/server.key -out server.csr -subj "/CN=envoy-control-plane"
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -out control-plane/server.crt \
  -extfile <(printf "subjectAltName=DNS:envoy-control-plane\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature")

# Envoy client certificate
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout envoy/client.key -out client.csr -subj "/CN=envoy-1"
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -out envoy/client.crt \
  -extfile <(printf "extendedKeyUsage=clientAuth\nkeyUsage=digitalSignature")

cp ca.crt control-plane/ca.crt   # XDS_TLS_CLIENT_CA_FILE
cp ca.crt envoy/ca.crt           # XDS_CA_FILE
rm server.csr client.csr
# The control plane runs as uid 65532 in the example: make its files readable.
chown -R 65532:65532 control-plane && chmod 0400 control-plane/* envoy/client.key
```

(`<(...)` needs bash; with another shell write the extension lines to a
file.) The two sides may use separate CAs: `XDS_TLS_CLIENT_CA_FILE` holds
the CA that signs Envoy's certificate and `XDS_CA_FILE` the CA that signs
the control plane's.

**Any certificate the client CA has issued is accepted**: the control plane
does not check the client's subject or SAN. Use a CA dedicated to xDS, not
a corporate or public CA that also signs unrelated certificates.

Rotation: the control plane checks the three files' modification time and
size on every new TLS handshake and re-reads them when one changed, so a
new server certificate or CA bundle applies to new connections without a
restart (an established Envoy stream keeps its session; restart Envoy or
wait for it to reconnect). Replace the certificate and key together. If the
new files do not load (unparsable PEM, certificate and key that do not
match, a CA file without certificates, a file missing mid-rename), the last
good certificate and CA stay in service and the error is logged once per
change of the files; fixing the files takes effect on the next handshake.
When rotating the client CA, put old and new CA into the bundle until every
Envoy has a new client certificate. Envoy reads its own client certificate
and CA files from the static bootstrap at startup: restart Envoy to rotate
them.

Failure modes:

- partial `XDS_TLS_*` configuration, or unreadable/invalid files at
  startup: the control plane exits with an error;
- Envoy on the plaintext template against an mTLS control plane (or vice
  versa), Envoy without a client certificate, with one from another CA or
  an expired one: the handshake fails, Envoy logs `gRPC config stream to
  xds_cluster closed` and keeps retrying. A freshly started Envoy then has
  no listeners at all; a running one keeps serving its last configuration;
- `${XDS_SERVER_NAME}` not a DNS SAN of the server certificate, or the
  server certificate not chaining to `${XDS_CA_FILE}`: Envoy rejects the
  server, with the same symptoms;
- a missing or invalid file referenced by the mTLS template: Envoy refuses
  to start (`envoy --mode validate` catches it).

### Envoy admin

Envoy's admin interface can dump the full configuration, change log levels,
drain listeners and shut Envoy down, so both bootstrap templates bind it to
`127.0.0.1:${ENVOY_ADMIN_PORT}` (hard-coded, so existing `sed` entrypoints
keep working), and the example compose no longer publishes `9901`. A Docker
port mapping cannot reach a loopback-bound port anyway; reach it from inside
Envoy's network namespace.

The stock `envoyproxy/envoy` image has no `curl` or `wget`, so
`docker compose exec envoy curl ...` does not work with it. Instead, run a
throwaway curl container in Envoy's network namespace (from the directory
holding the compose file):

```sh
docker run --rm --network container:$(docker compose ps -q envoy) curlimages/curl -s localhost:9901/ready
docker run --rm --network container:$(docker compose ps -q envoy) curlimages/curl -s localhost:9901/stats/prometheus
docker run --rm --network container:<envoy-container> curlimages/curl -s localhost:9901/config_dump
```

The last form is for an Envoy container not managed by the compose project.

Without pulling an extra image, the stock image's `bash` can talk to the
admin port over `/dev/tcp`. The output includes the raw response headers
(and chunked encoding for larger bodies), so this is best for quick checks.
The request must be HTTP/1.1: Envoy answers HTTP/1.0 with
`426 Upgrade Required`.

```sh
docker compose exec envoy bash -c 'exec 3<>/dev/tcp/127.0.0.1/9901; printf "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3'
```

To scrape `/stats/prometheus` from another container, either run the
scraper as a sidecar sharing Envoy's network namespace
(`network_mode: service:envoy`), or change `address: 127.0.0.1` to
`0.0.0.0` in the template consciously, put the scraper on a network only it
and Envoy share, and never publish the admin port on the host.

### Docker API access

The control plane makes only these Docker API calls, all read-only (see
`internal/dockerwatch`): `GET /_ping` (API version negotiation; the client
may send `HEAD` first), `GET /containers/json` (discovery, resync) and
`GET /events` (the lifecycle event stream). Nothing inspects, creates or
modifies containers. `GET /version` is allowed in the example for
negotiation compatibility but not called today.

Mounting `/var/run/docker.sock`, even `:ro`, grants full control of the
Docker host (the socket's permissions do not restrict API calls), and
requires root or the docker group. The example compose therefore puts a
filtering proxy in between:

- `docker-socket-proxy` (`tecnativa/docker-socket-proxy`) with
  `CONTAINERS=1`, `EVENTS=1`, `PING=1`, `VERSION=1`, `POST=0` is the only
  container mounting the socket. It joins only the `docker-api` network,
  declared `internal: true`, never `proxy`, so routed applications cannot
  reach it;
- the control plane joins `proxy` and `docker-api`, points at the proxy
  with `DOCKER_HOST: tcp://docker-socket-proxy:2375`, and has no socket
  mount, so it runs as the distroless `nonroot` user (`user:
  "65532:65532"`) with `read_only: true`, `cap_drop: [ALL]` and
  `security_opt: [no-new-privileges:true]`.

The Docker client is built with `client.FromEnv` plus API version
negotiation, so besides `DOCKER_HOST` it honors `DOCKER_TLS_VERIFY` and
`DOCKER_CERT_PATH` (for a TLS-protected Docker endpoint) and
`DOCKER_API_VERSION`. The image's default user stays root so deployments
mounting the socket directly keep working; to do that without root, keep
`user: "65532:65532"` and add the host's docker group with `group_add:
["<gid of /var/run/docker.sock>"]` (commented out in the example).

## SSO (OAuth2 + JWT)

Routers can opt in to single sign-on with
`envoy.http.routers.<name>.sso: <profile>`. Profiles are **operator**
configuration in the YAML file named by the `SSO_CONFIG_PATH` environment
variable (unset = SSO disabled); a label can only select a profile, never
define one. Unlabeled routers stay fully public. Static config routers opt
in the same way with an `sso: <profile>` field (see
[Static routes with SSO](#static-routes-with-sso)).

```yaml
# /etc/envoy-control-plane/sso.yaml
sso_profiles:
  nas:
    redirect_uri_host: sso.nas2.pfrem.me      # callback = https://<host><redirect_path>
    redirect_path: /oauth2/callback           # optional (default shown)
    signout_path: /oauth2/signout             # optional (default shown)
    cookie_domain: nas2.pfrem.me              # must contain redirect_uri_host
    issuer: https://auth.example.com/application/o/nas/
    authorization_endpoint: https://auth.example.com/application/o/authorize/
    token_endpoint: {cluster: sso_idp, uri: https://auth.example.com/application/o/token/, timeout: 5s}
    jwks: {cluster: sso_idp, uri: https://auth.example.com/application/o/nas/jwks/}  # cache_duration default 300s
    credentials:
      client_id: envoy-nas
      # Confidential client: SDS file holding the real client secret.
      client_secret: {name: sso-nas-client, sds_path: /etc/envoy/secrets/sso-nas-client.yaml}
    hmac_secret:  {name: sso-nas-hmac,  sds_path: /etc/envoy/secrets/sso-nas-hmac.yaml}
    # Public (PKCE-only) client instead: omit client_secret and set
    # token_secret to a dummy generic secret.
    # token_secret: {name: sso-nas-token, sds_path: /etc/envoy/secrets/sso-nas-token.yaml}
    auth_scopes: [openid, email]              # optional (default shown)
    pass_through_matcher: {header: authorization, prefix: "Bearer "}  # optional (default shown)
```

- **Envoy filters.** When SSO profiles are configured, every HTTPS listener
  gets one `envoy.filters.http.oauth2.<profile>` filter per browser profile
  and one `envoy.filters.http.jwt_authn` filter (with a provider per
  profile) at the front of its filter chain, for **every valid configured
  profile**, whether or not a router uses it, so opting a router in or out
  never changes a listener (see [Fixed HTTPS filter chain](#fixed-https-filter-chain)).
  All of them are installed disabled. The routes of an opted-in virtual host
  enable their profile's oauth2 filter (wrapped in `match_delegate`, as
  oauth2 has no per-route config) and select its jwt_authn requirement; the
  other routes of that route configuration carry explicit disables (the
  oauth2 filters of other profiles, jwt_authn disabled). Route
  configurations without opted-in routers carry no SSO per-route config.
  Because the filters reference them, every configured profile's IdP
  clusters are emitted and its SDS secret files must exist in the Envoy
  container, even before a router uses it: a missing secret file of an
  unused profile now fails the listener update like a used one would. The oauth2 filter forwards the
  access token as `Authorization: Bearer`, which jwt_authn validates against
  the profile's issuer/JWKS, so the IdP must issue **JWT** access tokens.
  Requests already carrying a matching `pass_through_matcher` header (by
  default a Bearer token, i.e. machine clients) skip the browser login and
  are validated by jwt_authn directly.
- **Whole virtual host.** If any router on a virtual host opts in, every
  route on that host is protected (a public router cannot expose part of an
  SSO subdomain). There is no per-path SSO.
- **Callback host.** `redirect_path` and `signout_path` are made reachable on
  `redirect_uri_host` (a minimal virtual host returning 404 for anything
  else is synthesized if no router serves that host). The host must be
  covered by the listener certificate (`CERT_SECRET_NAME`, normally a
  wildcard) and must reach an entrypoint that serves at least one router of
  the profile. `signout_path` also works on every host protected by the
  profile; Envoy then redirects to that host's `/` (on the synthesized
  callback host that lands on its 404), so link sign-out from the
  protected hosts.
- **Secrets** are file-based SDS: the control plane only references
  `sds_path` (an absolute path **inside the Envoy container**) and never reads
  it. `credentials.client_secret` holds the client secret of a confidential
  client; a public (PKCE) client sets `token_secret` to a dummy generic
  secret instead (see [Confidential vs public clients](#confidential-vs-public-clients)).
  `hmac_secret` signs the session cookies. Secret values are never accepted
  inline in the profile file.
- **IdP clusters.** The `cluster` names in `token_endpoint`/`jwks` are
  generated by the control plane (STRICT_DNS to the URI host, port default
  443, upstream TLS with SNI and certificate validation) for every valid
  configured profile, used or not: Envoy rejects an oauth2 filter whose token
  endpoint cluster does not exist, and the filters are always installed. An
  unused profile only costs the clusters' DNS resolution; oauth2 and
  jwt_authn contact the IdP only for requests on opted-in routes. Profiles may share a cluster name
  only if they point at the same host:port; a name that collides with any
  other generated cluster fails the snapshot like other cluster collisions.
- **Failure isolation.** Each profile is validated on its own (absolute
  `https://` URLs, absolute `sds_path`, durations, required fields, unknown
  keys rejected); an invalid profile only rejects the routers referencing
  it. A router naming an unknown or invalid profile, or any profile while
  `SSO_CONFIG_PATH` is unset or unparseable, is skipped with a warning (it is
  not served unprotected). The file is re-read on every snapshot build
  (relevant docker events and every `RESYNC_INTERVAL`, see
  [Docker events and config reload](#docker-events-and-config-reload)), so
  edits apply without a restart. A build whose output is unchanged is not
  re-sent to Envoy.

SSO hosts always get HSTS: the global [HSTS](#hsts) policy (by default
`max-age=31536000; includeSubDomains`), or, when it is turned off with
`HSTS_MAX_AGE=0`, that default policy anyway on every HTTPS listener as long
as SSO profiles are configured. It is added by the leading HSTS filter, so
the oauth2 filter's own login redirects and callback errors (which bypass
the route configuration's response headers) carry it too.

### Profile field reference

The file has exactly one top-level key, `sso_profiles`, mapping profile names
to profiles. An unknown top-level key or a file that is not valid YAML is a
file-level error: every sso-labeled router is then rejected. Profile names
are 1-63 characters of letters, digits, `-` or `_`, starting with a letter or
digit. Unknown keys inside a profile invalidate that profile only. Inline
secrets are deliberately unsupported: `credentials.client_secret` given as a
plain string, or with any key other than `name` and `sds_path` (such as
`secret:` or `value:`), invalidates the profile.

| Field | Required | Default | Meaning |
| --- | --- | --- | --- |
| `redirect_uri_host` | yes | | Fixed callback host, optionally with `:port` (HTTPS on a non-standard port). A bare host name: no scheme, path, query or userinfo. |
| `redirect_path` | no | `/oauth2/callback` | Callback path. Absolute (starts with `/`), no `?`, `#` or whitespace. Must differ from `signout_path`. |
| `signout_path` | no | `/oauth2/signout` | Sign-out path, same constraints as `redirect_path`. |
| `cookie_domain` | yes | | Session cookie domain. A leading `.` is stripped. `redirect_uri_host` (ignoring its port) must equal it or be a subdomain of it. |
| `issuer` | yes | | Must equal the `iss` claim of the IdP's tokens exactly. Compared as an opaque string, so a trailing `/` matters. |
| `authorization_endpoint` | yes | | Absolute `https://` URL with no userinfo. The browser is redirected here. |
| `token_endpoint` | yes | | `{cluster, uri, timeout}`. Envoy calls this to exchange the authorization code. `cache_duration` is rejected here. |
| `token_endpoint.cluster` | yes | | Name of the generated IdP cluster: 1-128 characters of letters, digits, `_`, `.` or `-`, starting with a letter or digit. |
| `token_endpoint.uri` | yes | | Absolute `https://` URL, no userinfo. Port defaults to 443. |
| `token_endpoint.timeout` | no | `5s` | Positive Go duration. |
| `jwks` | yes | | `{cluster, uri, timeout, cache_duration}`. Where jwt_authn fetches the signing keys. `cluster`, `uri` and `timeout` follow the same rules as in `token_endpoint`. `token_endpoint` and `jwks` may share a cluster name only if both URIs have the same host:port. |
| `jwks.cache_duration` | no | `300s` | Positive Go duration: how long the fetched JWKS is cached. |
| `credentials.client_id` | yes | | OAuth client ID. |
| `credentials.client_secret.name` | if block present | | Confidential clients only. SDS secret name of the OAuth client secret. Must match the `name` inside the secret file and differ from `hmac_secret.name` and `token_secret.name`. Omit the whole `client_secret` block for a public client. |
| `credentials.client_secret.sds_path` | if block present | | Absolute path, as for `hmac_secret.sds_path`. Must differ from the `hmac_secret` and `token_secret` files. |
| `hmac_secret.name` | yes | | SDS secret name. Must match the `name` inside the secret file and differ from `token_secret.name`. |
| `hmac_secret.sds_path` | yes | | Absolute path of the SDS file **inside the Envoy container**. |
| `token_secret.name` | unless `credentials.client_secret` is set | | SDS secret name of a dummy generic secret for a public (PKCE-only) client. Ignored (but still validated) when `credentials.client_secret` is set. |
| `token_secret.sds_path` | unless `credentials.client_secret` is set | | Absolute path, as for `hmac_secret.sds_path`. |
| `auth_scopes` | no | `[openid, email]` | Requested scopes. If present it must be non-empty, and no entry may be empty or contain whitespace. |
| `pass_through_matcher.header` | if block present | `authorization` | Header whose presence (with `prefix`) skips the browser flow. Must be a valid HTTP header name. Matched case-insensitively. |
| `pass_through_matcher.prefix` | if block present | `Bearer ` | Required, non-empty value prefix. |
| `mode` | no | `browser` | `browser` (oauth2 login flow + jwt_authn) or `bearer` (jwt_authn only, no login flow). See [Bearer-only profiles](#bearer-only-profiles-mcp-and-api-clients). |
| `allowed_client_ids` | no | any client | List of OAuth client ids whose tokens are accepted (matched against the token's `client_id` claim). Omit to accept any client of the issuer; an explicit empty list is rejected. Valid in both modes. |

Profiles are also checked against each other, in sorted name order. When two
profiles conflict, the later one is invalidated. A cluster name must point at
one host:port across all profiles. A secret name must map to one `sds_path`.
Profiles sharing a `redirect_uri_host` need distinct `redirect_path` and
`signout_path` values.

### Machine clients (Bearer pass-through)

A request that matches the profile's `pass_through_matcher` (by default any
`Authorization` header starting with `Bearer `) skips the oauth2 filter's
browser redirect and goes straight to jwt_authn. jwt_authn then validates the
token against the profile:

- the signature must verify against the keys from the profile's `jwks`;
- `iss` must equal `issuer`;
- `exp`/`nbf` are enforced (Envoy's jwt_authn default).

**`aud` is not checked.** The generated provider configures no
`audiences`, so any unexpired JWT signed by the IdP's JWKS with a matching
`iss` is accepted, whichever client it was issued to. If your IdP shares one
issuer across applications, give each protected app its own issuer (for
example Authentik's per-application issuer URLs), or check the audience in the
backend. The validated token is forwarded upstream unchanged.

A missing, malformed, expired or wrongly signed token is answered by jwt_authn
with **401** (no redirect to the IdP). Tokens must be JWTs from the same
issuer. Opaque access tokens cannot be validated.

jwt_authn only reads the token from `Authorization: Bearer <jwt>`. If you
change `pass_through_matcher` to a different header, matching requests still
skip the browser flow, but they get a 401 unless they also carry an
`Authorization: Bearer` JWT.

```sh
# Obtain an access token from the IdP however your client does (e.g. client
# credentials), then:
TOKEN=$(curl -s https://auth.example.com/application/o/token/ \
  -d grant_type=client_credentials -d client_id=my-script -d client_secret=... \
  | jq -r .access_token)
curl -H "Authorization: Bearer $TOKEN" https://files.nas2.pfrem.me/api/status
# no token / bad token -> 401 from Envoy, never a 302 to the IdP
```

### Bearer-only profiles (MCP and API clients)

A profile with `mode: bearer` has no login flow: no oauth2 filter, no
callback routes, no cookies. Only `issuer`, `jwks`, `auth_scopes` and
`allowed_client_ids` apply; every browser-flow field (`redirect_uri_host`,
`cookie_domain`, `authorization_endpoint`, `token_endpoint`, `credentials`,
`hmac_secret`, `token_secret`, `pass_through_matcher`) is rejected. Clients
obtain tokens from the IdP themselves.

On a bearer host:

- a request without a token gets **401** from jwt_authn (never a 302), with
  `WWW-Authenticate: Bearer resource_metadata="https://<host>/.well-known/oauth-protected-resource"`;
- `/.well-known/oauth-protected-resource` (and `/.well-known/oauth-protected-resource/mcp`)
  serve the RFC 9728 document (`resource`, `authorization_servers: [issuer]`,
  `scopes_supported: auth_scopes`) without authentication.

The challenge is added by one host-independent HTTP connection manager
`local_reply_config` mapper: it matches 401 local replies whose route
carries the `envoy-control-plane.sso` route metadata (a CEL access-log filter
on `xds.route_metadata`) and copies the URL from that metadata
(`%METADATA(ROUTE:envoy-control-plane.sso:resource_metadata)%`). Every route
of an sso-enabled virtual host carries the metadata, so 401s on other hosts
(basic auth, ForwardAuth) are untouched and the listener does not change when
hosts opt in. The Envoy build must include the CEL access-log filter
(`envoy.access_loggers.extension_filters.cel`, in the standard images).

That is the discovery chain MCP clients follow (MCP authorization spec): 401
→ protected resource metadata → the issuer's authorization server / OIDC
metadata → authorization-code + PKCE login → retry with the access token. IdPs
without dynamic client registration (e.g. Cognito) need the client
pre-registered with its exact callback URL and configured in the MCP client.

**Client allowlist.** `allowed_client_ids` restricts accepted tokens to those
issued to the listed OAuth clients. jwt_authn writes the verified claims to
dynamic metadata (`envoy.filters.http.jwt_authn` / `<profile>`), and an RBAC
filter (`envoy.filters.http.rbac.sso_clients`, separate from the IP
allow/deny RBAC) allows only tokens whose `client_id` claim is listed; any
other valid token from the same issuer gets **403**. Cognito access tokens
carry `client_id` (they have no `aud`); ID tokens carry `aud` instead and are
therefore rejected by the allowlist.

```yaml
sso_profiles:
  cognito-mcp:
    mode: bearer
    issuer: https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE
    jwks: {cluster: cognito_jwks, uri: https://cognito-idp.us-east-1.amazonaws.com/us-east-1_EXAMPLE/.well-known/jwks.json}
    allowed_client_ids: [hermes-client-id, claude-client-id]
```

```yaml
labels:
  envoy.http.routers.obsidian-mcp.sso: cognito-mcp
```

Routers choose a profile but cannot change its rules: the allowlist and mode
live only in the operator's `SSO_CONFIG_PATH` file.

### Callback host pattern

Use one dedicated callback host per profile (or shared by profiles), for
example `sso.<BASE_DOMAIN>`, rather than one of the protected hosts:

1. Set `redirect_uri_host: sso.<BASE_DOMAIN>` (add `:port` if the HTTPS
   entrypoint is not on 443).
2. Register exactly `https://<redirect_uri_host><redirect_path>` (with the
   defaults, `https://sso.<BASE_DOMAIN>/oauth2/callback`) as the redirect URI
   at the IdP. Envoy sends this fixed URI for every protected host, so only
   one redirect URI is needed however many hosts use the profile.
3. Set `cookie_domain` to a parent domain covering both the callback host and
   every protected host, typically `<BASE_DOMAIN>`. The session cookies are
   set while serving the callback host, and browsers must send them to the
   protected hosts. A `redirect_uri_host` outside `cookie_domain` invalidates
   the profile. A protected host outside it gets stuck in a login loop.
4. Make sure the listener certificate (`CERT_SECRET_NAME`) covers the callback
   host. A `*.<BASE_DOMAIN>` wildcard covers `sso.<BASE_DOMAIN>`.
5. No container needs to serve the callback host. If no router does, the
   control plane synthesizes a virtual host (`sso_callback__<host>`) holding
   only the callback/sign-out routes plus a catch-all 404. It is added to
   every listener that serves a router of the profile. If a router does serve
   that host, the two exact-path routes are prepended to its virtual host.

### SDS secret files

`hmac_secret`, `credentials.client_secret` and `token_secret` point at
Envoy file-based SDS files that
must be mounted into the **Envoy** container (the control plane never reads
them). Each file holds one `Secret` resource whose `name` matches the
profile's secret `name`:

```yaml
# /etc/envoy/secrets/sso-nas-hmac.yaml
resources:
  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: sso-nas-hmac
    generic_secret:
      secret:
        inline_string: "REPLACE_WITH_openssl_rand_-base64_32"
```

```yaml
# /etc/envoy/secrets/sso-nas-client.yaml (confidential client)
resources:
  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: sso-nas-client
    generic_secret:
      secret:
        inline_string: "the-client-secret-from-the-idp"
```

```yaml
# /etc/envoy/secrets/sso-nas-token.yaml (public client: dummy value)
resources:
  - "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret
    name: sso-nas-token
    generic_secret:
      secret:
        inline_string: "unused"
```

- The HMAC secret signs the session cookies. Make it random and keep it
  private, e.g. `openssl rand -base64 32`. Changing it invalidates existing
  sessions.
- For a **public** (PKCE-only) client, `token_secret` is still required by
  Envoy's oauth2 filter. Put any dummy string in its file.
- The secret value must not end in a newline: Envoy sends the value
  verbatim. A quoted `inline_string` in YAML, as above, has none; watch out
  when generating the file from `echo` or a secrets manager export.
- These files contain secret material: keep them **outside the repository**
  (or in a git-ignored directory) and never commit them. Make them mode
  `0600` and owned by (or otherwise readable by) the user Envoy runs as.
- The IdP must issue **JWT** access tokens (jwt_authn validates the forwarded
  access token, not the ID token). Opaque access tokens fail with 401 after
  login.
- The files must be readable by the Envoy process. Envoy watches the path;
  replace the file atomically (write a temp file, then `mv`) when rotating.

### Confidential vs public clients

Envoy's `OAuth2Credentials` has a single client-secret slot, its
`token_secret` field: the secret sent to the token endpoint when the
authorization code is exchanged. Envoy always uses PKCE as well.

- **Public (PKCE-only) client** (the IdP application has no client secret):
  set the profile's `token_secret` to a file with a dummy generic secret.
- **Confidential client** (the IdP issued a client secret): set
  `credentials.client_secret` to an SDS file holding the real secret. It is
  emitted as Envoy's `token_secret`, and the profile's `token_secret` field
  becomes optional.
- **Both set:** `credentials.client_secret` takes precedence and
  `token_secret` is unused (it is still validated). This lets an existing
  deployment add `client_secret` without first removing the old dummy
  `token_secret`.

AWS Cognito app clients created with a client secret are confidential and
**require** it. With a missing or dummy secret, the token endpoint answers
the code exchange with `invalid_client` (or `invalid_client_secret`), and
Envoy then fails the callback instead of completing the login.

There is no way to put the secret itself into the profile file; it must be
an SDS file reference ({name, sds_path}) as in
[SDS secret files](#sds-secret-files).

## Plugins (Wasm, ext_proc)

The operator can run custom proxy code in Envoy's HTTPS filter chain:
[proxy-wasm](https://github.com/proxy-wasm/spec) modules inside Envoy
(`kind: wasm`), an external gRPC service Envoy streams requests to
(`kind: ext_proc`, see [ext_proc plugins](#ext_proc-plugins)), or a native
shared library Envoy loads into its own process (`kind: dynamic_module`, see
[Dynamic modules (native code)](#dynamic-modules-native-code), and read its
security warning first). Wasm modules and dynamic modules can also run at the
network layer, on the connections of [TCP routers](#tcp-routers-raw-tcp-and-tls-passthrough)
(`layer: network`, see [Network (TCP) plugins](#network-tcp-plugins)).
Plugins are declared once, by the
operator, in a **plugin catalog** file; routers enable them with a `plugin`
middleware that can only *name* a declared plugin. A container label can never
load code, point Envoy at a module, a library or a service, or change a
plugin's phase, failure mode, timeouts or mutation rules.

### Plugin catalog (`PLUGINS_CONFIG_PATH`)

`PLUGINS_CONFIG_PATH` points at the catalog YAML (optional; unset means no
plugins, and every router using a `plugin` middleware is rejected):

| Variable | Default | Meaning |
| --- | --- | --- |
| `PLUGINS_CONFIG_PATH` | unset | The catalog file. |
| `ENVOY_VERSION` | unset | The **exact** version (`x.y.z`, a leading `v` is stripped) of the Envoy this control plane configures, e.g. `1.37.0`. Required by `dynamic_module` entries, which must have been built for it ([Dynamic modules](#dynamic-modules-native-code)); anything less exact (`1.37`, `v1.37-latest`) is a startup error. When set, an Envoy connecting with another version is logged as an `ERROR` (once per node and version); its config is still served. |

```yaml
# /etc/envoy-control-plane/plugins.yaml
plugins:
  - name: wasm-header            # required, unique, [a-z0-9-]+ (max 63)
    kind: wasm                   # wasm | ext_proc | dynamic_module
    source:
      path: /etc/envoy/plugins/wasm_header.wasm   # a file INSIDE the Envoy container
    phase: pre_router            # pre_auth | post_auth | pre_router (default pre_router)
    failure_mode: closed         # open | closed (default closed)
    config:                      # default plugin config: a mapping, or a string holding a JSON object
      header: x-plugin-test
      value: hello
  - name: geo
    kind: wasm
    source:
      url: https://plugins.example.com/geo-1.4.2.wasm
      sha256: 9f8ecc3588874b3dab7d5337155e425de4e9b4835c337f95f8844ba5ef24d6ef  # required for url
      timeout: 10s               # optional, per fetch attempt (default 10s)
      retries: 3                 # optional, 0-10 (default 3)
    phase: pre_auth
    failure_mode: open
    vm_id: shared                # optional (default: the plugin name)
    root_id: geo_root            # optional proxy-wasm root context id
  - name: tagger                 # an ext_proc plugin, see "ext_proc plugins"
    kind: ext_proc
    service: {address: "ext-proc:9000"}
    failure_mode: open
  - name: banner                 # a dynamic module, see "Dynamic modules (native code)"
    kind: dynamic_module
    module: header               # Envoy loads libheader.so from ENVOY_DYNAMIC_MODULES_SEARCH_PATH
    envoy_version: "1.37.0"      # must equal ENVOY_VERSION
    config: {header: x-banner, value: hello}
  - name: tcp-stats              # a TCP router plugin, see "Network (TCP) plugins"
    kind: wasm
    layer: network               # http | network (default http)
    source: {path: /etc/envoy/plugins/wasm_tcp_stats.wasm}
    config: {tag: tcp}
```

| Field | Notes |
| --- | --- |
| `name` | Required, unique, 1-63 lowercase letters, digits or `-`. The first entry with a name wins; a later duplicate is rejected. |
| `kind` | `wasm`, `ext_proc` (its fields: [ext_proc plugins](#ext_proc-plugins)) or `dynamic_module` (its fields: [Dynamic modules](#dynamic-modules-native-code)). Fields of another kind are rejected (e.g. `source` on an `ext_proc` entry, `module` on a `wasm` entry). |
| `layer` | `http` (default): an HTTPS filter, enabled by `envoy.http.middlewares` plugin middlewares. `network`: a network filter of the TCP routers enabling it with `envoy.tcp.middlewares` plugin middlewares, for `wasm` and `dynamic_module` only (an `ext_proc` entry with `layer: network` is rejected: only HTTP-layer ext_proc is supported). See [Network (TCP) plugins](#network-tcp-plugins). |
| `source.path` | Absolute path of the module **inside the Envoy container**. Envoy reads it, not the control plane: mount it into Envoy (e.g. `./plugins:/etc/envoy/plugins:ro`). A missing file makes Envoy reject the plugin's config (a NACK, `Invalid path: <path>`): the previous config of that plugin keeps serving, and the control plane retries until the file appears ([Plugin config delivery](#plugin-config-delivery-ecds)). |
| `source.url` + `source.sha256` | `http://` or `https://` URL (no credentials, no fragment) and the module's lowercase hex SHA-256 (64 characters, required). Envoy fetches it itself (Envoy `RemoteDataSource`) through a generated cluster `plugin_source__<name>` (TLS with SNI for `https`) and verifies the digest. The fetch happens in the background when a config with a new `sha256` arrives; see [Plugin config delivery](#plugin-config-delivery-ecds) for what that means. `timeout` is per fetch. `retries` is still accepted and passed to Envoy as the source's retry policy, but Envoy does not use it for these background fetches: a failed fetch is retried by the control plane re-sending the config. Pin a versioned URL: changing the content without changing `sha256` makes the fetch fail. |
| `phase` | Where an HTTP-layer plugin runs, see below. A `layer: network` entry setting it is rejected: a network plugin runs in the order of its TCP router's `middlewares` label. |
| `failure_mode` | `closed`: requests on routes using the plugin fail (500/503) when the VM cannot load or crashes (Envoy `failure_policy: FAIL_CLOSED`), or when an ext_proc service is unreachable, errors or times out (`failure_mode_allow: false`: 500, 504 on a timeout), or when a dynamic module cannot be loaded. `open`: they pass through the plugin untouched (`FAIL_OPEN`, `failure_mode_allow: true`). A dynamic module that crashes takes Envoy down whatever the mode. |
| `vm_id` | Plugins with the same `vm_id` **and the same module** share one Wasm VM. Two entries with the same `vm_id` but different modules are rejected (the later one). |
| `root_id` | Optional proxy-wasm root context id (for modules hosting several plugins). |
| `config` | Default plugin configuration, a JSON object (default `{}`), passed to the plugin as its plugin configuration (a JSON string). |

Envoy 1.37 exposes no VM count or memory limits in its Wasm API, so none are
configurable. Every VM uses the `envoy.wasm.runtime.v8` runtime.

Validation is per entry: an invalid entry is rejected on its own (logged, shown
as a `plugin` row on the info page / `/api/state` and listed by `check`), the
others load, and only the routers referencing it are rejected.

**Reload.** The catalog is re-read on every snapshot build, the same way the
SSO profile file is (`sso.Loader`): each docker event, each `RESYNC_INTERVAL`
scan and each static routes file change; unchanged content is a no-op. It is
not watched with inotify, so after editing it, a docker event (or the next
resync) applies the edit. Unlike the SSO file, a catalog that becomes
unreadable or unparseable keeps the **last good catalog** in use (like the
static routes file) and shows a `file` row until fixed: dropping every plugin
would change every HTTPS listener and reject every plugin router because of
one bad edit. A catalog that never loaded rejects every router using a
`plugin` middleware.

### Phases

None of Envoy's Wasm, ext_proc and dynamic modules filters has a phase setting of its own (Istio's `WasmPlugin`
`AUTHN`/`AUTHZ`/`STATS` phases are likewise just filter positions), so a phase
is a slot of the [fixed HTTPS filter chain](#fixed-https-filter-chain):

| Phase | Slot | Sees |
| --- | --- | --- |
| `pre_auth` | right after the HSTS filters, before SSO, rate limit, basic auth, IP lists and forwardauth | every request, authenticated or not; on the response path, every auth filter's local reply (401/403/429) |
| `post_auth` | after every auth filter and the request mutations (`headers`, path rewrites), before gRPC-Web/compression/CORS | only requests every auth filter let through, as rewritten |
| `pre_router` | last, right before the router (after CORS, compression, buffering) | the request exactly as forwarded; the upstream response first, before compression |

Within a phase plugins (of every kind) run in name order.

### Plugin middleware

```yaml
labels:
  envoy.http.routers.app.middlewares: banner
  envoy.http.middlewares.banner.plugin.name: wasm-header
  envoy.http.middlewares.banner.plugin.config: '{"value":"app"}'
```

- `plugin.name` (required) must name a valid catalog entry. An undeclared,
  invalid or unconfigured plugin rejects **only the routers using the
  middleware** (reason `plugin` in the info page, `/api/state`, `check` and
  the `routers_rejected` metric); sibling routers are unaffected.
- `plugin.config` (optional, at most 64 KiB) must be one JSON object. It is
  merged over the entry's default `config` as an
  [RFC 7386 JSON merge patch](https://www.rfc-editor.org/rfc/rfc7386):
  objects merge recursively, other values replace, `null` removes a key.
  Config values are never shown in logs, rejection messages or the info page.
- A router can enable a given plugin once (two middlewares naming the same
  plugin on one router are rejected); different plugins compose freely.

**How a route enables a plugin.** Every valid catalog plugin is installed
once, disabled, on every HTTPS listener as `envoy.filters.http.wasm.<name>`.
Envoy 1.37's Wasm filter has no per-route config ("doesn't support virtual
host or route specific configurations"), so, like `grpc_web` and `oauth2`, it
is wrapped in `match_delegate` and a route enables it with an empty
`ExtensionWithMatcherPerRoute`. Enabling or disabling a plugin on a router
therefore only changes RDS; the Listener stays byte-identical. The plugin's
own config comes over ECDS ([Plugin config delivery](#plugin-config-delivery-ecds)).
Dynamic modules are installed and enabled the same way
([Dynamic modules](#dynamic-modules-native-code)).

**Per-route config contract.** For the same reason the merged per-router
config cannot be a per-route filter config. It is written to the route's
metadata instead, as a JSON string:
`filter_metadata["envoy-control-plane.plugins"]["<plugin name>"]`. A plugin
that supports per-router config reads it with the proxy-wasm property path

```
["xds", "route_metadata", "filter_metadata", "envoy-control-plane.plugins", <plugin name>]
```

(its own name is the `["plugin_name"]` property) and falls back to its plugin
configuration (the catalog default) when the property is absent. A plugin
that ignores route metadata always runs with the catalog default.

**Stats.** The Wasm `PluginConfig.name` is the plugin name, so Envoy's
per-plugin stats are `wasm.<plugin name>.*` (`vm_reload`,
`vm_reload_failure`, ...); remote fetches count under
`wasm.remote_load_fetch_successes`/`_failures`, and metrics a plugin defines
itself are prefixed `wasmcustom.` by Envoy.

**Info page.** With `INFO_ENDPOINT_ENABLED`, a Plugins table (and the
`plugins` array of `/api/state`) lists each loaded plugin: name, kind,
layer (`http` or `network`), phase (`-` on the page and `""` in the JSON
for a network plugin), failure mode, source (a URL without userinfo, query or fragment; for
an ext_proc plugin its service as `grpc://host:port` or `grpcs://host:port`;
for a dynamic module the `lib<module>.so` file Envoy loads),
the expected `sha256` of a remote source, VM id (wasm; empty for the other
kinds) and the number of published routers enabling it (HTTP routers for
an HTTP-layer plugin, TCP routers for a network one). Plugin configs are
never shown. The settings show `ENVOY_VERSION` (`envoy_version`, `""` when
unset).

### ext_proc plugins

An `ext_proc` entry points Envoy's
[external processing](https://www.envoyproxy.io/docs/envoy/v1.37.0/configuration/http/http_filters/ext_proc_filter)
filter at a gRPC service (`envoy.service.ext_proc.v3.ExternalProcessor`) the
operator runs. On each request of a route enabling it, Envoy opens a stream
to the service and sends the parts of the request and response the
processing mode selects; the service answers each with mutations (add, set
or remove headers, replace a body) or with an immediate response (e.g. a
`403`) in place of the upstream.

```yaml
plugins:
  - name: tagger
    kind: ext_proc
    phase: post_auth             # pre_auth | post_auth | pre_router (default pre_router)
    failure_mode: closed         # open | closed (default closed)
    service:
      address: ext-proc:9000     # required, host:port of the gRPC service
      tls: false                 # optional (default false)
      server_name: proc.internal # optional, TLS only (default: the host)
    processing_mode:             # optional; the defaults are Envoy's
      request_headers: send      # send | skip (default send)
      response_headers: send     # send | skip (default send)
      request_body: none         # none | buffered | streamed (default none)
      response_body: none        # none | buffered | streamed (default none)
    timeouts:
      message: 200ms             # per message (default 200ms, max 1h)
      max_message: 2s            # optional cap for the service's override_message_timeout (default: off)
    mutation_rules:              # optional; what the service may change
      headers: true              # false: no header mutation at all (default true)
      routing_headers: false     # allow host, :authority, :scheme, :method (default false)
      envoy_headers: false       # allow x-envoy-* (default false)
      allow: "^x-"               # optional RE2 over header names that may be mutated
      deny: "^x-secret"          # optional RE2 over header names that may not (wins over allow)
      reject_disallowed: false   # a disallowed mutation fails the request instead of being ignored
      immediate_response: true   # false: Envoy ignores the service's immediate responses
```

| Field | Notes |
| --- | --- |
| `service.address` | `host:port`. The control plane generates an **HTTP/2** cluster `plugin_service__<name>` for it (`STATIC` for an IP, `STRICT_DNS` otherwise; connect timeout 2s); the gRPC `:authority` is the address (or the TLS server name). |
| `service.tls`, `service.server_name` | TLS to the service: ALPN `h2`, SNI and the certificate's DNS SAN pinned to `server_name` (default the host; required when the host is an IP), verified against the system CA bundle (`/etc/ssl/certs/ca-certificates.crt` in the Envoy container). |
| `processing_mode` | Which parts are sent: each header phase `send`/`skip`; each body `none`, `buffered` (the whole body in one message; a body above Envoy's buffer limit fails the request) or `streamed` (chunk by chunk as it arrives). Trailers are never sent. |
| `timeouts.message` | How long Envoy waits for the service's answer to each message (Envoy `message_timeout`). A timeout counts as a failure (see `failure_mode`). |
| `timeouts.max_message` | Upper bound the service may raise its own timeout to (`max_message_timeout`); not below `timeouts.message`. Unset disables `override_message_timeout`. |
| `mutation_rules` | Envoy `HeaderMutationRules`. Envoy has no separate switch for body mutations: the service can rewrite a body it is sent (and replace one from a headers response with `CONTINUE_AND_REPLACE`); restrict what it sees with `processing_mode`. `immediate_response: false` sets `disable_immediate_response`. |
| `failure_mode` | `failure_mode_allow`: `open` lets the request through unprocessed when the service is unreachable, errors or times out; `closed` fails it (500, 504 on a timeout). |

An ext_proc entry has no `source`, `vm_id`, `root_id` or `config`; a wasm
entry has none of the fields above. An invalid entry (e.g. an address
without a port, a bad regex) is rejected on its own like any other.

**Enabling it on a router.** The same `plugin` middleware:

```yaml
labels:
  envoy.http.routers.app.middlewares: tag
  envoy.http.middlewares.tag.plugin.name: tagger
  # optional: override the processing mode on this router only
  envoy.http.middlewares.tag.plugin.config: '{"processing_mode": {"request_body": "buffered"}}'
```

For an ext_proc plugin `plugin.config` may only hold `processing_mode` (any
of its four keys, with the values above); it is applied over the catalog
mode. Anything else (another key, an unknown mode) rejects only that router.
The service address, failure mode, timeouts and mutation rules can never be
set from labels.

**How a route enables it.** Each ext_proc plugin is installed once, disabled,
on every HTTPS listener as `envoy.filters.http.ext_proc.<name>` in its
phase's slot. Unlike the Wasm filter, ext_proc has a per-route config: a
route enables it with an `ExtProcPerRoute` whose `overrides.processing_mode`
is the router's effective mode (always written, so the route is explicit).
Enabling, disabling or re-moding the plugin on a router only changes RDS;
the Listener stays byte-identical (verified on Envoy 1.37). Editing the
catalog entry itself only changes its ECDS resource (and its cluster when the
service address moves), unless the edit is to its `name`, `kind`, `phase`
or `failure_mode` ([Plugin config delivery](#plugin-config-delivery-ecds)).

**WebSockets and buffering.** Header phases work on upgrades: the service
sees the handshake request and the `101` response and can add headers to
both, and frames flow as usual (verified). With a `streamed` body mode the
frames are streamed to the service too (verified: frames still echo). A
`buffered` body never completes on an upgraded connection, so a router
whose effective mode buffers a request or response body has WebSocket
upgrades **turned off**, exactly like the `buffering` middleware: the
handshake gets a fast `403` instead of hanging (see
[WebSockets and middleware](#protocol-support-http2-http3-websockets)).
Note that `failure_mode: closed` also fails WebSocket handshakes (500) while
the service is down; `open` lets them through.

**Stats.** `stat_prefix` is the plugin name, so Envoy's per-plugin stats are
`http.<connection manager stat prefix>.ext_proc.<plugin name>.*`
(`streams_started`, `streams_failed`, `failure_mode_allowed`,
`immediate_responses_sent`, `message_timeouts`, ...), e.g.
`http.https.ext_proc.tagger.streams_started`.

### Dynamic modules (native code)

> **⚠ Security warning: a dynamic module is native code running unsandboxed
> inside the Envoy process.** It has Envoy's privileges and all of its
> memory: the listener **TLS private keys**, the **SSO client secrets and
> HMAC keys**, and every request and response of every router, not just the
> routes enabling it. A bug, a crash or a Rust panic in it **takes the whole
> Envoy process down** (no `failure_mode` helps). Envoy checks **no signature
> and no sha256**: whatever file has the module's name is loaded. Mount the
> module directory **read-only**, only from a build you trust; anyone who
> can write to the search path (or to `LD_LIBRARY_PATH`) can run code in
> Envoy. **Prefer a [Wasm plugin](#plugin-catalog-plugins_config_path)**
> (sandboxed, crash-isolated, digest-pinned) or an
> [ext_proc service](#ext_proc-plugins) unless you need native code.

A `dynamic_module` entry names a shared library implementing Envoy's
[dynamic modules](https://www.envoyproxy.io/docs/envoy/v1.37.0/intro/arch_overview/advanced/dynamic_modules)
HTTP filter ABI (`envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter`),
typically built with Envoy's Rust SDK
([`examples/plugins/dynamic-module-header`](../examples/plugins/dynamic-module-header)).
As for every plugin, labels can only *name* a declared entry: a container
label can never load a library or choose which one.

```yaml
plugins:
  - name: banner
    kind: dynamic_module
    module: header             # required: Envoy loads libheader.so
    envoy_version: "1.37.0"    # required: the exact Envoy version the module was built for
    filter_name: header        # optional (default: the plugin name)
    phase: pre_router          # pre_auth | post_auth | pre_router (default pre_router)
    failure_mode: closed       # open | closed (default closed)
    config:                    # default config, a JSON object (default {})
      header: x-banner
      value: hello
```

| Field | Notes |
| --- | --- |
| `module` | The library **name**: `module: header` loads `libheader.so`. 1-128 letters, digits, `_` or `-` (not starting with `-`). A path, a file name or anything with `/` or `.` (e.g. `libheader.so`) is rejected: Envoy looks the name up in its search path (below), never at a path. |
| `envoy_version` | The exact Envoy version `x.y.z` (a leading `v` is stripped) whose SDK the module was built against. Quote it in YAML: an unquoted `1.37` is a number and is rejected as inexact. It must equal `ENVOY_VERSION`, which must be set: an entry without it, or for another version, is rejected (with both versions named) and only the routers using it are rejected. |
| `filter_name` | Which filter of the module to create (a module may implement several), 1-128 letters, digits, `_`, `.` or `-`; default the plugin name. It is also the route metadata key of the routers' configs (below). |
| `config` | The default config, passed to the module as its filter config (a `google.protobuf.StringValue` holding the JSON object). A module refusing it makes Envoy NACK the config. |
| `phase`, `failure_mode` | As for wasm. `failure_mode` only covers a module Envoy **cannot load** (or whose config it refuses on first load): `closed` answers 500 on the routes enabling it, `open` passes them through (a built-in no-op config). It does not cover a module that crashes or panics: that kills Envoy. |

`source`, `vm_id`, `root_id` and the ext_proc fields do not apply (there is
no URL source: a library cannot be fetched); `module`, `envoy_version` and
`filter_name` do not apply to the other kinds. `terminal_filter`,
`do_not_close` and `load_globally` are never set and not configurable:
`do_not_close` would keep a library resident after its last use, so a module
that failed Envoy's ABI check would still be loaded at the next attempt,
which then skips the check.

**Where Envoy finds the library.** By name only, first
`$ENVOY_DYNAMIC_MODULES_SEARCH_PATH/lib<module>.so` (one directory; Envoy's
**working directory** when the variable is unset), then a plain
`dlopen("lib<module>.so")`, i.e. `LD_LIBRARY_PATH` and the system library
directories. Set the variable on the **Envoy** container and mount the
directory read-only:

```yaml
envoy:
  image: envoyproxy/envoy:v1.37.0          # an exact tag, not v1.37-latest
  environment:
    ENVOY_DYNAMIC_MODULES_SEARCH_PATH: /etc/envoy/modules
  volumes:
    - ./modules:/etc/envoy/modules:ro
```

Every load failure in the search path is reported with the same text, the
real reason (missing file, ABI mismatch, a glibc symbol the image lacks) is
lost:

```text
Failed to load dynamic module: Failed to load dynamic module: libheader.so not found in any search path: /etc/envoy/modules/libheader.so or standard library paths such as LD_LIBRARY_PATH, /usr/lib, etc.
```

So when the file is there, check the version it was built for and the glibc
it needs: the official `envoyproxy/envoy` image is Ubuntu 22.04 (glibc
2.35); build modules on the same or an older glibc, never on a newer distro.

**Why exact versions matter.** A module is compiled against one Envoy
release's ABI header. Envoy 1.37.0 refuses a module whose ABI hash differs
(reported as above). **From 1.37.1 on, Envoy only logs a warning**
(`Dynamic module ABI version ... is deprecated`) **and loads it anyway**, and
the ABI did change between 1.37.0 and 1.37.1: a module built for one patch
release can load into another and misbehave or crash it. A floating image
tag such as `envoyproxy/envoy:v1.37-latest` changes the patch release under
a running deployment. Hence `ENVOY_VERSION`: the control plane rejects
entries built for another version, and logs an `ERROR` for every connected
Envoy whose reported build version (its node's `user_agent_build_version`)
differs from `ENVOY_VERSION` (`connected Envoy's version differs from
ENVOY_VERSION: dynamic modules built for ENVOY_VERSION may crash it`, once
per node and version; the config is still served). Pin the Envoy image to the
exact tag.

**How a route enables it, and the per-route contract.** Like a wasm plugin:
installed once, disabled, on every HTTPS listener as
`envoy.filters.http.dynamic_modules.<name>`, wrapped in `match_delegate`, its
config over ECDS, and enabled per route with an empty
`ExtensionWithMatcherPerRoute`, so routers enabling or disabling it only
change RDS. The router's merged config (the default `config` with its
`plugin.config` label merged over it as a JSON merge patch) is a JSON string
in the route metadata:

```
filter_metadata["envoy-control-plane.dynamic_modules"]["<filter_name>"]
```

A module reads it with the SDK's `get_metadata_string(Route,
"envoy-control-plane.dynamic_modules", <filter_name>)` and falls back to its
filter config when absent (or invalid: the sample logs and uses the
default). The key is the **filter_name**, not the plugin name (and the
namespace is not the wasm one), because Envoy passes a module its
`filter_name` but never the catalog's plugin name. Two dynamic modules with
the same `filter_name` on one router would read the same key, so that
router is rejected (naming both plugins); other routers are unaffected.

The dynamic modules filter has a native per-route config
(`DynamicModuleFilterPerRoute`), deliberately **not used**: Envoy loads the
module while parsing it in RDS, so a missing module, or a label-supplied
config the module refuses, would get the **whole route table** rejected,
every router of every container, not just the one using the plugin.

**Config errors.** A module refusing its config is NACKed with only
`Failed to create filter config: Failed to initialize dynamic module` (no
module name; the module's own log line is in Envoy's log). This is not
retried. Only the filter keeps its previous config (ECDS): routes always
carry the merged config in their metadata, and RDS is accepted on its own,
so after a rejected edit (a missing new module, a refused config) the **old**
module keeps running while the routes enabling it already carry the **new**
merged config. A module must therefore validate the route config and fall
back when it does not fit, rather than trust it, and never panic on it.

**Upgrading a module.** Envoy keeps a loaded library as long as any config
uses it: replacing `lib<module>.so` (even by a rename) and pushing the config
again keeps running the **old** code. **Never overwrite the file in place**:
the running Envoy has it mmapped, and that can crash it. To roll out new
code without a restart, give it a new name:

1. Build the new version as a new library, e.g. `libheader_v2.so` (the
   sample: `[lib] name = "header_v2"`), and copy it next to the old one.
2. Set `module: header_v2` in the catalog. Only the plugin's ECDS resource
   changes: Envoy swaps the filter in place, with no listener change and no
   failed request (verified under load).
3. Delete the old file once nothing uses it.

An Envoy restart also picks up new code under the same name. To move to
another Envoy version, rebuild the module against that version's SDK, set
`envoy_version` and `ENVOY_VERSION` to it, and run that exact Envoy image.

**Retry and `check`.** A module Envoy cannot load is retried like a missing
wasm file ([Plugin config delivery](#plugin-config-delivery-ecds)): mounting
it later heals itself. `check --envoy-bin` never loads native code: it
validates the config with a do-nothing filter in each module's place and
says so ([Envoy validation](#envoy-validation)).

**Stats.** Envoy keeps no per-plugin stats for a dynamic module; the only
metrics are those the module defines itself.

### Plugin config delivery (ECDS)

A plugin's filter config is not part of the listener. Each plugin filter on
the HTTPS listeners is a `config_discovery` reference, and its config is an
xDS extension config resource (ECDS) of the same name
(`envoy.filters.http.wasm.<name>` / `envoy.filters.http.ext_proc.<name>` /
`envoy.filters.http.dynamic_modules.<name>`), served on the same ADS stream. Envoy swaps an ECDS config in place, without
draining anything. This section is about HTTP-layer plugins; network plugins
use ECDS too, with the differences in
[Network (TCP) plugins](#network-tcp-plugins).

- **ECDS only:** a new module (`path`, `url`, `sha256`), `config`, `vm_id`,
  `root_id`, for ext_proc `service`, `processing_mode`, `timeouts` and
  `mutation_rules`, and for a dynamic module `module`, `filter_name` and
  `envoy_version` (with `ENVOY_VERSION`). The listeners stay byte-identical and open connections,
  WebSockets included, are kept. A new source or service host also changes
  that plugin's cluster (CDS); a new default `config` or `processing_mode`
  also changes the routes enabling the plugin (RDS), as does a dynamic
  module's new `filter_name` (its route metadata key).
- **Listener change** (all connections on it drain): adding or removing a
  catalog entry, and changing a plugin's `name`, `kind`, `phase` or
  `failure_mode`.

**No usable config.** A new listener waits for its plugins' configs
before it serves. If a plugin's first config is rejected (or never
arrives), a `failure_mode: closed` plugin has no config, and the routes
enabling it answer **500** until one loads; other routes are unaffected. A
`failure_mode: open` plugin falls back to a built-in no-op config: its
routes pass through untouched. A rejected **edit** (Envoy NACKs it) keeps the
plugin's previous config serving, though the routes enabling it already
carry the new merged config (wasm and dynamic_module).

**Remote modules.** A config naming a module Envoy does not have yet is
refused once (a NACK, `Unable to create Wasm plugin <name>`) while Envoy
downloads the module in the background; the old module keeps serving until
the new one is loaded. So each new `sha256` shows one NACK and one retry in
the logs, by design (the remote config carries
`nack_on_code_cache_miss`: without it Envoy would accept the config and
silently run without the plugin). On a freshly started Envoy that means the
routes of a `failure_mode: closed` remote plugin answer 500 for about a
second or two; use a local `path` to avoid that.

**Retry.** When Envoy cannot load a wasm plugin (a module being downloaded,
a missing module file, a failed fetch) or a dynamic module (`lib<module>.so
not found in any search path`, which is also how Envoy reports a library
built for another ABI or needing a newer glibc), the control plane re-sends
that plugin's config after 1s, 2s, 4s ... up to 60s, until it loads: a module
file mounted later heals itself. Every plugin using that library is retried.
A dynamic module refusing its config (`Failed to initialize dynamic module`)
is not retried: the same config would be refused again. Any snapshot build in between (a docker
event, `RESYNC_INTERVAL`) retries it sooner, so with the default 30s resync a
failing plugin is retried at least every 30s. Each retry renames the wrapped
extension to `envoy.filters.http.wasm.retry-<n>` (or
`envoy.filters.http.dynamic_modules.retry-<n>`; Envoy skips a config whose
bytes it has seen before, even a rejected one), which changes only that
plugin's ECDS resource. The backoff starts over when the plugin's own config
changes or after a quiet period. The control plane logs each scheduled retry
at `INFO` (`envoy could not load plugin; retrying`, with the plugin's
`kind`). `check` always builds the
first attempt, so after a retry (e.g. once per new remote module) the
running control plane's `/api/state` version differs from `check`'s for the
same input.

**While a plugin fails**, Envoy also refuses any listener change (a new
entrypoint, a front-door setting, ...) with the same error, until the
plugin loads.

**Required bootstrap extension.** On CPUs with memory protection keys
(`pku` in `/proc/cpuinfo`), Envoy crashes (SEGFAULT) when its first V8 Wasm
VM is created after it started serving, e.g. when the first wasm plugin is
added to a running Envoy, or a plugin whose first config was rejected is
fixed later. The bundled bootstrap templates create one V8 VM at startup
(the `envoy.bootstrap.wasm` bootstrap extension). **Existing deployments must
update their rendered bootstrap and restart Envoy** before relying on wasm
plugins.

### Network (TCP) plugins

A `wasm` or `dynamic_module` entry with `layer: network` is a network filter
instead of an HTTPS filter: it runs on the connections of the
[TCP routers](#tcp-routers-raw-tcp-and-tls-passthrough) that enable it (and
nowhere else), seeing their bytes in both directions: a proxy-wasm stream
context, or a dynamic module network filter (the SDK's network filter API,
`declare_network_filter_init_functions!` in the Rust SDK).

```yaml
# plugins.yaml
plugins:
  - name: tcp-stats
    kind: wasm
    layer: network
    source: {path: /etc/envoy/plugins/wasm_tcp_stats.wasm}
    failure_mode: open
    config: {tag: tcp}
  - name: tcp-audit
    kind: dynamic_module
    layer: network
    module: tcpaudit             # libtcpaudit.so
    envoy_version: "1.37.0"
```

```yaml
# a container's labels
labels:
  envoy.enable: "true"
  envoy.tcp.routers.pg.rule: HostSNI(*)
  envoy.tcp.routers.pg.entrypoints: db
  envoy.tcp.routers.pg.service: pg
  envoy.tcp.routers.pg.middlewares: stats,audit
  envoy.tcp.middlewares.stats.plugin.name: tcp-stats
  envoy.tcp.middlewares.stats.plugin.config: '{"tag":"db"}'
  envoy.tcp.middlewares.audit.plugin.name: tcp-audit
  envoy.tcp.services.pg.loadbalancer.servers.0.port: "5432"
```

- **Catalog entry.** Every other field means what it means at the HTTP
  layer: `source`, `vm_id`, `root_id`, `failure_mode` and `config`, and for a
  dynamic module `module`, `filter_name`, `envoy_version` (with
  `ENVOY_VERSION`). Names are unique across both layers. An HTTP and a
  network entry may load the same module and share its VM (same `vm_id`,
  same module), for a module implementing both an HTTP and a stream context.
  `phase` does not apply (setting it rejects the entry) and `kind: ext_proc`
  cannot be `layer: network`.
- **Labels.** A TCP router lists its plugins in
  `envoy.tcp.routers.<r>.middlewares`, each one an
  `envoy.tcp.middlewares.<m>.plugin.name` (optionally with
  `plugin.config`); see [TCP middlewares](#tcp-middlewares).
- **Order.** The router's filter chain is: a `set_filter_state` filter (only
  when one of its middlewares has a `plugin.config`, see below), the plugins
  in the order of the `middlewares` label, then the `tcp_proxy`. Envoy runs
  network filters' read callbacks (bytes from the client) in chain order and
  their write callbacks (bytes to the client) in reverse order. A router
  without middlewares keeps a lone `tcp_proxy`, as before.
- **Layer validation.** The layers are not interchangeable: an HTTP-layer
  plugin named by a TCP middleware, or a network plugin named by an HTTP
  middleware, rejects only that router (reason `plugin`), with a message
  naming the plugin, its layer and the label namespace to use.
- **Fail closed.** A TCP router whose plugin cannot be applied (no catalog,
  an undeclared or invalid entry, the wrong layer, two dynamic modules with
  the same `filter_name`) is rejected (`tcp_router`, reason `plugin`)
  before its entrypoints and SNI overlaps are resolved: it never serves
  without its plugin, and never takes an SNI match from another router.

**Router config contract.** All TCP routers using a network plugin share one
instance of it, configured by the catalog alone (its ECDS resource, below).
A router's `plugin.config` (merged over the catalog default) reaches the
plugin as **connection filter state** instead: the router's chain starts with
Envoy's `set_filter_state` network filter, which on every new connection sets
the merged config, a JSON object string, as a read-only string object (not
shared with the upstream connection) under:

| Kind | Filter state key | Read with |
| --- | --- | --- |
| `wasm` | `envoy-control-plane.plugins.<plugin name>` | the proxy-wasm property `["filter_state", "envoy-control-plane.plugins.<plugin name>"]` (the plugin's own name is the `["plugin_name"]` property) |
| `dynamic_module` | `envoy-control-plane.dynamic_modules.<filter_name>` | the SDK's filter state getter (the key is the `filter_name`, which a module knows, not the catalog name) |

- Read it when the connection opens (`on_new_connection`) or later. A dynamic
  module must not read it when its filter is created (`new_network_filter`):
  Envoy creates every filter of the chain before any of them sees the
  connection, so `set_filter_state` has not set it yet.
- No value means the router has no `plugin.config` for the plugin: use the
  plugin configuration (the catalog default), which the plugin gets at
  configure time as usual. A router without any `plugin.config` label has no
  `set_filter_state` filter.
- The value is canonical JSON (keys sorted) with every `%` written as the
  JSON escape `\u0025`, which any JSON parser decodes back to `%`: the value
  is an Envoy format string, where `%` starts a command (`%ENVIRONMENT(...)%`
  would expand to Envoy's environment, an unknown one gets the listener
  rejected), so no `%` ever reaches Envoy. Parse it as JSON; do not compare
  it as text.
- A plugin should treat a router config it cannot use as that connection's
  problem (log it, use the default config) rather than fail the plugin.

**Why labels never go into the plugin config.** When Envoy refuses a
plugin's ECDS config, it also refuses every later update of the listeners
referencing it until a good one arrives. If a label could make Envoy refuse
the plugin's config, one container could freeze every TCP router of the
entrypoint. So the ECDS resource only ever holds operator config, and label
configs only ever change the router's filter chain.

**Failure modes.**

- `failure_mode: closed` (the default) has no fallback config. While the
  plugin has no usable config (its first config was refused or never
  arrived: a missing module file, a library that does not load), Envoy
  closes the **new connections** of the routers using it (counted in the
  listener stat `listener.<address>.network_extension_config_missing`);
  other routers are unaffected. A wasm plugin's `failure_policy` is
  `FAIL_CLOSED`: when its VM crashes at runtime, the connection it crashed
  on and later ones are closed.
- `failure_mode: open` falls back to a no-op (an RBAC network filter without
  rules, stat prefix `plugin_noop_<name>`): connections pass through
  untouched; a wasm plugin's `failure_policy` is `FAIL_OPEN`: when its VM
  crashes at runtime, Envoy still closes the connection it crashed on, and
  later connections pass through without the plugin (each Envoy worker
  thread has its own VM, so this happens once per worker).
- A dynamic module that crashes takes Envoy down, whatever the mode.

**What an edit changes.**

- **ECDS only:** the plugin itself (module, `sha256`, the default `config`,
  `vm_id`, `root_id`, a dynamic module's `module` and `envoy_version`), as at
  the HTTP layer. An ECDS edit applies to **new connections**; open
  connections keep running on the plugin instance they started with and are
  not closed. Every valid network entry always has its ECDS resource, used
  or not, named like its filter: `envoy.filters.network.wasm.<name>` or
  `envoy.filters.network.dynamic_modules.<name>`.
- **One filter chain:** adding, removing or reordering a TCP router's plugin
  middlewares, or editing its `plugin.config`, changes only that router's
  filter chain in its TCP listener. HTTP listeners and the other chains stay
  byte-identical, and Envoy updates the listener in place: only the changed
  chain drains, its open connections being closed after Envoy's drain time
  (`--drain-time-s`, default 600s); the other routers' connections stay. A
  catalog edit that changes the filter or the router config does the same
  for every router using the plugin: `failure_mode`, `kind`, and, for the
  routers with a `plugin.config`, the default `config` (their merged value)
  or a dynamic module's `filter_name` (their filter state key).

**Retry.** Envoy reports a network plugin it cannot load with the same
errors as an HTTP one (`Unable to create Wasm plugin <name>`, `Invalid path:
<path>`, `lib<module>.so not found in any search path`), so it is retried
the same way ([Plugin config delivery](#plugin-config-delivery-ecds)). There
is no wrapper extension to rename, so retry `n` appends `n % 64` spaces to
the plugin's configuration string instead (Envoy skips a config whose bytes it
has seen before); the JSON value is unchanged.

**Stats.** `wasm.<plugin name>.*` for a wasm plugin's VM, metrics a plugin
defines itself under `wasmcustom.`, the TCP router's own
`tcp.tcp_<router>.*` from its `tcp_proxy`, and
`listener.<address>.network_extension_config_missing` for connections closed
for want of a plugin config.

**TLS passthrough.** Envoy does not terminate TLS on a passthrough router, so
its plugins see the **encrypted** bytes, plus the SNI the client asked for
(the proxy-wasm property `["connection", "requested_server_name"]`). On a raw
TCP router they see the bytes as sent.

**`check`** validates network plugins like HTTP ones
([Envoy validation](#envoy-validation)): local modules missing on the
checking machine are replaced by a placeholder, dynamic modules are never
loaded (an RBAC no-op takes their place), and the routers' `set_filter_state`
format strings are validated as generated.

### Example plugins

[`examples/plugins/wasm-header`](../examples/plugins/wasm-header) is a tiny
Rust proxy-wasm plugin adding one response header, `{"header": ..., "value":
...}`, honoring the per-route config contract above. Build it with
`examples/plugins/wasm-header/build.sh` (`cargo build --target wasm32-wasip1
--release`; needs `rustup target add wasm32-wasip1`, or `RUST_HOME` pointing
at a self-contained rustup install) and mount
`target/wasm32-wasip1/release/wasm_header.wasm` into Envoy.

[`examples/plugins/dynamic-module-header`](../examples/plugins/dynamic-module-header)
is a Rust dynamic module (`libheader.so`, built against the Envoy v1.37.0
SDK) adding the same response header, honoring the dynamic module per-route
contract. `make build` builds it (needs clang/libclang), `make smoke` runs
it in a real Envoy 1.37.0; its README covers mounting, the glibc constraint
and upgrades.

[`examples/plugins/wasm-tcp-stats`](../examples/plugins/wasm-tcp-stats) is a
Rust proxy-wasm **network** plugin (`layer: network`) for TCP routers: it
never changes traffic, counts each connection's bytes in both directions and
logs them with the client address and SNI when the connection ends, tagged by
its config (`{"tag": "db"}`; a router's `plugin.config` is read from filter
state, falling back to the catalog default), and counts into
`wasmcustom.tcp_stats.<tag>.*`. Build it with
`examples/plugins/wasm-tcp-stats/build.sh` and mount
`target/wasm32-wasip1/release/wasm_tcp_stats.wasm` into Envoy; its README
has the catalog entry and labels.

[`examples/plugins/ext-proc-header`](../examples/plugins/ext-proc-header) is
a small Go ext_proc server: it answers requests whose path starts with a
`-block` prefix (default `/blocked`) with a `403`, adds `x-ext-proc: <value>`
to every other request (the upstream sees it) and response, and passes
bodies through. Run it next to Envoy (its `Dockerfile` builds from the
repository root) and declare it with `service: {address:
"ext-proc-header:9000"}`.

## Protocol support (HTTP/2, HTTP/3, WebSockets)

What the generated listeners speak today, from `buildHTTPSListener` and
`buildHTTPListener` (`internal/xds/snapshot.go`):

| Protocol | Status |
| --- | --- |
| Downstream HTTP/1.1 | Supported. Used by clients that do not offer `h2`, and for every WebSocket handshake. |
| Downstream HTTP/2 | **Supported.** The HTTPS listeners' TLS context advertises ALPN `h2,http/1.1`, so browsers and other clients that offer `h2` get HTTP/2, and the rest get HTTP/1.1. This is safe with HTTP/2 connection coalescing: each HTTPS listener has one filter chain and one connection manager, and routes every request by `:authority` through one route config. A connection a browser reuses for another host on the certificate still reaches that host's routes, SSO and middleware. Native gRPC from outside works for routers whose service uses `loadbalancer.protocol: grpc` (or `http2`); verified with a grpc-go client on Envoy 1.37. The upstream protocol is set per service, independent of the client's. |
| Upstream HTTP/2 / gRPC | Supported per named service with `envoy.http.services.<svc>.loadbalancer.protocol: http2` or `grpc`, which enables HTTP/2 on that service's cluster. Legacy port-only routers always use HTTP/1.1 upstream. This is independent of the downstream protocol. |
| HTTP/3 / QUIC | **Not supported.** No UDP/QUIC listeners are generated and no `alt-svc` header is sent, so clients never attempt HTTP/3. |
| WebSockets | **Supported, on by default** (as in Traefik). Every routed HTTPS connection manager (the default entrypoint and each named entrypoint) sets `upgrade_configs: [{upgrade_type: websocket}]`, so an HTTP/1.1 `Upgrade: websocket` request gets the upstream's `101 Switching Protocols` and frames flow both ways. The plain-HTTP listener only redirects to HTTPS and does not proxy upgrades. Opt a router out with `envoy.http.routers.<r>.websocket: "false"`: its routes set a route-level `upgrade_configs: [{upgrade_type: websocket, enabled: false}]` and Envoy answers upgrades with **403**. Once upgraded, the route `timeout` (default 15s) no longer applies, but the stream idle timeout does (see below). WebSockets over HTTP/2 (RFC 8441 extended CONNECT) are not enabled. Envoy does not advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL`, so browsers open a separate HTTP/1.1 connection for each WebSocket even when the page itself loaded over HTTP/2. See the notes below for SSO and middleware. |

**Long-lived streams and `idletimeout`.** The connection managers do not set
`stream_idle_timeout`, so Envoy's default of **5 minutes** applies: a stream
with no request or response activity for 5 minutes is closed (408 if no
response headers were sent yet, otherwise a reset). For routers serving
long-lived, mostly quiet responses (Server-Sent Events, long polling, large
slow downloads, and WebSockets), set
`envoy.http.routers.<r>.idletimeout: "0s"` to disable the route's idle timeout,
or set a value longer than the longest expected silence. The route `timeout`
(Envoy default 15s) is a separate limit: it runs from the end of the request
until the response is complete, so a streaming response that lasts longer is
cut off unless `envoy.http.routers.<r>.timeout: "0s"` (or a large value) is
also set.

**WebSocket sessions and timeouts.** The route `timeout` stops applying once
the upgrade completes: with default labels a session stays up well past 15s
(verified on Envoy 1.37 with 30s sessions, including a single 21s gap with no
frames). The idle timeout still applies to the upgraded stream: frames in either direction
reset it, and a session silent for longer than the idle timeout (5m by
default) is closed. Either have the application send pings more often than
the idle timeout (most WebSocket libraries can), or set
`envoy.http.routers.<r>.idletimeout` to a longer value (or `"0s"` to disable it).

**WebSockets and SSO.** The oauth2 filter handles the upgrade request like
any other request:

- Browsers send cookies on a same-origin WebSocket handshake, so a page
  loaded after SSO login can open a WebSocket to the same host and the
  oauth2 session cookie authenticates it.
- An unauthenticated upgrade gets the oauth2 filter's `302` to the IdP, not
  a `101`. A WebSocket client cannot follow that redirect; the browser just
  reports a failed connection. Load a page on the host first so the login
  happens there.
- Browsers cannot set an `Authorization` header on a WebSocket, so the
  Bearer/`jwt_authn` path only helps non-browser clients. Those can send
  `Authorization: Bearer <JWT>` on the handshake. An invalid token gets
  `401` from `jwt_authn`.

**WebSockets and middleware.** Header, path, CORS, auth, IP and rate-limit
middlewares act on the handshake request only. The `compress` filters leave
the `101` response and the frames alone (verified). An
[ext_proc plugin](#ext_proc-plugins) sees the handshake and the `101`
(header phases) and, in `streamed` body mode, the frames; one whose
effective processing mode has a `buffered` body turns upgrades off on its
routers exactly like `buffering` (verified on Envoy 1.37). The `buffering`
middleware does not work with upgrades: Envoy's buffer filter waits for the
end of the request body, which never comes on an upgrade, so the handshake
would hang. Routers with a buffering middleware therefore have WebSocket
upgrades turned off automatically, as if `websocket: "false"` were set. A
handshake on such a router gets a quick `403`, and `websocket: "true"` does
not turn upgrades back on. The buffer filter and its Lua size guard are
only active on buffered routes, so WebSockets on every other router of the listener work as usual.
Adding or removing routers with middlewares does not drain open WebSockets
either: the HTTPS listener's filter chain is fixed (see
[Fixed HTTPS filter chain](#fixed-https-filter-chain) for the few settings
that still change it).

## Observability hooks

Three router labels give per-route control over Envoy's tracing and access
logging:

| Label | Meaning |
| --- | --- |
| `envoy.http.routers.<name>.tracing` | `true`\|`false`. `true` forces tracing of this route's traffic (100% sampling) whatever `TRACING_SAMPLING` is; `false` disables it (0% sampling). Omitted follows `TRACING_SAMPLING`. Needs [tracing](#tracing) to be configured; otherwise a no-op. |
| `envoy.http.routers.<name>.tracing.operationname` | Sets the route's span name (`Route.Tracing.Operation`), which takes precedence over the HCM's default operation name. Can be set with or without `.tracing`; set alone, the route keeps `TRACING_SAMPLING`. Needs [tracing](#tracing) to be configured; otherwise a no-op. |
| `envoy.http.routers.<name>.accesslog` | `true`\|`false`. Turns access logging on (`true`) or off (`false`) for this router's requests; omitted follows the [access-log mode](#access-logging). Any other value rejects only that router. |

`.tracing`/`.tracing.operationname` become Envoy's per-route `Route.Tracing`
(sampling and `operation`). They only change whether and how a request is
traced once the operator has configured a tracing provider (see
[Tracing](#tracing)); without one they are accepted and do nothing.

### Tracing

Envoy can trace every request served by an HTTPS listener with its
OpenTelemetry tracer and export the spans over OTLP/gRPC to a collector.
Like access logging, this is **operator configuration** from the control
plane's environment, and an invalid value is a startup error (in `check`
mode too). Tracing is **off by default**: it is on when exactly one of the
first two variables is set; setting both is an error.

| Variable | Default | Values |
| --- | --- | --- |
| `TRACING_OTLP_ENDPOINT` | unset | `host:port` of an OTLP/gRPC collector (plaintext), e.g. `otel-collector:4317`, `10.0.0.5:4317`, `[::1]:4317`. The control plane generates the collector cluster. The host is an IP address or a DNS name; the port is `1`-`65535`. |
| `TRACING_OTLP_CLUSTER` | unset | Name of a collector cluster the **Envoy bootstrap** already defines (e.g. to reach the collector over TLS or with authentication). Nothing is generated; the tracer uses the cluster as is. No whitespace. |
| `TRACING_SERVICE_NAME` | `envoy` | The `service.name` of Envoy's spans. |
| `TRACING_SAMPLING` | `100` | Default random sampling, a decimal percentage `0`-`100` (e.g. `5`, `0.5`; precision 0.01%). |

When tracing is on, **every HTTPS HTTP connection manager** (the default
HTTPS listener and every named [HTTP entrypoint](#http-entrypoints), SSO
filters or not) gets an HCM `tracing` block:
`envoy.tracers.opentelemetry` with `grpc_service.envoy_grpc.cluster_name`
the collector cluster, `service_name` from `TRACING_SERVICE_NAME`, and
`random_sampling` from `TRACING_SAMPLING`. The plain-HTTP redirect listener
is not traced (it only redirects) and TCP routers are unaffected. With
tracing off nothing changes: no `tracing` block, no cluster.

**Generated cluster.** `TRACING_OTLP_ENDPOINT` generates the CDS cluster
`envoy-control-plane/otel-collector`: plaintext HTTP/2 (gRPC, set through
`typed_extension_protocol_options`), `connect_timeout` 1s, `STATIC` when the
host is an IP literal and `STRICT_DNS` otherwise. The name is reserved: no
generated cluster naming scheme produces it (named services are
`http-service/<name>`, TCP services `tcp-service/<name>`, and a valid host
name cannot contain `/`), and since a subdomain is not otherwise checked,
while the cluster is generated a router whose cluster would carry the same
name is rejected (`conflict`) instead of colliding with it. `TRACING_OTLP_CLUSTER`
cannot be set to it either. For TLS to the collector, define the cluster
in the Envoy bootstrap and set `TRACING_OTLP_CLUSTER` instead.

**Sampling and per-route overrides.** For a request that starts a new
trace, Envoy samples `TRACING_SAMPLING` percent. A router's labels override
that per route, because a route-level `Route.Tracing` sampling field
replaces the HCM's (and Envoy treats a field the route leaves unset as
100%, not as the HCM's value):

| Router labels | Generated `Route.Tracing` | Effect |
| --- | --- | --- |
| none | none | `TRACING_SAMPLING` |
| `.tracing=true` | client, random and overall sampling 100% | always traced |
| `.tracing=false` | client, random and overall sampling 0% | never starts a trace |
| `.tracing.operationname` only | `operation`, random sampling = `TRACING_SAMPLING` | `TRACING_SAMPLING`, span renamed |

Changing a router's tracing labels changes only RDS; changing a `TRACING_*`
variable changes every HTTPS listener (and the snapshot version).

**Request IDs and trace context.** The connection managers keep Envoy's
default `generate_request_id`, so every request carries an `x-request-id`
upstream (and in the access log's `request_id`). The OpenTelemetry tracer
injects a W3C `traceparent` into the upstream request, so applications can
join the trace, and continues a client's incoming `traceparent`: Envoy's
span becomes a child of the client's span and **keeps the client's sampled
flag**. A request arriving with a sampled `traceparent` (`...-01`) is
therefore exported even on a `.tracing=false` route or with
`TRACING_SAMPLING=0`, and one arriving unsampled (`...-00`) is not exported
even on a `.tracing=true` route. Sampling (and the per-route overrides)
decide only requests without a `traceparent`. There are no further knobs.

**Pointing it at a collector.** Run an OpenTelemetry Collector with an OTLP
gRPC receiver on the network Envoy uses and set `TRACING_OTLP_ENDPOINT` on
the control plane:

```yaml
services:
  control-plane:
    environment:
      TRACING_OTLP_ENDPOINT: otel-collector:4317
      TRACING_SERVICE_NAME: edge-envoy
      TRACING_SAMPLING: "10"
  otel-collector:
    image: otel/opentelemetry-collector:latest
    command: ["--config=/etc/otelcol/config.yaml"]
    volumes:
      - ./otelcol.yaml:/etc/otelcol/config.yaml:ro
    networks: [proxy]
```

```yaml
# otelcol.yaml: receive OTLP/gRPC from Envoy, print the spans; replace the
# debug exporter with your backend (otlp to Tempo/Jaeger, ...).
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
exporters:
  debug:
    verbosity: basic
service:
  pipelines:
    traces:
      receivers: [otlp]
      exporters: [debug]
```

Envoy resolves `otel-collector` through Docker's DNS (`STRICT_DNS`), so the
collector must be reachable from the **Envoy** container. The settings are
shown on the info page and under `settings.tracing` in `GET /api/state`.

### Access logging

Every generated HTTP connection manager — each HTTPS listener (default and
named [HTTP entrypoints](#http-entrypoints)) and the plain-HTTP redirect
listener — carries one access log. Like the
[front-door hardening](#front-door-hardening) settings, it is **operator
configuration** from the control plane's environment (an invalid value is a
startup error):

| Variable | Default | Values |
| --- | --- | --- |
| `ACCESS_LOG_MODE` | `opt-in` | `off`, `all`, `opt-in` (case-insensitive) |
| `ACCESS_LOG_PATH` | `stdout` | `stdout` / `/dev/stdout` (Envoy's stdout), `stderr` / `/dev/stderr` (Envoy's stderr), or an absolute file path; a relative path is an error |
| `ACCESS_LOG_FORMAT` | `text` | `text`, `json` (case-insensitive) |

The modes, and what a router's `.accesslog` label does in each:

| Mode | Logged | `.accesslog=true` | `.accesslog=false` | Requests matching no route |
| --- | --- | --- | --- | --- |
| `opt-in` (default) | only opted-in routers | logged | not logged | not logged |
| `all` | everything except opted-out routers | logged | not logged | logged (404 `NR`, the HTTP→HTTPS redirect, requests rejected before routing) |
| `off` | nothing; no access log is installed | — | — | — |

The default `opt-in` keeps existing deployments' behavior apart from the
routers that already set `.accesslog=true`, which now really log.

The label is recorded as route metadata under the
`envoy-control-plane.observability` filter-metadata namespace (`accesslog`,
plus the router's name and subdomain), and the access log selects requests
with a CEL access-log filter on that metadata (`xds.route_metadata`; the
Envoy build must include `envoy.access_loggers.extension_filters.cel`, as
the standard images do). The listener's access log therefore depends only on
the three variables: **adding, removing or flipping `.accesslog` changes
only the route configuration (RDS)**, never a listener, so no connection is
drained (see [Fixed HTTPS filter chain](#fixed-https-filter-chain)).
Changing an `ACCESS_LOG_*` variable does change every listener.

Both formats carry the same fixed fields, in this order:

| Key | Envoy command |
| --- | --- |
| `start_time` | `%START_TIME%` |
| `method` | `%REQ(:METHOD)%` |
| `path` | `%REQ_WITHOUT_QUERY(X-ENVOY-ORIGINAL-PATH?:PATH)%` |
| `protocol` | `%PROTOCOL%` |
| `response_code` | `%RESPONSE_CODE%` |
| `response_flags` | `%RESPONSE_FLAGS%` |
| `bytes_received` | `%BYTES_RECEIVED%` |
| `bytes_sent` | `%BYTES_SENT%` |
| `duration` | `%DURATION%` (ms) |
| `upstream_service_time` | `%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%` |
| `authority` | `%REQ(:AUTHORITY)%` |
| `downstream_remote_address` | `%DOWNSTREAM_REMOTE_ADDRESS%` |
| `user_agent` | `%REQ(USER-AGENT)%` |
| `request_id` | `%REQ(X-REQUEST-ID)%` |
| `route_name` | `%ROUTE_NAME%` |
| `router` | `%METADATA(ROUTE:envoy-control-plane.observability:router)%` |
| `upstream_host` | `%UPSTREAM_HOST%` |
| `upstream_cluster` | `%UPSTREAM_CLUSTER%` |

`text` writes one line per request, Envoy-default style:

```text
[2026-12-10T19:31:05.878Z] "GET /cb HTTP/2" 503 UF 0 167 0 - "app.example.com" 172.18.0.1:37512 "curl/8.14.1" "1180eb46-..." app app "172.18.0.5:8080" app
```

`json` writes one JSON object per line with the keys above (`-` / `null` for
an absent value, e.g. `router` on a route without the label).

**What is never logged:** `Authorization`, `Proxy-Authorization`, `Cookie`
and `Set-Cookie` values, any other request header beyond the fixed fields,
and the query string — the path is logged without it, because OAuth/SSO
callbacks carry `code` and `state` there. The format is fixed: it cannot be
changed by labels or the environment.

`ACCESS_LOG_PATH` is opened by **Envoy**, not by the control plane: a file
path is a path inside the Envoy container. Mount a volume there and make
sure the directory exists and is writable by the Envoy process. Envoy opens
(creates) the file when it loads the listener, so a missing directory makes
Envoy reject the listener update. Envoy does not rotate the file; with
stdout/stderr, the container runtime's log driver handles rotation.

Envoy buffers access-log writes (file and stdout/stderr alike) and flushes
them every 10 seconds by default (or when its buffer fills), so a line can
appear up to ~10 s after the request. If near-real-time logs matter, lower
the interval with Envoy's `--file-flush-interval-msec` command-line flag
(e.g. `--file-flush-interval-msec 1000`) in the Envoy container's command.

### Control-plane metrics {#metrics}

The control plane can expose its own Prometheus metrics (these describe the
control plane, not Envoy's traffic; scrape Envoy's admin `/stats/prometheus`
for that). Like access logging, this is **operator configuration** from the
control plane's environment, and an invalid value is a startup error:

| Variable | Default | Values |
| --- | --- | --- |
| `METRICS_ENABLED` | `false` | bool. Off by default, so no extra port opens unless asked for. |
| `METRICS_PORT` | `9903` | port. `/metrics` is served on `:METRICS_PORT`. |

**Port sharing:** when the info page is enabled too (`INFO_ENDPOINT_ENABLED`)
and `METRICS_PORT` equals `INFO_PORT`, `/metrics` is mounted on the info
page's server and only one listener opens. Otherwise `/metrics` gets its own
HTTP listener (the only path it serves). Either listener failing to bind
stops the control plane, and both shut down gracefully on SIGTERM.

The endpoint is unauthenticated: keep it on a trusted network like the info
page. It exposes no secrets — **every label value comes from a fixed set**
(the tables below); router, container, host and service names, label values
and error messages never appear, so the series count stays bounded no matter
what containers run. The exact problem behind a rejection is in the control
plane's log line for it.

| Metric | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `envoy_cp_snapshot_builds_total` | counter | — | Snapshot build attempts: the startup static-only build plus one per docker scan (event-driven or `RESYNC_INTERVAL`), one per static routes file change and one per [plugin retry](#plugin-config-delivery-ecds). |
| `envoy_cp_snapshot_build_failures_total` | counter | — | Build attempts that failed to build or publish (the previous snapshot stays live). |
| `envoy_cp_snapshot_build_duration_seconds` | histogram | — | Time to build and publish one update (buckets 1 ms – 10 s). |
| `envoy_cp_snapshot_publishes_total` | counter | `result`: `published`, `unchanged` | Successful builds: `published` pushed a changed snapshot to Envoy; `unchanged` had the same content hash and was not re-pushed (see snapshot versioning). |
| `envoy_cp_snapshot_info` | gauge | `version` | Always `1`; `version` is the current snapshot's content-hash version (exactly one series). |
| `envoy_cp_snapshot_last_publish_timestamp_seconds` | gauge | — | Unix time the last changed snapshot was published. |
| `envoy_cp_snapshot_resources` | gauge | `type`: `cluster`, `endpoint`, `listener`, `route`, `scoped_route`, `virtual_host`, `secret`, `runtime`, `extension_config`, `rate_limit_config` | Resources per xDS type in the current snapshot (`0` for types it has none of). |
| `envoy_cp_routers_accepted` | gauge | `protocol`: `http`, `tcp` | Routers served by the latest successful build. |
| `envoy_cp_routers_rejected` | gauge | `source`: `docker`, `static`; `reason`: see below | Routers dropped by the latest successful build. A series exists only for the (source, reason) pairs that build saw, so an absent series means 0. |
| `envoy_cp_xds_streams` | gauge | `type`: `ads`, `cds`, `eds`, `lds`, `rds`, `srds`, `vhds`, `sds`, `rtds`, `ecds`, `other`, and `delta_`-prefixed variants for incremental xDS | Currently open Envoy xDS streams (Envoy with the example bootstrap opens one `ads` stream). |
| `envoy_cp_xds_ack_total` | counter | `type`: `cluster`, `endpoint`, `listener`, `route`, `scoped_route`, `virtual_host`, `secret`, `runtime`, `extension_config`, `rate_limit_config`, `other` | Responses Envoy accepted (ACKed). See [Envoy NACK detection](#nacks). |
| `envoy_cp_xds_nack_total` | counter | `type`: as above | Responses Envoy rejected (NACKed): the config of that type was **not** applied. |
| `envoy_cp_xds_nacked` | gauge | `type`: as above | Envoy nodes whose latest response of that type was NACKed and not yet superseded by an ACK, i.e. nodes still running an older config. For `extension_config` (plugin configs) only an ACK of a different version counts ([ECDS](#nacks)). |
| `envoy_cp_docker_last_successful_scan_timestamp_seconds` | gauge | — | Unix time of the last successful full container list. Alert when it falls far behind `RESYNC_INTERVAL`. |
| `envoy_cp_docker_events_total` | counter | `action` | Docker events received, by action: `start`, `stop`, `die`, `kill`, `restart`, `pause`, `unpause`, `create`, `destroy`, `rename`, `update`, `health_status`, `attach`, `detach`, `commit`, `copy`, `export`, `oom`, `resize`, `top`, `connect`, `disconnect`, `exec_create`, `exec_start`, `exec_die`, `exec_detach`; the `: <detail>` suffix is dropped (`health_status: unhealthy` counts as `health_status`) and anything else is `other`. |
| `envoy_cp_static_config_reloads_total` | counter | `result`: `success`, `failure` | Static routes file reloads: `success` re-parsed changed content (or recovered from a failure); `failure` is a new reload error, the last good routes stay live. Unchanged content and a repeat of the pending error are not counted. |
| `envoy_cp_static_config_last_reload_success` | gauge | — | `1` when the latest static routes file (re)load succeeded (also with no `STATIC_CONFIG_PATH`), `0` while a failed reload keeps the last good routes. |

The Go runtime (`go_*`) and process (`process_*`) collectors are exported
too. The routers gauges are gauges, not counters, because every rebuild
re-evaluates every router: they always describe the latest successful build.
A router dropped on one entrypoint but still served on another counts as
accepted, not rejected.

Rejection reason classes:

| `reason` | Code paths |
| --- | --- |
| `invalid_label` | Router labels that do not parse/validate (bad port, priority, duration, bool, retries, entrypoints list, missing subdomain/port/service; TCP router validation); a container skipped whole because its router, middleware or service labels are structurally broken (each of its routers counts, or 1 when its router labels themselves are broken); an invalid middleware chain; xDS-side router validation (negative timeouts, incomplete retry policy, circuitbreaker on a weighted service). |
| `invalid_reference` | A router referencing an unknown or invalid named service or middleware (discovery or snapshot build), or an `errors` middleware whose service is not a named HTTP service. |
| `invalid_rule` | A `.rule` expression that does not parse, or one (or its middleware chain) that cannot be translated to an Envoy route match (e.g. `ClientIP`). |
| `conflict` | A duplicate router name across containers (HTTP or TCP); a replica of the same router with an incompatible definition; a docker router whose subdomain a static route already claims; conflicting forwardauth or `ipstrategy` settings; a recursive `errors` middleware; a TCP router whose SNI match overlaps a higher-precedence router's on every entrypoint it selects. |
| `sso` | An `.sso` / static `sso` profile that cannot be applied (no `SSO_CONFIG_PATH`, the file failed to load, or the profile is unknown or invalid). |
| `plugin` | A `plugin` middleware naming a plugin that cannot be applied (no `PLUGINS_CONFIG_PATH`, the catalog never loaded, the plugin is undeclared or invalid in it, or it is of the other layer: a network plugin on an HTTP router, an HTTP-layer plugin on a TCP router), on an HTTP router or a TCP router. Invalid catalog entries and a failed catalog reload also show on the info page with this reason (source `plugins`, kind `plugin` / `file`), but they are not routers and are not counted here. |
| `unknown_entrypoint` | A router whose `.entrypoints` select no configured HTTP/TCP entrypoint (or a TCP router with no `.entrypoints` and no `TCP_DEFAULT_ENTRYPOINT`). |
| `static_config` | A static-config router rejected when the file (re)loads (invalid `protocol`, `tls` block or wrongly typed `sso`); counted on every build. A failed reload of the whole file also shows on the info page with this reason (kind `file`), but it is not a router and is not counted here. |
| `other` | Anything else; today a router whose container has no IP on its network yet. |

Example Prometheus scrape config (with the example compose, add
`METRICS_ENABLED: "true"` and put Prometheus on the control plane's network):

```yaml
scrape_configs:
  - job_name: envoy-control-plane
    static_configs:
      - targets: ["envoy-control-plane:9903"]
```

Three example alerts: `increase(envoy_cp_snapshot_build_failures_total[15m]) > 0`,
`sum(envoy_cp_routers_rejected) > 0` (a label typo is silently skipped
otherwise, by design: one bad label never wedges everyone else's routes) and
`sum(envoy_cp_xds_nacked) > 0` (Envoy rejected a pushed snapshot and keeps
serving the previous one).

The metric only says how many routers were rejected and why, by class; the
info page's [Rejected table and `/api/state`](#info-state) say which ones.

### Envoy NACK detection {#nacks}

"published snapshot" in the control plane's log only means the snapshot was
handed to the xDS server. Envoy then validates every response and answers it
with an **ACK** (applied) or a **NACK** (rejected: Envoy keeps running the
previous config of that resource type). The control plane classifies every
discovery request Envoy sends, with or without metrics enabled:

- a request carrying an `error_detail` NACKs the response named by its
  `response_nonce`;
- a request with a `response_nonce` and no error ACKs that response;
- a stream's initial request (no nonce) is neither.

The control plane remembers the nonce and version of the last few responses
sent per stream and type, so a NACK reports the **rejected** version (a
state-of-the-world NACK's `version_info` is the last *accepted* one). The
node is the `node.id` from the stream's first request.

**Logs.** Every NACK is logged at `ERROR`:

```
level=ERROR msg="envoy rejected xds config (NACK)" node=envoy type=type.googleapis.com/envoy.config.listener.v3.Listener rejected_version=6c1f… nonce=12 accepted_version=a83d… error="…Envoy's validation message…" held_until_next_snapshot=true
```

**After a NACK.** Envoy keeps serving its last accepted config of that type.
The control plane does **not** re-send the rejected snapshot (ECDS aside,
below): it holds that
type for that node until the next snapshot is published, then sends it at
once (if a newer snapshot was already published by the time the NACK
arrives, it is sent immediately). `held_until_next_snapshot=true` on the
`ERROR` line says so. (A state-of-the-world NACK carries the last accepted
version, which go-control-plane's snapshot cache would otherwise treat as
"out of date" and answer with the same rejected snapshot, in a loop of
thousands of NACKs per second.) The hold needs the rejected version, i.e.
a nonce the control plane still remembers; for an unknown nonce
(`held_until_next_snapshot=false`, rare) the cache re-sends the current
snapshot as before. Delta xDS needs no hold: its server treats what it sent
as delivered, so a NACK gets no re-send. The bundled bootstraps use
state-of-the-world ADS.

**ECDS (plugin configs).** Envoy applies an ECDS response one plugin at a
time and stops at the first it rejects, so the plugins after it are not
updated. An ECDS NACK is therefore answered with the **same** version again
(`resent=true` on the `ERROR` line): Envoy skips the plugin it rejected
(it remembers its hash) and applies the others. This happens at most 64
times per version and stream, then the type is held like the others. Since
Envoy remembers the hash of what it rejected, an ACK of a version it NACKed
does not mean the rejected plugin runs: that node stays NACKed (also after
a reconnect) until it ACKs a different version, e.g. the control plane's
[retry](#plugin-config-delivery-ecds). Each NACK names one failing plugin;
the distinct errors NACKed for one ECDS version are all kept, joined with
`; `.

Envoy NACKs the same version again only when it is sent again (e.g. after a
reconnect): a NACK identical to the previous one for that node and type
(same rejected version and error) logs at `DEBUG`. `envoy_cp_xds_nack_total`
counts one per NACK received, repeats included. The first ACK of
that node and type after a NACK logs `INFO` `envoy accepted xds config after
NACK`; other ACKs log only at `DEBUG`. Envoy's
error message is the place to look for the offending field. A NACK's cause
is usually config the control plane generated from labels that pass its own
validation but not Envoy's: fix the label, and the next snapshot (a new
version) is ACKed.

**Metrics.** `envoy_cp_xds_ack_total`, `envoy_cp_xds_nack_total` and
`envoy_cp_xds_nacked` (see [the metrics table](#metrics)). The `type` label
is the short resource type, never the node ID or error text.

**Info page.** With `INFO_ENDPOINT_ENABLED`, the info page has an "Envoy
config status" table with one row per node and resource type (the plugins'
ECDS configs are type `extension_config`): the node (and whether it is
connected), the last ACKed version and time, and the last
NACK (rejected version, nonce, time and Envoy's error message, with secrets
redacted as described in [Rejected routers](#info-state)). Rows whose
latest response was NACKed are highlighted and marked `NACKED`. All values
are HTML-escaped. The table is read live on every page load, and is also
the `xds_status` list of [`/api/state`](#info-state).

State survives Envoy reconnects (rows of a disconnected node stay, marked
disconnected). It is kept for at most 64 nodes (the least recently seen node
without an open stream is forgotten first) and 32 types per node, and
error messages are truncated to 2 KiB. Nothing is persisted: a control-plane
restart starts empty, and Envoy reconnecting re-ACKs (or re-NACKs) the
current snapshot.

### Rejected routers and `/api/state` {#info-state}

With `INFO_ENDPOINT_ENABLED`, the info page (on `INFO_PORT`) has a
**Rejected** table next to the routes and the Envoy config status: one row
per router, middleware, service or container that was dropped, with

| Column | Meaning |
| --- | --- |
| Source | `docker` or `static`; `plugins` for a [plugin catalog](#plugins-wasm-ext_proc) entry or file. |
| Origin | Docker: the container name and short ID (`web-1 (0123456789ab)`), or `container/router` for a router dropped by the snapshot build; static: `path[index]` of the router in the static file, or the path itself for a `file` row. |
| Kind | `router`, `middleware`, `service`, `tcp_router`, `tcp_middleware`, `tcp_service`, `container` (a container whose router labels are too broken to attribute), or `file` (the static routes file or the plugin catalog failed to reload; the last good version is kept), or `plugin` (an invalid plugin catalog entry, origin `path[index]`). |
| Name | The router, middleware or service name (a static router: its subdomain; a `file` row: the file's base name). |
| Reason | The reason class, the same values as the `reason` label of `envoy_cp_routers_rejected` (see [the reason classes](#metrics)). |
| Message | The human-readable reason, the error that is also logged, with secrets redacted (below). |

Rows come from every place a definition is rejected: Docker discovery
(invalid labels, invalid rules, unknown/invalid service or middleware
references, duplicate router names, conflicting replicas, unresolvable
container IPs; invalid or conflicting middlewares and services), the static
config file (invalid `protocol`/`tls`/`sso`), merging (a docker router whose
subdomain a static route claims) and the snapshot build (duplicate router
names, SSO profiles or plugins that cannot be applied (on HTTP or TCP routers), conflicting forwardauth or
`ipstrategy` settings, recursive `errors` middlewares, unknown entrypoints,
untranslatable rules, overlapping TCP SNI matches). The table shows the
latest **successful** build, like the routes; a failed build leaves the
previous one in place. Rows are sorted by source, origin, kind, name and
reason. When nothing was rejected the page says so explicitly ("None").

Router rows (`router`, `tcp_router`) are exactly what `envoy_cp_routers_rejected` counts. Middleware
(`middleware`, `tcp_middleware`), service, container and file rows are extra detail: a rejected middleware or service
is not counted itself, only the routers referencing it are (as
`invalid_reference`), and those appear as rows too.

**`GET /api/state`** returns the same state as JSON, on the same listener
and only when the info page is enabled. Field names are a stable API:
snake_case, every field always present, lists never `null` (empty `[]`),
unset times `null`, times in RFC 3339. Lists keep the page's order (routes
by subdomain key, rejections as above, `xds_status` by node then type), so
the same state always serializes identically. Any method other than `GET`
answers `405 Method Not Allowed`.

```json
{
  "version": "6c1f0e8a9b2d4c37",
  "updated_at": "2026-12-11T10:00:00Z",
  "settings": {
    "base_domain": "example.com",
    "http_port": 80,
    "https_port": 443,
    "xds_port": 18000,
    "docker_network": "proxy",
    "cert_secret_name": "wildcard-cert",
    "acme_sds_cluster_name": "acme_sds_cluster",
    "static_config_path": "/config/static.yaml",
    "plugins_config_path": "/config/plugins.yaml",
    "envoy_version": "1.37.0",
    "tracing": {
      "enabled": true,
      "otlp_endpoint": "otel-collector:4317",
      "otlp_cluster": "",
      "service_name": "envoy",
      "sampling": 100
    }
  },
  "routes": [
    {
      "subdomain": "app",
      "host": "app.example.com",
      "source": "docker",
      "endpoints": ["172.20.0.5:8080"],
      "origin": "app-1/web"
    }
  ],
  "plugins": [
    {
      "name": "wasm-header",
      "kind": "wasm",
      "layer": "http",
      "phase": "pre_router",
      "failure_mode": "closed",
      "source": "/etc/envoy/plugins/wasm_header.wasm",
      "sha256": "",
      "vm_id": "wasm-header",
      "routers": 1
    },
    {
      "name": "banner",
      "kind": "dynamic_module",
      "layer": "http",
      "phase": "pre_router",
      "failure_mode": "closed",
      "source": "libheader.so",
      "sha256": "",
      "vm_id": "",
      "routers": 2
    },
    {
      "name": "tcp-stats",
      "kind": "wasm",
      "layer": "network",
      "phase": "",
      "failure_mode": "open",
      "source": "/etc/envoy/plugins/wasm_tcp_stats.wasm",
      "sha256": "",
      "vm_id": "tcp-stats",
      "routers": 1
    }
  ],
  "rejections": [
    {
      "source": "docker",
      "origin": "app-1 (0123456789ab)",
      "kind": "middleware",
      "name": "auth",
      "reason": "invalid_label",
      "message": "middleware \"auth\" basicauth.users contains an htpasswd hash unsupported by this Envoy build; use {SHA}"
    },
    {
      "source": "docker",
      "origin": "app-1 (0123456789ab)",
      "kind": "router",
      "name": "admin",
      "reason": "invalid_reference",
      "message": "references invalid middleware \"auth\": middleware \"auth\" basicauth.users contains an htpasswd hash unsupported by this Envoy build; use {SHA}"
    },
    {
      "source": "static",
      "origin": "/config/static.yaml[2]",
      "kind": "router",
      "name": "nas",
      "reason": "static_config",
      "message": "unsupported protocol \"ftp\" (want http or https)"
    }
  ],
  "xds_status": [
    {
      "node": "envoy",
      "connected": true,
      "type": "cluster",
      "type_url": "type.googleapis.com/envoy.config.cluster.v3.Cluster",
      "nacked": false,
      "acked_version": "6c1f0e8a9b2d4c37",
      "acked_at": "2026-12-11T10:00:01Z",
      "nacked_version": "",
      "nack_nonce": "",
      "nack_error": "",
      "nacked_at": null
    }
  ]
}
```

`xds_status` is `[]` until an Envoy ACKs or NACKs; `version` is `""` and
`updated_at` `null` before the first successful build.

**Redaction.** The control plane's own messages never quote secret label
values (basicauth errors name the field, not the `user:hash`), but messages
can quote other label values and Envoy's NACK messages can echo config. As
defense in depth, every rejection and NACK message is passed through one
redaction function before it reaches the page or the JSON, replacing
secret material with `[REDACTED]`:

- once a secret-bearing word appears (case-insensitive `secret`, `passw`,
  `token`, `key`, `users` (so basicauth `users`/`usersfile`), `credential`,
  `authorization`, `cookie`), every later double-quoted value in the
  message, e.g. `basicauth.users has invalid value "[REDACTED]"`;
- unquoted `key=value` / `key: value` pairs whose key contains such a word
  (`client_secret=[REDACTED]`);
- `Bearer`/`Basic` credentials and the `user:password@` part of URLs.

It deliberately over-redacts. Names, origins and reason classes are shown
as is; logs are not redacted by this (they never print basicauth users).
Everything on the page is HTML-escaped.

### Observability limitations {#observability-limitations}

- TCP routers (`envoy.tcp.*`, `tcp_proxy` filter chains) have no access log;
  only the HTTP connection managers above do.
- The log format and the set of fields are fixed (see [Access
  logging](#access-logging)); per-router formats or sinks are not supported.
- `.tracing`/`.tracing.operationname` only take effect when tracing is
  configured (`TRACING_OTLP_ENDPOINT` or `TRACING_OTLP_CLUSTER`, see
  [Tracing](#tracing)); otherwise they are accepted and are a harmless
  no-op.
- Per-route sampling does not override an incoming W3C `traceparent`: the
  OpenTelemetry tracer keeps the client's sampled flag.
- Only the OpenTelemetry tracer over OTLP/gRPC is supported; the generated
  collector cluster is plaintext (use `TRACING_OTLP_CLUSTER` for TLS).

## TCP routers, raw TCP, and TLS passthrough

TCP routing is a separate label namespace (`envoy.tcp.*`) from HTTP. It
never attaches an HTTP connection manager: a TCP filter chain carries a
`tcp_proxy` network filter, optionally gated by Envoy's TLS inspector for
passthrough, preceded by the network filters of the router's
[TCP middlewares](#tcp-middlewares) (network-layer plugins), if any.

### Per-router fields

Each router is a group of labels sharing the prefix
`envoy.tcp.routers.<name>.`, mirroring the HTTP router shape:

| Label | Required | Meaning |
| --- | --- | --- |
| `envoy.tcp.routers.<name>.rule` | yes | A `HostSNI(...)` rule (below). |
| `envoy.tcp.routers.<name>.service` | yes | Selects `envoy.tcp.services.<service>`. |
| `envoy.tcp.routers.<name>.entrypoints` | see below | Comma/escape list of TCP entrypoint names (daemon-configured, see [TCP entrypoints](#tcp-entrypoints)). |
| `envoy.tcp.routers.<name>.priority` | no | Explicit integer priority; higher wins on overlapping SNI. See [Precedence and conflicts](#tcp-precedence-and-conflicts). |
| `envoy.tcp.routers.<name>.tls.passthrough` | no (default `false`) | `true` selects TLS passthrough; `false` (default) selects raw TCP. |
| `envoy.tcp.routers.<name>.network` | no | Docker network override, same semantics as the HTTP router field. |
| `envoy.tcp.routers.<name>.middlewares` | no | Ordered list (same [list syntax](#list-syntax) as the HTTP router label) of [TCP middlewares](#tcp-middlewares): the router's network plugins, run in this order before the `tcp_proxy`. |

### TCP middlewares

TCP middlewares live in their own namespace, `envoy.tcp.middlewares.<name>.*`,
and `plugin` is their only type: it enables a
[network-layer plugin](#network-tcp-plugins) of the operator's catalog.

| Label | Meaning |
| --- | --- |
| `envoy.tcp.middlewares.<m>.plugin.name` | Required: a catalog entry with `layer: network`. |
| `envoy.tcp.middlewares.<m>.plugin.config` | Optional JSON object (at most 64 KiB), merged over the entry's default `config` as an RFC 7386 merge patch, as for HTTP. It reaches the plugin as connection filter state ([contract](#network-tcp-plugins)). |

```yaml
labels:
  envoy.tcp.routers.pg.middlewares: stats
  envoy.tcp.middlewares.stats.plugin.name: tcp-stats
  envoy.tcp.middlewares.stats.plugin.config: '{"tag":"db"}'
```

- Any other type (`ratelimit`, `ipallowlist`, ...) or field makes that
  middleware invalid, with a message saying `plugin` is the only TCP
  middleware type.
- An HTTP middleware (`envoy.http.middlewares.<m>`) is not visible to TCP
  routers, even with the same name; a TCP router naming a middleware that
  only exists as an HTTP one is rejected with a message saying so.
- Like HTTP middlewares, TCP middlewares are global across containers: an
  identical definition on several containers is fine, conflicting ones
  invalidate the middleware. An invalid or unknown middleware rejects only
  the TCP routers using it (`invalid_reference`); the middleware itself
  shows as a `tcp_middleware` row (not counted). A label whose middleware
  name is empty (`envoy.tcp.middlewares..plugin.name`) skips the
  container's TCP routers (`invalid_label`).
- A router can enable a given plugin once (`invalid_label` otherwise).
- A router whose plugin cannot be applied (no catalog, undeclared or
  invalid entry, an HTTP-layer plugin, ...) is rejected with reason
  `plugin`: it never serves without its plugin.

### The SNI rule DSL

```
expr    := term ( '||' term )*
term    := factor ( '&&' factor )*
factor  := '!' factor | '(' expr ')' | matcher
matcher := HostSNI
```

`HostSNI(value, ...)` is the only matcher; multiple values are ORed. The
grammar accepts `&&`, `||`, `!`, and parentheses like the HTTP rule DSL, but
only a rule that reduces to a pure disjunction of (non-negated) `HostSNI`
atoms is actually usable — Envoy's filter-chain `server_names` matching has
no negation and no cross-dimension conjunction, so:

- `!HostSNI(...)` (negation anywhere in the rule) is rejected.
- Any matcher other than `HostSNI` (there are none defined for TCP, but the
  grammar would otherwise accept it) is rejected.
- `HostSNI(a) && HostSNI(b)` for distinct `a`/`b` is a contradiction (no
  request can present two different SNI values at once) and is rejected as
  unsatisfiable, the same way the HTTP DNF expander rejects
  `Path(/a) && Path(/b)`.

`HostSNI(*)` is the catch-all: it matches any SNI value, including a
connection with no SNI at all when used as a passthrough router, or matches
every connection outright when used as a raw router (see below).

### Raw TCP vs. TLS passthrough

- **TLS passthrough** (`tls.passthrough=true`) forwards the encrypted TLS
  bytes untouched: Envoy never terminates TLS on this chain (no downstream
  `TransportSocket`). The generated filter chain matches
  `transport_protocol=tls` plus, for a non-catch-all rule, `server_names`
  from the rule's `HostSNI(...)` values. This requires the listener's TLS
  inspector (added automatically whenever any passthrough router exists on
  that entrypoint) to have peeked the ClientHello's SNI first.
- **Raw TCP** (`tls.passthrough=false`, the default) has no TLS
  inspection requirement and matches `transport_protocol=raw_buffer`.
  Because there is no ClientHello to inspect, a raw router's rule **must**
  be exactly `HostSNI(*)` (the catch-all) — matching on a concrete SNI value
  is only meaningful once the bytes have been proven to be a TLS
  ClientHello, which raw TCP explicitly does not require. A raw router with
  a concrete `HostSNI(...)` value is rejected at validation with an
  actionable error.

### TCP entrypoints

`.entrypoints` only ever *selects among* entrypoints the daemon operator
already configured (via `TCP_ENTRYPOINTS=name=port,name2=port2` and,
optionally, `TCP_DEFAULT_ENTRYPOINT=name` in the control plane's own
environment); a container label can never bind a new host socket of its
own. A router with no `.entrypoints` label uses `TCP_DEFAULT_ENTRYPOINT`
when set; otherwise it is skipped with a warning (an explicit entrypoint is
required). A router naming an entrypoint that was not configured is skipped
with a warning naming the list of valid entrypoints; labels are untrusted
input, so a bad selection never blocks config updates for other containers.
Comma-separated multiple entrypoints publish the same
router's filter chain on every named listener. Existing HTTP/HTTPS
entrypoints (`HTTP_PORT`/`HTTPS_PORT`) are untouched by any of this and
keep serving legacy HTTP routers exactly as before.

### TCP named services

```yaml
labels:
  envoy.enable: "true"
  envoy.tcp.routers.postgres.rule: "HostSNI(*)"
  envoy.tcp.routers.postgres.service: db
  envoy.tcp.services.db.loadbalancer.servers.0.port: "5432"
  envoy.tcp.services.db.loadbalancer.servers.1.port: "5433"
```

A plain named multi-endpoint service (indexed `loadbalancer.servers.<n>.port`)
is the mandatory form; replica containers with the same compatible service
definition contribute additional endpoints exactly like HTTP named
services. Weighted TCP services mirror the HTTP naming:

```yaml
envoy.tcp.services.rollout.weighted.services.0.name: blue
envoy.tcp.services.rollout.weighted.services.0.weight: "90"
envoy.tcp.services.rollout.weighted.services.1.name: canary
envoy.tcp.services.rollout.weighted.services.1.weight: "10"
```

A service cannot combine direct servers and weighted children in the same
definition; unknown, invalid, or cyclic services invalidate only the
routers that reference them.

Replicas whose Docker HEALTHCHECK is `starting` or `unhealthy` contribute no
endpoints, exactly as for HTTP services (opt out with
`envoy.docker.ignorehealth: "true"`). A TCP router whose service has no
healthy replica stays on its listener; Envoy accepts the connection and
closes it because there is no upstream. See
[Docker HEALTHCHECK status](#docker-healthcheck-status).

### TCP precedence and conflicts

Within one entrypoint, TCP routers use the identical three-tier precedence
as HTTP routers (`model.TCPPrecedence`): explicit `.priority` (descending)
first, then rule specificity (the length of the rule expression,
descending), then router name (ascending) as the final tie-breaker.

Because Envoy's `FilterChainMatch` has no priority concept of its own — it
picks the single best-matching chain **structurally**, and two chains with
identical or overlapping matches are duplicates Envoy rejects with an LDS
NACK (refusing the entire listener update) — this control plane resolves
overlaps deterministically at build time rather than letting a bad label
NACK the dataplane:

- Two routers on the same entrypoint, same TLS mode (raw vs. passthrough),
  whose `HostSNI(...)` sets overlap (either both are the catch-all, or they
  share a concrete SNI value) cannot coexist as Envoy filter chains,
  **regardless of `.priority`** — priority orders chains but cannot
  disambiguate structural duplicate matches. The highest-precedence router
  of the overlapping set is kept and the rest are skipped with a warning
  naming both routers and the overlapping values.
- A concrete SNI match and the catch-all on the same entrypoint/TLS-mode
  are **not** a conflict: Envoy's filter-chain matching always prefers the
  more specific (concrete `server_names`) chain over the fallback, so no
  priority is needed to arbitrate that case.
- Raw and passthrough chains on the same entrypoint never conflict with
  each other: they match mutually exclusive `transport_protocol` values
  (`raw_buffer` vs. `tls`) at the Envoy filter-chain level.

### Example

```yaml
labels:
  envoy.enable: "true"
  envoy.tcp.routers.secure.rule: "HostSNI(mail.example.com)"
  envoy.tcp.routers.secure.service: mailserver
  envoy.tcp.routers.secure.tls.passthrough: "true"
  envoy.tcp.routers.secure.entrypoints: websecure
  envoy.tcp.services.mailserver.loadbalancer.servers.0.port: "993"

  envoy.tcp.routers.catchall.rule: "HostSNI(*)"
  envoy.tcp.routers.catchall.service: fallback
  envoy.tcp.routers.catchall.tls.passthrough: "true"
  envoy.tcp.routers.catchall.entrypoints: websecure
  envoy.tcp.services.fallback.loadbalancer.servers.0.port: "443"

  envoy.tcp.routers.raw.rule: "HostSNI(*)"
  envoy.tcp.routers.raw.service: db
  envoy.tcp.routers.raw.entrypoints: db
  envoy.tcp.services.db.loadbalancer.servers.0.port: "5432"
```

With `TCP_ENTRYPOINTS=websecure=8443,db=5432` in the control plane's
environment: `secure` and `catchall` share the `websecure` listener (the
concrete `mail.example.com` match takes precedence over the catch-all
automatically; no `.priority` label is needed), and `raw` gets its own `db`
listener with no TLS inspection since it is not TLS passthrough.

### Limitations

- The only TCP middlewares are network-layer [plugins](#network-tcp-plugins):
  there is no built-in TCP rate limiting, IP filtering, etc.
- A raw TCP router's rule must be exactly `HostSNI(*)`; concrete SNI
  matching requires TLS passthrough (or termination, which is out of scope
  here).
- `HostSNI` is the only TCP matcher; there is no TCP equivalent of
  `Path`/`Headers`/`Method`/etc., since those are HTTP-layer concepts.

## Validating configuration before deploying (`check`) {#check}

`envoy-control-plane check` validates labels, static routes and SSO profiles
**without running the control plane**: no xDS, info or metrics listener is
opened, no docker event watch is started, and the xDS mTLS files are not
needed. It runs the inputs through the same docker discovery and the same
snapshot build as the running control plane, so what it accepts and rejects
is exactly what a deployment would. `envoy-control-plane --check` is an alias;
with no arguments the binary runs the control plane as before.

```sh
envoy-control-plane check [flags]
envoy-control-plane --check [flags]
```

### Inputs and flags

Settings come from the **same environment variables** as the running control
plane (`BASE_DOMAIN`, `HTTP_PORT`/`HTTPS_PORT`, `HTTP_ENTRYPOINTS`,
`TCP_ENTRYPOINTS`, the front-door, `ACCESS_LOG_*` and `TRACING_*` settings,
`STATIC_CONFIG_PATH`, `SSO_CONFIG_PATH`, `PLUGINS_CONFIG_PATH`, `ENVOY_VERSION`,
`DOCKER_NETWORK`, `DOCKER_HOST`, ...),
validated the same way; set them as in your deployment so the result matches.
Settings only the server uses are ignored: `XDS_PORT`, `XDS_TLS_*`,
`INFO_ENDPOINT_ENABLED`, `INFO_PORT`, `METRICS_ENABLED`, `METRICS_PORT`,
`RESYNC_INTERVAL`, `DOCKER_EVENT_DEBOUNCE`. Flags override the environment:

| Flag | Meaning |
| --- | --- |
| `--static PATH` | Static routes YAML (overrides `STATIC_CONFIG_PATH`). A file-level error (bad YAML, duplicate subdomain, missing port, ...) is a load error: exit 2. |
| `--sso PATH` | SSO profiles YAML (overrides `SSO_CONFIG_PATH`). Loaded like the runtime does: a file that fails to load rejects every sso-labeled router and is listed under Errors (exit 1); an invalid profile is listed too. |
| `--plugins PATH` | [Plugin catalog](#plugins-wasm-ext_proc) YAML (overrides `PLUGINS_CONFIG_PATH`). A catalog that fails to load rejects every router using a `plugin` middleware and is listed under Errors (exit 1); each invalid entry is listed too. With `--envoy-bin`, local module paths that do not exist here (they live in the Envoy container) are validated with a do-nothing placeholder proxy-wasm module, reported as "Plugin modules not present here"; remote sources are not fetched by `--mode validate`. Dynamic modules are never loaded (see [Envoy validation](#envoy-validation)). |
| `--envoy-version X.Y.Z` | The exact Envoy version the config is for (overrides `ENVOY_VERSION`; a leading `v` is stripped). `dynamic_module` entries require it and must match it. Anything less exact (`1.37`, `v1.37-latest`) is a usage error (exit 2). |
| `--compose PATH` | A docker-compose file. Repeat to merge files like `docker compose -f a.yml -f b.yml`: per service, a later file replaces `container_name`, merges `labels` per key and adds `networks`. |
| `--compose-project NAME` | Project name for generated container names (default: the files' top-level `name:`, else the first file's directory name). |
| `--docker` | Also list the live daemon's running containers once (`DOCKER_HOST` as usual). Compose services and live containers go through **one** discovery pass, so conflicts between them are found as at runtime. A live container with the same name as a compose service is left out: deploying the compose file replaces it. |
| `--dump json\|yaml` | Dump the generated xDS resources. |
| `--dump-file PATH` | Where the dump goes (default `-`, stdout; the report then goes to **stderr** so stdout stays machine-readable). |
| `--envoy-bin PATH` | Also run `envoy --mode validate` on the generated config (default `$ENVOY_BIN`). |
| `--envoy-timeout DUR` | Time limit for the Envoy run (default `60s`). |
| `--report text\|json` | Report format (default `text`). |
| `-v`, `--verbose` | Log discovery and build details to stderr. |
| `-h`, `--help` | Usage. |

No input at all is valid: the base listeners are built with no routes.

### Compose files

Only what the control plane reads is taken from a compose file:
`services.<name>.labels` (map form or list form `- "key=value"`; scalar map
values such as `true` or `8080` are taken as written), `container_name`,
`networks` (list or map form) and the top-level `name` and
`networks.<key>.name`. Everything else (`image`, `profiles`, `deploy`,
`scale`, `healthcheck`, ...) is ignored, and every service is one container.

Each service becomes a synthetic running container that is fed to the
discovery code exactly like a live one:

- **Name**: `container_name`, else `<project>-<service>-1`. The container ID
  is a hash of the project and service name, so rejection origins look like
  `grafana (fa59714895bf)`.
- **State**: running, status `Up` with no health status, so it is never
  excluded by the HEALTHCHECK filter.
- **Address**: services are numbered in sorted name order and the n-th one
  gets **`192.0.2.<n>`** (TEST-NET-1, RFC 5737: documentation-only, never a
  real backend; at most 254 services). Endpoints in the report and dump use
  these placeholders, not the addresses Docker will assign.
- **Networks**: the address is attached to every network the service could be
  reached through: each `networks` key, plus its `name:` (or
  `<project>_<key>`), `<project>_default` for a service listing none,
  `DOCKER_NETWORK`, and every network a `envoy.http.routers.<r>.network` /
  `envoy.tcp.routers.<r>.network` label selects. Check mode therefore does
  not catch a router selecting a network the service is not actually
  attached to.

**Variable interpolation** follows compose, using the process environment
only: **`.env` files are not read** (export them first, e.g.
`set -a; . ./.env; set +a`). It applies to label values (list-form labels are
interpolated as a whole `key=value` string), `container_name`, `name` and
network `name`s:

| Syntax | Result |
| --- | --- |
| `$$` | a literal `$` |
| `$VAR`, `${VAR}` | the value; empty when unset |
| `${VAR:-default}` / `${VAR-default}` | `default` when unset or empty / when unset |
| `${VAR:?message}` / `${VAR?message}` | error (exit 2) when unset or empty / when unset |
| `${VAR:+other}` / `${VAR+other}` | `other` when set and non-empty / when set, else empty |

Defaults nest (`${A:-${B}}`). Any other `$` (e.g. `$1`, a trailing `$`) is an
error: write `$$`.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The snapshot built and nothing was rejected (and Envoy accepted it, with `--envoy-bin`). |
| `1` | One or more routers, middlewares or services were rejected, the SSO config has errors, or Envoy rejected the generated config. |
| `2` | Usage error, or an input could not be loaded (missing/unreadable file, bad YAML, a static-config file error, a compose parse or interpolation error, invalid environment settings, docker unreachable with `--docker`, an Envoy binary that cannot run), or the snapshot build failed. |

### Report

The text report lists the accepted HTTP routes (public host, rule, upstream
service/cluster and endpoints, entrypoints, middlewares, SSO profile, source
`static`/`docker`/`compose` and origin), the accepted TCP routers (rule,
service, endpoints, entrypoints, mode, TCP middlewares, source and origin;
JSON `middlewares`, omitted when empty), and every
rejection (source, origin, kind, name, reason class and message, redacted like
the [info page](#info-state)), all sorted, then a summary with the snapshot's
content-hash version (the version the running control plane would publish for
the same input, unless it [retried a plugin](#plugin-config-delivery-ecds)). Output of the example below, with one typo in a port label:

```yaml
# docker-compose.yml
name: homelab
services:
  whoami:
    image: traefik/whoami
    networks: [proxy]
    labels:
      envoy.enable: "true"
      envoy.http.routers.whoami.subdomain: ${WHOAMI_SUBDOMAIN:-whoami}
      envoy.http.routers.whoami.port: "80"
  grafana:
    image: grafana/grafana
    container_name: grafana
    networks: [proxy]
    labels:
      - envoy.enable=true
      - envoy.http.routers.grafana.subdomain=grafana
      - envoy.http.routers.grafana.port=3000
      - envoy.http.routers.grafana.middlewares=office-only
      - envoy.http.middlewares.office-only.ipallowlist.sourcerange=10.0.0.0/8
      - envoy.http.routers.metrics.subdomain=metrics
      - envoy.http.routers.metrics.port=30000O
networks:
  proxy:
    external: true
```

```yaml
# routes.yaml
routers:
  - subdomain: nas
    port: 5000
    addresses: [192.168.1.10]
```

```text
$ BASE_DOMAIN=example.com DOCKER_NETWORK=proxy envoy-control-plane check --compose docker-compose.yml --static routes.yaml
Accepted routes (3):
  HOST                 RULE  UPSTREAM  ENDPOINTS          ENTRYPOINTS  MIDDLEWARES  SSO  SOURCE   ORIGIN
  grafana.example.com  -     grafana   192.0.2.1:3000     default      office-only  -    compose  grafana/grafana
  nas.example.com      -     nas       192.168.1.10:5000  default      -            -    static   routes.yaml[0]
  whoami.example.com   -     whoami    192.0.2.2:80       default      -            -    compose  homelab-whoami-1/whoami

Rejected (1):
  SOURCE   ORIGIN                  KIND    NAME     REASON         MESSAGE
  compose  grafana (fa59714895bf)  router  metrics  invalid_label  router "metrics": invalid port "30000O" (must be an integer 1-65535)

3 routes accepted, 1 rejected, snapshot version 8a953608876b1bff
$ echo $?
1
```

Only the broken router is rejected; the container's other router and every
other service are still accepted. `--report json` prints the same data as one
object, `{version, routes, tcp_routers, rejections, errors, envoy_validate}`
(`envoy_validate` is `null` without `--envoy-bin`; routes shortened):

```json
{
  "version": "8a953608876b1bff",
  "routes": [
    {
      "host": "grafana.example.com",
      "rule": "",
      "router": "grafana",
      "cluster": "grafana",
      "endpoints": ["192.0.2.1:3000"],
      "entrypoints": ["default"],
      "middlewares": ["office-only"],
      "source": "compose",
      "origin": "grafana/grafana"
    },
    ...
  ],
  "tcp_routers": [],
  "rejections": [
    {
      "source": "compose",
      "origin": "grafana (fa59714895bf)",
      "kind": "router",
      "name": "metrics",
      "reason": "invalid_label",
      "message": "router \"metrics\": invalid port \"30000O\" (must be an integer 1-65535)"
    }
  ],
  "errors": [],
  "envoy_validate": null
}
```

A route's `service` is set when it selects a named service (its `cluster` is
then `http-service/<name>`, or `weighted:<cluster>=<weight>,...`); `rule` is
empty for a subdomain-only router.

### Dump

`--dump json|yaml` writes the generated xDS resources: an object with the
`version`, then `listeners`, `clusters`, `routes` and `endpoints` (and any
other type present, e.g. `extension_configs`, the plugins' ECDS configs),
each sorted by resource name, every
resource in protojson form with its `@type`. The YAML is the same document
re-encoded with the key order kept. The dump is byte-identical across runs for
the same input, so it can be committed and diffed. Inline secret material
never appears: inline data in a Secret, or in a field named like a secret
(e.g. basic auth users), is replaced with `<redacted>`; SDS file references
(the SSO `sds_path`s) are paths and are kept.

```text
$ envoy-control-plane check --compose docker-compose.yml --static routes.yaml --dump yaml > dump.yaml
$ sed -n '/^endpoints:/,/portValue/p' dump.yaml
endpoints:
  - '@type': type.googleapis.com/envoy.config.endpoint.v3.ClusterLoadAssignment
    clusterName: grafana
    endpoints:
      - lbEndpoints:
          - endpoint:
              address:
                socketAddress:
                  address: 192.0.2.1
                  portValue: 3000
```

### Envoy validation

With `--envoy-bin PATH` (or `ENVOY_BIN`), the snapshot is also rendered into
a static Envoy bootstrap in a temporary directory and checked with
`envoy --mode validate`: RDS route configurations are inlined, EDS clusters
become static with their endpoints, the listener certificate (normally from
the envoy-acme SDS cluster) is a throwaway self-signed one, and SDS secret
files that do not exist on this machine (the SSO profiles' `sds_path` files
live in the Envoy container) are replaced by placeholders, which the report
lists. Plugin filters get their ECDS config inline, the network plugins of
the TCP routers' filter chains too (a remote module's
`nack_on_code_cache_miss` is turned off there, since validate mode never
fetches), and local modules missing here are validated with a do-nothing
placeholder module (also as a network filter). A TCP router's
`set_filter_state` filter is validated as generated, so a router config that
would not be a valid format string fails here. Dynamic modules are **never loaded**: validate mode would `dlopen`
the operator's native library on the machine running `check` (running its
code there), or fail because it is not installed there. Each one is replaced
by a do-nothing filter (an empty `header_mutation` in its `match_delegate`
wrapper; for a network dynamic module, an RBAC network filter without rules)
and listed as "Dynamic modules NOT validated" (JSON
`envoy_validate.unvalidated_dynamic_modules`, as `<plugin> (lib<module>.so)`):
the config around it is validated, the module itself (whether it loads in
that Envoy, and accepts its config) is not. Envoy's verdict is printed, with
its output on failure (exit 1):

```text
$ envoy-control-plane check --compose docker-compose.yml --static routes.yaml --envoy-bin ./envoy
...
Rejected (0):

Envoy validation (./envoy): passed

4 routes accepted, 0 rejected, snapshot version a9c9e788c30e2aab
```

Validate mode checks what Envoy can check without traffic (filter configs,
CEL expressions, cipher names on inline certificates, ...), but it does not
read SDS secret contents. File paths in the generated config must exist where
the check runs: an `ACCESS_LOG_PATH` file whose directory only exists in the
Envoy container fails validation (`unable to open file ...`), so leave
`ACCESS_LOG_PATH` unset (stdout) or point it at a writable path for this step.

### Running it in CI

The image's entrypoint is the binary, so the check runs straight from it
(`-w /w` makes the relative paths work). A GitHub Actions workflow, with an
optional job that also validates with a real Envoy (the binary is built on
the runner and the `envoy` binary is copied out of the official image):

```yaml
# .github/workflows/proxy-config.yml
name: proxy-config
on:
  pull_request:
  push:
    branches: [main]

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Check labels, static routes and SSO profiles
        run: |
          docker run --rm -v "$PWD:/w" -w /w \
            -e BASE_DOMAIN=example.com -e DOCKER_NETWORK=proxy \
            ghcr.io/pfremm/envoy-docker:latest \
            check --compose docker-compose.yml --static routes.yaml --sso sso.yaml

  envoy-validate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/checkout@v4
        with:
          repository: pfremm/envoy-docker
          path: .envoy-docker
      - uses: actions/setup-go@v5
        with:
          go-version-file: .envoy-docker/go.mod
          cache-dependency-path: .envoy-docker/go.sum
      - name: Build envoy-control-plane
        working-directory: .envoy-docker
        run: go build -o "$RUNNER_TEMP/envoy-control-plane" ./cmd/envoy-control-plane
      - name: Copy envoy out of the official image
        run: |
          id=$(docker create envoyproxy/envoy:v1.37-latest)
          docker cp "$id:/usr/local/bin/envoy" "$RUNNER_TEMP/envoy"
          docker rm "$id"
      - name: Check and validate with Envoy
        env:
          BASE_DOMAIN: example.com
          DOCKER_NETWORK: proxy
        run: |
          "$RUNNER_TEMP/envoy-control-plane" check \
            --compose docker-compose.yml --static routes.yaml --sso sso.yaml \
            --envoy-bin "$RUNNER_TEMP/envoy"
```

Pass the same environment as the deployment (entrypoints, front-door and
access-log settings) with more `-e` flags / `env:` entries; drop `--sso` or
`--static` if you have no such file. Add `--dump yaml --dump-file
xds-dump.yaml` and upload or diff the file to review what a change does to
the generated config.

## Migration from legacy `subdomain` labels and Traefik

### From this control plane's own legacy labels

The very first form this control plane supported was a legacy, no-rule
router: `envoy.http.routers.<name>.subdomain` plus `.port` (or `.service`),
with no `.rule`. Every feature added since is additive — a legacy router
keeps working unmodified, with no relabeling required, forever:

```yaml
# Original legacy router. Still valid on the latest version, unchanged.
envoy.enable: "true"
envoy.http.routers.web.subdomain: myapp
envoy.http.routers.web.port: "8080"
```

To opt an existing legacy router into a feature added later, add only the
label(s) for that feature; nothing about `subdomain`/`port` changes:

```yaml
envoy.enable: "true"
envoy.http.routers.web.subdomain: myapp
envoy.http.routers.web.port: "8080"
# Opt into an operator-configured named entrypoint...
envoy.http.routers.web.entrypoints: admin
# ...and observability hooks, without touching the router's core shape.
envoy.http.routers.web.accesslog: "true"
envoy.http.routers.web.tracing: "true"
```

A legacy router that never sets `.rule` continues to behave as a
`PathPrefix(/)` catch-all for its subdomain; there is no need to write an
equivalent `.rule` label to preserve behavior.

### Traefik-to-envoy label mapping

This control plane's label grammar deliberately echoes Traefik's Docker
provider so migrating a compose file is mostly a `traefik.` -> `envoy.`
prefix swap plus the differences below. It is **not** a drop-in replacement
of Traefik's label surface — only the mappings in this table (and the
features documented elsewhere in this file) are supported.

| Traefik label | This control plane | Notes |
| --- | --- | --- |
| `traefik.enable=true` | `envoy.enable=true` | Same semantics: opt-in per container. |
| `traefik.http.routers.<r>.rule=Host(\`app.example.com\`)` | `envoy.http.routers.<r>.rule=Host(app.example.com)` | No backticks around the value; this grammar's `Host(...)` takes a bare hostname, and a backticked value is rejected with an actionable error (never silently accepted) so a pasted Traefik rule cannot silently blackhole a router. Traefik's `Host()`/`Headers()`/etc. all lower/uppercase quoting rules do not apply here — see [Matchers](#matchers). |
| `traefik.http.routers.<r>.rule=PathPrefix(\`/api\`)` | `envoy.http.routers.<r>.rule=PathPrefix(/api)` | Same idea; combine with `Host(...)` via `&&` as shown throughout this doc. |
| `traefik.http.routers.<r>.priority=10` | `envoy.http.routers.<r>.priority=10` | Same integer-priority override semantics; both fall back to rule-specificity ordering when unset. |
| `traefik.http.routers.<r>.entrypoints=websecure` | `envoy.http.routers.<r>.entrypoints=websecure` | Same idea (comma-separated selection among *daemon-configured* entrypoints), but Traefik entrypoints are typically declared in its static config file, while here they come from `HTTP_ENTRYPOINTS`/`TCP_ENTRYPOINTS` environment variables. See [HTTP entrypoints](#http-entrypoints) / [TCP entrypoints](#tcp-entrypoints). |
| `traefik.http.routers.<r>.middlewares=strip@docker,cors@docker` | `envoy.http.routers.<r>.middlewares=strip,cors` | No `@docker`/`@file` provider suffix; every middleware referenced by a router must be defined by another label on some container in the same discovery pass. |
| `traefik.http.routers.<r>.tls=true` (+ `certresolver`) | *(implicit)* | TLS termination and ACME are handled entirely by the separate `envoy-acme` control plane via SDS; there is no per-router TLS/certresolver label here. Every router on a TLS-terminating entrypoint gets the one wildcard cert configured for the whole control plane (`CERT_SECRET_NAME`). |
| `traefik.http.middlewares.<m>.stripprefix.prefixes=/api` | `envoy.http.middlewares.<m>.stripprefix.prefixes=/api` | Same list syntax (comma-separated, or indexed — see [List syntax](#list-syntax)). |
| `traefik.http.middlewares.<m>.redirectscheme.scheme=https` | `envoy.http.middlewares.<m>.redirectscheme.scheme=https` | Same fields (`scheme`, `port`, `permanent`). |
| `traefik.http.middlewares.<m>.basicauth.users=user:hash` | `envoy.http.middlewares.<m>.basicauth.users=user:{SHA}hash` | Envoy's native `basic_auth` filter only accepts Apache htpasswd `{SHA}` entries in this milestone; Traefik's bcrypt (`$apr1$`/`$2y$`) hashes are **not** accepted and must be regenerated. See [Security middleware](#security-middleware). |
| `traefik.http.middlewares.<m>.forwardauth.address=...` | `envoy.http.middlewares.<m>.forwardauth.address=...` | Same idea (fail-closed external auth check); field names differ slightly (`trustforwardheader`, `authresponseheaders`, etc.) — see [Security middleware](#security-middleware) for the full set. |
| `traefik.http.middlewares.<m>.ratelimit.average=10` | `envoy.http.middlewares.<m>.ratelimit.average=10` | Same `average`/`burst`/`period` shape, but this is a **local, per-Envoy-process** token bucket, not Traefik's (also local-by-default) limiter — see the rate-limiting note under [Security middleware](#security-middleware) for the N-replica caveat. There is no global/distributed rate limiter in this milestone. |
| `traefik.http.services.<s>.loadbalancer.server.port=8080` | `envoy.http.services.<s>.loadbalancer.servers.0.port=8080` | Named services here always use the indexed `servers.<n>.port` form (supporting multiple backends/replicas per service), where Traefik's Docker provider infers one port automatically per container. |
| *(provider default: skip starting/unhealthy containers)* | *(same default)*; `envoy.docker.ignorehealth=true` opts a container out | Both skip containers whose Docker HEALTHCHECK is `starting` or `unhealthy`. When no healthy server is left, Traefik by default (`allowEmptyServices=false`) drops the router, so requests fall through to other routers or 404; this control plane always keeps the router and answers `503`, like Traefik with `allowEmptyServices=true`. Traefik has no per-container opt-out label. See [Docker HEALTHCHECK status](#docker-healthcheck-status). |
| `traefik.tcp.routers.<r>.rule=HostSNI(\`db.example.com\`)` | `envoy.tcp.routers.<r>.rule=HostSNI(db.example.com)` | Same idea, no backticks. See [TCP routers](#tcp-routers-raw-tcp-and-tls-passthrough). |
| `traefik.tcp.routers.<r>.tls.passthrough=true` | `envoy.tcp.routers.<r>.tls.passthrough=true` | Same semantics. |
| `traefik.tcp.routers.<r>.middlewares=<m>` | `envoy.tcp.routers.<r>.middlewares=<m>` | Same list label, but the only TCP middleware type is `plugin` (`envoy.tcp.middlewares.<m>.plugin.name`, a network-layer plugin of the operator's catalog). Traefik's TCP `ipallowlist` and `inflightconn` have no equivalent. See [TCP middlewares](#tcp-middlewares). |

Traefik features with **no equivalent** in this control plane (do not expect
these labels to do anything if carried over verbatim): dynamic file/etcd/consul
providers, the dashboard/API, `traefik.http.routers.<r>.tls.domains.*` (SAN
management — handled entirely by the external `envoy-acme` service here),
per-router TLS options (`tls.options`), Traefik plugins, and any middleware
family not listed in [HTTP middleware](#http-middleware) (e.g. Traefik's
`chain`, `plugin`, `digestauth`, or `inflightreq` have no port here).

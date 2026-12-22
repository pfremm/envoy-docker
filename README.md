# envoy-docker

A Docker-label-driven control plane for [Envoy](https://www.envoyproxy.io/).
Label a container and it is served at `https://<subdomain>.<BASE_DOMAIN>`,
Traefik-style, with no Envoy config to write.

- [What it is](#what-it-is)
- [Features](#features)
- [Getting started](#getting-started)
- [Deploy stack](#deploy-stack)
- [Examples](#examples)
- [Plugins](#plugins)
- [Configuration reference](#configuration-reference)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Development](#development)
- [License](#license)

## What it is

`envoy-control-plane` watches the Docker API for containers labelled
`envoy.enable: "true"`, merges in an optional static routes file for
non-Docker backends, and serves the result to Envoy over ADS (aggregated
gRPC xDS: LDS, RDS, CDS and EDS). Envoy gets an HTTPS listener routing
`<subdomain>.<BASE_DOMAIN>` to the matching containers and an HTTP listener
that redirects to HTTPS. Containers starting and stopping update Envoy live.

TLS certificates come from the companion project
[envoy-acme](https://github.com/pfremm/envoy-acme), which obtains a wildcard
certificate from Let's Encrypt (DNS-01) and serves it to Envoy over SDS. The
control plane never talks to envoy-acme: the HTTPS listener it generates only
references the SDS cluster `ACME_SDS_CLUSTER_NAME` and the secret
`CERT_SECRET_NAME`. That cluster is defined statically in Envoy's bootstrap,
[envoy/bootstrap.yaml.tmpl](envoy/bootstrap.yaml.tmpl).

```mermaid
flowchart LR
    sock[/"Docker API via socket proxy<br/>(container labels)"/]
    static[/"static routes YAML<br/>(STATIC_CONFIG_PATH)"/]
    ssocfg[/"sso.yaml<br/>(SSO_CONFIG_PATH)"/]
    cp["envoy-control-plane<br/>ADS gRPC :18000<br/>info page :9902"]
    envoy["Envoy<br/>:80 → redirect<br/>:443 HTTPS"]
    acme["envoy-acme<br/>SDS gRPC"]
    le["Let's Encrypt<br/>(DNS-01)"]
    backends["backend containers<br/>and static hosts"]

    sock --> cp
    static --> cp
    ssocfg --> cp
    cp -- "LDS / RDS / CDS / EDS" --> envoy
    le -- "certificate" --> acme
    acme -- "SDS secret" --> envoy
    envoy --> backends
```

## Features

Labels are documented in [docs/LABELS.md](docs/LABELS.md); what is and isn't
covered compared to Traefik is in
[docs/CAPABILITY_MATRIX.md](docs/CAPABILITY_MATRIX.md).

- [HTTP routers](docs/LABELS.md#docker-labels): one or more routers per
  container, with an optional [rule DSL](docs/LABELS.md#the-rule-dsl)
  (`Host`, `Path`, `PathPrefix`, `Headers`, `Method`, `Query`) and
  [explicit priorities](docs/LABELS.md#precedence).
- [Named services](docs/LABELS.md#named-http-services) with multiple ports
  and replicas, [weighted services](docs/LABELS.md#weighted-services),
  [sticky cookies](docs/LABELS.md#sticky-cookie), and
  [active health checks, outlier detection and upstream protocol](docs/LABELS.md#active-health-checks-passive-outliers-and-protocol)
  (`http2`, `grpc`, `https`).
- [Health-aware endpoints](docs/LABELS.md#docker-healthcheck-status): a
  container whose Docker HEALTHCHECK is `starting` or `unhealthy`
  contributes no endpoints; its routers stay, so a service with no healthy
  replica answers `503` (TCP: connection closed) until one turns healthy.
  `envoy.docker.ignorehealth: "true"` opts a container out.
- [Middlewares](docs/LABELS.md#http-middleware): redirects, path rewrites,
  headers, CORS, basic auth, forward auth, IP allow/deny lists, rate limits,
  compression, retries, circuit breakers, buffering, error pages, gRPC-Web.
- [SSO with OAuth2 + JWT](docs/LABELS.md#sso-oauth2--jwt): browser login via
  Envoy's oauth2 filter, plus
  [Bearer pass-through for machine clients](docs/LABELS.md#machine-clients-bearer-pass-through).
- [Bearer-only SSO profiles](docs/LABELS.md#bearer-only-profiles-mcp-and-api-clients)
  for MCP and API clients, with a `client_id` allowlist, RFC 9728 protected
  resource metadata on `/.well-known/oauth-protected-resource`, and a
  `WWW-Authenticate: Bearer resource_metadata=...` challenge on 401s.
- [TCP routers](docs/LABELS.md#tcp-routers-raw-tcp-and-tls-passthrough):
  raw TCP and SNI-based TLS passthrough.
- [Plugins](#plugins): operator-declared Wasm modules, ext_proc services
  and native dynamic modules in the HTTPS filter chain, and Wasm or dynamic
  module network filters on TCP routers; labels can only enable a declared
  plugin and pass it a JSON config.
- [HTTP entrypoints](docs/LABELS.md#http-entrypoints) and
  [TCP entrypoints](docs/LABELS.md#tcp-entrypoints): extra listeners the
  operator declares, which labels can select but never create.
- [Protocol support](docs/LABELS.md#protocol-support-http2-http3-websockets):
  downstream HTTP/2 via ALPN, WebSockets on by default, per-router timeouts
  for long-lived streams. HTTP/3 is not supported.
- [Static routes](docs/LABELS.md#static-yaml-config) for non-Docker
  backends, including [HTTPS upstreams](docs/LABELS.md#https-upstreams), the
  [apex domain via `subdomain: "@"`](docs/LABELS.md#apex-base_domain), and
  [SSO](docs/LABELS.md#static-routes-with-sso).
- [Observability hooks](docs/LABELS.md#observability-hooks): per-router
  trace sampling and span names, and
  [access logging](docs/LABELS.md#access-logging) to stdout, stderr or a
  file, as text or JSON. `ACCESS_LOG_MODE` decides what is logged (`opt-in`
  by default: only routers labelled `.accesslog: "true"`; `all`; `off`), and
  a router's `.accesslog` label opts it in or out. The format is fixed and
  never contains the query string or `Authorization`/`Cookie`/`Set-Cookie`
  values.
- [Front-door hardening](docs/LABELS.md#front-door-hardening) of every
  generated listener: path normalization (including escaped slashes),
  request header limits and timeout, a TLS 1.2+ policy with Mozilla
  "intermediate" ciphers, and a global HSTS policy, all operator settings.
- [Optional xDS mTLS](docs/LABELS.md#xds-mtls) between Envoy and the
  control plane.
- An optional read-only info page listing the current routing table
  (`INFO_ENDPOINT_ENABLED`, see [Configuration reference](#configuration-reference)).

## Getting started

### Prerequisites

- Docker with Compose v2 (`docker compose`).
- A wildcard DNS record `*.<BASE_DOMAIN>` pointing at the Docker host, plus a
  record for `<BASE_DOMAIN>` itself if you serve the apex.
- Ports 80 and 443 free on the host.
- A DNS provider [supported by lego](https://go-acme.github.io/lego/dns/) for
  the DNS-01 challenge, and API credentials for it. envoy-acme only supports
  DNS-01.

### Start the stack

```sh
git clone https://github.com/pfremm/envoy-docker.git
cd envoy-docker/deploy

cp .env.example .env
# edit .env: BASE_DOMAIN at least

cp envoy-acme/sites.example.yaml envoy-acme/sites.yaml
# edit sites.yaml: provider, email, domains, legoenv credentials

docker compose up -d
```

Create `envoy-acme/sites.yaml` before the first `up`. If it is missing,
Docker creates an empty directory in its place and envoy-acme cannot read
its config.

`.env.example` points envoy-acme at the **Let's Encrypt staging** CA. Staging
certificates are not trusted by browsers or `curl`, but staging has much
higher rate limits, so mistakes in the DNS provider setup don't lock you out.
Once a staging certificate is issued, switch to production:

```sh
# in .env
ACME_CA_DIR=https://acme-v02.api.letsencrypt.org/directory
```

envoy-acme stores certificates in the `acme-data` volume by site `name`,
not by CA, and only renews a stored certificate when it is close to expiry.
So after switching the CA, delete the stored staging certificate by removing
the volume, then start again:

```sh
docker compose down
docker volume rm envoy-proxy_acme-data
docker compose up -d
```

### Envoy admin interface

Envoy's admin interface (`ENVOY_ADMIN_PORT`, 9901) binds to `127.0.0.1`
inside the Envoy container and is not published on the host, so
`curl localhost:9901` on the host does not reach it (see
[Security notes](#security-notes)). The stock `envoyproxy/envoy` image has
no `curl` or `wget` either, so `docker compose exec envoy curl ...` does
not work with it. Instead, run a throwaway curl container in Envoy's
network namespace, from the directory holding the compose file (`deploy/`):

```sh
docker run --rm --network container:$(docker compose ps -q envoy) curlimages/curl -s localhost:9901/ready
```

For an Envoy container not managed by this compose project, use
`--network container:<envoy-container>`. The examples in this README use a
small shell helper for the same command:

```sh
admin() { docker run --rm --network "container:$(docker compose ps -q envoy)" curlimages/curl -s "localhost:9901$1"; }

admin /ready
admin '/stats?filter=update_rejected'
```

Without pulling an extra image, the image's `bash` can send a raw request
over `/dev/tcp`. The output includes the response headers and chunked
encoding, so this is best for quick checks. Use HTTP/1.1: Envoy answers
HTTP/1.0 requests with `426 Upgrade Required`.

```sh
docker compose exec envoy bash -c 'exec 3<>/dev/tcp/127.0.0.1/9901; printf "GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n" >&3; cat <&3'
```

### Verify

```sh
# The control plane publishes a snapshot on startup and on every change
docker compose logs envoy-control-plane | grep 'published snapshot'

# Info page: settings and routing table (loopback only)
curl http://localhost:9902/

# Envoy admin, with the admin() helper above: clusters, listeners and the
# certificate
admin '/config_dump?resource=dynamic_active_clusters'
admin /clusters | grep '^whoami::'
admin /listeners
admin /certs

# envoy-acme: certificate issuance progress
docker compose logs envoy-acme

# End to end (add -k while on the staging CA)
curl -v https://whoami.<BASE_DOMAIN>/
```

`/listeners` should show `http_listener` and `https_listener`, and `/certs`
should show the certificate for your domains once envoy-acme has issued it.

### Add your own service

Attach the container to the `proxy` network and add labels. From any
compose project:

```yaml
services:
  myapp:
    image: nginx:alpine
    labels:
      envoy.enable: "true"
      envoy.http.routers.myapp.subdomain: myapp
      envoy.http.routers.myapp.port: "80"
    networks:
      - proxy

networks:
  proxy:
    external: true
```

`docker compose up -d` it, and `https://myapp.<BASE_DOMAIN>` is live within
a moment. The control plane resolves the container's IP on `DOCKER_NETWORK`
(`proxy` in the deploy stack), so a container that is not on that network is
skipped (see [Troubleshooting](#troubleshooting)).

## Deploy stack

There are two compose files:

- [`deploy/`](deploy/) is a minimal stack meant to be deployed as is, with
  all settings in `deploy/.env`.
- [`docker-compose.example.yml`](docker-compose.example.yml) is a showcase
  of most features (middlewares, SSO, TCP routers, a named HTTP entrypoint,
  observability labels). It builds the control plane from source and is a
  reference to copy from, not a ready-to-run deployment.

Files in `deploy/`:

| File | Purpose |
| --- | --- |
| `docker-compose.yml` | `docker-socket-proxy` (`tecnativa/docker-socket-proxy`, the only container with the Docker socket), `envoy-control-plane` (`ghcr.io/pfremm/envoy-docker:${ENVOY_DOCKER_TAG}`, non-root, reaches Docker through the proxy), `envoy` (`envoyproxy/envoy:v1.37-latest`, bootstrap rendered at start from `../envoy/bootstrap.yaml.tmpl`, or `../envoy/bootstrap-mtls.yaml.tmpl` when `BOOTSTRAP_TEMPLATE` selects it), `envoy-acme` (`ghcr.io/pfremm/envoy-acme:latest`), and a `traefik/whoami` demo at `whoami.<BASE_DOMAIN>`. Commented-out lines turn on [xDS mTLS](docs/LABELS.md#xds-mtls). |
| `.env.example` | `BASE_DOMAIN`, `CERT_SECRET_NAME`, `ENVOY_DOCKER_TAG`, `ACME_CA_DIR`, `ENVOY_NODE_ID`. Copy to `.env`. |
| `envoy-acme/sites.example.yaml` | envoy-acme certificate config. Copy to `envoy-acme/sites.yaml`. |
| `config/static-routes.yaml` | Static routes (`STATIC_CONFIG_PATH`), empty by default. Hot-reloaded when edited in place; an editor that replaces the file breaks the single-file mount, so restart `envoy-control-plane` then. A broken edit keeps the last good routes. |
| `.gitignore` | Keeps `.env`, `envoy-acme/sites.yaml` and `secrets/` (SSO secret files, xDS certificates) out of git. |

The stack uses three networks:

- `proxy`: Envoy and the backends it routes to. Your services join this one.
- `envoy-control`: Envoy, the control plane and envoy-acme. The SDS port,
  and the xDS port unless [xDS mTLS](docs/LABELS.md#xds-mtls) is on, have no
  authentication, so backends are kept off this network.
- `docker-api`: the control plane and `docker-socket-proxy` only, declared
  `internal: true`.

Ports published on the host: 80 and 443 (Envoy) and `127.0.0.1:9902` (info
page). Envoy admin (9901) binds to loopback inside the Envoy container and
is not published (see [Envoy admin interface](#envoy-admin-interface)). xDS
(18000), SDS (19000) and the socket proxy (2375) are not published.

The image tag defaults to `latest`. For a reproducible deployment, set
`ENVOY_DOCKER_TAG=sha-<short commit>`; both tags are published by
[docker-publish.yml](.github/workflows/docker-publish.yml). To build from the
checkout instead, replace `image:` with the commented `build: ..` line.

## Examples

Label values are strings: quote numbers and booleans (`"80"`, `"true"`) in
compose YAML. Every container below also needs `networks: [proxy]`, omitted
for brevity. The examples assume `BASE_DOMAIN=example.com`.

### Minimal router

```yaml
services:
  blog:
    image: ghost:5
    labels:
      envoy.enable: "true"
      envoy.http.routers.blog.subdomain: blog # https://blog.example.com
      envoy.http.routers.blog.port: "2368"
```

### Rules and a middleware chain

Two routers on one subdomain. `api` takes `/v1/...` requests, strips the
prefix, rate limits and sets response headers. `web` is the catch-all for
everything else.

```yaml
services:
  app:
    image: nginx:alpine
    labels:
      envoy.enable: "true"
      envoy.http.routers.web.subdomain: app
      envoy.http.routers.web.port: "80"

      envoy.http.routers.api.subdomain: app
      envoy.http.routers.api.port: "80"
      envoy.http.routers.api.rule: "Host(app.example.com) && PathPrefix(/v1)"
      envoy.http.routers.api.priority: "10"
      envoy.http.routers.api.middlewares: api-limit,strip-v1,secure-headers

      envoy.http.middlewares.api-limit.ratelimit.average: "10"
      envoy.http.middlewares.api-limit.ratelimit.burst: "20"
      envoy.http.middlewares.api-limit.ratelimit.period: "1s"
      envoy.http.middlewares.strip-v1.stripprefix.prefixes: /v1
      envoy.http.middlewares.secure-headers.headers.response.X-Content-Type-Options: nosniff
      envoy.http.middlewares.secure-headers.headers.removeresponse: Server
```

Middleware definitions may live on any container; a router referencing an
unknown or invalid middleware is skipped. See
[HTTP middleware](docs/LABELS.md#http-middleware) for every type and the
ordering rules.

### Named service with a health check

```yaml
services:
  api:
    image: ghcr.io/example/api:latest
    labels:
      envoy.enable: "true"
      envoy.http.routers.api.subdomain: api
      envoy.http.routers.api.service: api-backend
      envoy.http.services.api-backend.loadbalancer.servers.0.port: "8080"
      envoy.http.services.api-backend.loadbalancer.healthcheck.path: /healthz
      envoy.http.services.api-backend.loadbalancer.healthcheck.interval: 10s
      envoy.http.services.api-backend.loadbalancer.healthcheck.timeout: 2s
```

`docker compose up -d --scale api=3` adds each replica as an endpoint of
`api-backend`.

### SSO-protected app

The router selects a profile by name; the profile itself is operator
configuration in the file at `SSO_CONFIG_PATH`.

```yaml
services:
  files:
    image: nginx:alpine
    labels:
      envoy.enable: "true"
      envoy.http.routers.files.subdomain: files
      envoy.http.routers.files.port: "80"
      envoy.http.routers.files.sso: nas
```

```yaml
# sso.yaml, mounted into envoy-control-plane at SSO_CONFIG_PATH
sso_profiles:
  nas:
    redirect_uri_host: sso.example.com
    cookie_domain: example.com
    issuer: https://auth.example.com/application/o/nas/
    authorization_endpoint: https://auth.example.com/application/o/authorize/
    token_endpoint: {cluster: sso_idp, uri: https://auth.example.com/application/o/token/}
    jwks: {cluster: sso_idp, uri: https://auth.example.com/application/o/nas/jwks/}
    credentials:
      client_id: envoy-nas
      client_secret: {name: sso-nas-client, sds_path: /etc/envoy/secrets/sso-nas-client.yaml}
    hmac_secret: {name: sso-nas-hmac, sds_path: /etc/envoy/secrets/sso-nas-hmac.yaml}
```

The `sds_path` files are Envoy SDS secret files mounted into the **Envoy**
container (the deploy stack has a commented `./secrets/sso` mount for this).
Register `https://sso.example.com/oauth2/callback` as the redirect URI at the
IdP. A commented, complete profile is in
[config/sso.example.yaml](config/sso.example.yaml); the secret file format
is in [SDS secret files](docs/LABELS.md#sds-secret-files). Requests with
`Authorization: Bearer <JWT>` from the same issuer skip the browser login.

### Static route to a non-Docker host

In the file at `STATIC_CONFIG_PATH` (`deploy/config/static-routes.yaml`):

```yaml
routers:
  # https://printer.example.com -> plain HTTP on the LAN
  - subdomain: printer
    port: 631
    addresses: ["192.168.1.11"]

  # https://example.com (the apex) -> a self-signed HTTPS backend
  - subdomain: "@"
    port: 443
    addresses: ["192.168.1.10"]
    protocol: https
    tls:
      insecure_skip_verify: true
```

The listener certificate must cover the apex for `"@"`: include both
`example.com` and `*.example.com` in the envoy-acme site's `domains`, as
`sites.example.yaml` does.

### TCP: TLS passthrough

The operator declares the entrypoint on the control plane and publishes its
port on Envoy:

```yaml
services:
  envoy-control-plane:
    environment:
      TCP_ENTRYPOINTS: "websecure=8443"
  envoy:
    ports:
      - "8443:8443"
```

A container then selects it. Envoy forwards the TLS bytes untouched, routed
by SNI; the backend terminates TLS itself:

```yaml
services:
  mail:
    image: ghcr.io/example/mailserver:latest
    labels:
      envoy.enable: "true"
      envoy.tcp.routers.imaps.rule: "HostSNI(mail.example.com)"
      envoy.tcp.routers.imaps.service: imaps
      envoy.tcp.routers.imaps.tls.passthrough: "true"
      envoy.tcp.routers.imaps.entrypoints: websecure
      envoy.tcp.services.imaps.loadbalancer.servers.0.port: "993"
```

## Plugins

A plugin is custom proxy code the operator lets Envoy run on routed
traffic. The operator declares plugins in a **plugin catalog** file
(`PLUGINS_CONFIG_PATH`); a router enables one with a `plugin` middleware
that names a catalog entry and can pass it a JSON config. Three kinds:

- `wasm`: a [proxy-wasm](https://github.com/proxy-wasm/spec) module,
  sandboxed inside Envoy, from a file mounted into Envoy or a URL pinned by
  `sha256`.
- `ext_proc`: an external gRPC service Envoy streams requests and responses
  to ([ext_proc plugins](docs/LABELS.md#ext_proc-plugins)).
- `dynamic_module`: a native shared library loaded into the Envoy process
  ([Dynamic modules](docs/LABELS.md#dynamic-modules-native-code)); read the
  [trust model](#plugin-trust-model) first.

Two layers: `layer: http` (the default) runs in the HTTPS filter chain, at
the entry's `phase` (`pre_auth`, `post_auth` or `pre_router`), for HTTP
routers that use it via `envoy.http.middlewares.<m>.plugin.*`.
`layer: network` runs on the connections of
[TCP routers](docs/LABELS.md#tcp-routers-raw-tcp-and-tls-passthrough) that
use it via `envoy.tcp.middlewares.<m>.plugin.*`, and exists for `wasm` and
`dynamic_module` only. A plugin named from the wrong layer, an undeclared
plugin or a missing catalog rejects only the routers using it.

### Example: an HTTP and a TCP Wasm plugin

Build the two example modules (Rust with the `wasm32-wasip1` target,
`rustup target add wasm32-wasip1`) and copy them into `plugins/` next to
the compose file (here the deploy stack's, from the repository root):

```sh
examples/plugins/wasm-header/build.sh
examples/plugins/wasm-tcp-stats/build.sh
mkdir -p deploy/plugins deploy/plugins-config
cp examples/plugins/wasm-header/target/wasm32-wasip1/release/wasm_header.wasm \
   examples/plugins/wasm-tcp-stats/target/wasm32-wasip1/release/wasm_tcp_stats.wasm deploy/plugins/
```

The catalog, `deploy/plugins-config/plugins.yaml`. `source.path` is a path
**inside the Envoy container**: Envoy reads the module, the control plane
only reads the catalog.

```yaml
plugins:
  # Adds a response header on the HTTP routers enabling it.
  - name: wasm-header
    kind: wasm
    source: {path: /etc/envoy/plugins/wasm_header.wasm}
    config: {header: x-plugin-test, value: default}
  # Counts and logs each TCP connection's bytes, never changes them.
  - name: tcp-stats
    kind: wasm
    layer: network
    source: {path: /etc/envoy/plugins/wasm_tcp_stats.wasm}
    failure_mode: open
    config: {tag: tcp}
```

Neither compose file sets `PLUGINS_CONFIG_PATH` or mounts modules into
Envoy; add these lines to the existing services (`deploy/` has no TCP
entrypoint either; `docker-compose.example.yml` already declares
`db=5432` and publishes the port, so skip those two lines there). Mount the catalog's
directory rather than the file (a single-file bind mount misses saves that
replace the file); it must be readable by the control plane's uid `65532`.
The catalog is re-read on every snapshot build (each docker event and
`RESYNC_INTERVAL`), not watched.

```yaml
services:
  envoy-control-plane:
    environment:
      PLUGINS_CONFIG_PATH: /etc/envoy-control-plane/plugins/plugins.yaml
      TCP_ENTRYPOINTS: "db=5432"     # for the TCP router below
    volumes:
      - ./plugins-config:/etc/envoy-control-plane/plugins:ro
  envoy:
    ports:
      - "5432:5432"
    volumes:
      - ./plugins:/etc/envoy/plugins:ro
```

Then the labels (as in [Examples](#examples), each container also needs
`networks: [proxy]`). `plugin.config` is merged over the catalog `config`
as a JSON merge patch. In `docker-compose.example.yml`, add the three
`dbstats` labels to its `postgres` service instead of a second `HostSNI(*)`
router on `db`:

```yaml
services:
  app:
    image: traefik/whoami
    labels:
      envoy.enable: "true"
      envoy.http.routers.app.subdomain: app
      envoy.http.routers.app.port: "80"
      envoy.http.routers.app.middlewares: banner
      envoy.http.middlewares.banner.plugin.name: wasm-header
      envoy.http.middlewares.banner.plugin.config: '{"value":"app"}'
  db:
    image: postgres:17
    environment:
      POSTGRES_PASSWORD: example
    labels:
      envoy.enable: "true"
      envoy.tcp.routers.db.rule: "HostSNI(*)"
      envoy.tcp.routers.db.entrypoints: db
      envoy.tcp.routers.db.service: db
      envoy.tcp.routers.db.middlewares: dbstats
      envoy.tcp.middlewares.dbstats.plugin.name: tcp-stats
      envoy.tcp.middlewares.dbstats.plugin.config: '{"tag":"db"}'
      envoy.tcp.services.db.loadbalancer.servers.0.port: "5432"
```

`https://app.example.com` responses carry `x-plugin-test: app`; each
connection to port 5432 logs a `wasm-tcp-stats: tag=db ...` line in Envoy's
log and counts into `wasmcustom.tcp_stats.db.*`. Validate the catalog and
labels before deploying (`check`, see "Validating configuration before
deploying" in [docs/LABELS.md](docs/LABELS.md); `--envoy-bin` also runs
`envoy --mode validate`, with a placeholder for modules not present
locally):

```sh
BASE_DOMAIN=example.com DOCKER_NETWORK=proxy TCP_ENTRYPOINTS=db=5432 \
  envoy-control-plane check --plugins plugins-config/plugins.yaml \
  --compose docker-compose.yml --envoy-bin /path/to/envoy
```

Other example plugins: an ext_proc server
([`examples/plugins/ext-proc-header`](examples/plugins/ext-proc-header), Go)
and a dynamic module
([`examples/plugins/dynamic-module-header`](examples/plugins/dynamic-module-header),
Rust, `make build`, needs clang/libclang). Every catalog field, the phases,
the per-router config contracts, hot updates over ECDS and failure modes are
in [docs/LABELS.md "Plugins"](docs/LABELS.md#plugins-wasm-ext_proc) and
[Network (TCP) plugins](docs/LABELS.md#network-tcp-plugins).

### Deploying plugins

- **Restart Envoy with the current bootstrap before using wasm plugins.**
  The bundled templates create one V8 Wasm VM at startup (the
  `envoy.bootstrap.wasm` bootstrap extension); without it, on CPUs with
  memory protection keys, Envoy crashes when its first Wasm VM is created
  while it is serving. The compose stacks render the bootstrap from the
  mounted template at every start, so an existing deployment needs the
  updated `envoy/bootstrap*.yaml.tmpl` and an Envoy restart. See
  [Plugin config delivery](docs/LABELS.md#plugin-config-delivery-ecds).
- **Dynamic modules need exact versions.** A module only works with the
  Envoy release it was built for: set `ENVOY_VERSION` (e.g. `1.37.0`) on the
  control plane and `envoy_version: "1.37.0"` on the entry (they must match,
  or the entry is rejected), and run that exact Envoy image tag,
  `envoyproxy/envoy:v1.37.0`, not the `v1.37-latest` both compose files
  use, which moves to new patch releases. Envoy also needs
  `ENVOY_DYNAMIC_MODULES_SEARCH_PATH` and a read-only mount of the module
  directory (commented out in `docker-compose.example.yml`).

### Plugin trust model

- Only the operator's catalog can load code. Labels can only name a
  declared plugin of the right layer and pass it a JSON config; they can
  never point Envoy at a module, library or service, or change a plugin's
  phase, failure mode, timeouts or mutation rules.
- `wasm` modules run sandboxed in a Wasm VM. A remote (`url`) module
  requires its `sha256`, which Envoy verifies.
- `dynamic_module` libraries are **native, unsandboxed code inside the
  Envoy process**: they can read the TLS private keys, SSO secrets and every
  request of every router, and a crash takes Envoy down whatever the
  `failure_mode`. Envoy checks no signature or digest. Mount them read-only
  from a build you trust, and prefer wasm.
- Every plugin sees the traffic of the routes using it, and an ext_proc
  service receives it over the network. A `pre_auth` plugin also sees
  requests no SSO, basic auth or IP list has checked yet.

## Configuration reference

### envoy-control-plane

All configuration is read from environment variables at startup
([internal/config/config.go](internal/config/config.go)).

| Variable | Default | Meaning |
| --- | --- | --- |
| `BASE_DOMAIN` | *(required)* | Parent domain: a router with subdomain `myapp` serves `myapp.<BASE_DOMAIN>`. |
| `HTTP_PORT` | `80` | Port of Envoy's HTTP listener, which only redirects to HTTPS. |
| `HTTPS_PORT` | `443` | Port of Envoy's default HTTPS listener. Must differ from `HTTP_PORT`. |
| `XDS_PORT` | `18000` | Port the control plane's ADS gRPC server listens on. |
| `DOCKER_NETWORK` | *(empty)* | Docker network used to resolve container IPs, unless a router sets its own `network` label. Leaving it empty means every router needs a `network` label, or it is skipped. |
| `CERT_SECRET_NAME` | `wildcard-cert` | SDS secret name the HTTPS listeners request for their certificate. Must equal the envoy-acme site `name`. |
| `ACME_SDS_CLUSTER_NAME` | `acme_sds_cluster` | Name of the Envoy bootstrap cluster that reaches envoy-acme. Must match the Envoy container's `ACME_SDS_CLUSTER_NAME`. |
| `STATIC_CONFIG_PATH` | *(empty: none)* | Path of the static routes YAML file. Hot-reloaded on change. File-level errors (bad YAML, missing fields, duplicate subdomains) stop the control plane at startup, and keep the last good routes on a reload; an invalid `protocol`/`tls`/`sso` only rejects that router. |
| `SSO_CONFIG_PATH` | *(empty: SSO off)* | Path of the SSO profiles YAML file. Re-read on every snapshot build. While unset, routers with an `sso` label are skipped. |
| `PLUGINS_CONFIG_PATH` | *(empty: no plugins)* | Path of the [plugin catalog](#plugins) YAML file. Re-read on every snapshot build; a broken edit keeps the last good catalog. While unset, routers using a `plugin` middleware are rejected. |
| `ENVOY_VERSION` | *(empty)* | Exact version (`x.y.z`, a leading `v` is stripped) of the Envoy being configured, e.g. `1.37.0`. Required by `dynamic_module` plugins, which must match it; anything less exact (`1.37`, `v1.37-latest`) stops the control plane at startup. An Envoy connecting with another version is logged as an error. |
| `DOCKER_HOST` | *(Docker client default)* | Docker API endpoint, e.g. `tcp://docker-socket-proxy:2375` (the deploy stack's value). The Docker client also honors `DOCKER_TLS_VERIFY`, `DOCKER_CERT_PATH` and `DOCKER_API_VERSION`. |
| `RESYNC_INTERVAL` | `30s` | Full Docker resync interval, in addition to reacting to Docker events. Go duration syntax (`30s`, `2m`). |
| `DOCKER_EVENT_DEBOUNCE` | `300ms` | Trailing debounce of relevant container events: a burst triggers one rescan, at most 10x this value after its first event. `0` rescans on every event; negative is an error. Go duration syntax. |
| `INFO_ENDPOINT_ENABLED` | `false` | Serve the read-only info page. Go boolean syntax (`true`, `false`, `1`, `0`, ...). |
| `INFO_PORT` | `9902` | Port of the info page. |
| `TCP_ENTRYPOINTS` | *(empty)* | TCP listeners as `name=port,name2=port2`. Labels can only select these names. |
| `TCP_DEFAULT_ENTRYPOINT` | *(empty)* | Entrypoint for TCP routers without an `entrypoints` label. Must be one of `TCP_ENTRYPOINTS`. Empty means such routers are skipped. |
| `HTTP_ENTRYPOINTS` | *(empty)* | Extra HTTPS listeners as `name=port,...`. Ports must not collide with `HTTP_PORT`, `HTTPS_PORT`, each other or `TCP_ENTRYPOINTS`. |
| `HTTP_DEFAULT_ENTRYPOINTS` | *(empty)* | Comma list of entrypoints for HTTP routers without an `entrypoints` label. Each name must be in `HTTP_ENTRYPOINTS` or be `default` (the `HTTP_PORT`/`HTTPS_PORT` pair). Empty means `default`. |
| `HTTP_DEFAULT_ENTRYPOINT` | *(empty)* | Single-entrypoint form of `HTTP_DEFAULT_ENTRYPOINTS`, kept for compatibility. Ignored when `HTTP_DEFAULT_ENTRYPOINTS` is set. |
| `COMPRESSION_BROTLI_ENABLED` | `true` | Install the brotli compressor next to gzip when a router uses the `compress` middleware. Set `false` for an Envoy build without the brotli extension. |
| `ACCESS_LOG_MODE` | `opt-in` | `opt-in`: log only routers labelled `.accesslog: "true"`. `all`: log everything except routers labelled `.accesslog: "false"`, including requests that match no route. `off`: no access log. Case-insensitive. |
| `ACCESS_LOG_PATH` | `stdout` | `stdout`, `stderr` (or `/dev/stdout`, `/dev/stderr`), or an absolute file path **inside the Envoy container**: Envoy opens it, so mount a writable directory there. A relative path is an error. |
| `ACCESS_LOG_FORMAT` | `text` | `text` (one Envoy-style line per request) or `json`. Same fixed fields either way. |
| `XDS_TLS_CERT_FILE` | *(empty: plaintext)* | PEM server certificate (chain) the xDS gRPC server presents to Envoy. |
| `XDS_TLS_KEY_FILE` | *(empty: plaintext)* | PEM private key of that certificate. |
| `XDS_TLS_CLIENT_CA_FILE` | *(empty: plaintext)* | PEM CA bundle Envoy's client certificate must chain to. Set all three `XDS_TLS_*` for mutual TLS, or none for plaintext; any other combination is a startup error. The files are re-read when they change. See [xDS mTLS](docs/LABELS.md#xds-mtls). |

Ports must be `0`–`65535` integers; entrypoint ports must be `1`–`65535`.
Invalid values of the variables above (and below) stop the control plane at
startup.

#### Front-door hardening

Applied to every generated HTTP listener and HTTPS TLS context; labels and
the static routes file cannot change them. Details in
[Front-door hardening](docs/LABELS.md#front-door-hardening).

| Variable | Default | Meaning |
| --- | --- | --- |
| `PATH_ESCAPED_SLASHES_ACTION` | `unescape_and_redirect` | What to do with `%2F`/`%5C` in the path: `unescape_and_redirect` (307 to the unescaped path), `reject_request` (400), `unescape_and_forward`, or `keep_unchanged` (unsafe: re-opens the encoded-slash bypass of path-scoped policies). Paths are always RFC 3986-normalized with merged slashes. |
| `HEADERS_WITH_UNDERSCORES_ACTION` | `drop_header` | Request headers whose name contains `_`: `drop_header`, `reject_request` or `allow`. |
| `REQUEST_HEADERS_TIMEOUT` | `10s` | Time a client has to send the complete request headers, else `408`. Go duration; `0` disables. |
| `MAX_REQUEST_HEADERS_KB` | `60` | Request headers size limit, `1`–`8192` KiB. |
| `MAX_REQUEST_HEADERS_COUNT` | `100` | Request header count limit, `>= 1`. |
| `TLS_MIN_VERSION` | `1.2` | Minimum downstream TLS version, `1.2` or `1.3`. The maximum is always TLS 1.3. |
| `TLS_CIPHER_SUITES` | Mozilla "intermediate" | Comma-separated TLS 1.2 cipher suites (BoringSSL names). Default: `ECDHE-ECDSA-AES128-GCM-SHA256`, `ECDHE-RSA-AES128-GCM-SHA256`, `ECDHE-ECDSA-AES256-GCM-SHA384`, `ECDHE-RSA-AES256-GCM-SHA384`, `ECDHE-ECDSA-CHACHA20-POLY1305`, `ECDHE-RSA-CHACHA20-POLY1305`. TLS 1.3 suites are not configurable. |
| `HSTS_MAX_AGE` | `31536000` | `max-age` of the global `Strict-Transport-Security` policy on every HTTPS response, in seconds. `0` turns it off, except that while SSO profiles are configured the default policy stays on. A router's `headers.stsseconds` middleware and an upstream's own header take precedence. |
| `HSTS_INCLUDE_SUBDOMAINS` | `true` | Add `includeSubDomains`. |
| `HSTS_PRELOAD` | `false` | Add `preload`. Requires `HSTS_MAX_AGE >= 31536000` and `HSTS_INCLUDE_SUBDOMAINS=true`. |

### Envoy container

[envoy/bootstrap.yaml.tmpl](envoy/bootstrap.yaml.tmpl) (plaintext xDS) and
[envoy/bootstrap-mtls.yaml.tmpl](envoy/bootstrap-mtls.yaml.tmpl) (xDS over
mutual TLS) contain `${VAR}` placeholders that the compose `entrypoint`
replaces with `sed` before starting Envoy. They are not read by Envoy
itself.

| Variable | Deploy stack value | Meaning |
| --- | --- | --- |
| `CONTROL_PLANE_HOST` | `envoy-control-plane` | Host of the control plane's ADS server. |
| `XDS_PORT` | `18000` | Port of the ADS server; must match the control plane's `XDS_PORT`. |
| `ACME_SDS_HOST` | `envoy-acme` | Host of envoy-acme's SDS server. |
| `ACME_SDS_PORT` | `19000` | Port of envoy-acme's SDS server (its `XDS_LISTEN`). |
| `ACME_SDS_CLUSTER_NAME` | `acme_sds_cluster` | Name given to the SDS cluster. Must match the control plane's `ACME_SDS_CLUSTER_NAME`. |
| `ENVOY_ADMIN_PORT` | `9901` | Envoy admin interface port, bound to `127.0.0.1` inside the container. |
| `ENVOY_NODE_ID` | `envoy-1` | Envoy node id. |

For xDS mTLS, the deploy stack's entrypoint also substitutes these (empty
when unset, which is harmless for the plaintext template). They are
commented out in `deploy/docker-compose.yml`:

| Variable | Deploy stack value | Meaning |
| --- | --- | --- |
| `BOOTSTRAP_TEMPLATE` | *(unset:* `bootstrap.yaml.tmpl`*)* | Template file under `/etc/envoy/` to render. `bootstrap-mtls.yaml.tmpl` for mTLS. |
| `XDS_SERVER_NAME` | `envoy-control-plane` | SNI sent to the control plane, and the DNS SAN its server certificate must carry (exact match). |
| `XDS_CLIENT_CERT_FILE` | `/etc/envoy/xds/client.crt` | Envoy's PEM client certificate. |
| `XDS_CLIENT_KEY_FILE` | `/etc/envoy/xds/client.key` | Envoy's PEM client key. |
| `XDS_CA_FILE` | `/etc/envoy/xds/ca.crt` | PEM CA bundle the control plane's server certificate must chain to. |

Two names tie the three containers together:

- `ACME_SDS_CLUSTER_NAME` must be identical on the control plane and Envoy.
- `CERT_SECRET_NAME` must equal the site `name` in envoy-acme's
  `sites.yaml`: envoy-acme serves each site's certificate under that name.

## Troubleshooting

### A router does not show up

Rejected routers are logged by `envoy-control-plane` and left out; the rest
of the configuration is still published. Look at the warnings:

```sh
docker compose logs envoy-control-plane | grep -E 'level=(WARN|ERROR)'
```

Common messages (each includes `container=`, `router=` and `error=`
fields):

| Message | Cause |
| --- | --- |
| `skipping router: invalid envoy labels` | A malformed router label, such as a missing `subdomain`/`port` or a non-numeric `port`. |
| `skipping container with invalid envoy labels` | A label that cannot be attributed to one router; the whole container is skipped. |
| `skipping router: could not resolve container IP` | The container is not on the router's network (see below). |
| `skipping router: invalid rule expression` | The `rule` label does not parse. Traefik-style backticks are rejected. |
| `skipping router: referenced middleware is unknown or invalid` | A name in `middlewares` is undefined, or its definition is invalid (see the `discarding invalid middleware` line). |
| `skipping router: referenced service is unknown or invalid` | Same for `service` (see `discarding invalid service`). |
| `skipping router: invalid or conflicting labels` | The router's labels conflict with another router's for a setting Envoy can only hold once (`forwardauth` cluster, `ipstrategy`), or its `errors` middleware would recurse. Only the routers involved are dropped. |
| `skipping router: sso profile cannot be applied` | Unknown or invalid SSO profile, or `SSO_CONFIG_PATH` unset or unreadable. |
| `skipping router on unknown entrypoint` | `entrypoints` names an entrypoint not in `HTTP_ENTRYPOINTS`. |
| `skipping tcp router: ...` | The TCP equivalents. |
| `rejecting static router` | A static route with an invalid `protocol`, `tls` or `sso` value (logged at startup). |

The info page (`curl http://localhost:9902/`) lists the routes that were
accepted by discovery, with their endpoints. A route that is listed there
can still be dropped later at the entrypoint, conflict or SSO stage; the
log shows why.

### A route answers 503 (no healthy upstream)

A container whose Docker HEALTHCHECK reports `starting` or `unhealthy`
contributes no endpoints, but its routers are kept. When no replica behind a
route is healthy, Envoy answers `503` (`no healthy upstream`); TCP
connections are accepted and closed. Check `docker ps` for
`(health: starting)` or `(unhealthy)`. The endpoint comes back on the next
health change. To route to a container regardless of its health, label it
`envoy.docker.ignorehealth: "true"` (see
[Docker HEALTHCHECK status](docs/LABELS.md#docker-healthcheck-status)).

### Container not on the Docker network

The control plane routes to a container's IP on `DOCKER_NETWORK`, or on the
network named by the router's `network` label. If the container is not
attached to that network, the router is skipped with
`skipping router: could not resolve container IP` and an error such as
`container is not attached to network "proxy"`. Named services fail the same
way (`service "<name>" cannot resolve endpoint on network ...`). Compose
prefixes network names with the project name unless the network sets
`name:`; the deploy stack names it `proxy`, so other projects refer to it as
an `external: true` network called `proxy`. Envoy must also be attached to
that network to reach the IP.

### Envoy rejected the configuration (NACK)

If Envoy rejects an update, it keeps the last good configuration. Check
(with the `admin()` helper from
[Envoy admin interface](#envoy-admin-interface)):

```sh
admin '/stats?filter=update_rejected'
admin /config_dump | grep -n -A5 error_state
docker compose logs envoy | grep -i -E 'rejected|error'
```

`listener_manager.lds.update_rejected` and
`cluster_manager.cds.update_rejected` count rejected listener and cluster
updates; the `error_state` entries in `/config_dump` carry Envoy's reason.
The control plane validates labels before publishing, so a NACK is a bug
worth reporting along with the labels that triggered it.

### HTTPS does not work / certificate not ready

The HTTPS listener needs the `CERT_SECRET_NAME` secret from envoy-acme. At
Envoy startup, nothing is served (connections to 80 and 443 are refused)
until the secret arrives or Envoy's 15s SDS initial-fetch timeout expires.
After the timeout, Envoy logs `gRPC config: initial fetch timed out for
type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret` and
starts serving, but TLS handshakes on 443 fail and `/certs` is empty until
envoy-acme delivers the certificate.

```sh
admin /certs
admin '/stats?filter=^sds\.'   # sds.<CERT_SECRET_NAME>.version_text stays "" until delivered
admin /clusters | grep acme_sds_cluster
docker compose logs envoy | grep -i 'initial fetch timed out'
docker compose logs envoy-acme
```

- **envoy-acme has no certificate yet**: issuance can take a few minutes
  (DNS propagation). Check its logs for lego or DNS provider errors, such as
  wrong `legoenv` credentials or a provider name lego doesn't know.
- **Secret name mismatch**: the site `name` in `envoy-acme/sites.yaml` must
  equal `CERT_SECRET_NAME`. Envoy keeps waiting for a secret envoy-acme never
  serves.
- **SDS cluster unreachable**: `admin /clusters | grep acme_sds_cluster`
  should show a healthy host. envoy-acme must listen on `0.0.0.0:19000`
  (`XDS_LISTEN`), and both containers need a shared network.
- **Certificate untrusted**: a certificate from the Let's Encrypt staging CA
  is expected to fail verification. Switch `ACME_CA_DIR` to production (see
  [Start the stack](#start-the-stack)).
- **Apex or a deeper name fails**: `*.example.com` covers
  `whoami.example.com`, not `example.com` or `a.b.example.com`. Add the
  names to the site's `domains`.

## Security notes

- **Docker socket.** Anything that can talk to `/var/run/docker.sock` has
  full Docker API access, which is root-equivalent on the host, even when the
  socket is mounted read-only. The control plane only makes read-only calls
  (`GET /_ping`, `/containers/json`, `/events`), so the deploy stack gives
  the socket to `docker-socket-proxy` (`tecnativa/docker-socket-proxy`)
  alone, which allows only those endpoints (`CONTAINERS`, `EVENTS`, `PING`,
  `VERSION`; `POST=0`) and sits on the internal `docker-api` network. The
  control plane reaches it via `DOCKER_HOST=tcp://docker-socket-proxy:2375`
  and, with no socket mounted, runs as the distroless `nonroot` user
  (`65532:65532`) with a read-only filesystem, all capabilities dropped and
  `no-new-privileges`. The image's default user stays root for setups that
  mount the socket directly (commented alternative in the compose file).
  See [Docker API access](docs/LABELS.md#docker-api-access).
- **Envoy admin (9901).** It can reconfigure and shut down Envoy and shows
  the full configuration. Both bootstrap templates bind it to `127.0.0.1`
  inside the Envoy container, and the deploy stack does not publish it (a
  port mapping could not reach it anyway); reach it as shown in
  [Envoy admin interface](#envoy-admin-interface). Exposing it is a
  deliberate edit of the template. To scrape `/stats/prometheus`, run the
  scraper as a sidecar sharing Envoy's network namespace
  (`network_mode: service:envoy`); see
  [Envoy admin](docs/LABELS.md#envoy-admin).
- **xDS (18000).** Plaintext and unauthenticated by default: anything that
  reaches the port can read the whole configuration. The control plane logs
  `xds transport mode=plaintext` at warn level on startup. For mutual TLS,
  set `XDS_TLS_CERT_FILE`, `XDS_TLS_KEY_FILE` and `XDS_TLS_CLIENT_CA_FILE` on
  the control plane (all three or none), and render Envoy's bootstrap from
  `envoy/bootstrap-mtls.yaml.tmpl` (`BOOTSTRAP_TEMPLATE`) with
  `XDS_SERVER_NAME`, `XDS_CLIENT_CERT_FILE`, `XDS_CLIENT_KEY_FILE` and
  `XDS_CA_FILE` set; the deploy stack has these lines commented out. Any
  client certificate the CA issued is accepted, so use a CA dedicated to
  xDS. The certificate recipe, rotation and failure modes are in
  [Deployment lockdown](docs/LABELS.md#deployment-lockdown).
- **SDS (19000).** Unauthenticated gRPC. Anything that can reach it can
  fetch the certificate's private key. Do not publish it.
- The deploy stack keeps xDS and SDS on the `envoy-control` network, away
  from backend containers.
- **Info page (9902).** It shows the full routing topology, including
  internal addresses. The deploy stack binds it to `127.0.0.1`; set
  `INFO_ENDPOINT_ENABLED=false` if you don't need it.
- **Secrets.** SSO SDS secret files (`hmac_secret`, `client_secret`,
  `token_secret`) and `envoy-acme/sites.yaml` (DNS provider credentials)
  hold secrets: mode `0600`, never committed. `deploy/.gitignore` and the
  root `.gitignore` exclude the default locations.
- **Plugins.** Only the operator's catalog can load code; labels can only
  enable a declared plugin. Dynamic modules are unsandboxed native code in
  the Envoy process. See [Plugin trust model](#plugin-trust-model).
- **Labels are untrusted input.** Containers can only select entrypoints and
  SSO profiles the operator configured; labels cannot open new ports or
  define SSO profiles. Anyone who can start containers with labels on this
  host can still publish a route for any subdomain under `BASE_DOMAIN` that
  no static route claims.

## Development

Requires Go 1.26.5 (from `go.mod`). The CI checks
([ci.yml](.github/workflows/ci.yml)):

```sh
go build ./...
go vet ./...
gofmt -l .        # must print nothing
go test -race -count=1 ./...
```

Validate generated configuration against a real Envoy binary with
`envoy --mode validate` (skipped when `ENVOY_BIN` is unset):

```sh
ENVOY_BIN=/path/to/envoy go test -run Envoy ./internal/xds/
```

Build the image:

```sh
docker build -t envoy-docker .
```

Workflows:

- [ci.yml](.github/workflows/ci.yml) runs the checks above on every push and
  pull request.
- [docker-publish.yml](.github/workflows/docker-publish.yml) builds and
  pushes `ghcr.io/pfremm/envoy-docker` on pushes to `main`, tagged `latest`
  and `sha-<short>`. Changes only under `docs/**` or to `*.md` files don't
  trigger it.

## License

No license file has been published yet; all rights reserved by the author
until one is added.

# envoy-docker

A Docker-label-driven control plane for [Envoy](https://www.envoyproxy.io/).
Label a container and it is served at `https://<subdomain>.<BASE_DOMAIN>`,
Traefik-style, with no Envoy config to write.

- [What it is](#what-it-is)
- [Features](#features)
- [Getting started](#getting-started)
- [Deploy stack](#deploy-stack)
- [Examples](#examples)
- [Configuration reference](#configuration-reference)
- [Troubleshooting](#troubleshooting)
- [Security notes](#security-notes)
- [Development](#development)
- [License](#license)

## What it is

`envoy-control-plane` watches the Docker socket for containers labelled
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
    sock[/"Docker socket<br/>(container labels)"/]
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
  trace sampling, span names and access-log metadata.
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

### Verify

```sh
# The control plane publishes a snapshot on startup and on every change
docker compose logs envoy-control-plane | grep 'published snapshot'

# Info page: settings and routing table (loopback only)
curl http://localhost:9902/

# Envoy admin (loopback only): clusters, listeners and the certificate
curl -s 'localhost:9901/config_dump?resource=dynamic_active_clusters'
curl -s localhost:9901/clusters | grep '^whoami::'
curl -s localhost:9901/listeners
curl -s localhost:9901/certs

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
| `docker-compose.yml` | `envoy-control-plane` (`ghcr.io/pfremm/envoy-docker:${ENVOY_DOCKER_TAG}`), `envoy` (`envoyproxy/envoy:v1.37-latest`, bootstrap rendered from `../envoy/bootstrap.yaml.tmpl` at start), `envoy-acme` (`ghcr.io/pfremm/envoy-acme:latest`), and a `traefik/whoami` demo at `whoami.<BASE_DOMAIN>`. |
| `.env.example` | `BASE_DOMAIN`, `CERT_SECRET_NAME`, `ENVOY_DOCKER_TAG`, `ACME_CA_DIR`, `ENVOY_NODE_ID`. Copy to `.env`. |
| `envoy-acme/sites.example.yaml` | envoy-acme certificate config. Copy to `envoy-acme/sites.yaml`. |
| `config/static-routes.yaml` | Static routes (`STATIC_CONFIG_PATH`), empty by default. Read once at startup: restart `envoy-control-plane` after editing. |
| `.gitignore` | Keeps `.env`, `envoy-acme/sites.yaml` and `secrets/` out of git. |

The stack uses two networks:

- `proxy`: Envoy and the backends it routes to. Your services join this one.
- `envoy-control`: Envoy, the control plane and envoy-acme. The xDS and SDS
  ports have no authentication, so backends are kept off this network.

Ports published on the host: 80 and 443 (Envoy), `127.0.0.1:9901` (Envoy
admin) and `127.0.0.1:9902` (info page). xDS (18000) and SDS (19000) are not
published.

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
| `STATIC_CONFIG_PATH` | *(empty: none)* | Path of the static routes YAML file. Read once at startup. File-level errors (bad YAML, missing fields, duplicate subdomains) stop the control plane; an invalid `protocol`/`tls`/`sso` only rejects that router. |
| `SSO_CONFIG_PATH` | *(empty: SSO off)* | Path of the SSO profiles YAML file. Re-read on every snapshot build. While unset, routers with an `sso` label are skipped. |
| `DOCKER_HOST` | *(Docker client default)* | Docker API endpoint, e.g. `tcp://docker-socket-proxy:2375`. |
| `RESYNC_INTERVAL` | `30s` | Full Docker resync interval, in addition to reacting to Docker events. Go duration syntax (`30s`, `2m`). |
| `INFO_ENDPOINT_ENABLED` | `false` | Serve the read-only info page. Go boolean syntax (`true`, `false`, `1`, `0`, ...). |
| `INFO_PORT` | `9902` | Port of the info page. |
| `TCP_ENTRYPOINTS` | *(empty)* | TCP listeners as `name=port,name2=port2`. Labels can only select these names. |
| `TCP_DEFAULT_ENTRYPOINT` | *(empty)* | Entrypoint for TCP routers without an `entrypoints` label. Must be one of `TCP_ENTRYPOINTS`. Empty means such routers are skipped. |
| `HTTP_ENTRYPOINTS` | *(empty)* | Extra HTTPS listeners as `name=port,...`. Ports must not collide with `HTTP_PORT`, `HTTPS_PORT`, each other or `TCP_ENTRYPOINTS`. |
| `HTTP_DEFAULT_ENTRYPOINTS` | *(empty)* | Comma list of entrypoints for HTTP routers without an `entrypoints` label. Each name must be in `HTTP_ENTRYPOINTS` or be `default` (the `HTTP_PORT`/`HTTPS_PORT` pair). Empty means `default`. |
| `HTTP_DEFAULT_ENTRYPOINT` | *(empty)* | Single-entrypoint form of `HTTP_DEFAULT_ENTRYPOINTS`, kept for compatibility. Ignored when `HTTP_DEFAULT_ENTRYPOINTS` is set. |
| `COMPRESSION_BROTLI_ENABLED` | `true` | Install the brotli compressor next to gzip when a router uses the `compress` middleware. Set `false` for an Envoy build without the brotli extension. |

Ports must be `0`–`65535` integers; entrypoint ports must be `1`–`65535`.

### Envoy container

[envoy/bootstrap.yaml.tmpl](envoy/bootstrap.yaml.tmpl) contains `${VAR}`
placeholders that the compose `entrypoint` replaces with `sed` before
starting Envoy. They are not read by Envoy itself.

| Variable | Deploy stack value | Meaning |
| --- | --- | --- |
| `CONTROL_PLANE_HOST` | `envoy-control-plane` | Host of the control plane's ADS server. |
| `XDS_PORT` | `18000` | Port of the ADS server; must match the control plane's `XDS_PORT`. |
| `ACME_SDS_HOST` | `envoy-acme` | Host of envoy-acme's SDS server. |
| `ACME_SDS_PORT` | `19000` | Port of envoy-acme's SDS server (its `XDS_LISTEN`). |
| `ACME_SDS_CLUSTER_NAME` | `acme_sds_cluster` | Name given to the SDS cluster. Must match the control plane's `ACME_SDS_CLUSTER_NAME`. |
| `ENVOY_ADMIN_PORT` | `9901` | Envoy admin interface port. |
| `ENVOY_NODE_ID` | `envoy-1` | Envoy node id. |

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
| `skipping router: sso profile cannot be applied` | Unknown or invalid SSO profile, or `SSO_CONFIG_PATH` unset or unreadable. |
| `skipping router on unknown entrypoint` | `entrypoints` names an entrypoint not in `HTTP_ENTRYPOINTS`. |
| `skipping tcp router: ...` | The TCP equivalents. |
| `rejecting static router` | A static route with an invalid `protocol`, `tls` or `sso` value (logged at startup). |

The info page (`curl http://localhost:9902/`) lists the routes that were
accepted by discovery, with their endpoints. A route that is listed there
can still be dropped later at the entrypoint or SSO stage; the log shows
why.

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

If Envoy rejects an update, it keeps the last good configuration. Check:

```sh
curl -s 'localhost:9901/stats?filter=update_rejected'
curl -s localhost:9901/config_dump | grep -n -A5 error_state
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
curl -s localhost:9901/certs
curl -s 'localhost:9901/stats?filter=^sds\.'   # sds.<CERT_SECRET_NAME>.version_text stays "" until delivered
curl -s localhost:9901/clusters | grep acme_sds_cluster
docker compose logs envoy | grep -i 'initial fetch timed out'
docker compose logs envoy-acme
```

- **envoy-acme has no certificate yet**: issuance can take a few minutes
  (DNS propagation). Check its logs for lego or DNS provider errors, such as
  wrong `legoenv` credentials or a provider name lego doesn't know.
- **Secret name mismatch**: the site `name` in `envoy-acme/sites.yaml` must
  equal `CERT_SECRET_NAME`. Envoy keeps waiting for a secret envoy-acme never
  serves.
- **SDS cluster unreachable**: `curl -s localhost:9901/clusters | grep acme_sds_cluster`
  should show a healthy host. envoy-acme must listen on `0.0.0.0:19000`
  (`XDS_LISTEN`), and both containers need a shared network.
- **Certificate untrusted**: a certificate from the Let's Encrypt staging CA
  is expected to fail verification. Switch `ACME_CA_DIR` to production (see
  [Start the stack](#start-the-stack)).
- **Apex or a deeper name fails**: `*.example.com` covers
  `whoami.example.com`, not `example.com` or `a.b.example.com`. Add the
  names to the site's `domains`.

## Security notes

- **Docker socket.** The control plane mounts `/var/run/docker.sock`
  read-only, but that only stops the file from being replaced: anything that
  can talk to the socket has full Docker API access, which is
  root-equivalent on the host. Consider a Docker socket proxy that only
  allows read-only container endpoints, and point `DOCKER_HOST` at it.
- **Envoy admin (9901).** It can reconfigure and shut down Envoy and shows
  the full configuration. Never publish it publicly; the deploy stack binds
  it to `127.0.0.1`.
- **xDS (18000) and SDS (19000).** Both are unauthenticated gRPC. Do not
  publish them. Anything that can reach the SDS port can fetch the
  certificate's private key. The deploy stack keeps both on the
  `envoy-control` network, away from backend containers.
- **Info page (9902).** It shows the full routing topology, including
  internal addresses. The deploy stack binds it to `127.0.0.1`; set
  `INFO_ENDPOINT_ENABLED=false` if you don't need it.
- **Secrets.** SSO SDS secret files (`hmac_secret`, `client_secret`,
  `token_secret`) and `envoy-acme/sites.yaml` (DNS provider credentials)
  hold secrets: mode `0600`, never committed. `deploy/.gitignore` and the
  root `.gitignore` exclude the default locations.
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

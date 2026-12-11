# ext-proc-header: example ext_proc plugin

A small Go [external processor](https://www.envoyproxy.io/docs/envoy/v1.37.0/configuration/http/http_filters/ext_proc_filter)
(`envoy.service.ext_proc.v3.ExternalProcessor`) for envoy-control-plane's
plugin catalog (`kind: ext_proc`, see docs/LABELS.md "ext_proc plugins"). On
each request of a route enabling it, it:

- answers a request whose path starts with a `-block` prefix with an
  immediate `403` (`blocked by ext-proc-header`); the upstream is never called;
- otherwise sets `x-ext-proc: <value>` on the request (the upstream sees it)
  and on the response (the client sees it);
- passes bodies through unchanged when the processing mode sends them, and
  reports the request body bytes it saw as `x-ext-proc-body-bytes` on the
  response.

| Flag | Env | Default |
| --- | --- | --- |
| `-addr` | `EXT_PROC_ADDR` | `:9000` (plaintext gRPC) |
| `-header` | `EXT_PROC_HEADER` | `x-ext-proc` |
| `-value` | `EXT_PROC_VALUE` | `ext-proc-header` |
| `-block` | `EXT_PROC_BLOCK` | `/blocked` (comma-separated prefixes; empty blocks nothing) |

It is an example, not a hardened service.

## Build

```sh
go build ./examples/plugins/ext-proc-header          # from the repository root
docker build -f examples/plugins/ext-proc-header/Dockerfile -t ext-proc-header .
```

## Use

Run it on the network Envoy reaches its upstreams on, then:

```yaml
# plugins.yaml (PLUGINS_CONFIG_PATH)
plugins:
  - name: ext-proc-header
    kind: ext_proc
    service: {address: "ext-proc-header:9000"}
    failure_mode: closed      # requests fail (500) while the service is down; open lets them through
```

```yaml
# container labels
envoy.http.routers.app.middlewares: tag
envoy.http.middlewares.tag.plugin.name: ext-proc-header
# optional: also send the request body (streamed) on this router
envoy.http.middlewares.tag.plugin.config: '{"processing_mode":{"request_body":"streamed"}}'
```

`curl -si https://app.example.com/` then shows `x-ext-proc: ext-proc-header`,
and `https://app.example.com/blocked` gets the processor's `403`.

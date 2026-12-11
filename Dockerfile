# syntax=docker/dockerfile:1

FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/envoy-control-plane ./cmd/envoy-control-plane

FROM gcr.io/distroless/static-debian12
# The default user stays root so deployments that mount
# /var/run/docker.sock directly keep working. With a Docker socket proxy
# (DOCKER_HOST=tcp://...) run it unprivileged: distroless static ships the
# "nonroot" user, so `--user 65532:65532` (compose `user: "65532:65532"`)
# works as-is.
COPY --from=build /out/envoy-control-plane /envoy-control-plane
ENTRYPOINT ["/envoy-control-plane"]

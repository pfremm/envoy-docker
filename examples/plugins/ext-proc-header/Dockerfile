# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f examples/plugins/ext-proc-header/Dockerfile -t ext-proc-header .
FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ext-proc-header ./examples/plugins/ext-proc-header

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/ext-proc-header /ext-proc-header
EXPOSE 9000
ENTRYPOINT ["/ext-proc-header"]

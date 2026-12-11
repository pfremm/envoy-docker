// Command ext-proc-header is a minimal Envoy external processor
// (envoy.service.ext_proc.v3.ExternalProcessor) for envoy-control-plane's
// plugin catalog (kind: ext_proc). It:
//
//   - answers a request whose path starts with one of -block prefixes with
//     an immediate 403 (the upstream is never called);
//   - otherwise adds -header: -value to the request (the upstream sees it)
//     and to the response (the client sees it);
//   - passes bodies through unchanged when the processing mode sends them,
//     and reports the request body bytes it saw in <-header>-body-bytes on
//     the response.
//
// It is an example, not a hardened service: run it next to Envoy on the
// proxy network and point a catalog entry's service.address at it.
package main

import (
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func main() {
	addr := flag.String("addr", envOr("EXT_PROC_ADDR", ":9000"), "gRPC listen address (env EXT_PROC_ADDR)")
	header := flag.String("header", envOr("EXT_PROC_HEADER", "x-ext-proc"), "header added to requests and responses (env EXT_PROC_HEADER)")
	value := flag.String("value", envOr("EXT_PROC_VALUE", "ext-proc-header"), "value of -header (env EXT_PROC_VALUE)")
	block := flag.String("block", envOr("EXT_PROC_BLOCK", "/blocked"), "comma-separated path prefixes answered with 403 (env EXT_PROC_BLOCK; empty: none)")
	flag.Parse()

	lis, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatalf("listen %s: %v", *addr, err)
	}
	srv := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(srv, &processor{header: strings.ToLower(*header), value: *value, block: splitPrefixes(*block)})
	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		srv.GracefulStop()
	}()
	log.Printf("ext-proc-header listening on %s (header %s: %s, blocking %q)", lis.Addr(), *header, *value, *block)
	if err := srv.Serve(lis); err != nil {
		log.Fatal(err)
	}
}

func envOr(key, def string) string {
	if v, ok := os.LookupEnv(key); ok {
		return v
	}
	return def
}

func splitPrefixes(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type processor struct {
	extprocv3.UnimplementedExternalProcessorServer
	header string
	value  string
	block  []string
}

// Process handles one HTTP request's stream: Envoy sends a message per
// processing step its processing mode enables and waits for the matching
// response.
func (p *processor) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	var bodyBytes int
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return status.Errorf(codes.Unknown, "receive: %v", err)
		}
		resp := p.handle(req, &bodyBytes)
		if err := stream.Send(resp); err != nil {
			return err
		}
	}
}

// handle answers one ProcessingRequest. bodyBytes accumulates the request
// body bytes seen so far.
func (p *processor) handle(req *extprocv3.ProcessingRequest, bodyBytes *int) *extprocv3.ProcessingResponse {
	switch r := req.Request.(type) {
	case *extprocv3.ProcessingRequest_RequestHeaders:
		path := headerValue(r.RequestHeaders.GetHeaders(), ":path")
		for _, prefix := range p.block {
			if strings.HasPrefix(path, prefix) {
				return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ImmediateResponse{ImmediateResponse: &extprocv3.ImmediateResponse{
					Status:  &typev3.HttpStatus{Code: typev3.StatusCode_Forbidden},
					Headers: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{setHeader(p.header, "blocked")}},
					Body:    []byte("blocked by ext-proc-header\n"),
					Details: "ext_proc_header_blocked",
				}}}
			}
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: p.addHeader()}}
	case *extprocv3.ProcessingRequest_ResponseHeaders:
		h := p.addHeader()
		if *bodyBytes > 0 {
			h.Response.HeaderMutation.SetHeaders = append(h.Response.HeaderMutation.SetHeaders, setHeader(p.header+"-body-bytes", strconv.Itoa(*bodyBytes)))
		}
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: h}}
	case *extprocv3.ProcessingRequest_RequestBody:
		*bodyBytes += len(r.RequestBody.GetBody())
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}}}
	case *extprocv3.ProcessingRequest_ResponseBody:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}}
	case *extprocv3.ProcessingRequest_RequestTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}}}
	case *extprocv3.ProcessingRequest_ResponseTrailers:
		return &extprocv3.ProcessingResponse{Response: &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}}}
	}
	// Unknown message: an empty response makes Envoy fail the request
	// (or let it through, with failure_mode: open).
	return &extprocv3.ProcessingResponse{}
}

func (p *processor) addHeader() *extprocv3.HeadersResponse {
	return &extprocv3.HeadersResponse{Response: &extprocv3.CommonResponse{
		HeaderMutation: &extprocv3.HeaderMutation{SetHeaders: []*corev3.HeaderValueOption{setHeader(p.header, p.value)}},
	}}
}

func setHeader(key, value string) *corev3.HeaderValueOption {
	return &corev3.HeaderValueOption{
		Header:       &corev3.HeaderValue{Key: key, RawValue: []byte(value)},
		AppendAction: corev3.HeaderValueOption_OVERWRITE_IF_EXISTS_OR_ADD,
	}
}

// headerValue returns a header from Envoy's header map (Envoy sends values
// in raw_value).
func headerValue(m *corev3.HeaderMap, key string) string {
	for _, h := range m.GetHeaders() {
		if h.GetKey() == key {
			if len(h.GetRawValue()) > 0 {
				return string(h.GetRawValue())
			}
			return h.GetValue()
		}
	}
	return ""
}

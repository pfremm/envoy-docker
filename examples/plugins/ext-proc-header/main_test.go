package main

import (
	"testing"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	typev3 "github.com/envoyproxy/go-control-plane/envoy/type/v3"
)

func reqHeaders(path string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: &extprocv3.HttpHeaders{
		Headers: &corev3.HeaderMap{Headers: []*corev3.HeaderValue{{Key: ":path", RawValue: []byte(path)}}},
	}}}
}

func TestHandle(t *testing.T) {
	p := &processor{header: "x-ext-proc", value: "v", block: splitPrefixes(" /blocked, /admin ,")}
	var n int
	if got := p.handle(reqHeaders("/admin/x"), &n).GetImmediateResponse(); got.GetStatus().GetCode() != typev3.StatusCode_Forbidden {
		t.Errorf("blocked path: %v", got)
	}
	h := p.handle(reqHeaders("/ok"), &n).GetRequestHeaders().GetResponse().GetHeaderMutation().GetSetHeaders()
	if len(h) != 1 || h[0].GetHeader().GetKey() != "x-ext-proc" || string(h[0].GetHeader().GetRawValue()) != "v" {
		t.Errorf("request headers: %v", h)
	}
	if p.handle(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{RequestBody: &extprocv3.HttpBody{Body: []byte("abc")}}}, &n).GetRequestBody() == nil || n != 3 {
		t.Errorf("request body: n=%d", n)
	}
	rh := p.handle(&extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: &extprocv3.HttpHeaders{}}}, &n).
		GetResponseHeaders().GetResponse().GetHeaderMutation().GetSetHeaders()
	if len(rh) != 2 || rh[1].GetHeader().GetKey() != "x-ext-proc-body-bytes" || string(rh[1].GetHeader().GetRawValue()) != "3" {
		t.Errorf("response headers: %v", rh)
	}
}

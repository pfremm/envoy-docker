package tracing

import (
	"strings"
	"testing"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestDefaults(t *testing.T) {
	d := Defaults()
	if d.Enabled() || d.ServiceName != "envoy" || d.Sampling != 100 || d.CollectorCluster() != "" {
		t.Fatalf("defaults = %+v", d)
	}
	if err := d.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestFromEnv(t *testing.T) {
	for _, tc := range []struct {
		name string
		env  map[string]string
		want Settings
	}{
		{"unset", nil, Settings{ServiceName: "envoy", Sampling: 100}},
		{"endpoint dns", map[string]string{EnvOTLPEndpoint: "otel-collector:4317"},
			Settings{Endpoint: "otel-collector:4317", ServiceName: "envoy", Sampling: 100}},
		{"endpoint underscore", map[string]string{EnvOTLPEndpoint: " otel_collector.local:4317 "},
			Settings{Endpoint: "otel_collector.local:4317", ServiceName: "envoy", Sampling: 100}},
		{"endpoint ipv4", map[string]string{EnvOTLPEndpoint: "10.0.0.5:4317"},
			Settings{Endpoint: "10.0.0.5:4317", ServiceName: "envoy", Sampling: 100}},
		{"endpoint ipv6", map[string]string{EnvOTLPEndpoint: "[::1]:4317"},
			Settings{Endpoint: "[::1]:4317", ServiceName: "envoy", Sampling: 100}},
		{"cluster", map[string]string{EnvOTLPCluster: "otel_tls", EnvServiceName: "edge", EnvSampling: "12.5"},
			Settings{Cluster: "otel_tls", ServiceName: "edge", Sampling: 12.5}},
		{"sampling bounds", map[string]string{EnvSampling: "0"}, Settings{ServiceName: "envoy", Sampling: 0}},
		{"sampling 100.0", map[string]string{EnvSampling: "100.0"}, Settings{ServiceName: "envoy", Sampling: 100}},
		{"sampling .5", map[string]string{EnvSampling: ".5"}, Settings{ServiceName: "envoy", Sampling: 0.5}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := FromEnv(env(tc.env))
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if err := got.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFromEnvErrors(t *testing.T) {
	for _, tc := range []struct {
		env     map[string]string
		wantErr string
	}{
		{map[string]string{EnvOTLPEndpoint: "otel:4317", EnvOTLPCluster: "otel"}, "both set"},
		{map[string]string{EnvOTLPEndpoint: "otel"}, EnvOTLPEndpoint + ": collector endpoint \"otel\" is not host:port"},
		{map[string]string{EnvOTLPEndpoint: ":4317"}, "has no host"},
		{map[string]string{EnvOTLPEndpoint: "otel:0"}, "port must be 1-65535"},
		{map[string]string{EnvOTLPEndpoint: "otel:65536"}, "port must be 1-65535"},
		{map[string]string{EnvOTLPEndpoint: "otel:http"}, "port must be 1-65535"},
		{map[string]string{EnvOTLPEndpoint: "otel:"}, "port must be 1-65535"},
		{map[string]string{EnvOTLPEndpoint: "::1:4317"}, "not host:port"},
		{map[string]string{EnvOTLPEndpoint: "[10.0.0.1]:4317"}, "only an IPv6 address may be bracketed"},
		{map[string]string{EnvOTLPEndpoint: "[otel]:4317"}, "only an IPv6 address may be bracketed"},
		{map[string]string{EnvOTLPEndpoint: "http://otel:4317"}, EnvOTLPEndpoint},
		{map[string]string{EnvOTLPEndpoint: "ot el:4317"}, "neither an IP address nor a DNS name"},
		{map[string]string{EnvOTLPEndpoint: "-otel:4317"}, "neither an IP address nor a DNS name"},
		{map[string]string{EnvOTLPCluster: "otel tls"}, EnvOTLPCluster + ": collector cluster name \"otel tls\" contains whitespace"},
		{map[string]string{EnvOTLPCluster: CollectorClusterName}, "reserved"},
		{map[string]string{EnvSampling: "101"}, EnvSampling + ": sampling must be a percentage from 0 to 100"},
		{map[string]string{EnvSampling: "100.01"}, EnvSampling},
		{map[string]string{EnvSampling: "-1"}, EnvSampling},
		{map[string]string{EnvSampling: "abc"}, EnvSampling + ": \"abc\" is not a decimal percentage"},
		{map[string]string{EnvSampling: "50%"}, EnvSampling},
		{map[string]string{EnvSampling: "NaN"}, EnvSampling},
		{map[string]string{EnvSampling: "Inf"}, EnvSampling},
		{map[string]string{EnvSampling: "1e1"}, EnvSampling},
		{map[string]string{EnvSampling: "0x10"}, EnvSampling},
	} {
		if _, err := FromEnv(env(tc.env)); err == nil || !strings.Contains(err.Error(), tc.wantErr) {
			t.Errorf("FromEnv(%v) error = %v, want it to contain %q", tc.env, err, tc.wantErr)
		}
	}
}

func TestSplitEndpoint(t *testing.T) {
	for _, tc := range []struct {
		endpoint string
		host     string
		port     uint32
		ip       bool
	}{
		{"otel-collector:4317", "otel-collector", 4317, false},
		{"collector.example.com.:1", "collector.example.com.", 1, false},
		{"127.0.0.1:65535", "127.0.0.1", 65535, true},
		{"[2001:db8::1]:4317", "2001:db8::1", 4317, true},
	} {
		host, port, err := SplitEndpoint(tc.endpoint)
		if err != nil || host != tc.host || port != tc.port || IsIP(host) != tc.ip {
			t.Errorf("SplitEndpoint(%q) = %q, %d, %v (ip %v)", tc.endpoint, host, port, err, IsIP(host))
		}
	}
}

func TestValidate(t *testing.T) {
	for _, s := range []Settings{
		{Endpoint: "a:1", Cluster: "b", ServiceName: "envoy", Sampling: 1},
		{Endpoint: "a", ServiceName: "envoy", Sampling: 1},
		{Cluster: "a b", ServiceName: "envoy", Sampling: 1},
		{ServiceName: " ", Sampling: 1},
		{ServiceName: "envoy", Sampling: 100.5},
	} {
		if err := s.Validate(); err == nil {
			t.Errorf("%+v: want error", s)
		}
	}
	s := Settings{Endpoint: "otel:4317", ServiceName: "envoy", Sampling: 1}
	if !s.Enabled() || !s.GeneratesCluster() || s.CollectorCluster() != CollectorClusterName {
		t.Errorf("endpoint settings: enabled %v generates %v cluster %q", s.Enabled(), s.GeneratesCluster(), s.CollectorCluster())
	}
	s = Settings{Cluster: "otel_tls", ServiceName: "envoy", Sampling: 1}
	if !s.Enabled() || s.GeneratesCluster() || s.CollectorCluster() != "otel_tls" {
		t.Errorf("cluster settings: enabled %v generates %v cluster %q", s.Enabled(), s.GeneratesCluster(), s.CollectorCluster())
	}
}

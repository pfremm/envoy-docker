package xds

import (
	"regexp"
	"strings"
	"testing"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	filev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/file/v3"
	celv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"

	"github.com/bryanpfremm/envoy-control-plane/internal/accesslog"
)

const (
	wantOptInExpr = `has(xds.route_metadata)` +
		` && "envoy-control-plane.observability" in xds.route_metadata.filter_metadata` +
		` && "accesslog" in xds.route_metadata.filter_metadata["envoy-control-plane.observability"]` +
		` && xds.route_metadata.filter_metadata["envoy-control-plane.observability"]["accesslog"] == true`
	wantAllExpr = `!(has(xds.route_metadata)` +
		` && "envoy-control-plane.observability" in xds.route_metadata.filter_metadata` +
		` && "accesslog" in xds.route_metadata.filter_metadata["envoy-control-plane.observability"]` +
		` && xds.route_metadata.filter_metadata["envoy-control-plane.observability"]["accesslog"] == false)`
)

// decodedAccessLog is the typed content of a generated access log.
type decodedAccessLog struct {
	expr   string
	sink   string // stdout, stderr or the file path
	format *corev3.SubstitutionFormatString
}

func decodeAccessLog(t *testing.T, al *accesslogv3.AccessLog) decodedAccessLog {
	t.Helper()
	if err := al.ValidateAll(); err != nil {
		t.Fatalf("access log fails proto validation: %v", err)
	}
	ext := al.GetFilter().GetExtensionFilter()
	if ext.GetName() != celAccessLogFilterName {
		t.Fatalf("access log filter = %v, want the CEL extension filter", al.GetFilter())
	}
	var cel celv3.ExpressionFilter
	unmarshalAny(t, ext.GetTypedConfig(), &cel)
	d := decodedAccessLog{expr: cel.Expression}
	switch al.Name {
	case accessLogStdoutName:
		var s streamv3.StdoutAccessLog
		unmarshalAny(t, al.GetTypedConfig(), &s)
		d.sink, d.format = "stdout", s.GetLogFormat()
	case accessLogStderrName:
		var s streamv3.StderrAccessLog
		unmarshalAny(t, al.GetTypedConfig(), &s)
		d.sink, d.format = "stderr", s.GetLogFormat()
	case accessLogFileName:
		var f filev3.FileAccessLog
		unmarshalAny(t, al.GetTypedConfig(), &f)
		d.sink, d.format = f.Path, f.GetLogFormat()
	default:
		t.Fatalf("unexpected access logger %q", al.Name)
	}
	if fs := d.format.GetFormatters(); len(fs) != 1 || fs[0].Name != reqWithoutQueryFormatterName {
		t.Fatalf("formatters = %v, want only %s", fs, reqWithoutQueryFormatterName)
	}
	return d
}

func TestAccessLogsModesPathsFormats(t *testing.T) {
	for _, mode := range []string{accesslog.ModeAll, accesslog.ModeOptIn} {
		for path, wantSink := range map[string]string{
			"": "stdout", "stdout": "stdout", "/dev/stdout": "stdout",
			"stderr": "stderr", "/dev/stderr": "stderr",
			"/var/log/envoy/access.log": "/var/log/envoy/access.log",
		} {
			for _, format := range []string{accesslog.FormatText, accesslog.FormatJSON} {
				s := accesslog.Settings{Mode: mode, Path: path, Format: format}
				logs := accessLogs(s)
				if len(logs) != 1 {
					t.Fatalf("%+v: %d access logs, want 1", s, len(logs))
				}
				d := decodeAccessLog(t, logs[0])
				wantExpr := wantOptInExpr
				if mode == accesslog.ModeAll {
					wantExpr = wantAllExpr
				}
				if d.expr != wantExpr {
					t.Errorf("%+v: CEL expression\n got %s\nwant %s", s, d.expr, wantExpr)
				}
				if d.sink != wantSink {
					t.Errorf("%+v: sink %q, want %q", s, d.sink, wantSink)
				}
				switch format {
				case accesslog.FormatText:
					if got := d.format.GetTextFormatSource().GetInlineString(); got != accessLogTextFormat() {
						t.Errorf("%+v: text format %q", s, got)
					}
				case accesslog.FormatJSON:
					if !proto.Equal(d.format.GetJsonFormat(), accessLogJSONFormat()) {
						t.Errorf("%+v: json format %v", s, d.format.GetJsonFormat())
					}
				}
			}
		}
	}
	if logs := accessLogs(accesslog.Settings{Mode: accesslog.ModeOff, Path: "/var/log/x", Format: accesslog.FormatJSON}); logs != nil {
		t.Fatalf("mode off: %v, want no access log", logs)
	}
}

func TestAccessLogTextFormat(t *testing.T) {
	want := `[%START_TIME%] "%REQ(:METHOD)% %REQ_WITHOUT_QUERY(X-ENVOY-ORIGINAL-PATH?:PATH)% %PROTOCOL%"` +
		` %RESPONSE_CODE% %RESPONSE_FLAGS% %BYTES_RECEIVED% %BYTES_SENT% %DURATION% %RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%` +
		` "%REQ(:AUTHORITY)%" %DOWNSTREAM_REMOTE_ADDRESS% "%REQ(USER-AGENT)%" "%REQ(X-REQUEST-ID)%"` +
		` %ROUTE_NAME% %METADATA(ROUTE:envoy-control-plane.observability:router)% "%UPSTREAM_HOST%" %UPSTREAM_CLUSTER%` + "\n"
	if got := accessLogTextFormat(); got != want {
		t.Fatalf("text format\n got %q\nwant %q", got, want)
	}
}

// TestAccessLogFormatSecretFree pins that neither format can log a
// credential, an arbitrary request header or the query string.
func TestAccessLogFormatSecretFree(t *testing.T) {
	secret := regexp.MustCompile(`(?i)authorization|cookie`)
	jsonFormat := accessLogJSONFormat()
	if len(jsonFormat.Fields) != len(accessLogFields) {
		t.Fatalf("json format has %d keys for %d fields (duplicate key?)", len(jsonFormat.Fields), len(accessLogFields))
	}
	var all []string
	for _, f := range accessLogFields {
		all = append(all, f.key, f.command, f.before, f.after)
		if jsonFormat.Fields[f.key].GetStringValue() != f.command {
			t.Errorf("json key %q = %v, want %q", f.key, jsonFormat.Fields[f.key], f.command)
		}
	}
	all = append(all, accessLogTextFormat())
	for _, s := range all {
		if secret.MatchString(s) {
			t.Errorf("format string %q may log a credential", s)
		}
		if strings.Contains(s, "%REQ(:PATH)%") || strings.Contains(s, "%PATH%") || strings.Contains(s, "?:PATH)%") && !strings.Contains(s, "%REQ_WITHOUT_QUERY(") {
			t.Errorf("format string %q logs the query string", s)
		}
	}
	if text := accessLogTextFormat(); strings.Count(text, "\n") != 1 || !strings.HasSuffix(text, "\n") {
		t.Errorf("text format must be one line ending in a newline: %q", text)
	}
}

func accessLogConfig(al *accesslog.Settings) Config {
	cfg := frontDoorConfig(nil)
	cfg.AccessLog = al
	return cfg
}

// TestAccessLogOnEveryHCM checks the HTTPS listeners (default and extra
// entrypoints) and the plain-HTTP redirect listener all carry the access
// log, and none does in mode off.
func TestAccessLogOnEveryHCM(t *testing.T) {
	jsonFile := accesslog.Settings{Mode: accesslog.ModeAll, Path: "/var/log/envoy/access.log", Format: accesslog.FormatJSON}
	off := accesslog.Settings{Mode: accesslog.ModeOff, Path: accesslog.PathStdout, Format: accesslog.FormatText}
	for _, tc := range []struct {
		name string
		al   *accesslog.Settings
		want []*accesslogv3.AccessLog
	}{
		{"defaults (opt-in)", nil, accessLogs(accesslog.Defaults())},
		{"all json file", &jsonFile, accessLogs(jsonFile)},
		{"off", &off, nil},
	} {
		for builder, snap := range buildBoth(t, frontDoorRoutes(), accessLogConfig(tc.al)) {
			for _, name := range []string{httpsListenerName, httpsListenerName + "__admin", httpListenerName} {
				hcm := listenerHCM(t, snap, name)
				if len(hcm.AccessLog) != len(tc.want) {
					t.Fatalf("%s %s %s: %d access logs, want %d", tc.name, builder, name, len(hcm.AccessLog), len(tc.want))
				}
				for i := range tc.want {
					if !proto.Equal(hcm.AccessLog[i], tc.want[i]) {
						t.Errorf("%s %s %s: access log %v", tc.name, builder, name, hcm.AccessLog[i])
					}
				}
				if err := hcm.ValidateAll(); err != nil {
					t.Errorf("%s %s %s: HCM fails proto validation: %v", tc.name, builder, name, err)
				}
			}
		}
	}
}

func TestAccessLogRejectsInvalidSettings(t *testing.T) {
	bad := accesslog.Settings{Mode: accesslog.ModeAll, Path: "relative.log", Format: accesslog.FormatText}
	if _, err := BuildSnapshotForConfig("1", frontDoorRoutes(), accessLogConfig(&bad)); err == nil || !strings.Contains(err.Error(), "access log") {
		t.Fatalf("BuildSnapshotForConfig err = %v, want an access log settings error", err)
	}
	if _, err := BuildSnapshot("1", frontDoorRoutes().Routes, accessLogConfig(&bad)); err == nil {
		t.Fatal("BuildSnapshot accepted invalid access log settings")
	}
}

// TestAccessLogLabelChangesOnlyRDS toggles a router's .accesslog label:
// only its route (metadata) changes, every listener stays proto-equal.
func TestAccessLogLabelChangesOnlyRDS(t *testing.T) {
	on, off := true, false
	all := accesslog.Settings{Mode: accesslog.ModeAll, Path: accesslog.PathStdout, Format: accesslog.FormatText}
	for _, al := range []*accesslog.Settings{nil, &all} {
		build := func(v *bool) (map[string]*listenerv3.Listener, map[string]bool) {
			t.Helper()
			routes := frontDoorRoutes()
			www := routes.Routes["www"]
			www.AccessLog = v
			routes.Routes["www"] = www
			snap, err := BuildSnapshotForConfig("1", routes, accessLogConfig(al))
			if err != nil {
				t.Fatal(err)
			}
			listeners := map[string]*listenerv3.Listener{}
			for name, r := range snap.GetResources(resourcev3.ListenerType) {
				listeners[name] = r.(*listenerv3.Listener)
			}
			flags := map[string]bool{}
			for name, er := range routesByName(httpsRouteConfig(t, snap)) {
				md, ok := er.GetMetadata().GetFilterMetadata()[observabilityMetadataNamespace]
				if !ok {
					continue
				}
				flags[name] = md.Fields[observabilityAccessLogKey].GetBoolValue()
				if md.Fields["router"].GetStringValue() != name || md.Fields["subdomain"].GetStringValue() != name {
					t.Errorf("route %q observability metadata = %v", name, md)
				}
			}
			return listeners, flags
		}
		unsetL, unsetF := build(nil)
		onL, onF := build(&on)
		offL, offF := build(&off)
		if len(unsetF) != 0 {
			t.Errorf("unset label emitted metadata: %v", unsetF)
		}
		if v, ok := onF["www"]; !ok || !v || len(onF) != 1 {
			t.Errorf(".accesslog=true metadata: %v", onF)
		}
		if v, ok := offF["www"]; !ok || v || len(offF) != 1 {
			t.Errorf(".accesslog=false metadata: %v", offF)
		}
		for _, other := range []map[string]*listenerv3.Listener{onL, offL} {
			if len(other) != len(unsetL) {
				t.Fatalf("listener set changed: %d vs %d", len(other), len(unsetL))
			}
			for name, l := range unsetL {
				if !proto.Equal(l, other[name]) {
					t.Errorf("toggling .accesslog changed listener %q", name)
				}
			}
		}
	}
}

func TestAccessLogDeterministic(t *testing.T) {
	on := true
	for _, s := range []accesslog.Settings{
		{Mode: accesslog.ModeAll, Path: accesslog.PathStdout, Format: accesslog.FormatJSON},
		{Mode: accesslog.ModeOptIn, Path: "/var/log/envoy/access.log", Format: accesslog.FormatText},
	} {
		opts := proto.MarshalOptions{Deterministic: true}
		a, err := opts.Marshal(accessLogs(s)[0])
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 20; i++ {
			b, err := opts.Marshal(accessLogs(s)[0])
			if err != nil {
				t.Fatal(err)
			}
			if string(a) != string(b) {
				t.Fatalf("%+v: access log marshal is not deterministic", s)
			}
		}
		routes := frontDoorRoutes()
		www := routes.Routes["www"]
		www.AccessLog = &on
		routes.Routes["www"] = www
		var version string
		for i := 0; i < 5; i++ {
			snap, err := BuildSnapshotForConfig("1", routes, accessLogConfig(&s))
			if err != nil {
				t.Fatal(err)
			}
			v, err := SnapshotVersion(snap)
			if err != nil {
				t.Fatal(err)
			}
			if i > 0 && v != version {
				t.Fatalf("%+v: snapshot version %s != %s", s, v, version)
			}
			version = v
		}
	}
}

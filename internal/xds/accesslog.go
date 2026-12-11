package xds

import (
	"fmt"
	"strings"

	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/config/accesslog/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	filev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/file/v3"
	celv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/filters/cel/v3"
	streamv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/access_loggers/stream/v3"
	reqwithoutqueryv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/formatter/req_without_query/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/bryanpfremm/envoy-control-plane/internal/accesslog"
)

const (
	celAccessLogFilterName = "envoy.access_loggers.extension_filters.cel"

	accessLogStdoutName = "envoy.access_loggers.stdout"
	accessLogStderrName = "envoy.access_loggers.stderr"
	accessLogFileName   = "envoy.access_loggers.file"

	reqWithoutQueryFormatterName = "envoy.formatter.req_without_query"
)

// accessLogField is one field of the access-log format: its JSON key, the
// Envoy command producing it, and the text layout around the command (the
// text form joins the fields with spaces, Envoy-default style).
type accessLogField struct {
	key, command  string
	before, after string
}

// accessLogFields is the fixed field set of both formats. It deliberately
// carries no credential (Authorization, Proxy-Authorization, Cookie,
// Set-Cookie), no arbitrary request header and no query string: OAuth
// callbacks carry code/state in it, so the path is logged without it.
var accessLogFields = []accessLogField{
	{key: "start_time", command: "%START_TIME%", before: "[", after: "]"},
	{key: "method", command: "%REQ(:METHOD)%", before: `"`},
	{key: "path", command: "%REQ_WITHOUT_QUERY(X-ENVOY-ORIGINAL-PATH?:PATH)%"},
	{key: "protocol", command: "%PROTOCOL%", after: `"`},
	{key: "response_code", command: "%RESPONSE_CODE%"},
	{key: "response_flags", command: "%RESPONSE_FLAGS%"},
	{key: "bytes_received", command: "%BYTES_RECEIVED%"},
	{key: "bytes_sent", command: "%BYTES_SENT%"},
	{key: "duration", command: "%DURATION%"},
	{key: "upstream_service_time", command: "%RESP(X-ENVOY-UPSTREAM-SERVICE-TIME)%"},
	{key: "authority", command: "%REQ(:AUTHORITY)%", before: `"`, after: `"`},
	{key: "downstream_remote_address", command: "%DOWNSTREAM_REMOTE_ADDRESS%"},
	{key: "user_agent", command: "%REQ(USER-AGENT)%", before: `"`, after: `"`},
	{key: "request_id", command: "%REQ(X-REQUEST-ID)%", before: `"`, after: `"`},
	{key: "route_name", command: "%ROUTE_NAME%"},
	{key: "router", command: "%METADATA(ROUTE:" + observabilityMetadataNamespace + ":router)%"},
	{key: "upstream_host", command: "%UPSTREAM_HOST%", before: `"`, after: `"`},
	{key: "upstream_cluster", command: "%UPSTREAM_CLUSTER%"},
}

// accessLogTextFormat is the text format: one line per request.
func accessLogTextFormat() string {
	parts := make([]string, len(accessLogFields))
	for i, f := range accessLogFields {
		parts[i] = f.before + f.command + f.after
	}
	return strings.Join(parts, " ") + "\n"
}

// accessLogJSONFormat is the JSON format: the same fields, by key.
func accessLogJSONFormat() *structpb.Struct {
	st := &structpb.Struct{Fields: make(map[string]*structpb.Value, len(accessLogFields))}
	for _, f := range accessLogFields {
		st.Fields[f.key] = structpb.NewStringValue(f.command)
	}
	return st
}

// The CEL access-log filters selecting requests by the route metadata
// applyRouteObservability writes for the .accesslog label. Envoy treats a
// CEL evaluation error as "don't log", so every lookup is guarded: a request
// that matched no route has no xds.route_metadata, and a route without the
// label has no observability namespace. (Envoy's has() on a missing key of
// metadata struct errors instead of returning false, hence the `in` guards.)
var (
	accessLogRouteFlag  = `xds.route_metadata.filter_metadata["` + observabilityMetadataNamespace + `"]["` + observabilityAccessLogKey + `"]`
	accessLogRouteGuard = `has(xds.route_metadata)` +
		` && "` + observabilityMetadataNamespace + `" in xds.route_metadata.filter_metadata` +
		` && "` + observabilityAccessLogKey + `" in xds.route_metadata.filter_metadata["` + observabilityMetadataNamespace + `"]`

	// accessLogOptInExpr logs only routes labeled .accesslog=true.
	accessLogOptInExpr = accessLogRouteGuard + ` && ` + accessLogRouteFlag + ` == true`
	// accessLogAllExpr logs everything except routes labeled
	// .accesslog=false, including requests that matched no route.
	accessLogAllExpr = `!(` + accessLogRouteGuard + ` && ` + accessLogRouteFlag + ` == false)`
)

// accessLog returns the operator's access-log settings (the defaults when
// the caller set none).
func (cfg Config) accessLog() (accesslog.Settings, error) {
	if cfg.AccessLog == nil {
		return accesslog.Defaults(), nil
	}
	if err := cfg.AccessLog.Validate(); err != nil {
		return accesslog.Settings{}, fmt.Errorf("access log settings: %w", err)
	}
	return *cfg.AccessLog, nil
}

// accessLogs returns the access_log of every generated HTTP connection
// manager, or nil when access logging is off.
//
// It depends only on the operator's settings, never on the routes: which
// routers are logged is selected per request by a CEL filter on the route
// metadata (applyRouteObservability), so toggling a router's .accesslog
// label changes only RDS and never drains a listener.
func accessLogs(s accesslog.Settings) []*accesslogv3.AccessLog {
	var expr string
	switch s.Mode {
	case accesslog.ModeOff:
		return nil
	case accesslog.ModeAll:
		expr = accessLogAllExpr
	default:
		expr = accessLogOptInExpr
	}

	format := &corev3.SubstitutionFormatString{
		Formatters: []*corev3.TypedExtensionConfig{{
			Name:        reqWithoutQueryFormatterName,
			TypedConfig: mustAny(&reqwithoutqueryv3.ReqWithoutQuery{}),
		}},
	}
	if s.Format == accesslog.FormatJSON {
		format.Format = &corev3.SubstitutionFormatString_JsonFormat{JsonFormat: accessLogJSONFormat()}
	} else {
		format.Format = &corev3.SubstitutionFormatString_TextFormatSource{TextFormatSource: &corev3.DataSource{
			Specifier: &corev3.DataSource_InlineString{InlineString: accessLogTextFormat()},
		}}
	}

	var name string
	var sink proto.Message
	switch accesslog.Destination(s.Path) {
	case accesslog.PathStdout:
		name, sink = accessLogStdoutName, &streamv3.StdoutAccessLog{AccessLogFormat: &streamv3.StdoutAccessLog_LogFormat{LogFormat: format}}
	case accesslog.PathStderr:
		name, sink = accessLogStderrName, &streamv3.StderrAccessLog{AccessLogFormat: &streamv3.StderrAccessLog_LogFormat{LogFormat: format}}
	default:
		name, sink = accessLogFileName, &filev3.FileAccessLog{Path: s.Path, AccessLogFormat: &filev3.FileAccessLog_LogFormat{LogFormat: format}}
	}

	return []*accesslogv3.AccessLog{{
		Name: name,
		Filter: &accesslogv3.AccessLogFilter{FilterSpecifier: &accesslogv3.AccessLogFilter_ExtensionFilter{ExtensionFilter: &accesslogv3.ExtensionFilter{
			Name:       celAccessLogFilterName,
			ConfigType: &accesslogv3.ExtensionFilter_TypedConfig{TypedConfig: mustAny(&celv3.ExpressionFilter{Expression: expr})},
		}}},
		ConfigType: &accesslogv3.AccessLog_TypedConfig{TypedConfig: mustAny(sink)},
	}}
}

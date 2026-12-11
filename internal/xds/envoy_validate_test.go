package xds_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
	"github.com/bryanpfremm/envoy-control-plane/internal/sso"
	"github.com/bryanpfremm/envoy-control-plane/internal/xds"
)

// TestEnvoyValidatesSSOSnapshot renders a snapshot with two SSO profiles on
// one listener, an opted-in router per profile, a public router, one router
// per middleware (so the fixed HTTPS filter chain's disabled filters,
// including the match_delegate-wrapped oauth2/grpc_web ones and the
// compress/basicauth variants, are validated with their per-route enables)
// and the synthesized callback virtual host into a static bootstrap (RDS inlined,
// EDS made static, the ACME SDS certificate and the SSO secrets read from
// local files) and runs `envoy --mode validate` on it.
//
// It needs a real Envoy binary and is skipped unless ENVOY_BIN is set. Set
// ENVOY_VALIDATE_DIR to keep the generated files (bootstrap.json, secrets,
// certificate) for running Envoy by hand; a tls.crt/tls.key already present
// there is used instead of a generated one. ENVOY_VALIDATE_HTTPS_PORT and
// ENVOY_VALIDATE_HTTP_PORT override the listener ports (18443/18080);
// ENVOY_VALIDATE_UPSTREAM_PORT points every router at 127.0.0.1:<port>
// (default 1, where nothing listens).
func TestEnvoyValidatesSSOSnapshot(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := os.Getenv("ENVOY_VALIDATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)

	ssoDoc := "sso_profiles:\n"
	// nas is a public client (dummy token_secret); media is a confidential
	// client whose credentials.client_secret becomes OAuth2 token_secret.
	for _, p := range []struct {
		name, paths  string
		confidential bool
	}{
		{"nas", "", false},
		{"media", "    redirect_path: /oauth2/media/callback\n    signout_path: /oauth2/media/signout\n", true},
	} {
		creds := fmt.Sprintf("    credentials: {client_id: envoy-%[1]s}\n    token_secret: {name: sso-%[1]s-token, sds_path: %[2]s/sso-%[1]s-token.yaml}\n", p.name, dir)
		secretName, secretValue := "sso-"+p.name+"-token", "dummy-"+p.name
		if p.confidential {
			creds = fmt.Sprintf("    credentials:\n      client_id: envoy-%[1]s\n      client_secret: {name: sso-%[1]s-client, sds_path: %[2]s/sso-%[1]s-client.yaml}\n", p.name, dir)
			secretName, secretValue = "sso-"+p.name+"-client", "client-secret-"+p.name
		}
		ssoDoc += fmt.Sprintf(`  %[1]s:
    redirect_uri_host: sso.example.com
%[2]s    cookie_domain: example.com
    issuer: https://auth.example.com/application/o/%[1]s/
    authorization_endpoint: https://auth.example.com/application/o/authorize/
    token_endpoint: {cluster: sso_idp, uri: https://auth.example.com/application/o/token/}
    jwks: {cluster: sso_idp, uri: https://auth.example.com/application/o/%[1]s/jwks/}
%[4]s    hmac_secret:  {name: sso-%[1]s-hmac,  sds_path: %[3]s/sso-%[1]s-hmac.yaml}
`, p.name, p.paths, dir, creds)
		writeGenericSecret(t, filepath.Join(dir, "sso-"+p.name+"-hmac.yaml"), "sso-"+p.name+"-hmac", "0123456789abcdef0123456789abcdef")
		writeGenericSecret(t, filepath.Join(dir, secretName+".yaml"), secretName, secretValue)
	}
	ssoCfg := sso.Parse("sso.yaml", []byte(ssoDoc))
	if ssoCfg.LoadErr != nil || len(ssoCfg.Invalid) != 0 {
		t.Fatalf("SSO config invalid: %v %v", ssoCfg.LoadErr, ssoCfg.Invalid)
	}
	if p := ssoCfg.Profiles["media"]; !p.HasClientSecret() || p.ClientSecretRef().Name != "sso-media-client" {
		t.Fatalf("media profile is not confidential: %+v", p)
	}

	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)
	route := func(name, profile string) model.Route {
		return model.Route{
			Subdomain: name, RouterName: name, Source: model.SourceDocker, SSOProfile: profile,
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		}
	}
	wsoff := route("wsoff", "")
	wsoff.WebSocketDisabled = true
	// One router per middleware, so every per-route enable of the fixed
	// filter chain is validated against the listener's disabled filters.
	const user = "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
	middlewares := map[string]model.Middleware{
		"buf":      {Buffering: &model.BufferingMiddleware{MaxRequestBytes: 1024}},
		"gz":       {Compress: &model.CompressMiddleware{}},
		"gzsmall":  {Compress: &model.CompressMiddleware{MinResponseBytes: 64, ContentTypes: []string{"text/plain"}, DisableOnETagHeader: true}},
		"gw":       {GRPCWeb: &model.GRPCWebMiddleware{Enabled: true}},
		"errs":     {Errors: &model.ErrorsMiddleware{Status: []string{"404", "500-599"}, Service: "errpage", Query: "/error"}},
		"fa":       {ForwardAuth: &model.ForwardAuthMiddleware{Address: "http://127.0.0.1:9/check", AuthResponseHeaders: []string{"X-User"}}},
		"rl":       {RateLimit: &model.RateLimitMiddleware{Average: 5, Burst: 10, Period: "1s"}},
		"allow":    {IPAllowList: &model.IPAllowListMiddleware{SourceRange: []string{"127.0.0.0/8"}}},
		"deny":     {IPDenyList: &model.IPDenyListMiddleware{SourceRange: []string{"192.0.2.0/24"}}},
		"hdrs":     {Headers: &model.HeadersMiddleware{Response: map[string]string{"X-Test": "1"}}},
		"cors":     {CORS: &model.CORSMiddleware{AllowOrigins: []string{"https://www.example.com"}}},
		"basic":    {BasicAuth: &model.BasicAuthMiddleware{Users: []string{user}, Realm: "private", RemoveHeader: true}},
		"basichdr": {BasicAuth: &model.BasicAuthMiddleware{Users: []string{user}, HeaderField: "X-Auth-User"}},
		"strip":    {StripPrefix: &model.StripPrefixMiddleware{Prefixes: []string{"/api"}}},
		"sts":      {Headers: &model.HeadersMiddleware{STSSeconds: 600, STSIncludeSubdomains: true}},
	}
	routes := map[string]model.Route{
		"app":   route("app", "nas"),
		"media": route("media", "media"),
		"www":   route("www", ""),
		"wsoff": wsoff,
	}
	for name, m := range middlewares {
		m.Name = name
		middlewares[name] = m
		r := route("mw-"+name, "")
		r.MiddlewareNames = []string{name}
		if m.GRPCWeb != nil {
			r.ServiceName = "grpcsvc"
		}
		routes["mw-"+name] = r
	}
	// An SSO router that also uses a middleware.
	ssoMW := route("ssomw", "nas")
	ssoMW.MiddlewareNames = []string{"rl"}
	routes["ssomw"] = ssoMW
	services := map[string]model.HTTPService{
		"grpcsvc": {Name: "grpcsvc", Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}}, Protocol: model.ProtocolGRPC},
		"errpage": {Name: "errpage", Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}}},
	}
	for name, r := range map[string]model.Route{
		// A public static route on the apex BASE_DOMAIN next to SSO.
		model.ApexSubdomain: {
			Subdomain: model.ApexSubdomain, Source: model.SourceStatic, Origin: "static.yaml",
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		},
		// A static route opted into SSO through the static file's sso
		// field, with an HTTPS upstream (crafty/dns style).
		"dns": {
			Subdomain: "dns", Source: model.SourceStatic, Origin: "static.yaml", SSOProfile: "nas",
			UpstreamTLS: &model.UpstreamTLS{InsecureSkipVerify: true},
			Endpoints:   []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		},
	} {
		routes[name] = r
	}
	snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: routes, Middlewares: middlewares, Services: services}, xds.Config{
		BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
		CertSecretName: "cert", ACMESDSClusterName: "acme", SSO: ssoCfg,
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}

	runEnvoyValidate(t, envoyBin, dir, snap)
}

// TestEnvoyValidatesHTTPSStaticRoutes renders static routes with an HTTPS
// upstream (one verifying the backend against the system CA bundle, one with
// tls.insecure_skip_verify, plus an apex "@" one) next to a plain HTTP static
// route into a static bootstrap and runs `envoy --mode validate` on it. Same
// environment as TestEnvoyValidatesSSOSnapshot: ENVOY_BIN (required), ENVOY_VALIDATE_DIR,
// ENVOY_VALIDATE_HTTPS_PORT/ENVOY_VALIDATE_HTTP_PORT and
// ENVOY_VALIDATE_UPSTREAM_PORT (the routes point at 127.0.0.1:<port>).
func TestEnvoyValidatesHTTPSStaticRoutes(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := os.Getenv("ENVOY_VALIDATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	route := func(name string, tls *model.UpstreamTLS) model.Route {
		return model.Route{
			Subdomain: name, Source: model.SourceStatic, Origin: "static.yaml", UpstreamTLS: tls,
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		}
	}
	snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{
		"plain":    route("plain", nil),
		"secure":   route("secure", &model.UpstreamTLS{}),
		"insecure": route("insecure", &model.UpstreamTLS{InsecureSkipVerify: true}),
		// Apex BASE_DOMAIN (vhost domain and SNI example.com, cluster "@").
		model.ApexSubdomain: route(model.ApexSubdomain, &model.UpstreamTLS{InsecureSkipVerify: true}),
	}}, xds.Config{
		BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
		CertSecretName: "cert", ACMESDSClusterName: "acme",
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	runEnvoyValidate(t, envoyBin, dir, snap)
}

// TestEnvoyValidatesForwardAuthHeaders renders a forwardauth router with
// mixed-case authrequestheaders/authresponseheaders (case-insensitive exact
// matchers), an authresponseheaderregex and trustforwardheader next to a
// public router, and runs `envoy --mode validate` on it. Same environment as
// TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesForwardAuthHeaders(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := os.Getenv("ENVOY_VALIDATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)
	upstreamPort := envPort(t, "ENVOY_VALIDATE_UPSTREAM_PORT", 1)

	fa := model.Middleware{Name: "fa", ForwardAuth: &model.ForwardAuthMiddleware{
		Address:                 "http://127.0.0.1:9/check",
		TrustForwardHeader:      true,
		AuthRequestHeaders:      []string{"X-Custom-Req"},
		AuthResponseHeaders:     []string{"X-User", "Remote-Groups"},
		AuthResponseHeaderRegex: []string{"(?i)^X-Auth-.*"},
	}}
	route := func(name string, mws ...model.Middleware) model.Route {
		r := model.Route{
			Subdomain: name, RouterName: name, Source: model.SourceDocker,
			Endpoints: []model.Endpoint{{Address: "127.0.0.1", Port: upstreamPort}},
		}
		for _, mw := range mws {
			r.MiddlewareNames = append(r.MiddlewareNames, mw.Name)
		}
		r.Middlewares = mws
		return r
	}
	snap, err := xds.BuildSnapshotForConfig("1", model.HTTPConfiguration{Routes: map[string]model.Route{
		"app": route("app", fa),
		"www": route("www"),
	}, Middlewares: map[string]model.Middleware{"fa": fa}}, xds.Config{
		BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
		CertSecretName: "cert", ACMESDSClusterName: "acme",
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfig: %v", err)
	}
	runEnvoyValidate(t, envoyBin, dir, snap)
}

// TestEnvoyValidatesZeroEndpointClusters renders a named HTTP service, a
// legacy router and a TCP service whose endpoints were all removed because
// their containers are starting/unhealthy (empty ClusterLoadAssignments with
// the routes and TCP listener kept) and runs `envoy --mode validate` on it.
// Same environment as TestEnvoyValidatesHTTPSStaticRoutes.
func TestEnvoyValidatesZeroEndpointClusters(t *testing.T) {
	envoyBin := os.Getenv("ENVOY_BIN")
	if envoyBin == "" {
		t.Skip("ENVOY_BIN not set")
	}
	dir := os.Getenv("ENVOY_VALIDATE_DIR")
	if dir == "" {
		dir = t.TempDir()
	} else if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	httpsPort := envPort(t, "ENVOY_VALIDATE_HTTPS_PORT", 18443)
	httpPort := envPort(t, "ENVOY_VALIDATE_HTTP_PORT", 18080)

	httpCfg := model.HTTPConfiguration{
		Routes: map[string]model.Route{
			"app":    {Subdomain: "app", RouterName: "web", ServiceName: "api", Source: model.SourceDocker},
			"legacy": {Subdomain: "legacy", RouterName: "legacy", Source: model.SourceDocker},
		},
		Services: map[string]model.HTTPService{
			"api": {Name: "api", Protocol: model.ProtocolHTTP1, HasServers: true},
		},
	}
	tcpCfg := model.TCPConfiguration{
		Routers: map[string]model.TCPRouter{
			"db": {Name: "db", Rule: model.Rule{Node: model.AtomNode(model.NewSNI("*"))}, RuleExpr: "HostSNI(*)", ServiceName: "db", Entrypoints: []string{"raw"}},
		},
		Services: map[string]model.TCPService{"db": {Name: "db", HasServers: true}},
	}
	snap, err := xds.BuildSnapshotForConfigWithTCP("1", httpCfg, tcpCfg, xds.Config{
		BaseDomain: "example.com", HTTPPort: httpPort, HTTPSPort: httpsPort,
		CertSecretName: "cert", ACMESDSClusterName: "acme",
		TCPEntrypoints: map[string]uint32{"raw": envPort(t, "ENVOY_VALIDATE_TCP_PORT", 18444)}, DefaultTCPEntrypoint: "raw",
	})
	if err != nil {
		t.Fatalf("BuildSnapshotForConfigWithTCP: %v", err)
	}
	for _, name := range []string{model.NamedServiceClusterName("api"), "legacy", model.NamedTCPServiceClusterName("db")} {
		cla, ok := snap.GetResources(resourcev3.EndpointType)[name].(*endpointv3.ClusterLoadAssignment)
		if !ok {
			t.Fatalf("missing CLA %q", name)
		}
		for _, loc := range cla.Endpoints {
			if len(loc.LbEndpoints) != 0 {
				t.Fatalf("CLA %q has endpoints: %+v", name, cla.Endpoints)
			}
		}
	}
	runEnvoyValidate(t, envoyBin, dir, snap)
}

// runEnvoyValidate writes snap as a static bootstrap (bootstrap.json in dir,
// listener certificate from dir/tls.crt+tls.key, generated if absent) and
// runs `envoy --mode validate` on it.
func runEnvoyValidate(t *testing.T, envoyBin, dir string, snap cachev3.ResourceSnapshot) {
	t.Helper()
	if out, err := envoyValidate(t, envoyBin, dir, snap, nil); err != nil {
		t.Fatalf("envoy rejected the generated config: %v\n%s", err, out)
	}
}

// envoyValidate is runEnvoyValidate returning Envoy's verdict (an error
// when Envoy rejected the config). A non-nil mutate edits the bootstrap
// before it is written. See xds.EnvoyValidate.
func envoyValidate(t *testing.T, envoyBin, dir string, snap cachev3.ResourceSnapshot, mutate func(*bootstrapv3.Bootstrap)) ([]byte, error) {
	t.Helper()
	res, err := xds.EnvoyValidate(context.Background(), envoyBin, dir, snap, mutate)
	if err != nil {
		t.Fatalf("envoy validate: %v\n%s", err, res.Output)
	}
	t.Logf("envoy --mode validate -c %s:\n%s", res.BootstrapPath, res.Output)
	if !res.Passed {
		return res.Output, errors.New("envoy rejected the configuration")
	}
	return res.Output, nil
}

func envPort(t *testing.T, name string, def uint32) uint32 {
	t.Helper()
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.ParseUint(v, 10, 16)
	if err != nil || n == 0 {
		t.Fatalf("%s=%q is not a port", name, v)
	}
	return uint32(n)
}

func writeGenericSecret(t *testing.T, path, name, value string) {
	t.Helper()
	if err := xds.WriteSecretFile(path, &tlsv3.Secret{Name: name, Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
		Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: value}},
	}}}); err != nil {
		t.Fatal(err)
	}
}

func mustMarshal(t *testing.T, m proto.Message) *anypb.Any {
	t.Helper()
	a, err := anypb.New(m)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func mustUnmarshal(t *testing.T, a *anypb.Any, m proto.Message) {
	t.Helper()
	if err := a.UnmarshalTo(m); err != nil {
		t.Fatal(err)
	}
}

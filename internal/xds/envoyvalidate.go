package xds

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	bootstrapv3 "github.com/envoyproxy/go-control-plane/envoy/config/bootstrap/v3"
	clusterv3 "github.com/envoyproxy/go-control-plane/envoy/config/cluster/v3"
	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	endpointv3 "github.com/envoyproxy/go-control-plane/envoy/config/endpoint/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	dynamicmodulefilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/dynamic_modules/v3"
	headermutationv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/header_mutation/v3"
	wasmfilterv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/wasm/v3"
	netdynamicmodulev3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/dynamic_modules/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	netwasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/wasm/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	wasmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/wasm/v3"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bryanpfremm/envoy-control-plane/internal/plugins"
)

// StaticBootstrap turns an xDS snapshot into a static Envoy bootstrap for
// `envoy --mode validate`: RDS references are replaced by the route
// configuration inline, EDS clusters become STATIC with their load
// assignment, and the listener certificates are read from the file-based
// SDS resource certSDS instead of the ACME SDS cluster (which does not
// exist outside the real deployment). Other SDS references (the SSO
// secrets' sds_path files) are kept as they are. HTTP filters whose config
// is discovered (the plugins' ECDS references) get their ECDS resource's
// config inline (inlineDiscoveredConfig), with every dynamic module
// replaced by a no-op filter; so do the network plugin filters of the TCP
// routers' filter chains. It also returns the sorted, distinct
// listener certificate secret names certSDS must define.
func StaticBootstrap(snap cachev3.ResourceSnapshot, certSDS string) (*bootstrapv3.Bootstrap, []string, error) {
	routes := snap.GetResources(resourcev3.RouteType)
	extensions := snap.GetResources(resourcev3.ExtensionConfigType)
	endpoints := snap.GetResources(resourcev3.EndpointType)
	static := &bootstrapv3.Bootstrap_StaticResources{}
	certNames := map[string]struct{}{}

	listeners := snap.GetResources(resourcev3.ListenerType)
	for _, name := range sortedResourceNames(listeners) {
		l := proto.Clone(listeners[name]).(*listenerv3.Listener)
		for _, fc := range l.FilterChains {
			for _, f := range fc.Filters {
				if f.GetConfigDiscovery() != nil {
					// A TCP router's network plugin filter.
					ec, ok := extensions[f.Name].(*corev3.TypedExtensionConfig)
					if !ok {
						return nil, nil, fmt.Errorf("listener %s: filter %s references missing extension config", name, f.Name)
					}
					cfg, err := inlineDiscoveredConfig(ec)
					if err != nil {
						return nil, nil, fmt.Errorf("listener %s: filter %s: %w", name, f.Name, err)
					}
					f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: cfg}
					continue
				}
				if !f.GetTypedConfig().MessageIs(&hcmv3.HttpConnectionManager{}) {
					continue // e.g. a TCP router's tcp_proxy
				}
				hcm := &hcmv3.HttpConnectionManager{}
				if err := f.GetTypedConfig().UnmarshalTo(hcm); err != nil {
					return nil, nil, fmt.Errorf("listener %s: %w", name, err)
				}
				if rds := hcm.GetRds(); rds != nil {
					rc, ok := routes[rds.RouteConfigName].(*routev3.RouteConfiguration)
					if !ok {
						return nil, nil, fmt.Errorf("listener %s references missing route config %q", name, rds.RouteConfigName)
					}
					hcm.RouteSpecifier = &hcmv3.HttpConnectionManager_RouteConfig{RouteConfig: rc}
				}
				for _, hf := range hcm.HttpFilters {
					if hf.GetConfigDiscovery() == nil {
						continue
					}
					ec, ok := extensions[hf.Name].(*corev3.TypedExtensionConfig)
					if !ok {
						return nil, nil, fmt.Errorf("listener %s: filter %s references missing extension config", name, hf.Name)
					}
					cfg, err := inlineDiscoveredConfig(ec)
					if err != nil {
						return nil, nil, fmt.Errorf("listener %s: filter %s: %w", name, hf.Name, err)
					}
					hf.ConfigType = &hcmv3.HttpFilter_TypedConfig{TypedConfig: cfg}
				}
				a, err := anypb.New(hcm)
				if err != nil {
					return nil, nil, fmt.Errorf("listener %s: %w", name, err)
				}
				f.ConfigType = &listenerv3.Filter_TypedConfig{TypedConfig: a}
			}
			if ts := fc.TransportSocket; ts != nil {
				tlsCtx := &tlsv3.DownstreamTlsContext{}
				if err := ts.GetTypedConfig().UnmarshalTo(tlsCtx); err != nil {
					return nil, nil, fmt.Errorf("listener %s: %w", name, err)
				}
				for _, sds := range tlsCtx.GetCommonTlsContext().GetTlsCertificateSdsSecretConfigs() {
					sds.SdsConfig = FileConfigSource(certSDS)
					certNames[sds.GetName()] = struct{}{}
				}
				a, err := anypb.New(tlsCtx)
				if err != nil {
					return nil, nil, fmt.Errorf("listener %s: %w", name, err)
				}
				ts.ConfigType = &corev3.TransportSocket_TypedConfig{TypedConfig: a}
			}
		}
		static.Listeners = append(static.Listeners, l)
	}

	clusters := snap.GetResources(resourcev3.ClusterType)
	for _, name := range sortedResourceNames(clusters) {
		c := proto.Clone(clusters[name]).(*clusterv3.Cluster)
		if c.GetType() == clusterv3.Cluster_EDS {
			cla, ok := endpoints[name].(*endpointv3.ClusterLoadAssignment)
			if !ok {
				return nil, nil, fmt.Errorf("EDS cluster %s has no endpoints", name)
			}
			c.ClusterDiscoveryType = &clusterv3.Cluster_Type{Type: clusterv3.Cluster_STATIC}
			c.EdsClusterConfig = nil
			c.LoadAssignment = cla
		}
		static.Clusters = append(static.Clusters, c)
	}

	names := make([]string, 0, len(certNames))
	for n := range certNames {
		names = append(names, n)
	}
	sort.Strings(names)
	return &bootstrapv3.Bootstrap{
		Node: &corev3.Node{Id: "envoy-validate", Cluster: "envoy-validate"},
		Admin: &bootstrapv3.Admin{Address: &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
			Address: "127.0.0.1", PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: 0},
		}}}},
		StaticResources: static,
	}, names, nil
}

// inlineDiscoveredConfig is an ECDS resource's config for a static
// bootstrap. A wasm plugin's vm_config.nack_on_code_cache_miss is cleared:
// it makes Envoy reject any remote module not in its code cache yet, which
// in validate mode (no fetch ever happens) is every remote module.
//
// A dynamic module's filter is always replaced by an empty header_mutation
// filter (in its match_delegate wrapper): validate mode would dlopen the
// operator's native library on the machine running the validation, running
// its code there, or fail because it is not installed there. The module
// itself is therefore never validated (see DynamicModulePlugins). A
// network dynamic module is replaced by the network plugins' no-op, an
// RBAC filter without rules, and a network wasm plugin gets the same
// nack_on_code_cache_miss treatment as an HTTP one.
func inlineDiscoveredConfig(ec *corev3.TypedExtensionConfig) (*anypb.Any, error) {
	cfg := proto.Clone(ec.GetTypedConfig()).(*anypb.Any)
	if cfg.MessageIs(&dynamicmodulefilterv3.DynamicModuleFilter{}) {
		return mustAny(&headermutationv3.HeaderMutation{}), nil
	}
	if cfg.MessageIs(&netdynamicmodulev3.DynamicModuleNetworkFilter{}) {
		return mustAny(noopNetworkPluginConfig(plugins.Plugin{Name: strings.TrimPrefix(ec.GetName(), networkDynamicModuleFilterPrefix)})), nil
	}
	if cfg.MessageIs(&netwasmv3.Wasm{}) {
		w := &netwasmv3.Wasm{}
		if err := cfg.UnmarshalTo(w); err != nil {
			return nil, err
		}
		if vm := w.GetConfig().GetVmConfig(); vm != nil {
			vm.NackOnCodeCacheMiss = false
		}
		return mustAny(w), nil
	}
	if !cfg.MessageIs(&matchingv3.ExtensionWithMatcher{}) {
		return cfg, nil
	}
	ewm := &matchingv3.ExtensionWithMatcher{}
	if err := cfg.UnmarshalTo(ewm); err != nil {
		return nil, err
	}
	inner := ewm.GetExtensionConfig().GetTypedConfig()
	if inner.MessageIs(&dynamicmodulefilterv3.DynamicModuleFilter{}) {
		ewm.ExtensionConfig = &corev3.TypedExtensionConfig{Name: noopFilterName, TypedConfig: mustAny(&headermutationv3.HeaderMutation{})}
		return mustAny(ewm), nil
	}
	if !inner.MessageIs(&wasmfilterv3.Wasm{}) {
		return cfg, nil
	}
	w := &wasmfilterv3.Wasm{}
	if err := inner.UnmarshalTo(w); err != nil {
		return nil, err
	}
	if vm := w.GetConfig().GetVmConfig(); vm != nil {
		vm.NackOnCodeCacheMiss = false
	}
	ewm.ExtensionConfig.TypedConfig = mustAny(w)
	return mustAny(ewm), nil
}

// DynamicModulePlugins lists the dynamic modules of snap's ECDS resources
// (HTTP and network ones), as "<plugin> (lib<module>.so)" sorted by
// plugin: what StaticBootstrap replaces by a no-op filter, so validating it
// never validates them.
func DynamicModulePlugins(snap cachev3.ResourceSnapshot) []string {
	extensions := snap.GetResources(resourcev3.ExtensionConfigType)
	var out []string
	for _, name := range sortedResourceNames(extensions) {
		ec, ok := extensions[name].(*corev3.TypedExtensionConfig)
		if !ok {
			continue
		}
		cfg := ec.GetTypedConfig()
		if cfg.MessageIs(&matchingv3.ExtensionWithMatcher{}) {
			ewm := &matchingv3.ExtensionWithMatcher{}
			if err := cfg.UnmarshalTo(ewm); err != nil {
				continue
			}
			cfg = ewm.GetExtensionConfig().GetTypedConfig()
		}
		dm := &dynamicmodulefilterv3.DynamicModuleFilter{}
		if cfg.MessageIs(dm) && cfg.UnmarshalTo(dm) == nil {
			out = append(out, fmt.Sprintf("%s (lib%s.so)", strings.TrimPrefix(name, dynamicModuleFilterPrefix), dm.GetDynamicModuleConfig().GetName()))
			continue
		}
		ndm := &netdynamicmodulev3.DynamicModuleNetworkFilter{}
		if cfg.MessageIs(ndm) && cfg.UnmarshalTo(ndm) == nil {
			out = append(out, fmt.Sprintf("%s (lib%s.so)", strings.TrimPrefix(name, networkDynamicModuleFilterPrefix), ndm.GetDynamicModuleConfig().GetName()))
		}
	}
	sort.Strings(out)
	return out
}

func sortedResourceNames[R any](m map[string]R) []string {
	out := make([]string, 0, len(m))
	for n := range m {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// FileConfigSource is a path config source: a file-based xDS resource.
func FileConfigSource(path string) *corev3.ConfigSource {
	return &corev3.ConfigSource{
		ResourceApiVersion:    corev3.ApiVersion_V3,
		ConfigSourceSpecifier: &corev3.ConfigSource_PathConfigSource{PathConfigSource: &corev3.PathConfigSource{Path: path}},
	}
}

// WriteSecretFile writes a file-based SDS resource (the {resources: [...]}
// discovery-response shape Envoy's path config source reads; JSON is YAML)
// holding secrets.
func WriteSecretFile(path string, secrets ...*tlsv3.Secret) error {
	out := []byte(`{"resources":[`)
	for i, s := range secrets {
		a, err := anypb.New(s)
		if err != nil {
			return err
		}
		b, err := protojson.Marshal(a)
		if err != nil {
			return err
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, b...)
	}
	out = append(out, "]}"...)
	return os.WriteFile(path, out, 0o600)
}

// WriteSelfSignedCert writes a throwaway self-signed ECDSA certificate for
// *.example.com and its PKCS#8 key as PEM files.
func WriteSelfSignedCert(certPath, keyPath string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "*.example.com"},
		DNSNames:     []string{"*.example.com", "example.com"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	return os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600)
}

// EnvoyValidation is the outcome of one `envoy --mode validate` run.
type EnvoyValidation struct {
	// Passed is true when Envoy accepted the configuration.
	Passed bool
	// Output is Envoy's combined stdout and stderr.
	Output []byte
	// BootstrapPath is the bootstrap file Envoy validated.
	BootstrapPath string
	// DynamicModules are the dynamic module plugins validated with a no-op
	// filter in their place (DynamicModulePlugins): their native code was
	// neither loaded nor validated.
	DynamicModules []string
}

// EnvoyValidate writes snap as a static bootstrap (StaticBootstrap) to
// dir/bootstrap.json, with the listener certificate SDS file dir/cert.yaml
// pointing at dir/tls.crt and dir/tls.key (a self-signed pair is generated
// unless tls.crt already exists), and runs `envoyBin --mode validate` on
// it. Dynamic modules are never loaded (see inlineDiscoveredConfig). A
// non-nil mutate edits the bootstrap before it is written. The error
// is for everything but Envoy's verdict: the files could not be written,
// the binary could not run, or ctx expired.
func EnvoyValidate(ctx context.Context, envoyBin, dir string, snap cachev3.ResourceSnapshot, mutate func(*bootstrapv3.Bootstrap)) (EnvoyValidation, error) {
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := os.Stat(certPath); err != nil {
		if err := WriteSelfSignedCert(certPath, keyPath); err != nil {
			return EnvoyValidation{}, fmt.Errorf("writing the listener certificate: %w", err)
		}
	}
	certSDS := filepath.Join(dir, "cert.yaml")
	bootstrap, certNames, err := StaticBootstrap(snap, certSDS)
	if err != nil {
		return EnvoyValidation{}, fmt.Errorf("rendering the bootstrap: %w", err)
	}
	secrets := make([]*tlsv3.Secret, 0, len(certNames))
	for _, name := range certNames {
		secrets = append(secrets, &tlsv3.Secret{Name: name, Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
			CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: certPath}},
			PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_Filename{Filename: keyPath}},
		}}})
	}
	if err := WriteSecretFile(certSDS, secrets...); err != nil {
		return EnvoyValidation{}, fmt.Errorf("writing %s: %w", certSDS, err)
	}
	if mutate != nil {
		mutate(bootstrap)
	}
	out, err := protojson.MarshalOptions{Indent: "  "}.Marshal(bootstrap)
	if err != nil {
		return EnvoyValidation{}, fmt.Errorf("marshalling the bootstrap: %w", err)
	}
	res := EnvoyValidation{BootstrapPath: filepath.Join(dir, "bootstrap.json"), DynamicModules: DynamicModulePlugins(snap)}
	if err := os.WriteFile(res.BootstrapPath, out, 0o644); err != nil {
		return EnvoyValidation{}, err
	}

	cmd := exec.CommandContext(ctx, envoyBin, "--mode", "validate", "-c", res.BootstrapPath, "--log-level", "warn")
	res.Output, err = cmd.CombinedOutput()
	if ctx.Err() != nil {
		return res, fmt.Errorf("envoy --mode validate: %w", ctx.Err())
	}
	var exit *exec.ExitError
	switch {
	case err == nil:
		res.Passed = true
	case errors.As(err, &exit):
		// Envoy ran and rejected the configuration.
	default:
		return res, fmt.Errorf("running %s: %w", envoyBin, err)
	}
	return res, nil
}

// PlaceholderMissingSDSFiles points every file-based SDS secret reference
// in b whose file does not exist (e.g. the SSO profiles' sds_path files,
// which only exist inside the Envoy container) at a placeholder generic
// secret of the same name written to dir, descending into Any-packed typed
// configs. Envoy's validate mode needs the files to exist but does not use
// their contents. It returns the replaced paths, sorted and distinct.
func PlaceholderMissingSDSFiles(b *bootstrapv3.Bootstrap, dir string) ([]string, error) {
	p := &sdsPlaceholders{dir: dir, written: map[string]string{}}
	if _, err := p.walk(b.ProtoReflect()); err != nil {
		return nil, err
	}
	return sortedResourceNames(p.written), nil
}

// PlaceholderMissingPluginFiles points every local Wasm plugin module in b
// whose file does not exist (plugin catalog paths only exist inside the
// Envoy container) at PlaceholderWasmModule written to dir, descending into
// Any-packed typed configs. Envoy's validate mode loads the module (an
// invalid one fails with "Unable to create Wasm plugin"), so the placeholder
// is a real, do-nothing proxy-wasm module. It returns the replaced paths,
// sorted and distinct.
func PlaceholderMissingPluginFiles(b *bootstrapv3.Bootstrap, dir string) ([]string, error) {
	p := &sdsPlaceholders{dir: dir, written: map[string]string{}, wasm: true}
	if _, err := p.walk(b.ProtoReflect()); err != nil {
		return nil, err
	}
	return sortedResourceNames(p.written), nil
}

// PlaceholderWasmModule is the smallest module Envoy v1.37 accepts as a
// proxy-wasm plugin: it exports memory, proxy_abi_version_0_2_1 and
// proxy_on_memory_allocate, and nothing else (every other callback is
// optional), so the plugin does nothing.
var PlaceholderWasmModule = []byte{
	0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic, version 1
	// type section: () -> (), (i32) -> i32
	0x01, 0x09, 0x02, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x01, 0x7f,
	// function section: two functions of types 0 and 1
	0x03, 0x03, 0x02, 0x00, 0x01,
	// memory section: one memory of at least one page
	0x05, 0x03, 0x01, 0x00, 0x01,
	// export section
	0x07, 0x3f, 0x03,
	0x06, 'm', 'e', 'm', 'o', 'r', 'y', 0x02, 0x00,
	0x17, 'p', 'r', 'o', 'x', 'y', '_', 'a', 'b', 'i', '_', 'v', 'e', 'r', 's', 'i', 'o', 'n', '_', '0', '_', '2', '_', '1', 0x00, 0x00,
	0x18, 'p', 'r', 'o', 'x', 'y', '_', 'o', 'n', '_', 'm', 'e', 'm', 'o', 'r', 'y', '_', 'a', 'l', 'l', 'o', 'c', 'a', 't', 'e', 0x00, 0x01,
	// code section: an empty body, and one returning i32 0
	0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x41, 0x00, 0x0b,
}

// sdsPlaceholders rewrites missing SDS secret files, or (wasm) missing
// local Wasm modules, to placeholders.
type sdsPlaceholders struct {
	dir string
	// written maps a replaced path to its placeholder file.
	written map[string]string
	wasm    bool
}

// walk rewrites m in place and reports whether anything changed.
func (p *sdsPlaceholders) walk(m protoreflect.Message) (bool, error) {
	changed := false
	var err error
	visit := func(v protoreflect.Message) bool {
		var c bool
		c, err = p.visit(v)
		changed = changed || c
		return err == nil
	}
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Message() == nil {
			return true
		}
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len(); i++ {
				if !visit(l.Get(i).Message()) {
					return false
				}
			}
		case fd.IsMap():
			if fd.MapValue().Message() == nil {
				return true
			}
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool { return visit(mv.Message()) })
		default:
			visit(v.Message())
		}
		return err == nil
	})
	return changed, err
}

func (p *sdsPlaceholders) visit(m protoreflect.Message) (bool, error) {
	switch msg := m.Interface().(type) {
	case *wasmv3.VmConfig:
		local := msg.GetCode().GetLocal()
		path := local.GetFilename()
		if !p.wasm || path == "" {
			return false, nil
		}
		if _, err := os.Stat(path); err == nil {
			return false, nil
		}
		placeholder, ok := p.written[path]
		if !ok {
			placeholder = filepath.Join(p.dir, fmt.Sprintf("wasm-placeholder-%d.wasm", len(p.written)))
			if err := os.WriteFile(placeholder, PlaceholderWasmModule, 0o644); err != nil {
				return false, err
			}
			p.written[path] = placeholder
		}
		local.Specifier = &corev3.DataSource_Filename{Filename: placeholder}
		return true, nil
	case *tlsv3.SdsSecretConfig:
		path := msg.GetSdsConfig().GetPathConfigSource().GetPath()
		if p.wasm || path == "" {
			return false, nil
		}
		if _, err := os.Stat(path); err == nil {
			return false, nil
		}
		placeholder, ok := p.written[path]
		if !ok {
			placeholder = filepath.Join(p.dir, fmt.Sprintf("sds-placeholder-%d.yaml", len(p.written)))
			if err := WriteSecretFile(placeholder, &tlsv3.Secret{Name: msg.GetName(), Type: &tlsv3.Secret_GenericSecret{GenericSecret: &tlsv3.GenericSecret{
				Secret: &corev3.DataSource{Specifier: &corev3.DataSource_InlineString{InlineString: "placeholder"}},
			}}}); err != nil {
				return false, err
			}
			p.written[path] = placeholder
		}
		msg.SdsConfig = FileConfigSource(placeholder)
		return true, nil
	case *anypb.Any:
		inner, err := msg.UnmarshalNew()
		if err != nil {
			return false, nil // an unknown type: nothing to rewrite
		}
		changed, err := p.walk(inner.ProtoReflect())
		if err != nil || !changed {
			return false, err
		}
		a, err := anypb.New(inner)
		if err != nil {
			return false, err
		}
		msg.Value = a.Value
		return true, nil
	}
	return p.walk(m)
}

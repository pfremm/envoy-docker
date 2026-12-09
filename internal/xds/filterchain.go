package xds

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	matchingv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/common/matching/v3"
	hcmv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/network/http_connection_manager/v3"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/bryanpfremm/envoy-control-plane/internal/model"
)

// The HTTPS listeners carry a fixed HTTP filter chain (buildHTTPSFilters):
// every optional filter is always installed, disabled, and the routes that
// use it enable it through typed_per_filter_config. Envoy adds a filter
// marked disabled in the HCM to a request's filter chain when the matched
// route (or its virtual host) has any per-filter config for it, so adding or
// removing a route that uses a middleware only changes RDS, never the
// Listener: Envoy drains every connection on a listener whose config changes
// (WebSockets included), while RDS updates apply in place.

// disabledHTTPFilter builds an HCM filter entry that is off unless a route
// enables it with a per-route config.
func disabledHTTPFilter(name string, cfg proto.Message) *hcmv3.HttpFilter {
	return &hcmv3.HttpFilter{
		Name:       name,
		ConfigType: &hcmv3.HttpFilter_TypedConfig{TypedConfig: mustAny(cfg)},
		Disabled:   true,
	}
}

// matchDelegateHTTPFilter wraps a filter that has no per-route config
// (grpc_web, oauth2) in Envoy's match_delegate filter (ExtensionWithMatcher,
// without a matcher: the wrapped filter always runs when the wrapper does)
// and installs it disabled. Envoy v1.37 rejects any per-route config for
// such a filter ("doesn't support virtual host or route specific
// configurations", and an empty FilterConfig is rejected too), so it could
// otherwise only be enabled listener-wide. The wrapper does accept a
// per-route config, which enables it on that route: matchDelegateRouteEnable.
func matchDelegateHTTPFilter(name, innerName string, inner proto.Message) *hcmv3.HttpFilter {
	return disabledHTTPFilter(name, &matchingv3.ExtensionWithMatcher{
		ExtensionConfig: &corev3.TypedExtensionConfig{Name: innerName, TypedConfig: mustAny(inner)},
	})
}

// matchDelegateRouteEnable is the per-route config enabling a
// matchDelegateHTTPFilter. It has no matcher, so nothing is skipped.
func matchDelegateRouteEnable() *anypb.Any {
	return mustAny(&matchingv3.ExtensionWithMatcherPerRoute{})
}

// compressVariantKey canonicalizes a compress middleware's listener-level
// settings. It returns "" for the default settings (no min length, no
// content types, ETag responses compressed), which the always-installed
// default compressor pair serves; any other settings need their own pair.
func compressVariantKey(cm *model.CompressMiddleware) string {
	if cm.MinResponseBytes == 0 && len(cm.ContentTypes) == 0 && !cm.DisableOnETagHeader {
		return ""
	}
	types := append([]string(nil), cm.ContentTypes...)
	sort.Strings(types)
	return fmt.Sprintf("min=%d;types=%s;etag=%t", cm.MinResponseBytes, strings.Join(types, ","), cm.DisableOnETagHeader)
}

// compressorFilterNames returns the gzip and brotli filter instance names for
// a compress middleware's settings: the default pair for default settings,
// otherwise a pair suffixed with a short hash of compressVariantKey (stable
// across snapshots, so an unchanged variant keeps its name).
func compressorFilterNames(cm *model.CompressMiddleware) (gzip, brotli string) {
	key := ""
	if cm != nil {
		key = compressVariantKey(cm)
	}
	if key == "" {
		return gzipCompressorFilterName, brotliCompressorFilterName
	}
	sum := sha256.Sum256([]byte(key))
	suffix := "." + hex.EncodeToString(sum[:6])
	return gzipCompressorFilterName + suffix, brotliCompressorFilterName + suffix
}

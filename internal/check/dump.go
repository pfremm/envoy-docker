package check

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/anypb"
	"gopkg.in/yaml.v3"
)

// redactedValue replaces inline secret material in a dump.
const redactedValue = "<redacted>"

// dumpGroups names the snapshot's resource types in dump order.
var dumpGroups = []struct{ key, typeURL string }{
	{"listeners", resourcev3.ListenerType},
	{"clusters", resourcev3.ClusterType},
	{"routes", resourcev3.RouteType},
	{"endpoints", resourcev3.EndpointType},
	{"secrets", resourcev3.SecretType},
	{"scoped_routes", resourcev3.ScopedRouteType},
	{"virtual_hosts", resourcev3.VirtualHostType},
	{"runtimes", resourcev3.RuntimeType},
	{"extension_configs", resourcev3.ExtensionConfigType},
	{"rate_limit_configs", resourcev3.RateLimitConfigType},
}

// Dump renders snap as format ("json" or "yaml"): an object with the
// snapshot's content-hash version, then each resource type (listeners,
// clusters, routes and endpoints always; the others when present) as a
// list sorted by resource name, every resource in protojson form with its
// @type. The output is byte-identical for the same snapshot. Inline secret
// material (any inline DataSource in a Secret, or in a field named like a
// secret, e.g. a basic auth users list) is replaced with "<redacted>".
func Dump(snap cachev3.ResourceSnapshot, version, format string) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("{")
	field := func(key string, value []byte) {
		if buf.Len() > 1 {
			buf.WriteString(",")
		}
		k, _ := json.Marshal(key)
		buf.Write(k)
		buf.WriteString(":")
		buf.Write(value)
	}
	v, _ := json.Marshal(version)
	field("version", v)
	for i, g := range dumpGroups {
		resources := snap.GetResources(g.typeURL)
		if len(resources) == 0 && i >= 4 {
			continue
		}
		names := make([]string, 0, len(resources))
		for name := range resources {
			names = append(names, name)
		}
		sort.Strings(names)
		var list bytes.Buffer
		list.WriteString("[")
		for j, name := range names {
			b, err := marshalResource(resources[name], g.typeURL == resourcev3.SecretType)
			if err != nil {
				return nil, fmt.Errorf("%s %q: %w", g.key, name, err)
			}
			if j > 0 {
				list.WriteString(",")
			}
			list.Write(b)
		}
		list.WriteString("]")
		field(g.key, list.Bytes())
	}
	buf.WriteString("}")

	var out bytes.Buffer
	if err := json.Indent(&out, buf.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteString("\n")
	if format == "json" {
		return out.Bytes(), nil
	}
	return jsonToYAML(out.Bytes())
}

// marshalResource is res as compact protojson wrapped in an Any (so it
// carries its @type), with inline secrets redacted. protojson's output
// whitespace is deliberately unstable, so it is compacted.
func marshalResource(res cachetypes.Resource, secret bool) ([]byte, error) {
	m := proto.Clone(res)
	if err := redact(m.ProtoReflect(), secret); err != nil {
		return nil, err
	}
	a, err := anypb.New(m)
	if err != nil {
		return nil, err
	}
	b, err := protojson.Marshal(a)
	if err != nil {
		return nil, err
	}
	var c bytes.Buffer
	if err := json.Compact(&c, b); err != nil {
		return nil, err
	}
	return c.Bytes(), nil
}

// secretField matches field names that carry secret material.
var secretField = regexp.MustCompile(`(?i)secret|passw|token|key|users|credential|authorization|cookie`)

var dataSourceName = (&corev3.DataSource{}).ProtoReflect().Descriptor().FullName()

// redact replaces, in place, every inline DataSource under m that is
// inside a secret (all of them when secret is true) or held by a field
// named like a secret, descending into Any-packed typed configs.
func redact(m protoreflect.Message, secret bool) error {
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Message() == nil {
			return true
		}
		inSecret := secret || secretField.MatchString(string(fd.Name()))
		switch {
		case fd.IsList():
			l := v.List()
			for i := 0; i < l.Len() && err == nil; i++ {
				err = redactMessage(l.Get(i).Message(), inSecret)
			}
		case fd.IsMap():
			if fd.MapValue().Message() == nil {
				return true
			}
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				err = redactMessage(mv.Message(), inSecret)
				return err == nil
			})
		default:
			err = redactMessage(v.Message(), inSecret)
		}
		return err == nil
	})
	return err
}

func redactMessage(m protoreflect.Message, secret bool) error {
	switch msg := m.Interface().(type) {
	case *corev3.DataSource:
		if !secret {
			return nil
		}
		switch msg.Specifier.(type) {
		case *corev3.DataSource_InlineBytes, *corev3.DataSource_InlineString:
			msg.Specifier = &corev3.DataSource_InlineString{InlineString: redactedValue}
		}
		return nil
	case *anypb.Any:
		inner, err := msg.UnmarshalNew()
		if err != nil {
			// An unknown type cannot hold a DataSource we can see.
			return nil
		}
		before, err := proto.MarshalOptions{Deterministic: true}.Marshal(inner)
		if err != nil {
			return err
		}
		if err := redact(inner.ProtoReflect(), secret); err != nil {
			return err
		}
		after, err := proto.MarshalOptions{Deterministic: true}.Marshal(inner)
		if err != nil {
			return err
		}
		if !bytes.Equal(before, after) {
			msg.Value = after
		}
		return nil
	}
	if m.Descriptor().FullName() == dataSourceName {
		return nil
	}
	return redact(m, secret)
}

// jsonToYAML re-encodes JSON as block-style YAML, keeping the key order.
func jsonToYAML(b []byte) ([]byte, error) {
	var n yaml.Node
	if err := yaml.Unmarshal(b, &n); err != nil {
		return nil, err
	}
	var clear func(*yaml.Node)
	clear = func(n *yaml.Node) {
		n.Style = 0
		for _, c := range n.Content {
			clear(c)
		}
	}
	clear(&n)
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if err := enc.Encode(&n); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

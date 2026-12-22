package xds

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"sync"

	cachetypes "github.com/envoyproxy/go-control-plane/pkg/cache/types"
	cachev3 "github.com/envoyproxy/go-control-plane/pkg/cache/v3"
	resourcev3 "github.com/envoyproxy/go-control-plane/pkg/resource/v3"
	"google.golang.org/protobuf/proto"
)

// versionHexLen is the length of a content-hash snapshot version: the first
// 8 bytes of the sha256, hex-encoded.
const versionHexLen = 16

// snapshotTypeURLs returns every resource type URL a snapshot can carry,
// sorted.
func snapshotTypeURLs() []string {
	urls := make([]string, 0, int(cachetypes.UnknownType))
	for t := cachetypes.ResponseType(0); t < cachetypes.UnknownType; t++ {
		url, err := cachev3.GetResponseTypeURL(t)
		if err != nil {
			continue
		}
		urls = append(urls, url)
	}
	sort.Strings(urls)
	return urls
}

// SnapshotVersion returns a stable content hash of every resource in snap,
// ignoring snap's own version string: sha256 over all resources sorted by
// type URL then resource name, each marshalled deterministically, truncated
// to 16 hex characters. Two snapshots with identical resources get the same
// version regardless of map iteration order during the build.
func SnapshotVersion(snap cachev3.ResourceSnapshot) (string, error) {
	return contentHash(snap, snapshotTypeURLs())
}

// ExtensionConfigVersion is the content hash (as in SnapshotVersion) of
// snap's ECDS resources only: the version the Publisher gives the ECDS
// type, so that Envoy is only re-sent the plugin configs when one of them
// changed, not on every route change.
func ExtensionConfigVersion(snap cachev3.ResourceSnapshot) (string, error) {
	return contentHash(snap, []string{resourcev3.ExtensionConfigType})
}

// contentHash hashes snap's resources of typeURLs (sorted).
func contentHash(snap cachev3.ResourceSnapshot, typeURLs []string) (string, error) {
	h := sha256.New()
	writeField := func(b []byte) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	opts := proto.MarshalOptions{Deterministic: true}
	for _, typeURL := range typeURLs {
		resources := snap.GetResources(typeURL)
		if len(resources) == 0 {
			continue
		}
		names := make([]string, 0, len(resources))
		for name := range resources {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			b, err := opts.Marshal(resources[name])
			if err != nil {
				return "", fmt.Errorf("marshalling %s %q: %w", typeURL, name, err)
			}
			writeField([]byte(typeURL))
			writeField([]byte(name))
			writeField(b)
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:versionHexLen], nil
}

// SnapshotSetter publishes a snapshot (Server implements it).
type SnapshotSetter interface {
	SetSnapshot(ctx context.Context, snap cachev3.ResourceSnapshot) error
}

// Publisher versions snapshots by content hash and skips publishing a
// snapshot whose content equals the last one successfully published, so an
// unchanged rebuild (a resync, or an event that didn't change routing) does
// not re-push config to every Envoy.
type Publisher struct {
	setter SnapshotSetter

	mu   sync.Mutex
	last string
}

func NewPublisher(setter SnapshotSetter) *Publisher {
	return &Publisher{setter: setter}
}

// Publish re-versions snap with its content hash and publishes it, unless
// that hash equals the last successfully published one. It returns the
// content-hash version and whether SetSnapshot was called and succeeded. A
// failed SetSnapshot does not record the hash, so the next Publish of the
// same content retries. The ECDS type alone is versioned with
// ExtensionConfigVersion (see withVersion).
func (p *Publisher) Publish(ctx context.Context, snap cachev3.ResourceSnapshot) (version string, published bool, err error) {
	version, err = SnapshotVersion(snap)
	if err != nil {
		return "", false, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if version == p.last {
		return version, false, nil
	}
	versioned, err := withVersion(snap, version)
	if err != nil {
		return version, false, err
	}
	if err := p.setter.SetSnapshot(ctx, versioned); err != nil {
		return version, false, err
	}
	p.last = version
	return version, true, nil
}

// withVersion returns a snapshot with snap's resources and the given
// version, except for the ECDS type, which gets its own content hash
// (ExtensionConfigVersion). The snapshot cache compares the version per
// type, so with the global version an unrelated route change would re-send
// every plugin config: harmless when Envoy finds the same bytes, but a
// needless re-evaluation of a plugin Envoy rejected before.
func withVersion(snap cachev3.ResourceSnapshot, version string) (*cachev3.Snapshot, error) {
	resources := map[string][]cachetypes.Resource{}
	for _, typeURL := range snapshotTypeURLs() {
		byName := snap.GetResources(typeURL)
		if len(byName) == 0 {
			continue
		}
		names := make([]string, 0, len(byName))
		for name := range byName {
			names = append(names, name)
		}
		sort.Strings(names)
		items := make([]cachetypes.Resource, 0, len(names))
		for _, name := range names {
			items = append(items, byName[name])
		}
		resources[typeURL] = items
	}
	out, err := cachev3.NewSnapshot(version, resources)
	if err != nil {
		return nil, fmt.Errorf("building snapshot: %w", err)
	}
	ecds, err := ExtensionConfigVersion(snap)
	if err != nil {
		return nil, err
	}
	out.Resources[cachetypes.ExtensionConfig].Version = ecds
	return out, nil
}

// ResourceCounts returns the number of resources per type URL in snap, for
// every type URL a snapshot can carry (0 for types it has none of).
func ResourceCounts(snap cachev3.ResourceSnapshot) map[string]int {
	out := map[string]int{}
	for _, typeURL := range snapshotTypeURLs() {
		out[typeURL] = len(snap.GetResources(typeURL))
	}
	return out
}

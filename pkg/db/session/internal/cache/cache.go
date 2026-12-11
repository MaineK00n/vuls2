package cache

import (
	"maps"
	"sync"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
)

// Cache keeps decoded advisories and vulnerabilities per ID and, within an ID,
// per source, so a lookup narrowed to a few sources holds only those sources
// instead of every source stored under the ID. One mutex guards both maps.
type Cache struct {
	mu              sync.RWMutex
	advisories      map[advisoryContentTypes.AdvisoryID]*sources[map[dataTypes.RootID][]advisoryTypes.Advisory]
	vulnerabilities map[vulnerabilityContentTypes.VulnerabilityID]*sources[map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability]
}

// sources is what is cached of one ID.
type sources[V any] struct {
	// present holds the cached sources that the ID has.
	present map[sourceTypes.SourceID]V
	// absent holds the sources that were looked up and that the ID does not have.
	absent map[sourceTypes.SourceID]struct{}
	// all is true once every source of the ID is in present, so that a source
	// outside present is absent.
	all bool
}

func New() *Cache {
	return &Cache{
		advisories:      make(map[advisoryContentTypes.AdvisoryID]*sources[map[dataTypes.RootID][]advisoryTypes.Advisory]),
		vulnerabilities: make(map[vulnerabilityContentTypes.VulnerabilityID]*sources[map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability]),
	}
}

func (c *Cache) Close() {
	if c == nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	c.advisories = nil
	c.vulnerabilities = nil
}

// LoadAdvisory returns the cached sources of id among sources, or every source
// of id when sources is empty. ok is false unless all of them are cached.
func (c *Cache) LoadAdvisory(id advisoryContentTypes.AdvisoryID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return load[advisoryContentTypes.AdvisoryID, map[dataTypes.RootID][]advisoryTypes.Advisory](c.advisories, id, sources)
}

// StoreAdvisory caches m, the result of looking id up for sources (every
// source when sources is empty). A requested source missing from m is cached
// as absent.
func (c *Cache) StoreAdvisory(id advisoryContentTypes.AdvisoryID, sources []sourceTypes.SourceID, m map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.advisories == nil {
		return
	}
	store(c.advisories, id, sources, m)
}

// LoadVulnerability is LoadAdvisory for vulnerabilities.
func (c *Cache) LoadVulnerability(id vulnerabilityContentTypes.VulnerabilityID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability, bool) {
	if c == nil {
		return nil, false
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return load[vulnerabilityContentTypes.VulnerabilityID, map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability](c.vulnerabilities, id, sources)
}

// StoreVulnerability is StoreAdvisory for vulnerabilities.
func (c *Cache) StoreVulnerability(id vulnerabilityContentTypes.VulnerabilityID, sources []sourceTypes.SourceID, m map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.vulnerabilities == nil {
		return
	}
	store(c.vulnerabilities, id, sources, m)
}

// load returns a new map, as the cached one of the ID may be written to by a
// later store while the caller reads it. The caller holds c.mu for reading.
func load[K comparable, V any](cm map[K]*sources[V], id K, want []sourceTypes.SourceID) (map[sourceTypes.SourceID]V, bool) {
	e, ok := cm[id]
	if !ok {
		return nil, false
	}

	if len(want) == 0 {
		if !e.all {
			return nil, false
		}
		return maps.Clone(e.present), true
	}

	// Most IDs have one or two of the wanted sources, so the map is made on
	// the first one found rather than sized for every wanted source.
	var m map[sourceTypes.SourceID]V
	for _, sid := range want {
		if v, ok := e.present[sid]; ok {
			if m == nil {
				m = make(map[sourceTypes.SourceID]V, 1)
			}
			m[sid] = v
			continue
		}
		if _, ok := e.absent[sid]; ok || e.all {
			continue
		}
		return nil, false
	}
	return m, true
}

// store is called with c.mu held for writing.
func store[K comparable, V any](cm map[K]*sources[V], id K, want []sourceTypes.SourceID, m map[sourceTypes.SourceID]V) {
	e, ok := cm[id]
	if !ok {
		e = &sources[V]{present: make(map[sourceTypes.SourceID]V, len(m))}
		cm[id] = e
	}

	if len(want) == 0 {
		maps.Copy(e.present, m)
		e.absent = nil
		e.all = true
		return
	}

	for _, sid := range want {
		if v, ok := m[sid]; ok {
			e.present[sid] = v
			continue
		}
		if e.all {
			continue
		}
		if e.absent == nil {
			e.absent = make(map[sourceTypes.SourceID]struct{})
		}
		e.absent[sid] = struct{}{}
	}
}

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
// instead of every source stored under the ID.
type Cache struct {
	advisories      *sync.Map
	vulnerabilities *sync.Map
}

// sources is what is cached of one ID.
type sources[V any] struct {
	mu sync.RWMutex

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
		advisories:      &sync.Map{},
		vulnerabilities: &sync.Map{},
	}
}

func (c *Cache) Close() {
	if c == nil {
		return
	}

	c.advisories = nil
	c.vulnerabilities = nil
}

// LoadAdvisory returns the cached sources of id among sources, or every source
// of id when sources is empty. ok is false unless all of them are cached.
func (c *Cache) LoadAdvisory(id advisoryContentTypes.AdvisoryID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory, bool) {
	if c == nil || c.advisories == nil {
		return nil, false
	}
	return load[advisoryContentTypes.AdvisoryID, map[dataTypes.RootID][]advisoryTypes.Advisory](c.advisories, id, sources)
}

// StoreAdvisory caches m, the result of looking id up for sources (every
// source when sources is empty). A requested source missing from m is cached
// as absent.
func (c *Cache) StoreAdvisory(id advisoryContentTypes.AdvisoryID, sources []sourceTypes.SourceID, m map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory) {
	if c == nil || c.advisories == nil {
		return
	}
	store(c.advisories, id, sources, m)
}

// LoadVulnerability is LoadAdvisory for vulnerabilities.
func (c *Cache) LoadVulnerability(id vulnerabilityContentTypes.VulnerabilityID, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability, bool) {
	if c == nil || c.vulnerabilities == nil {
		return nil, false
	}
	return load[vulnerabilityContentTypes.VulnerabilityID, map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability](c.vulnerabilities, id, sources)
}

// StoreVulnerability is StoreAdvisory for vulnerabilities.
func (c *Cache) StoreVulnerability(id vulnerabilityContentTypes.VulnerabilityID, sources []sourceTypes.SourceID, m map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability) {
	if c == nil || c.vulnerabilities == nil {
		return
	}
	store(c.vulnerabilities, id, sources, m)
}

// load returns a new map, as the cached one of the ID may be written to by a
// later store while the caller reads it.
func load[K comparable, V any](sm *sync.Map, id K, want []sourceTypes.SourceID) (map[sourceTypes.SourceID]V, bool) {
	x, ok := sm.Load(id)
	if !ok {
		return nil, false
	}
	e, ok := x.(*sources[V])
	if !ok {
		return nil, false
	}

	e.mu.RLock()
	defer e.mu.RUnlock()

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

func store[K comparable, V any](sm *sync.Map, id K, want []sourceTypes.SourceID, m map[sourceTypes.SourceID]V) {
	x, _ := sm.LoadOrStore(id, &sources[V]{})
	e, ok := x.(*sources[V])
	if !ok {
		return
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if e.present == nil {
		e.present = make(map[sourceTypes.SourceID]V, len(m))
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

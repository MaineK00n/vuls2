package cache

import (
	"sync"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
)

// Cache keeps decoded advisories and vulnerabilities per (ID, SourceID), so a
// lookup narrowed to a few sources holds only those sources instead of every
// source stored under the ID.
type Cache struct {
	advisories      *sync.Map
	vulnerabilities *sync.Map
}

// key identifies one source of an ID. The zero Source holds the list of every
// source of the ID, recorded when all of its sources have been stored.
type key[K comparable] struct {
	id     K
	source sourceTypes.SourceID
}

// entry is one cached source. present is false when the ID has no such source.
type entry[V any] struct {
	value   V
	present bool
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

func load[K comparable, V any](sm *sync.Map, id K, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]V, bool) {
	if len(sources) == 0 {
		x, ok := sm.Load(key[K]{id: id})
		if !ok {
			return nil, false
		}
		sources, ok = x.([]sourceTypes.SourceID)
		if !ok {
			return nil, false
		}
	}

	m := make(map[sourceTypes.SourceID]V, len(sources))
	for _, sid := range sources {
		x, ok := sm.Load(key[K]{id: id, source: sid})
		if !ok {
			// Once every source of id is stored, a source outside the list is absent.
			if _, all := sm.Load(key[K]{id: id}); all {
				continue
			}
			return nil, false
		}
		e, ok := x.(entry[V])
		if !ok {
			return nil, false
		}
		if e.present {
			m[sid] = e.value
		}
	}
	return m, true
}

func store[K comparable, V any](sm *sync.Map, id K, sources []sourceTypes.SourceID, m map[sourceTypes.SourceID]V) {
	if len(sources) == 0 {
		all := make([]sourceTypes.SourceID, 0, len(m))
		for sid, v := range m {
			sm.Store(key[K]{id: id, source: sid}, entry[V]{value: v, present: true})
			all = append(all, sid)
		}
		sm.Store(key[K]{id: id}, all)
		return
	}

	for _, sid := range sources {
		v, ok := m[sid]
		sm.Store(key[K]{id: id, source: sid}, entry[V]{value: v, present: ok})
	}
}

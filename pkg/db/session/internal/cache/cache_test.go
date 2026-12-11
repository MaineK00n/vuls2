package cache_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/google/go-cmp/cmp"

	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/cache"
)

func TestNew(t *testing.T) {
	tests := []struct {
		name string
		want *cache.Cache
	}{
		{
			name: "happy",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cache.New(); got == nil {
				t.Errorf("New() = %v, want %v", got, "not nil")
			}
		})
	}
}

func TestCache_Close(t *testing.T) {
	tests := []struct {
		name string
	}{
		{
			name: "happy",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := cache.New()
			c.Close()

			if c.GetAdvisories() != nil || c.GetVulnerabilities() != nil {
				t.Errorf("Cache.Close() did not set maps to nil")
			}
		})
	}
}

func advisories(id advisoryContentTypes.AdvisoryID, sources ...sourceTypes.SourceID) map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory {
	m := make(map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory, len(sources))
	for _, sid := range sources {
		m[sid] = map[dataTypes.RootID][]advisoryTypes.Advisory{
			"root1": {{Content: advisoryContentTypes.Content{ID: id}}},
		}
	}
	return m
}

func TestCache_Advisory(t *testing.T) {
	type store struct {
		sources []sourceTypes.SourceID
		value   map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory
	}
	type want struct {
		value map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory
		ok    bool
	}
	tests := []struct {
		name    string
		stores  []store
		sources []sourceTypes.SourceID
		want    want
	}{
		{
			name:    "empty",
			sources: nil,
			want:    want{ok: false},
		},
		{
			name:    "all sources stored, all sources loaded",
			stores:  []store{{sources: nil, value: advisories("key1", "source1", "source2")}},
			sources: nil,
			want:    want{value: advisories("key1", "source1", "source2"), ok: true},
		},
		{
			name:    "all sources stored, one source loaded",
			stores:  []store{{sources: nil, value: advisories("key1", "source1", "source2")}},
			sources: []sourceTypes.SourceID{"source2"},
			want:    want{value: advisories("key1", "source2"), ok: true},
		},
		{
			name:    "all sources stored, a source the ID does not have is absent",
			stores:  []store{{sources: nil, value: advisories("key1", "source1")}},
			sources: []sourceTypes.SourceID{"source1", "source3"},
			want:    want{value: advisories("key1", "source1"), ok: true},
		},
		{
			name:    "narrowed store does not satisfy an all-sources load",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1"}, value: advisories("key1", "source1")}},
			sources: nil,
			want:    want{ok: false},
		},
		{
			name:    "narrowed store, missing source is cached as absent",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1", "source3"}, value: advisories("key1", "source1")}},
			sources: []sourceTypes.SourceID{"source1", "source3"},
			want:    want{value: advisories("key1", "source1"), ok: true},
		},
		{
			name:    "narrowed store, partly cached load misses",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1"}, value: advisories("key1", "source1")}},
			sources: []sourceTypes.SourceID{"source1", "source2"},
			want:    want{ok: false},
		},
		{
			name: "narrowed stores add up",
			stores: []store{
				{sources: []sourceTypes.SourceID{"source1"}, value: advisories("key1", "source1")},
				{sources: []sourceTypes.SourceID{"source2"}, value: advisories("key1", "source2")},
			},
			sources: []sourceTypes.SourceID{"source1", "source2"},
			want:    want{value: advisories("key1", "source1", "source2"), ok: true},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := cache.New()
			for _, s := range tt.stores {
				c.StoreAdvisory("key1", s.sources, s.value)
			}
			c.StoreAdvisory("key2", nil, advisories("key2", "source1", "source2"))

			got, ok := c.LoadAdvisory("key1", tt.sources)
			if ok != tt.want.ok {
				t.Errorf("Cache.LoadAdvisory() ok = %v, want %v", ok, tt.want.ok)
			}
			if !ok {
				return
			}
			if diff := cmp.Diff(tt.want.value, got); diff != "" {
				t.Errorf("Cache.LoadAdvisory(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func vulnerabilities(id vulnerabilityContentTypes.VulnerabilityID, sources ...sourceTypes.SourceID) map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability {
	m := make(map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability, len(sources))
	for _, sid := range sources {
		m[sid] = map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
			"root1": {{Content: vulnerabilityContentTypes.Content{ID: id}}},
		}
	}
	return m
}

func TestCache_Vulnerability(t *testing.T) {
	type store struct {
		sources []sourceTypes.SourceID
		value   map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability
	}
	type want struct {
		value map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability
		ok    bool
	}
	tests := []struct {
		name    string
		stores  []store
		sources []sourceTypes.SourceID
		want    want
	}{
		{
			name:    "empty",
			sources: nil,
			want:    want{ok: false},
		},
		{
			name:    "all sources stored, all sources loaded",
			stores:  []store{{sources: nil, value: vulnerabilities("key1", "source1", "source2")}},
			sources: nil,
			want:    want{value: vulnerabilities("key1", "source1", "source2"), ok: true},
		},
		{
			name:    "all sources stored, one source loaded",
			stores:  []store{{sources: nil, value: vulnerabilities("key1", "source1", "source2")}},
			sources: []sourceTypes.SourceID{"source2"},
			want:    want{value: vulnerabilities("key1", "source2"), ok: true},
		},
		{
			name:    "narrowed store does not satisfy an all-sources load",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1"}, value: vulnerabilities("key1", "source1")}},
			sources: nil,
			want:    want{ok: false},
		},
		{
			name:    "narrowed store, missing source is cached as absent",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1", "source3"}, value: vulnerabilities("key1", "source1")}},
			sources: []sourceTypes.SourceID{"source1", "source3"},
			want:    want{value: vulnerabilities("key1", "source1"), ok: true},
		},
		{
			name:    "narrowed store, partly cached load misses",
			stores:  []store{{sources: []sourceTypes.SourceID{"source1"}, value: vulnerabilities("key1", "source1")}},
			sources: []sourceTypes.SourceID{"source1", "source2"},
			want:    want{ok: false},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := cache.New()
			for _, s := range tt.stores {
				c.StoreVulnerability("key1", s.sources, s.value)
			}
			c.StoreVulnerability("key2", nil, vulnerabilities("key2", "source1", "source2"))

			got, ok := c.LoadVulnerability("key1", tt.sources)
			if ok != tt.want.ok {
				t.Errorf("Cache.LoadVulnerability() ok = %v, want %v", ok, tt.want.ok)
			}
			if !ok {
				return
			}
			if diff := cmp.Diff(tt.want.value, got); diff != "" {
				t.Errorf("Cache.LoadVulnerability(). (-expected +got):\n%s", diff)
			}
		})
	}
}

func TestCache_Concurrent(t *testing.T) {
	c := cache.New()
	sources := []sourceTypes.SourceID{"source1", "source2", "source3"}

	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 1000 {
				id := advisoryContentTypes.AdvisoryID(fmt.Sprintf("key%d", j%10))
				want := sources[(i+j)%len(sources) : (i+j)%len(sources)+1]
				if j%7 == 0 {
					want = nil
				}
				if m, ok := c.LoadAdvisory(id, want); ok {
					for range m {
					}
					continue
				}
				c.StoreAdvisory(id, want, advisories(id, "source1", "source2"))
			}
		}()
	}
	wg.Wait()

	for j := range 10 {
		id := advisoryContentTypes.AdvisoryID(fmt.Sprintf("key%d", j))
		got, ok := c.LoadAdvisory(id, sources)
		if !ok {
			continue
		}
		if diff := cmp.Diff(advisories(id, "source1", "source2"), got); diff != "" {
			t.Errorf("Cache.LoadAdvisory(%s). (-expected +got):\n%s", id, diff)
		}
	}
}

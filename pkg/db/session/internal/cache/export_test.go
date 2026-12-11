package cache

import (
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
)

func (c *Cache) GetAdvisories() map[advisoryContentTypes.AdvisoryID]*sources[map[dataTypes.RootID][]advisoryTypes.Advisory] {
	return c.advisories
}

func (c *Cache) GetVulnerabilities() map[vulnerabilityContentTypes.VulnerabilityID]*sources[map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability] {
	return c.vulnerabilities
}

package boltdb

import (
	"go.etcd.io/bbolt"

	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
)

type VulnerabilityRoot vulnerabilityRoot

func (c *Connection) Conn() *bbolt.DB {
	return c.conn
}

func UnmarshalSources[V any](bs []byte, sources []sourceTypes.SourceID) (map[sourceTypes.SourceID]V, error) {
	return unmarshalSources[V](bs, sources)
}

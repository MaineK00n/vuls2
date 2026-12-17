package session_test

import (
	"cmp"
	"encoding/json/v2"
	"iter"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	gocmp "github.com/google/go-cmp/cmp"
	gocmpopts "github.com/google/go-cmp/cmp/cmpopts"
	"github.com/pkg/errors"
	"go.etcd.io/bbolt"

	kindTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/attack/kind"
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	advisoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory"
	advisoryContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/advisory/content"
	segmentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment"
	ecosystemTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/detection/segment/ecosystem"
	vulnerabilityTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability"
	vulnerabilityContentTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data/vulnerability/content"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"
	"github.com/MaineK00n/vuls2/pkg/db/session"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/boltdb"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/cache"
	"github.com/MaineK00n/vuls2/pkg/db/session/internal/test"
	dbTypes "github.com/MaineK00n/vuls2/pkg/db/session/types"
)

func TestConfig_New(t *testing.T) {
	type fields struct {
		Type      string
		Path      string
		Debug     bool
		Options   session.StorageOptions
		WithCache bool
	}
	tests := []struct {
		name    string
		fields  fields
		wantErr bool
	}{
		{
			name: "happy",
			fields: fields{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
		},
		{
			name: "redis",
			fields: fields{
				Type: "redis",
				Path: "redis://127.0.0.1:6379/0",
			},
			wantErr: true,
		},
		{
			name: "sqlite3",
			fields: fields{
				Type: "sqlite3",
				Path: "vuls.sqlite3",
			},
			wantErr: true,
		},
		{
			name: "mysql",
			fields: fields{
				Type: "mysql",
				Path: "vuls@tcp(127.0.0.1:3306)/vuls",
			},
			wantErr: true,
		},
		{
			name: "postgres",
			fields: fields{
				Type: "postgres",
				Path: "host=127.0.0.1 user=vuls dbname=vuls sslmode=disable",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := session.Config{
				Type:      tt.fields.Type,
				Path:      tt.fields.Path,
				Debug:     tt.fields.Debug,
				Options:   tt.fields.Options,
				WithCache: tt.fields.WithCache,
			}
			got, err := c.New()
			if (err != nil) != tt.wantErr {
				t.Errorf("Config.New() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err != nil {
				return
			}

			if got.Storage() == nil {
				t.Errorf("Config.New() db connection is nil")
			}

			if got.Cache() != nil {
				t.Errorf("Config.New() cache is not nil")
			}
		})
	}
}

func TestSession_DB(t *testing.T) {
	type fields struct {
		dbConn session.Storage
		_      *cache.Cache
	}
	tests := []struct {
		name   string
		fields fields
		want   session.Storage
	}{
		{
			name: "happy",
			fields: fields{
				dbConn: &boltdb.Connection{Config: &boltdb.Config{Path: "vuls.db", Options: bbolt.DefaultOptions}},
			},
			want: &boltdb.Connection{Config: &boltdb.Config{Path: "vuls.db", Options: bbolt.DefaultOptions}},
		},
		{
			name: "nil",
			fields: fields{
				dbConn: nil,
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s session.Session
			s.SetStorage(tt.fields.dbConn)

			if got := s.Storage(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Conn.DB() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSession_Cache(t *testing.T) {
	type fields struct {
		_     session.Storage
		cache *cache.Cache
	}
	tests := []struct {
		name   string
		fields fields
		want   *cache.Cache
	}{
		{
			name: "happy",
			fields: fields{
				cache: &cache.Cache{},
			},
			want: &cache.Cache{},
		},
		{
			name: "nil",
			fields: fields{
				cache: nil,
			},
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s session.Session
			s.SetCache(tt.fields.cache)

			if got := s.Cache(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Conn.Cache() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSchemaVersion(t *testing.T) {
	type args struct {
		t string
	}
	tests := []struct {
		name    string
		args    args
		want    uint
		wantErr bool
	}{
		{
			name: "boltdb",
			args: args{
				t: "boltdb",
			},
			want: boltdb.SchemaVersion,
		},
		{
			name: "redis",
			args: args{
				t: "redis",
			},
			wantErr: true,
		},
		{
			name: "sqlite3",
			args: args{
				t: "sqlite3",
			},
			wantErr: true,
		},
		{
			name: "mysql",
			args: args{
				t: "mysql",
			},
			wantErr: true,
		},
		{
			name: "postgres",
			args: args{
				t: "postgres",
			},
			wantErr: true,
		},
		{
			name: "unknown",
			args: args{
				t: "unknown",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := session.SchemaVersion(tt.args.t)
			if (err != nil) != tt.wantErr {
				t.Errorf("SchemaVersion() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != tt.want {
				t.Errorf("SchemaVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestSession_GetVulnerabilityDataByRootID(t *testing.T) {
	type args struct {
		id     dataTypes.RootID
		filter dbTypes.Filter
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    string
		wantErr error
	}{
		{
			name:    "non-existent id",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "ROOT-NOT-EXISTS",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			wantErr: errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundRoot, "%q not found", "vulnerability -> root -> ROOT-NOT-EXISTS"), "get root"),
		},
		{
			name:    "happy",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/happy.json",
		},
		{
			name:    "no advisories",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/no-advisories.json",
		},
		{
			name:    "no vulnerabilities",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/no-vulnerabilities.json",
		},
		{
			name:    "no detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/no-detections.json",
		},
		{
			name:    "no datasources",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/no-datasources.json",
		},
		{
			name:    "only detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/only-detections.json",
		},
		{
			name:    "datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents:    dbTypes.AllFilterContentTypes(),
					DataSources: []sourceTypes.SourceID{"redhat-vex"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/datasource-filter.json",
		},
		{
			name:    "ecosystem filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents:   dbTypes.AllFilterContentTypes(),
					Ecosystems: []ecosystemTypes.Ecosystem{"ubuntu:18.04"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/ecosystem-filter.json",
		},
		{
			name:    "root id filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
					RootIDs:  []dataTypes.RootID{"CVE-2019-2510", "ALSA-2019:3708"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-root/CVE-2019-2510/root-id-filter.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()
			}

			got, err := s.GetVulnerabilityData(tt.args.id, tt.args.filter)
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetVulnerabilityDataByRootID() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetVulnerabilityDataByRootID() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetVulnerabilityDataByRootID() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.VulnerabilityData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityData) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetVulnerabilityDataByRootID() data mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

func TestSession_GetVulnerabilityDataByAdvisoryID(t *testing.T) {
	type args struct {
		id     advisoryContentTypes.AdvisoryID
		filter dbTypes.Filter
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    string
		wantErr error
	}{
		{
			name:    "non-existent id",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "ADV-NOT-EXISTS",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			wantErr: errors.Wrap(errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundAdvisory, "%q not found", "vulnerability -> advisory -> ADV-NOT-EXISTS"), "get advisory from db"), "get advisory"),
		},
		{
			name:    "happy",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/happy.json",
		},
		{
			name:    "no advisories",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/no-advisories.json",
		},
		{
			name:    "no vulnerabilities",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/no-vulnerabilities.json",
		},
		{
			name:    "no detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/no-detections.json",
		},
		{
			name:    "no datasources",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/no-datasources.json",
		},
		{
			name:    "only detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/only-detections.json",
		},
		{
			name:    "datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents:    dbTypes.AllFilterContentTypes(),
					DataSources: []sourceTypes.SourceID{"redhat-vex"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/datasource-filter.json",
		},
		{
			name:    "ecosystem filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents:   dbTypes.AllFilterContentTypes(),
					Ecosystems: []ecosystemTypes.Ecosystem{"redhat:8", "ubuntu:18.04"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/ecosystem-filter.json",
		},
		{
			name:    "root id filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "RHSA-2019:2511",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
					RootIDs:  []dataTypes.RootID{"CVE-2019-2510"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/root-id-filter.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()
			}

			contents := slices.Clone(tt.args.filter.Contents)
			got, err := s.GetVulnerabilityDataByAdvisoryID(tt.args.id, tt.args.filter)
			if !slices.Equal(contents, tt.args.filter.Contents) {
				t.Errorf("Session.GetVulnerabilityDataByAdvisoryID() changed filter.Contents from %v to %v", contents, tt.args.filter.Contents)
			}
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetVulnerabilityDataByAdvisoryID() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetVulnerabilityDataByAdvisoryID() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetVulnerabilityDataByAdvisoryID() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.VulnerabilityData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityData) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetVulnerabilityDataByAdvisoryID() data mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

func TestSession_GetVulnerabilityDataByVulnerabilityID(t *testing.T) {
	type args struct {
		id     vulnerabilityContentTypes.VulnerabilityID
		filter dbTypes.Filter
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    string
		wantErr error
	}{
		{
			name:    "non-existent id",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "VULN-NOT-EXISTS",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			wantErr: errors.Wrap(errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundVulnerability, "%q not found", "vulnerability -> vulnerability -> VULN-NOT-EXISTS"), "get vulnerability from db"), "get vulnerability"),
		},
		{
			name:    "happy",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/happy.json",
		},
		{
			name:    "no advisories",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/no-advisories.json",
		},
		{
			name:    "no vulnerabilities",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/no-vulnerabilities.json",
		},
		{
			name:    "no detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/no-detections.json",
		},
		{
			name:    "no datasources",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/no-datasources.json",
		},
		{
			name:    "only detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/only-detections.json",
		},
		{
			name:    "datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents:    dbTypes.AllFilterContentTypes(),
					DataSources: []sourceTypes.SourceID{"alma-errata"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/datasource-filter.json",
		},
		{
			name:    "ecosystem filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents:   dbTypes.AllFilterContentTypes(),
					Ecosystems: []ecosystemTypes.Ecosystem{"redhat:8", "alma:8"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/ecosystem-filter.json",
		},
		{
			name:    "root id filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				id: "CVE-2019-2510",
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
					RootIDs:  []dataTypes.RootID{"ALSA-2019:3708"},
				},
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/root-id-filter.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()
			}

			contents := slices.Clone(tt.args.filter.Contents)
			got, err := s.GetVulnerabilityDataByVulnerabilityID(tt.args.id, tt.args.filter)
			if !slices.Equal(contents, tt.args.filter.Contents) {
				t.Errorf("Session.GetVulnerabilityDataByVulnerabilityID() changed filter.Contents from %v to %v", contents, tt.args.filter.Contents)
			}
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetVulnerabilityDataByVulnerabilityID() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetVulnerabilityDataByVulnerabilityID() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetVulnerabilityDataByVulnerabilityID() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.VulnerabilityData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityData) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetVulnerabilityDataByVulnerabilityID() data mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

// A caller may reuse one filter for several lookups, as SearchAdisory and
// SearchVulnerability do: a lookup made with a filter already used must give
// the same result as the first.
func TestSession_ReuseFilter(t *testing.T) {
	tests := []struct {
		name   string
		lookup func(s *session.Session, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error)
		want   string
	}{
		{
			name: "by advisory id",
			lookup: func(s *session.Session, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error) {
				return s.GetVulnerabilityDataByAdvisoryID("RHSA-2019:2511", filter)
			},
			want: "testdata/golden/get-vulnerability-data/search-advisory/RHSA-2019%3A2511/happy.json",
		},
		{
			name: "by vulnerability id",
			lookup: func(s *session.Session, filter dbTypes.Filter) (dbTypes.VulnerabilityData, error) {
				return s.GetVulnerabilityDataByVulnerabilityID("CVE-2019-2510", filter)
			},
			want: "testdata/golden/get-vulnerability-data/search-vulnerability/CVE-2019-2510/happy.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			}
			if err := test.PopulateDB(c, "testdata/fixtures/get-vulnerability-data"); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := c.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}
			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()
			defer s.Cache().Close()

			f, err := os.Open(tt.want)
			if err != nil {
				t.Fatalf("open %s. err: %v", tt.want, err)
			}
			defer f.Close()

			var want dbTypes.VulnerabilityData
			if err := json.UnmarshalRead(f, &want); err != nil {
				t.Fatalf("unmarshal %s. err: %v", tt.want, err)
			}

			filter := dbTypes.Filter{Contents: dbTypes.AllFilterContentTypes()}
			for i := range 2 {
				got, err := tt.lookup(s, filter)
				if err != nil {
					t.Fatalf("lookup %d: unexpected error: %v", i+1, err)
				}
				if diff := gocmp.Diff(want, got,
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
					gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("lookup %d: data mismatch (-want +got):\n%s", i+1, diff)
				}
			}
		})
	}
}

// countingStorage counts GetRoot calls per root.
type countingStorage struct {
	session.Storage
	roots map[dataTypes.RootID]int
}

func (s *countingStorage) GetRoot(id dataTypes.RootID) (dbTypes.VulnerabilityData, error) {
	s.roots[id]++
	return s.Storage.GetRoot(id)
}

func TestSession_GetVulnerabilityDataByVulnerabilityID_RootOnce(t *testing.T) {
	c := session.Config{
		Type:      "boltdb",
		Path:      filepath.Join(t.TempDir(), "vuls.db"),
		Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
		WithCache: true,
	}
	if err := test.PopulateDB(c, "testdata/fixtures/get-vulnerability-data"); err != nil {
		t.Fatalf("populate db. error = %v", err)
	}

	s, err := c.New()
	if err != nil {
		t.Fatalf("new session. error = %v", err)
	}
	if err := s.Storage().Open(); err != nil {
		t.Fatalf("open db connection. error = %v", err)
	}
	defer s.Storage().Close()
	defer s.Cache().Close()

	cs := &countingStorage{Storage: s.Storage(), roots: make(map[dataTypes.RootID]int)}
	s.SetStorage(cs)

	// CVE-2019-2510 is filed under the root CVE-2019-2510 by both
	// redhat-vex-rhel and ubuntu-cve-tracker, and under two ALSA roots by
	// alma-errata.
	if _, err := s.GetVulnerabilityDataByVulnerabilityID("CVE-2019-2510", dbTypes.Filter{Contents: dbTypes.AllFilterContentTypes()}); err != nil {
		t.Fatalf("Session.GetVulnerabilityDataByVulnerabilityID() unexpected error: %v", err)
	}

	want := map[dataTypes.RootID]int{
		"CVE-2019-2510":  1,
		"ALSA-2019:2511": 1,
		"ALSA-2019:3708": 1,
	}
	if diff := gocmp.Diff(want, cs.roots); diff != "" {
		t.Errorf("GetRoot calls mismatch (-want +got):\n%s", diff)
	}
}

func TestSession_GetVulnerabilityDataByPackage(t *testing.T) {
	type args struct {
		ecosystem ecosystemTypes.Ecosystem
		packages  []string
		filter    dbTypes.Filter
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    iter.Seq2[string, error]
	}{
		{
			name:    "non-existent ecosystem",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "ECOSYSTEM-NOT-EXISTS",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("", errors.Wrap(errors.Wrapf(dbTypes.ErrNotFoundEcosystem, "%q not found", "ECOSYSTEM-NOT-EXISTS"), "get index")) {
					return
				}
			},
		},
		{
			name:    "non-existent package",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"PKG-NOT-EXISTS"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("", errors.Wrap(errors.Wrapf(dbTypes.ErrNotFoundIndex, "%q not found", "redhat:8 -> index -> PKG-NOT-EXISTS"), "get index")) {
					return
				}
			},
		},
		{
			name:    "happy",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/happy.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/happy.json", nil) {
					return
				}
			},
		},
		{
			name:    "no advisories",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/no-advisories.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/no-advisories.json", nil) {
					return
				}
			},
		},
		{
			name:    "no vulnerabilities",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeDetections,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/no-vulnerabilities.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/no-vulnerabilities.json", nil) {
					return
				}
			},
		},
		{
			name:    "no detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDataSources,
					},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/no-detections.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/no-detections.json", nil) {
					return
				}
			},
		},
		{
			name:    "no datasources",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeAdvisories,
						dbTypes.FilterContentTypeVulnerabilities,
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/no-datasources.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/no-datasources.json", nil) {
					return
				}
			},
		},
		{
			name:    "only detections",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: []dbTypes.FilterContentType{
						dbTypes.FilterContentTypeDetections,
					},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/only-detections.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/only-detections.json", nil) {
					return
				}
			},
		},
		{
			name:    "datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents:    dbTypes.AllFilterContentTypes(),
					DataSources: []sourceTypes.SourceID{"redhat-vex"},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/datasource-filter.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/datasource-filter.json", nil) {
					return
				}
			},
		},
		{
			name:    "ecosystem filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents:   dbTypes.AllFilterContentTypes(),
					Ecosystems: []ecosystemTypes.Ecosystem{"redhat:8", "ubuntu:18.04"},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/ecosystem-filter.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2624/ecosystem-filter.json", nil) {
					return
				}
			},
		},
		{
			name:    "root id filter",
			fixture: "testdata/fixtures/get-vulnerability-data",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				ecosystem: "redhat:8",
				packages:  []string{"mysql:8.0::mecab"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
					RootIDs:  []dataTypes.RootID{"ALSA-2019:3708", "CVE-2019-2510"},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data/search-package/redhat%3A8/mysql%3A8.0%3A%3Amecab/CVE-2019-2510/root-id-filter.json", nil) {
					return
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()
			}

			wnext, wstop := iter.Pull2(tt.want)
			defer wstop()
			gnext, gstop := iter.Pull2(sorted(s.GetVulnerabilityDataByPackage(tt.args.ecosystem, tt.args.packages, tt.args.filter)))
			defer gstop()

			for {
				wantpath, wantErr, wantOk := wnext()
				got, gotErr, gotOk := gnext()

				if !wantOk || !gotOk {
					if wantOk != gotOk {
						t.Errorf("Session.GetVulnerabilityDataByPackage() length mismatch: want hasNext=%v, got hasNext=%v", wantOk, gotOk)
					}
					break
				}

				switch {
				case wantErr == nil && gotErr != nil:
					t.Errorf("Session.GetVulnerabilityDataByPackage() unexpected error: %v", gotErr)
				case wantErr != nil && gotErr == nil:
					t.Errorf("Session.GetVulnerabilityDataByPackage() expected error has not occurred")
				case wantErr != nil && gotErr != nil:
					if wantErr.Error() != gotErr.Error() {
						t.Errorf("Session.GetVulnerabilityDataByPackage() error mismatch: want %v, got %v", wantErr, gotErr)
					}
				default:
					f, err := os.Open(wantpath)
					if err != nil {
						t.Fatalf("open %s. err: %v", wantpath, err)
					}
					defer f.Close()

					var want dbTypes.VulnerabilityData
					if err := json.UnmarshalRead(f, &want); err != nil {
						t.Fatalf("unmarshal %s. err: %v", wantpath, err)
					}

					if diff := gocmp.Diff(want, got,
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityData) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
						gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
					); diff != "" {
						t.Errorf("Session.GetVulnerabilityDataByPackage() data mismatch (-want +got):\n%s", diff)
					}
				}
			}
		})
	}
}

func sorted(i iter.Seq2[dbTypes.VulnerabilityData, error]) iter.Seq2[dbTypes.VulnerabilityData, error] {
	type v struct {
		v1 dbTypes.VulnerabilityData
		v2 error
	}
	var items []v
	for v1, v2 := range i {
		items = append(items, v{v1, v2})
	}
	slices.SortStableFunc(items, func(a, b v) int {
		return cmp.Compare(a.v1.ID, b.v1.ID)
	})

	return func(yield func(dbTypes.VulnerabilityData, error) bool) {
		for _, item := range items {
			if !yield(item.v1, item.v2) {
				return
			}
		}
	}
}

func TestSession_GetVulnerabilityDataByKBID(t *testing.T) {
	type args struct {
		kbIDs       []string
		datasources []sourceTypes.SourceID
		filter      dbTypes.Filter
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    iter.Seq2[string, error]
	}{
		{
			name:    "non-existent KB",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"KB-NOT-EXISTS"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("", errors.Wrap(errors.Wrapf(dbTypes.ErrNotFoundMicrosoftKB, "%q not found", "microsoft -> kb -> KB-NOT-EXISTS"), "get microsoft kb KB-NOT-EXISTS")) {
					return
				}
			},
		},
		{
			name:    "KB with no matching index",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"5009999"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("", errors.Wrap(errors.Wrapf(dbTypes.ErrNotFoundIndex, "%q not found", "microsoft -> index -> Windows Server 2019"), "get index for product Windows Server 2019")) {
					return
				}
			},
		},
		{
			name:    "happy",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"5001234"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10001/happy.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10002/happy.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-20001/happy.json", nil) {
					return
				}
			},
		},
		{
			name:    "datasource filter excludes all KB sources",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs:       []string{"5001234"},
				datasources: []sourceTypes.SourceID{"non-existent-source"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {},
		},
		{
			name:    "kb datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs:       []string{"5001234"},
				datasources: []sourceTypes.SourceID{"microsoft-cvrf"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10001/kb-datasource-filter.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10002/kb-datasource-filter.json", nil) {
					return
				}
			},
		},
		{
			name:    "ecosystem filter excludes microsoft",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"5001234"},
				filter: dbTypes.Filter{
					Contents:   dbTypes.AllFilterContentTypes(),
					Ecosystems: []ecosystemTypes.Ecosystem{"redhat:8"},
				},
			},
			want: func(yield func(string, error) bool) {},
		},
		{
			name:    "datasource filter",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"5001234"},
				filter: dbTypes.Filter{
					Contents:    dbTypes.AllFilterContentTypes(),
					DataSources: []sourceTypes.SourceID{"microsoft-cvrf"},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10001/datasource-filter.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10002/datasource-filter.json", nil) {
					return
				}
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-20001/datasource-filter.json", nil) {
					return
				}
			},
		},
		{
			name:    "root id filter",
			fixture: "testdata/fixtures/get-vulnerability-data-by-kbid",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			args: args{
				kbIDs: []string{"5001234"},
				filter: dbTypes.Filter{
					Contents: dbTypes.AllFilterContentTypes(),
					RootIDs:  []dataTypes.RootID{"CVE-2024-10001"},
				},
			},
			want: func(yield func(string, error) bool) {
				if !yield("testdata/golden/get-vulnerability-data-by-kbid/5001234/CVE-2024-10001/happy.json", nil) {
					return
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()
			}

			wnext, wstop := iter.Pull2(tt.want)
			defer wstop()
			gnext, gstop := iter.Pull2(sorted(s.GetVulnerabilityDataByKBID(tt.args.kbIDs, tt.args.datasources, tt.args.filter)))
			defer gstop()

			for {
				wantpath, wantErr, wantOk := wnext()
				got, gotErr, gotOk := gnext()

				if !wantOk || !gotOk {
					if wantOk != gotOk {
						t.Errorf("Session.GetVulnerabilityDataByKBID() length mismatch: want hasNext=%v, got hasNext=%v", wantOk, gotOk)
					}
					break
				}

				switch {
				case wantErr == nil && gotErr != nil:
					t.Errorf("Session.GetVulnerabilityDataByKBID() unexpected error: %v", gotErr)
				case wantErr != nil && gotErr == nil:
					t.Errorf("Session.GetVulnerabilityDataByKBID() expected error has not occurred")
				case wantErr != nil && gotErr != nil:
					if wantErr.Error() != gotErr.Error() {
						t.Errorf("Session.GetVulnerabilityDataByKBID() error mismatch: want %v, got %v", wantErr, gotErr)
					}
				default:
					f, err := os.Open(wantpath)
					if err != nil {
						t.Fatalf("open %s. err: %v", wantpath, err)
					}
					defer f.Close()

					var want dbTypes.VulnerabilityData
					if err := json.UnmarshalRead(f, &want); err != nil {
						t.Fatalf("unmarshal %s. err: %v", wantpath, err)
					}

					if diff := gocmp.Diff(want, got,
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityData) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataAdvisory) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataVulnerability) bool { return x.ID < y.ID }),
						gocmpopts.SortSlices(func(x, y dbTypes.VulnerabilityDataDetection) bool { return x.Ecosystem < y.Ecosystem }),
						gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
					); diff != "" {
						t.Errorf("Session.GetVulnerabilityDataByKBID() data mismatch (-want +got):\n%s", diff)
					}
				}
			}
		})
	}
}

func TestSession_GetAdvisory(t *testing.T) {
	type args struct {
		id advisoryContentTypes.AdvisoryID
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		cache   map[advisoryContentTypes.AdvisoryID]map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory
		args    args
		want    map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory
		wantErr bool
	}{
		{
			name:    "boltdb",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: false,
			},
			args: args{
				id: "ALSA-2019:3708",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: advisoryContentTypes.Content{
								ID: "ALSA-2019:3708",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
		{
			name:    "boltdb, cache hit",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			cache: map[advisoryContentTypes.AdvisoryID]map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory{
				"ALSA-2019:3708": {
					"alma-errata": {
						"ALSA-2019:3708": {
							{
								Content: advisoryContentTypes.Content{
									ID: "Cache",
								},
								Segments: []segmentTypes.Segment{
									{
										Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
									},
								},
							},
						},
					},
				},
			},
			args: args{
				id: "ALSA-2019:3708",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: advisoryContentTypes.Content{
								ID: "Cache",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
		{
			name:    "boltdb, cache miss",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			cache: nil,
			args: args{
				id: "ALSA-2019:3708",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]advisoryTypes.Advisory{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: advisoryContentTypes.Content{
								ID: "ALSA-2019:3708",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()

				for k, v := range tt.cache {
					s.Cache().StoreAdvisory(k, nil, v)
				}
			}

			got, err := s.GetAdvisory(tt.args.id)
			if (err != nil) != tt.wantErr {
				t.Errorf("Conn.GetAdvisory() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Conn.GetAdvisory() = %v, want %v", got, tt.want)
			}

			if tt.config.WithCache {
				m, ok := s.Cache().LoadAdvisory(tt.args.id, nil)
				if !ok {
					t.Errorf("Conn.GetAdvisory() no cache set")
				}

				if !reflect.DeepEqual(m, tt.want) {
					t.Errorf("Conn.GetAdvisory() cache = %v, want %v", m, tt.want)
				}
			}
		})
	}
}

func TestSession_GetVulnerability(t *testing.T) {
	type args struct {
		id vulnerabilityContentTypes.VulnerabilityID
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		cache   map[vulnerabilityContentTypes.VulnerabilityID]map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability
		args    args
		want    map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability
		wantErr bool
	}{
		{
			name:    "boltdb",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: false,
			},
			cache: nil,
			args: args{
				id: "CVE-2019-2510",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: vulnerabilityContentTypes.Content{
								ID: "CVE-2019-2510",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
		{
			name:    "boltdb, cache hit",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			cache: map[vulnerabilityContentTypes.VulnerabilityID]map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
				"CVE-2019-2510": {
					"alma-errata": {
						"ALSA-2019:3708": {
							{
								Content: vulnerabilityContentTypes.Content{
									ID: "Cache",
								},
								Segments: []segmentTypes.Segment{
									{
										Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
									},
								},
							},
						},
					},
				},
			},
			args: args{
				id: "CVE-2019-2510",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: vulnerabilityContentTypes.Content{
								ID: "Cache",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
		{
			name:    "boltdb",
			fixture: "internal/boltdb/testdata/fixtures/alma-small",
			config: session.Config{
				Type:      "boltdb",
				Path:      filepath.Join(t.TempDir(), "vuls.db"),
				Options:   session.StorageOptions{BoltDB: bbolt.DefaultOptions},
				WithCache: true,
			},
			cache: nil,
			args: args{
				id: "CVE-2019-2510",
			},
			want: map[sourceTypes.SourceID]map[dataTypes.RootID][]vulnerabilityTypes.Vulnerability{
				"alma-errata": {
					"ALSA-2019:3708": {
						{
							Content: vulnerabilityContentTypes.Content{
								ID: "CVE-2019-2510",
							},
							Segments: []segmentTypes.Segment{
								{
									Ecosystem: ecosystemTypes.Ecosystem("alma:8"),
								},
							},
						},
					},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			if tt.config.WithCache {
				defer s.Cache().Close()

				for k, v := range tt.cache {
					s.Cache().StoreVulnerability(k, nil, v)
				}
			}

			got, err := s.GetVulnerability(tt.args.id)
			if (err != nil) != tt.wantErr {
				t.Errorf("Conn.GetVulnerability() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Conn.GetVulnerability() = %v, want %v", got, tt.want)
			}

			if tt.config.WithCache {
				m, ok := s.Cache().LoadVulnerability(tt.args.id, nil)
				if !ok {
					t.Errorf("Conn.GetVulnerability() no cache set")
				}

				if !reflect.DeepEqual(m, tt.want) {
					t.Errorf("Conn.GetVulnerability() cache = %v, want %v", m, tt.want)
				}
			}
		})
	}
}

func TestSession_GetAttackData(t *testing.T) {
	type args struct {
		kind kindTypes.Kind
		id   string
	}
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		args    args
		want    string
		wantErr error
	}{
		{
			name:    "non-existent technique id",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args:    args{kind: kindTypes.Technique, id: "T9999"},
			wantErr: errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundAttack, "%q not found", "attack -> technique -> T9999"), "get attack"),
		},
		{
			name:    "non-existent kind",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args:    args{kind: kindTypes.Asset, id: "A0001"},
			wantErr: errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundAttack, "%q not found", "attack -> asset"), "get attack"),
		},
		{
			name:    "happy technique with refs",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args: args{kind: kindTypes.Technique, id: "T1059"},
			want: "testdata/golden/get-attack-data/technique-T1059.json",
		},
		{
			name:    "composite key: technique T1047 (live)",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args: args{kind: kindTypes.Technique, id: "T1047"},
			want: "testdata/golden/get-attack-data/technique-T1047.json",
		},
		{
			name:    "composite key: mitigation T1047 (legacy stub)",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args: args{kind: kindTypes.Mitigation, id: "T1047"},
			want: "testdata/golden/get-attack-data/mitigation-T1047.json",
		},
		{
			name:    "tactic with technique refs",
			fixture: "testdata/fixtures/get-attack-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			args: args{kind: kindTypes.Tactic, id: "TA0002"},
			want: "testdata/golden/get-attack-data/tactic-TA0002.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			got, err := s.GetAttackData(tt.args.kind, tt.args.id)
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetAttackData() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetAttackData() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetAttackData() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.AttackData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.EquateEmpty(),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetAttackData() data mismatch (-want +got):\n%s", diff)
				}

			}
		})
	}
}

func TestSession_GetCAPECData(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		id      string
		want    string
		wantErr error
	}{
		{
			name:    "non-existent id",
			fixture: "testdata/fixtures/get-capec-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			id:      "CAPEC-9999",
			wantErr: errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundCAPEC, "%q not found", "capec -> CAPEC-9999"), "get capec"),
		},
		{
			name:    "happy with ChildOf ref",
			fixture: "testdata/fixtures/get-capec-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			id:   "CAPEC-66",
			want: "testdata/golden/get-capec-data/CAPEC-66.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			got, err := s.GetCAPECData(tt.id)
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetCAPECData() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetCAPECData() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetCAPECData() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.CAPECData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.EquateEmpty(),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetCAPECData() data mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

func TestSession_GetCWEData(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		config  session.Config
		id      string
		want    string
		wantErr error
	}{
		{
			name:    "non-existent id",
			fixture: "testdata/fixtures/get-cwe-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			id:      "CWE-9999",
			wantErr: errors.Wrapf(errors.Wrapf(dbTypes.ErrNotFoundCWE, "%q not found", "cwe -> CWE-9999"), "get cwe"),
		},
		{
			name:    "happy weakness with RelatedWeakness ref",
			fixture: "testdata/fixtures/get-cwe-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			id:   "CWE-89",
			want: "testdata/golden/get-cwe-data/CWE-89.json",
		},
		{
			name:    "happy category with Members ref",
			fixture: "testdata/fixtures/get-cwe-data",
			config: session.Config{
				Type:    "boltdb",
				Path:    filepath.Join(t.TempDir(), "vuls.db"),
				Options: session.StorageOptions{BoltDB: bbolt.DefaultOptions},
			},
			id:   "CWE-707",
			want: "testdata/golden/get-cwe-data/CWE-707.json",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := test.PopulateDB(tt.config, tt.fixture); err != nil {
				t.Fatalf("populate db. error = %v", err)
			}

			s, err := tt.config.New()
			if err != nil {
				t.Fatalf("new session. error = %v", err)
			}

			if err := s.Storage().Open(); err != nil {
				t.Fatalf("open db connection. error = %v", err)
			}
			defer s.Storage().Close()

			got, err := s.GetCWEData(tt.id)
			switch {
			case tt.wantErr == nil && err != nil:
				t.Errorf("Session.GetCWEData() unexpected error: %v", err)
			case tt.wantErr != nil && err == nil:
				t.Errorf("Session.GetCWEData() expected error has not occurred: %v", tt.wantErr)
			case tt.wantErr != nil && err != nil:
				if tt.wantErr.Error() != err.Error() {
					t.Errorf("Session.GetCWEData() error mismatch: want %v, got %v", tt.wantErr, err)
				}
			default:
				f, err := os.Open(tt.want)
				if err != nil {
					t.Fatalf("open %s. err: %v", tt.want, err)
				}
				defer f.Close()

				var want dbTypes.CWEData
				if err := json.UnmarshalRead(f, &want); err != nil {
					t.Fatalf("unmarshal %s. err: %v", tt.want, err)
				}

				if diff := gocmp.Diff(want, got,
					gocmpopts.EquateEmpty(),
					gocmpopts.SortSlices(func(x, y datasourceTypes.DataSource) bool { return x.ID < y.ID }),
				); diff != "" {
					t.Errorf("Session.GetCWEData() data mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

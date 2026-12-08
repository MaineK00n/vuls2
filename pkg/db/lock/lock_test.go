package lock_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

func TestRead(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    lock.Lock
		wantErr bool
	}{
		{
			name: "valid",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "redhat-vex-v1-rhel", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
					{Name: "redhat-vex-v1-rhel", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				},
			},
		},
		{
			name: "sources from different registries and tags",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "127.0.0.1:5000/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "test", "type": "dotgit", "dotgit": {"repository": "ghcr.io/example/fork:test-tag", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "127.0.0.1:5000/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"}},
					{Name: "test", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/example/fork:test-tag", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				},
			},
		},
		{
			name: "sources on different branches",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "redhat-vex-v1-rhel", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", "branch": "main", "commit": "89abcdef0123456789abcdef0123456789abcdef"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
					{Name: "redhat-vex-v1-rhel", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", Branch: "main", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				},
			},
		},
		{
			// A dotgit without a commit follows its branch; "" is read as no
			// commit.
			name: "sources without commit",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly"}},
					{"name": "redhat-vex-v1-rhel", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", "branch": "main", "commit": ""}},
					{"name": "ubuntu-cve-tracker", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-ubuntu-cve-tracker", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly"}},
					{Name: "redhat-vex-v1-rhel", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", Branch: "main"}},
					{Name: "ubuntu-cve-tracker", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-ubuntu-cve-tracker", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				},
			},
		},
		{
			// A hold keeps a dotgit at its commit, so one without a commit
			// cannot carry it.
			name: "hold without commit",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "hold": true}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "source with hold",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}},
					{"name": "alma-osv", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-osv", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": false}},
					{"name": "redhat-vex-v1-rhel", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
					{Name: "alma-osv", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-osv", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
					{Name: "redhat-vex-v1-rhel", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				},
			},
		},
		{
			name: "branch with slash",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "release/v1", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "release/v1", Commit: "0123456789abcdef0123456789abcdef01234567"}}},
			},
		},
		{
			name: "branch with revision suffix ~1",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly~1", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch with revision suffix ^{commit}",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly^{commit}", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch with range",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "main..nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch with reflog",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly@{1}", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch starting with dash",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "-nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch with space",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "night ly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch ending in .lock",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly.lock", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch HEAD",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "HEAD", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch @",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "@", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "source without branch",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "empty branch",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			// Every source's branch is checked, not only the first one's.
			name: "invalid branch on a later source",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "redhat-vex-v1-rhel", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-redhat-vex-v1-rhel", "branch": "nightly~1", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			// The earlier format named one branch for the whole lock; it is
			// refused rather than read with the branch dropped.
			name: "branch on the lock",
			in: `{
				"branch": "nightly",
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			// A top-level branch is refused even with the branch on every
			// row, rather than read and ignored.
			name: "branch on the lock and on the source",
			in: `{
				"branch": "main",
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "source without type",
			in: `{
				"sources": [
					{"name": "alma-errata", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "unknown type",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "oci", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "type dotgit without the dotgit object",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit"}
				]
			}`,
			wantErr: true,
		},
		{
			// An object for a type vuls does not know is an unknown member,
			// not something to skip.
			name: "object of an unknown type",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}, "oci": {"repository": "ghcr.io/vulsio/vuls-data-db@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "dotgit fields on the source",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}
				]
			}`,
			wantErr: true,
		},
		{
			// hold belongs to the dotgit, whose commit it keeps.
			name: "hold on the source",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}, "hold": true}
				]
			}`,
			wantErr: true,
		},
		{
			name: "unknown dotgit member",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "tag": "v1"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "dir sources",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "new-source", "type": "dir", "dir": {"path": "./extracted/new-source"}},
					{"name": "other-source", "type": "dir", "dir": {"path": "/srv/extracted/other-source"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
					{Name: "new-source", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/new-source"}},
					{Name: "other-source", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "/srv/extracted/other-source"}},
				},
			},
		},
		{
			// Only the object the type names is checked and read: the dotgit
			// object of a dir source is decoded, so its members must be
			// known, but its repository and branch are not checked.
			name: "dir source with a dotgit object",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir", "dir": {"path": "./extracted/new-source"}, "dotgit": {"repository": "not a reference", "branch": "nightly~1"}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "new-source", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/new-source"}, Dotgit: &lock.Dotgit{Repository: "not a reference", Branch: "nightly~1"}},
				},
			},
		},
		{
			name: "dotgit source with a dir object",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}, "dir": {"path": ""}}
				]
			}`,
			want: lock.Lock{
				Sources: []lock.Source{
					{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}, Dir: &lock.Dir{Path: ""}},
				},
			},
		},
		{
			name: "type dir without the dir object",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir"}
				]
			}`,
			wantErr: true,
		},
		{
			name: "dir without path",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir", "dir": {}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "empty dir path",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir", "dir": {"path": ""}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "dir field on the source",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir", "path": "./extracted/new-source"}
				]
			}`,
			wantErr: true,
		},
		{
			// A dir has nothing to pin.
			name: "unknown dir member",
			in: `{
				"sources": [
					{"name": "new-source", "type": "dir", "dir": {"path": "./extracted/new-source", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "unknown member",
			in: `{
				"registry": "ghcr.io/vulsio/vuls-data-db",
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "unknown source member",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}, "approved": {}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "hold is not a boolean",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": "true"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "hold in another case",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "Hold": true}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "duplicate hold",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true, "hold": false}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "no sources",
			in: `{
				"sources": [

				]
			}`,
			wantErr: true,
		},
		{
			name: "empty name",
			in: `{
				"sources": [
					{"name": "", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "duplicate name",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata-2", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "missing repository",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository without tag",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository with digest",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository host ..",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "../vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository host .",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "./vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository without host",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository host only",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository with uppercase path",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/Vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository with empty path component",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio//vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "repository with invalid tag",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:alpha[", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "tag too long",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "duplicate repository",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}},
					{"name": "alma-errata-2", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "short commit",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "uppercase commit",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "0123456789ABCDEF0123456789ABCDEF01234567"}}
				]
			}`,
			wantErr: true,
		},
		{
			name: "branch name as commit",
			in: `{
				"sources": [
					{"name": "alma-errata", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", "branch": "nightly", "commit": "nightly"}}
				]
			}`,
			wantErr: true,
		},
		{
			name:    "not json",
			in:      `branch: nightly`,
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := lock.Read(strings.NewReader(tt.in))
			if (err != nil) != tt.wantErr {
				t.Fatalf("Read() error = %v, wantErr %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Read() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLock_Pinned(t *testing.T) {
	tests := []struct {
		name    string
		in      lock.Lock
		wantErr string
	}{
		{
			name: "dotgits with commits",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "main", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			}},
		},
		{
			name: "a dotgit that follows its branch and a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "main"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			wantErr: `not pinned: beta (a dotgit without a commit), local (type "dir")`,
		},
		{
			name:    "an invalid lock",
			in:      lock.Lock{},
			wantErr: "validate lock: sources is empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.in.Pinned()
			if tt.wantErr == "" {
				if err != nil {
					t.Errorf("Pinned() error = %v", err)
				}
				return
			}
			if err == nil || err.Error() != tt.wantErr {
				t.Errorf("Pinned() error = %v, wantErr %q", err, tt.wantErr)
			}
		})
	}
}

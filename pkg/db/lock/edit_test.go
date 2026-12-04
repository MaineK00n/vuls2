package lock_test

import (
	"encoding/json/v2"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

func TestLock_Select(t *testing.T) {
	tests := []struct {
		name    string
		in      lock.Lock
		names   []string
		want    lock.Lock
		wantErr string
	}{
		{
			name: "sources in the order of the lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			names: []string{"local", "alpha"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
		},
		{
			name: "a name given twice",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			names: []string{"beta", "beta"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
		},
		{
			name: "names not in the lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			names:   []string{"gamma", "alpha", "delta", "gamma"},
			wantErr: `no source named "gamma", "delta"`,
		},
		{
			name: "no names",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			names:   nil,
			wantErr: "no source names",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.in.Select(tt.names...)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Select() error = %v, wantErr %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("Select() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Select() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestLock_Add(t *testing.T) {
	tests := []struct {
		name    string
		in      lock.Lock
		source  lock.Source
		want    lock.Lock
		wantErr string
	}{
		{
			name: "between two sources",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
		},
		{
			name: "before every source",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source: lock.Source{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
		},
		{
			name: "after every source",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
		},
		{
			// Names sort as bytes: a name sorts before the names it starts.
			name: "before a name it starts",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: lock.Source{Name: "alma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "alma-errata", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
		},
		{
			// A lock not in name order is not sorted: the source goes before
			// the first source whose name sorts after it.
			name: "into a lock not in name order",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
		},
		{
			// Inserting into the sources in place would move them under the
			// lock Add was called on.
			name: "into a lock with room for another source",
			in: lock.Lock{Sources: slices.Grow([]lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}, 1)},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
		},
		{
			name: "a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: lock.Source{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
		},
		{
			name: "a dotgit that follows its branch, into a lock with a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "main"}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "main"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
		},
		{
			name: "a held dotgit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			}},
		},
		{
			name: "a name the lock has",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-2", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			wantErr: `a source named "alpha" already exists`,
		},
		{
			name: "a repository the lock has, under a name that sorts before",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source:  lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "main", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			wantErr: "gamma already names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma",
		},
		{
			name: "a repository the lock has, under a name that sorts after",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			wantErr: "alpha already names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
		},
		{
			// Refused as the lock with it added does not validate, not as a
			// repository the lock has.
			name: "a source of type dotgit without a dotgit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "beta", Type: lock.SourceTypeDotgit},
			wantErr: `validate lock with "beta" added: sources[1] (beta): type "dotgit" without a "dotgit" object`,
		},
		{
			name: "a hold without a commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Hold: true}},
			wantErr: `validate lock with "beta" added: sources[1] (beta): dotgit: hold without a commit`,
		},
		{
			name: "a dir without a path",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{}},
			wantErr: `validate lock with "local" added: sources[1] (local): dir: path is empty`,
		},
		{
			name: "an empty name",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  lock.Source{Name: "", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			wantErr: `validate lock with "" added: sources[0]: name is empty`,
		},
		{
			// Refused although the lock with the source added would be a
			// lock that validates.
			name: "an invalid lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit},
			}},
			source:  lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			wantErr: `validate lock: sources[0] (alpha): type "dotgit" without a "dotgit" object`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}

			got, err := tt.in.Add(tt.source)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Add() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("Add() error = %v", err)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("Add() mismatch (-want +got):\n%s", diff)
				}
			}

			after, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}
			if diff := cmp.Diff(string(before), string(after)); diff != "" {
				t.Errorf("Add() changed the lock it was called on (-before +after):\n%s", diff)
			}
		})
	}
}

func TestLock_Remove(t *testing.T) {
	tests := []struct {
		name        string
		in          lock.Lock
		source      string
		want        lock.Lock
		wantRemoved lock.Source
		wantErr     string
	}{
		{
			name: "a source between two others",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source: "beta",
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "gamma", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			wantRemoved: lock.Source{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
		},
		{
			name: "the first source",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source: "alpha",
			want: lock.Lock{Sources: []lock.Source{
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			wantRemoved: lock.Source{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
		},
		{
			name: "the last source, a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			source: "local",
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			wantRemoved: lock.Source{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
		},
		{
			name: "a source not in the lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "gamma",
			wantErr: `no source named "gamma"`,
		},
		{
			// Not in the lock is the error, not that a lock of one source
			// has nothing to spare.
			name: "a source not in a lock of one source",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "beta",
			wantErr: `no source named "beta"`,
		},
		{
			name: "the only source",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "alpha",
			wantErr: "alpha is the only source: a lock has at least one",
		},
		{
			// Refused although the lock without the source would be a lock
			// that validates.
			name: "an invalid lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit},
			}},
			source:  "beta",
			wantErr: `validate lock: sources[1] (beta): type "dotgit" without a "dotgit" object`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}

			got, gotRemoved, err := tt.in.Remove(tt.source)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Remove() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("Remove() error = %v", err)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("Remove() lock mismatch (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(tt.wantRemoved, gotRemoved); diff != "" {
					t.Errorf("Remove() source mismatch (-want +got):\n%s", diff)
				}
			}

			after, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}
			if diff := cmp.Diff(string(before), string(after)); diff != "" {
				t.Errorf("Remove() changed the lock it was called on (-before +after):\n%s", diff)
			}
		})
	}
}

func TestLock_Set(t *testing.T) {
	tests := []struct {
		name       string
		in         lock.Lock
		source     string
		commit     string
		hold       lock.Hold
		expect     lock.Expect
		want       lock.Lock
		wantChange lock.Change
		wantErr    string
	}{
		{
			name: "an older commit, from the commit judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldKeep,
			expect: lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"},
			},
		},
		{
			name: "a source that follows its branch is pinned",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main"}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldKeep,
			expect: lock.Expect{},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main"},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"},
			},
		},
		{
			// A run that already moved the source, re-run: nothing to
			// write, and the commit it was judged at is moot.
			name: "already as asked, from the commit judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldSet,
			expect: lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
			},
		},
		{
			// Neither commit nor hold changes, so the hold kept is no move.
			name: "a held source already at the commit, with its hold kept",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldKeep,
			expect: lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
			},
		},
		{
			// Set writes no repository, so a source in another one is not
			// the source judged, written or not.
			name: "already as asked, in another repository than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"},
			wantErr: "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
		},
		{
			name: "already as asked, on another branch than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldSet,
			expect:  lock.Expect{Branch: "nightly"},
			wantErr: "alpha is on branch main, not nightly",
		},
		{
			name: "at another commit than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			wantErr: "alpha is at 1111111111111111111111111111111111111111, not at 89abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name: "following its branch, not at the commit judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			wantErr: "alpha follows its branch, not at 89abcdef0123456789abcdef0123456789abcdef",
		},
		{
			name: "another repository than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			wantErr: "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
		},
		{
			name: "another branch than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			wantErr: "alpha is on branch main, not nightly",
		},
		{
			name: "a held source, with its hold kept",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			wantErr: "alpha is held at 89abcdef0123456789abcdef0123456789abcdef: moving it takes saying whether it stays held",
		},
		{
			name: "a held source, held at the new commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldSet,
			expect: lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
			},
		},
		{
			name: "a held source, released at the new commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldRelease,
			expect: lock.Expect{Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"},
			},
		},
		{
			name: "held where it is",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldSet,
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
			},
		},
		{
			name: "released where it is",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source: "alpha",
			commit: "0123456789abcdef0123456789abcdef01234567",
			hold:   lock.HoldRelease,
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"},
			},
		},
		{
			name: "a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			source:  "local",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{},
			wantErr: `local is of type "dir", not "dotgit": only a dotgit has a commit`,
		},
		{
			name: "a source not in the lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "beta",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{},
			wantErr: `no source named "beta"`,
		},
		{
			name: "an abbreviated commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "0123456",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{},
			wantErr: `unexpected commit. expected: "40 lowercase hex digits", actual: "0123456"`,
		},
		{
			name: "an uppercase commit to expect",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{Commit: "89ABCDEF0123456789ABCDEF0123456789ABCDEF"},
			wantErr: `unexpected commit to expect. expected: "40 lowercase hex digits", actual: "89ABCDEF0123456789ABCDEF0123456789ABCDEF"`,
		},
		{
			name:    "an invalid lock",
			in:      lock.Lock{},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.HoldKeep,
			expect:  lock.Expect{},
			wantErr: "validate lock: sources is empty",
		},
		{
			name: "an unknown hold",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "0123456789abcdef0123456789abcdef01234567",
			hold:    lock.Hold(3),
			expect:  lock.Expect{},
			wantErr: "unexpected hold 3",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}

			got, gotChange, err := tt.in.Set(tt.source, tt.commit, tt.hold, tt.expect)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Set() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("Set() error = %v", err)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("Set() lock mismatch (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(tt.wantChange, gotChange); diff != "" {
					t.Errorf("Set() change mismatch (-want +got):\n%s", diff)
				}
			}

			after, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}
			if diff := cmp.Diff(string(before), string(after)); diff != "" {
				t.Errorf("Set() changed the lock it was called on (-before +after):\n%s", diff)
			}
		})
	}
}

func TestLock_Bump(t *testing.T) {
	tests := []struct {
		name       string
		in         lock.Lock
		source     string
		commit     string
		expect     lock.Expect
		want       lock.Lock
		wantChange lock.Change
		wantErr    string
	}{
		{
			name: "to the commit extracted, from the commit judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source: "alpha",
			commit: "89abcdef0123456789abcdef0123456789abcdef",
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			},
		},
		{
			// The hold wins, even over a source still at the commit judged.
			name: "a held source is left as it is",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source: "alpha",
			commit: "89abcdef0123456789abcdef0123456789abcdef",
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true},
			},
		},
		{
			name: "a held source moved since it was judged is left as it is",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111", Hold: true}},
			}},
			source: "alpha",
			commit: "89abcdef0123456789abcdef0123456789abcdef",
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111", Hold: true}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111", Hold: true},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111", Hold: true},
			},
		},
		{
			name: "already at the commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source: "alpha",
			commit: "89abcdef0123456789abcdef0123456789abcdef",
			expect: lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567"},
			want: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			wantChange: lock.Change{
				Before: lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"},
				After:  lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"},
			},
		},
		{
			// Bump writes no branch, so a held source on another one is not
			// the source judged, left as it is or not.
			name: "a held source on another branch than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Branch: "nightly"},
			wantErr: "alpha is on branch main, not nightly",
		},
		{
			name: "already at the commit, in another repository than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"},
			wantErr: "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
		},
		{
			name: "a source that follows its branch",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{},
			wantErr: "alpha follows its branch: it has no commit to move",
		},
		{
			name: "at another commit than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "1111111111111111111111111111111111111111"}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567"},
			wantErr: "alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name: "another repository than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			wantErr: "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-v2, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
		},
		{
			name: "another branch than the one judged",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "alpha",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{Commit: "0123456789abcdef0123456789abcdef01234567", Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly"},
			wantErr: "alpha is on branch main, not nightly",
		},
		{
			name: "a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			source:  "local",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{},
			wantErr: `local is of type "dir", not "dotgit": only a dotgit has a commit`,
		},
		{
			name: "a source not in the lock",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "beta",
			commit:  "89abcdef0123456789abcdef0123456789abcdef",
			expect:  lock.Expect{},
			wantErr: `no source named "beta"`,
		},
		{
			name: "a branch name for a commit",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			source:  "alpha",
			commit:  "nightly",
			expect:  lock.Expect{},
			wantErr: `unexpected commit. expected: "40 lowercase hex digits", actual: "nightly"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}

			got, gotChange, err := tt.in.Bump(tt.source, tt.commit, tt.expect)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Bump() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("Bump() error = %v", err)
				}
				if diff := cmp.Diff(tt.want, got); diff != "" {
					t.Errorf("Bump() lock mismatch (-want +got):\n%s", diff)
				}
				if diff := cmp.Diff(tt.wantChange, gotChange); diff != "" {
					t.Errorf("Bump() change mismatch (-want +got):\n%s", diff)
				}
			}

			after, err := json.Marshal(tt.in)
			if err != nil {
				t.Fatalf("marshal lock: %v", err)
			}
			if diff := cmp.Diff(string(before), string(after)); diff != "" {
				t.Errorf("Bump() changed the lock it was called on (-before +after):\n%s", diff)
			}
		})
	}
}

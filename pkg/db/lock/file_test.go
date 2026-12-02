package lock_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

func TestLock_Encode(t *testing.T) {
	tests := []struct {
		name    string
		in      lock.Lock
		want    string
		wantErr string
	}{
		{
			name: "dotgits and a dir",
			in: lock.Lock{Sources: []lock.Source{
				{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567", Hold: true}},
				{Name: "beta", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", Branch: "main"}},
				{Name: "local", Type: lock.SourceTypeDir, Dir: &lock.Dir{Path: "./extracted/local"}},
			}},
			want: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "hold": true
      }
    },
    {
      "name": "beta",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
        "branch": "main"
      }
    },
    {
      "name": "local",
      "type": "dir",
      "dir": {
        "path": "./extracted/local"
      }
    }
  ]
}
`,
		},
		{
			name:    "an invalid lock",
			in:      lock.Lock{},
			wantErr: "validate lock: sources is empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			err := tt.in.Encode(&buf)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Encode() error = %v, wantErr %q", err, tt.wantErr)
				}
				if buf.Len() != 0 {
					t.Errorf("Encode() wrote %q for an invalid lock", buf.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("Encode() error = %v", err)
			}
			if diff := cmp.Diff(tt.want, buf.String()); diff != "" {
				t.Errorf("Encode() mismatch (-want +got):\n%s", diff)
			}

			got, err := lock.Read(&buf)
			if err != nil {
				t.Fatalf("Read() of what Encode() wrote: %v", err)
			}
			if diff := cmp.Diff(tt.in, got); diff != "" {
				t.Errorf("Read() of what Encode() wrote mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

// TestLock_EncodeReadBack checks that a lock in the form Encode writes reads
// back to the same bytes, so that a write changes only the lines it means to.
func TestLock_EncodeReadBack(t *testing.T) {
	tests := []struct {
		name string
		in   string
	}{
		{
			name: "pinned dotgits",
			in: `{
  "sources": [
    {
      "name": "alma-errata",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata",
        "branch": "nightly",
        "commit": "e5828a48c00291e026758f8f2db68b87fdacf71a"
      }
    },
    {
      "name": "alpine-secdb",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpine-secdb",
        "branch": "nightly",
        "commit": "45889abfd06473c570ca1d131cf2c9cd1e5e9bdf",
        "hold": true
      }
    }
  ]
}
`,
		},
		{
			name: "a dotgit that follows its branch and a dir",
			in: `{
  "sources": [
    {
      "name": "alma-errata",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata",
        "branch": "main"
      }
    },
    {
      "name": "local",
      "type": "dir",
      "dir": {
        "path": "../extracted/local"
      }
    }
  ]
}
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			l, err := lock.Read(strings.NewReader(tt.in))
			if err != nil {
				t.Fatalf("Read() error = %v", err)
			}
			var buf bytes.Buffer
			if err := l.Encode(&buf); err != nil {
				t.Fatalf("Encode() error = %v", err)
			}
			if diff := cmp.Diff(tt.in, buf.String()); diff != "" {
				t.Errorf("Encode() of what Read() read mismatch (-want +got):\n%s", diff)
			}
		})
	}
}

func TestReadFile(t *testing.T) {
	t.Run("a lock", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "db.lock.json")
		if err := os.WriteFile(path, []byte(`{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		got, err := lock.ReadFile(path)
		if err != nil {
			t.Fatalf("ReadFile() error = %v", err)
		}
		want := lock.Lock{Sources: []lock.Source{
			{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "0123456789abcdef0123456789abcdef01234567"}},
		}}
		if diff := cmp.Diff(want, got); diff != "" {
			t.Errorf("ReadFile() mismatch (-want +got):\n%s", diff)
		}
	})

	t.Run("an invalid lock", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "db.lock.json")
		if err := os.WriteFile(path, []byte(`{"sources": []}`), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := lock.ReadFile(path)
		if want := "read " + path + ": validate lock: sources is empty"; err == nil || err.Error() != want {
			t.Fatalf("ReadFile() error = %v, want %q", err, want)
		}
	})

	t.Run("no file", func(t *testing.T) {
		_, err := lock.ReadFile(filepath.Join(t.TempDir(), "db.lock.json"))
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("ReadFile() error = %v, want one for a missing file", err)
		}
	})
}

func TestWriteFile(t *testing.T) {
	t.Run("over a lock, keeping its permissions", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "db.lock.json")
		if err := os.WriteFile(path, []byte(`{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o640); err != nil {
			t.Fatal(err)
		}

		if err := lock.WriteFile(path, lock.Lock{Sources: []lock.Source{
			{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
		}}); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}

		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		want := `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`
		if diff := cmp.Diff(want, string(got)); diff != "" {
			t.Errorf("WriteFile() mismatch (-want +got):\n%s", diff)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o640 {
			t.Errorf("WriteFile() left mode %v, want %v", info.Mode().Perm(), fs.FileMode(0o640))
		}
		if diff := cmp.Diff([]string{"db.lock.json"}, entries(t, dir)); diff != "" {
			t.Errorf("WriteFile() left files behind (-want +got):\n%s", diff)
		}
	})

	t.Run("through a symlink, which stays", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "db.lock.json"), []byte(`{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("db.lock.json", filepath.Join(dir, "alias.lock.json")); err != nil {
			t.Fatal(err)
		}

		if err := lock.WriteFile(filepath.Join(dir, "alias.lock.json"), lock.Lock{Sources: []lock.Source{
			{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
		}}); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}

		info, err := os.Lstat(filepath.Join(dir, "alias.lock.json"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			t.Errorf("WriteFile() replaced the symlink with a %v", info.Mode())
		}
		got, err := os.ReadFile(filepath.Join(dir, "db.lock.json"))
		if err != nil {
			t.Fatal(err)
		}
		want := `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`
		if diff := cmp.Diff(want, string(got)); diff != "" {
			t.Errorf("WriteFile() mismatch (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"alias.lock.json", "db.lock.json"}, entries(t, dir)); diff != "" {
			t.Errorf("WriteFile() left files behind (-want +got):\n%s", diff)
		}
	})

	t.Run("an invalid lock leaves the file as it was", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "db.lock.json")
		if err := os.WriteFile(path, []byte(`{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`), 0o644); err != nil {
			t.Fatal(err)
		}

		err := lock.WriteFile(path, lock.Lock{})
		if want := "encode lock: validate lock: sources is empty"; err == nil || err.Error() != want {
			t.Fatalf("WriteFile() error = %v, want %q", err, want)
		}

		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(`{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`, string(got)); diff != "" {
			t.Errorf("WriteFile() changed the file (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string{"db.lock.json"}, entries(t, dir)); diff != "" {
			t.Errorf("WriteFile() left files behind (-want +got):\n%s", diff)
		}
	})

	t.Run("a directory in place of the lock leaves nothing behind", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "db.lock.json"), 0o755); err != nil {
			t.Fatal(err)
		}

		if err := lock.WriteFile(filepath.Join(dir, "db.lock.json"), lock.Lock{Sources: []lock.Source{
			{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
		}}); err == nil {
			t.Fatal("WriteFile() error = nil, want one for a directory")
		}
		if diff := cmp.Diff([]string{"db.lock.json"}, entries(t, dir)); diff != "" {
			t.Errorf("WriteFile() left files behind (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]string(nil), entries(t, filepath.Join(dir, "db.lock.json"))); diff != "" {
			t.Errorf("WriteFile() wrote into the directory (-want +got):\n%s", diff)
		}
	})

	t.Run("no file to write over", func(t *testing.T) {
		dir := t.TempDir()
		err := lock.WriteFile(filepath.Join(dir, "db.lock.json"), lock.Lock{Sources: []lock.Source{
			{Name: "alpha", Type: lock.SourceTypeDotgit, Dotgit: &lock.Dotgit{Repository: "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", Branch: "nightly", Commit: "89abcdef0123456789abcdef0123456789abcdef"}},
		}})
		if !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("WriteFile() error = %v, want one for a missing file", err)
		}
		if diff := cmp.Diff([]string(nil), entries(t, dir)); diff != "" {
			t.Errorf("WriteFile() created files (-want +got):\n%s", diff)
		}
	})
}

// entries lists the names in dir.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range es {
		names = append(names, e.Name())
	}
	return names
}

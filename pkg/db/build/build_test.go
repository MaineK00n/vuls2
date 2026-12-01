package build_test

import (
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	containerregistry "github.com/google/go-containerregistry/pkg/registry"
	bolt "go.etcd.io/bbolt"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/compress"
	registryPush "github.com/MaineK00n/vuls-data-update/pkg/dotgit/registry/push"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"

	"github.com/MaineK00n/vuls2/pkg/db/build"
	"github.com/MaineK00n/vuls2/pkg/db/session"
)

// extracted is a test extracted repository: commits on nightly oldest first,
// plus one commit on the branch stray that nightly does not contain, and the
// annotated tag v1 on the first commit.
type extracted struct {
	dir     string
	nightly []string
	stray   string
	// tag is the hash of the tag object v1, not of the commit it points to.
	tag string
}

func TestBuild(t *testing.T) {
	f := newFixture(t)

	// dataSource is what the db holds for one source: the commit and date
	// it records, and the name of its datasource.json. newExtracted names
	// the n-th commit's datasource "<source> <n>", so the name tells which
	// commit's tree was added.
	type dataSource struct {
		Commit string
		Date   time.Time
		Name   string
	}

	tests := []struct {
		name    string
		lock    build.Lock
		want    map[sourceTypes.SourceID]dataSource
		wantErr string
	}{
		{
			// The tree added must be the pinned commit's, not the head's.
			name: "source pinned behind the branch head",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.nightly[0]),
				f.source("beta", "nightly", f.beta.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[0], Date: commitDate(1), Name: "alpha 1"},
				"beta":  {Commit: f.beta.nightly[0], Date: commitDate(1), Name: "beta 1"},
			},
		},
		{
			name: "sources at the branch head",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.nightly[1]),
				f.source("beta", "nightly", f.beta.nightly[0]),
				f.source("gamma", "nightly", f.gamma.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[1], Date: commitDate(2), Name: "alpha 2"},
				"beta":  {Commit: f.beta.nightly[0], Date: commitDate(1), Name: "beta 1"},
				"gamma": {Commit: f.gamma.nightly[0], Date: commitDate(1), Name: "gamma 1"},
			},
		},
		{
			// The build does not read hold: a held source is added at its
			// commit like the others.
			name: "held source",
			lock: build.Lock{Sources: []build.Source{
				func() build.Source {
					s := f.source("alpha", "nightly", f.alpha.nightly[0])
					s.Dotgit.Hold = true
					return s
				}(),
				f.source("beta", "nightly", f.beta.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[0], Date: commitDate(1), Name: "alpha 1"},
				"beta":  {Commit: f.beta.nightly[0], Date: commitDate(1), Name: "beta 1"},
			},
		},
		{
			// Each source is checked against its own branch: alpha's second
			// commit is on nightly but not on stray, and beta's stray commit
			// is on stray but not on nightly, so taking either source's branch
			// for both fails.
			name: "sources on different branches",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.nightly[1]),
				f.source("beta", "stray", f.beta.stray),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[1], Date: commitDate(2), Name: "alpha 2"},
				"beta":  {Commit: f.beta.stray, Date: commitDate(2), Name: "beta 1"},
			},
		},
		{
			// A source without a commit is built at the head of its own
			// branch: alpha's nightly head, beta's stray head.
			name: "sources following their branches",
			lock: build.Lock{Sources: []build.Source{
				{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
				{Name: "beta", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-beta", f.registry), Branch: "stray"}},
				f.source("gamma", "nightly", f.gamma.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[1], Date: commitDate(2), Name: "alpha 2"},
				"beta":  {Commit: f.beta.stray, Date: commitDate(2), Name: "beta 1"},
				"gamma": {Commit: f.gamma.nightly[0], Date: commitDate(1), Name: "gamma 1"},
			},
		},
		{
			// A tag is not a branch: pull falls back to the tag v1 when
			// there is no branch v1, and refs/heads/v1 does not resolve.
			name: "tag as the branch of a source without a commit",
			lock: build.Lock{Sources: []build.Source{
				{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "v1"}},
			}},
			wantErr: `"refs/heads/v1" does not name a commit`,
		},
		{
			// The hash of an annotated tag resolves to a commit on nightly,
			// but is refused rather than built at that commit.
			name: "annotated tag's hash as the commit",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.tag),
			}},
			wantErr: "is not a commit's own full hash",
		},
		{
			name: "unknown branch without a commit",
			lock: build.Lock{Sources: []build.Source{
				{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "release"}},
			}},
			wantErr: "at the head of branch release",
		},
		{
			name: "commit outside the branch",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.stray),
			}},
			wantErr: "commit not reachable from branch",
		},
		{
			name: "commit missing from the repository",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", "0123456789abcdef0123456789abcdef01234567"),
			}},
			wantErr: "whose history may have been truncated or rewritten",
		},
		{
			name: "unknown branch",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "release", f.alpha.nightly[0]),
			}},
			wantErr: "check refs/heads/release exists: branch not found",
		},
		{
			name: "missing repository",
			lock: build.Lock{Sources: []build.Source{
				f.source("zeta", "nightly", f.alpha.nightly[0]),
			}},
			wantErr: "fetch manifest",
		},
		{
			// The sources before the failure have been added to the scratch
			// db; it must not end up at dbpath.
			name: "missing repository after others",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.nightly[0]),
				f.source("beta", "nightly", f.beta.nightly[0]),
				f.source("zeta", "nightly", f.alpha.nightly[0]),
				f.source("gamma", "nightly", f.gamma.nightly[0]),
			}},
			wantErr: "checkout zeta",
		},
		{
			// delta carries alpha's id and comes after it in the lock.
			name: "duplicate datasource id",
			lock: build.Lock{Sources: []build.Source{
				f.source("alpha", "nightly", f.alpha.nightly[1]),
				f.source("delta", "nightly", f.delta.nightly[0]),
				f.source("beta", "nightly", f.beta.nightly[0]),
			}},
			wantErr: "add delta",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbpath := filepath.Join(t.TempDir(), "vuls.db")
			work := filepath.Join(t.TempDir(), "work")

			err := runBuild(t, tt.lock, build.WithDBPath(dbpath), build.WithDir(work))

			// However the build ends, no scratch db or extracted tree is
			// left behind.
			assertNoScratch(t, dbpath)
			assertEmptyDir(t, work)

			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Build() error = %v, want %q", err, tt.wantErr)
				}
				if _, err := os.Lstat(dbpath); !os.IsNotExist(err) {
					t.Errorf("db written despite the failure: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatalf("Build() error = %v", err)
			}

			got := make(map[sourceTypes.SourceID]dataSource)
			for id, ds := range datasources(t, dbpath) {
				var d dataSource
				if ds.Extracted != nil {
					d.Commit = ds.Extracted.Commit
					if ds.Extracted.Date != nil {
						d.Date = *ds.Extracted.Date
					}
				}
				if ds.Name != nil {
					d.Name = *ds.Name
				}
				got[id] = d
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("datasources (-want +got):\n%s", diff)
			}
		})
	}
}

func TestBuild_Paths(t *testing.T) {
	f := newFixture(t)

	t.Run("db type other than boltdb is refused", func(t *testing.T) {
		// A connection string taken for a path would have its directory
		// part created and a scratch file put there before the db init
		// failed; the type is refused before anything touches the disk.
		dir := t.TempDir()
		t.Chdir(dir)
		lock := build.Lock{Sources: []build.Source{
			f.source("beta", "nightly", f.beta.nightly[0]),
		}}
		work := filepath.Join(t.TempDir(), "work")

		err := runBuild(t, lock, build.WithDBType("redis"), build.WithDBPath("redis://:secret@127.0.0.1:6379/0"), build.WithDir(work))
		if err == nil || !strings.Contains(err.Error(), `unexpected dbtype. accepts: ["boltdb"], actual: "redis"`) {
			t.Fatalf("Build() error = %v, want unexpected dbtype", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) > 0 {
			t.Errorf("created in the working directory: %v", entries)
		}
		if _, err := os.Lstat(work); !os.IsNotExist(err) {
			t.Errorf("work directory created before the check: %v", err)
		}
	})

	t.Run("existing db is refused", func(t *testing.T) {
		// Nothing is overwritten: a db path that already exists (also as a
		// dangling symlink) stops the build before any work.
		lock := build.Lock{Sources: []build.Source{
			f.source("beta", "nightly", f.beta.nightly[0]),
		}}
		tests := []struct {
			name    string
			symlink bool
		}{
			{name: "file"},
			{name: "dangling symlink", symlink: true},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				dir := t.TempDir()
				dbpath := filepath.Join(dir, "vuls.db")
				if tt.symlink {
					if err := os.Symlink(filepath.Join(dir, "nowhere"), dbpath); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(dbpath, []byte("keep"), 0o600); err != nil {
					t.Fatal(err)
				}
				work := filepath.Join(t.TempDir(), "work")

				err := runBuild(t, lock, build.WithDBPath(dbpath), build.WithDir(work))
				if err == nil || !strings.Contains(err.Error(), "already exists") {
					t.Fatalf("Build() error = %v, want already exists", err)
				}
				if !tt.symlink {
					if bs, err := os.ReadFile(dbpath); err != nil || string(bs) != "keep" {
						t.Errorf("%s changed: %q, %v", dbpath, bs, err)
					}
				}
				assertNoScratch(t, dbpath)
				if _, err := os.Stat(work); !os.IsNotExist(err) {
					t.Errorf("work directory created before the check: %v", err)
				}
			})
		}
	})

	t.Run("db path without a file name is refused", func(t *testing.T) {
		// The scratch db is renamed to dbpath at the end; a path naming no
		// file must stop the build before anything is pulled, not at that
		// rename.
		lock := build.Lock{Sources: []build.Source{
			f.source("beta", "nightly", f.beta.nightly[0]),
		}}
		tests := []struct {
			name   string
			suffix string
		}{
			{name: "trailing slash", suffix: "/"},
			{name: "dot", suffix: "/."},
			{name: "dot dot", suffix: "/.."},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				out := filepath.Join(t.TempDir(), "out")
				work := filepath.Join(t.TempDir(), "work")

				err := runBuild(t, lock, build.WithDBPath(fmt.Sprintf("%s%s", out, tt.suffix)), build.WithDir(work))
				if err == nil || !strings.Contains(err.Error(), "does not name a file") {
					t.Fatalf("Build() error = %v, want does not name a file", err)
				}
				for _, p := range []string{out, work} {
					if _, err := os.Lstat(p); !os.IsNotExist(err) {
						t.Errorf("%s created before the check: %v", p, err)
					}
				}
			})
		}
	})

	t.Run("paths through a symlink and ..", func(t *testing.T) {
		// alias points to real/sub, so the kernel resolves alias/../x to
		// real/x while a lexical clean would give x next to alias.
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "real", "sub"), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "real", "sub"), filepath.Join(root, "alias")); err != nil {
			t.Fatal(err)
		}
		lock := build.Lock{Sources: []build.Source{
			f.source("alpha", "nightly", f.alpha.nightly[0]),
			f.source("beta", "nightly", f.beta.nightly[0]),
		}}
		dbpath := fmt.Sprintf("%s/../new/vuls.db", filepath.Join(root, "alias"))
		dir := fmt.Sprintf("%s/../work", filepath.Join(root, "alias"))
		if err := runBuild(t, lock, build.WithDBPath(dbpath), build.WithDir(dir)); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		if _, err := os.Stat(filepath.Join(root, "real", "new", "vuls.db")); err != nil {
			t.Errorf("db not at the resolved path: %v", err)
		}
		assertNoScratch(t, filepath.Join(root, "real", "new", "vuls.db"))
		assertEmptyDir(t, filepath.Join(root, "real", "work"))
		for _, p := range []string{filepath.Join(root, "new"), filepath.Join(root, "work")} {
			if _, err := os.Lstat(p); !os.IsNotExist(err) {
				t.Errorf("%s created at the lexically cleaned path: %v", p, err)
			}
		}
	})

}

func TestBuild_OutputLock(t *testing.T) {
	f := newFixture(t)

	t.Run("commits filled in", func(t *testing.T) {
		// alpha follows nightly and gets its head; beta keeps its commit and
		// its hold.
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
			{Name: "beta", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-beta", f.registry), Branch: "nightly", Commit: f.beta.nightly[0], Hold: true}},
		}})
		out := filepath.Join(t.TempDir(), "built.lock.json")

		if err := build.Build(lockPath, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(out)); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
			{Name: "beta", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-beta", f.registry), Branch: "nightly", Commit: f.beta.nightly[0], Hold: true}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, out)); diff != "" {
			t.Errorf("written lock (-want +got):\n%s", diff)
		}
		// A new file gets 0644 and ends with a newline.
		fi, err := os.Stat(out)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o644 {
			t.Errorf("mode of %s: %v, want 0644", out, fi.Mode().Perm())
		}
		bs, err := os.ReadFile(out)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(string(bs), "}\n") {
			t.Errorf("%s does not end with a newline: %q", out, bs)
		}
	})

	t.Run("over the lock read", func(t *testing.T) {
		// The lock read is replaced as a whole, through a scratch file that
		// does not stay behind.
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}})

		if err := build.Build(lockPath, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(lockPath)); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, lockPath)); diff != "" {
			t.Errorf("written lock (-want +got):\n%s", diff)
		}
		entries, err := os.ReadDir(filepath.Dir(lockPath))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 {
			t.Errorf("files next to the lock: %v, want only %s", entries, filepath.Base(lockPath))
		}
	})

	t.Run("stdout", func(t *testing.T) {
		// "-" writes stdout, not a file named "-".
		t.Chdir(t.TempDir())
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}})
		stdout := filepath.Join(t.TempDir(), "stdout")
		w, err := os.Create(stdout)
		if err != nil {
			t.Fatal(err)
		}
		original := os.Stdout
		os.Stdout = w
		err = build.Build(lockPath, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock("-"))
		os.Stdout = original
		if cerr := w.Close(); cerr != nil {
			t.Fatal(cerr)
		}
		if err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, stdout)); diff != "" {
			t.Errorf("lock on stdout (-want +got):\n%s", diff)
		}
		if _, err := os.Lstat("-"); !os.IsNotExist(err) {
			t.Errorf("file named - written: %v", err)
		}
	})

	t.Run("not written when the build fails", func(t *testing.T) {
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
			{Name: "zeta", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-zeta", f.registry), Branch: "nightly"}},
		}})
		out := filepath.Join(t.TempDir(), "built.lock.json")

		err := build.Build(lockPath, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(out))
		if err == nil || !strings.Contains(err.Error(), "checkout zeta") {
			t.Fatalf("Build() error = %v, want checkout zeta", err)
		}
		// Neither the lock nor its scratch file is left.
		entries, err := os.ReadDir(filepath.Dir(out))
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) > 0 {
			t.Errorf("left next to the lock despite the failure: %v", entries)
		}
	})

	t.Run("path refused before the build", func(t *testing.T) {
		// A path the lock cannot be written to stops the build before
		// anything is pulled, rather than after every source.
		lock := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}}
		tests := []struct {
			name string
			// paths returns the db path and the lock path in dir, making
			// whatever the case needs there.
			paths   func(t *testing.T, dir string) (string, string)
			wantErr string
		}{
			{
				name: "the db path",
				paths: func(_ *testing.T, dir string) (string, string) {
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "vuls.db")
				},
				wantErr: "is the db path",
			},
			{
				name: "the db path, absolute against relative",
				paths: func(t *testing.T, dir string) (string, string) {
					t.Chdir(dir)
					return "vuls.db", filepath.Join(dir, "vuls.db")
				},
				wantErr: "is the db path",
			},
			{
				name: "the db path through a symlinked directory",
				paths: func(t *testing.T, dir string) (string, string) {
					if err := os.Symlink(dir, filepath.Join(dir, "alias")); err != nil {
						t.Fatal(err)
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "alias", "vuls.db")
				},
				wantErr: "is the db path",
			},
			{
				name: "the db path in another case",
				paths: func(t *testing.T, dir string) (string, string) {
					// Only a case-insensitive filesystem (as on macOS and
					// Windows) takes VULS.DB for vuls.db.
					if err := os.WriteFile(filepath.Join(dir, "probe"), nil, 0o644); err != nil {
						t.Fatal(err)
					}
					_, err := os.Lstat(filepath.Join(dir, "PROBE"))
					if err := os.Remove(filepath.Join(dir, "probe")); err != nil {
						t.Fatal(err)
					}
					if err != nil {
						t.Skip("the filesystem is case-sensitive")
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "VULS.DB")
				},
				wantErr: "is the db path",
			},
			{
				name: "under the db path",
				paths: func(_ *testing.T, dir string) (string, string) {
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "vuls.db", "built.lock.json")
				},
				wantErr: "not a directory",
			},
			{
				name: "through the db path and ..",
				paths: func(_ *testing.T, dir string) (string, string) {
					return filepath.Join(dir, "vuls.db"), fmt.Sprintf("%s/../built.lock.json", filepath.Join(dir, "vuls.db"))
				},
				wantErr: "not a directory",
			},
			{
				name: "a directory",
				paths: func(t *testing.T, dir string) (string, string) {
					if err := os.Mkdir(filepath.Join(dir, "out"), 0o755); err != nil {
						t.Fatal(err)
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "out")
				},
				wantErr: "is a directory",
			},
			{
				name: "a named pipe",
				paths: func(t *testing.T, dir string) (string, string) {
					if _, err := exec.LookPath("mkfifo"); err != nil {
						t.Skip("mkfifo is not installed")
					}
					if bs, err := exec.Command("mkfifo", filepath.Join(dir, "fifo")).CombinedOutput(); err != nil {
						t.Fatalf("mkfifo: %v\n%s", err, bs)
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "fifo")
				},
				wantErr: "is not a regular file",
			},
			{
				name: "trailing slash",
				paths: func(_ *testing.T, dir string) (string, string) {
					return filepath.Join(dir, "vuls.db"), fmt.Sprintf("%s/", filepath.Join(dir, "out"))
				},
				wantErr: "does not name a file",
			},
			{
				name: "under a file",
				paths: func(t *testing.T, dir string) (string, string) {
					if err := os.WriteFile(filepath.Join(dir, "file"), []byte("keep"), 0o644); err != nil {
						t.Fatal(err)
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "file", "built.lock.json")
				},
				wantErr: "not a directory",
			},
			{
				name: "a directory that cannot be written to",
				paths: func(t *testing.T, dir string) (string, string) {
					if os.Geteuid() == 0 {
						t.Skip("root writes to any directory")
					}
					if err := os.Mkdir(filepath.Join(dir, "ro"), 0o555); err != nil {
						t.Fatal(err)
					}
					return filepath.Join(dir, "vuls.db"), filepath.Join(dir, "ro", "built.lock.json")
				},
				wantErr: "create scratch file",
			},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				dir := t.TempDir()
				dbpath, outputLock := tt.paths(t, dir)
				work := filepath.Join(t.TempDir(), "work")

				err := runBuild(t, lock, build.WithDBPath(dbpath), build.WithDir(work), build.WithOutputLock(outputLock))
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("Build() error = %v, want %q", err, tt.wantErr)
				}
				if _, err := os.Lstat(work); !os.IsNotExist(err) {
					t.Errorf("work directory created before the check: %v", err)
				}
				if _, err := os.Lstat(filepath.Join(dir, "vuls.db")); !os.IsNotExist(err) {
					t.Errorf("db path taken: %v", err)
				}
				assertNoScratch(t, filepath.Join(dir, "vuls.db"))
			})
		}
	})

	t.Run("into a directory made for it", func(t *testing.T) {
		// The lock's directory is made, as the db's is, apart from it.
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}})
		dir := t.TempDir()

		if err := build.Build(lockPath, build.WithDBPath(filepath.Join(dir, "db", "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(filepath.Join(dir, "out", "built.lock.json"))); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, filepath.Join(dir, "out", "built.lock.json"))); diff != "" {
			t.Errorf("written lock (-want +got):\n%s", diff)
		}
	})

	t.Run("through a symlinked directory and ..", func(t *testing.T) {
		// alias points to real/sub, so the kernel resolves alias/../x to
		// real/x while a lexical clean would give x next to alias.
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "real", "sub"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(root, "real", "sub"), filepath.Join(root, "alias")); err != nil {
			t.Fatal(err)
		}
		lockPath := writeLock(t, build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}})

		if err := build.Build(lockPath, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(fmt.Sprintf("%s/../built.lock.json", filepath.Join(root, "alias")))); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, filepath.Join(root, "real", "built.lock.json"))); diff != "" {
			t.Errorf("lock at the resolved path (-want +got):\n%s", diff)
		}
		if _, err := os.Lstat(filepath.Join(root, "built.lock.json")); !os.IsNotExist(err) {
			t.Errorf("lock written at the lexically cleaned path: %v", err)
		}
	})

	t.Run("through a symlink", func(t *testing.T) {
		// The file the symlink points to is replaced, with its mode, and
		// the symlink stays.
		dir := t.TempDir()
		real := filepath.Join(dir, "real.lock.json")
		bs, err := json.Marshal(build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
		}})
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(real, bs, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(real, 0o600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link.lock.json")
		if err := os.Symlink(real, link); err != nil {
			t.Fatal(err)
		}

		if err := build.Build(link, build.WithDBPath(filepath.Join(t.TempDir(), "vuls.db")), build.WithDir(filepath.Join(t.TempDir(), "work")), build.WithOutputLock(link)); err != nil {
			t.Fatalf("Build() error = %v", err)
		}

		want := build.Lock{Sources: []build.Source{
			{Name: "alpha", Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly", Commit: f.alpha.nightly[1]}},
		}}
		if diff := cmp.Diff(want, readLockFile(t, real)); diff != "" {
			t.Errorf("lock behind the symlink (-want +got):\n%s", diff)
		}
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s is no longer a symlink: %v, %v", link, fi, err)
		}
		if fi, err := os.Stat(real); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("mode of %s: %v, %v, want 0600", real, fi, err)
		}
	})
}

// readLockFile reads and validates the lock at path.
func readLockFile(t *testing.T, path string) build.Lock {
	t.Helper()
	r, err := os.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer r.Close()
	l, err := build.ReadLock(r)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return l
}

// fixture is a registry serving the extracted repositories the tests build
// from: alpha with two commits on nightly, beta and gamma with one each, and
// delta, which declares alpha's datasource id.
type fixture struct {
	registry                  string
	alpha, beta, gamma, delta extracted
}

// newFixture starts the registry and pushes the repositories to it. The
// registry is reached through http.DefaultTransport, which is swapped for
// the test server's until cleanup, so tests using it must not run in
// parallel.
func newFixture(t *testing.T) fixture {
	t.Helper()

	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}

	ts := httptest.NewTLSServer(containerregistry.New())
	t.Cleanup(ts.Close)

	originalTransport := http.DefaultTransport
	http.DefaultTransport = ts.Client().Transport
	t.Cleanup(func() {
		http.DefaultTransport = originalTransport
	})

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	f := fixture{
		registry: fmt.Sprintf("%s/vulsio/vuls-data-db", u.Host),
		alpha:    newExtracted(t, "alpha", "alpha", 2),
		beta:     newExtracted(t, "beta", "beta", 1),
		gamma:    newExtracted(t, "gamma", "gamma", 1),
		delta:    newExtracted(t, "delta", "alpha", 1),
	}
	for name, e := range map[string]extracted{"alpha": f.alpha, "beta": f.beta, "gamma": f.gamma, "delta": f.delta} {
		pushExtracted(t, f.registry, name, e.dir)
	}
	return f
}

// runBuild writes lock to a file, runs Build on it and fails the test if it
// does not return in time, so a scheduling bug shows up as a failure rather
// than a hung test.
func runBuild(t *testing.T, lock build.Lock, opts ...build.Option) error {
	t.Helper()
	lockPath := writeLock(t, lock)
	ch := make(chan error, 1)
	go func() {
		ch <- build.Build(lockPath, opts...)
	}()
	select {
	case err := <-ch:
		return err
	case <-time.After(2 * time.Minute):
		t.Fatal("Build() did not return in 2 minutes")
		return nil
	}
}

// commitDate is the author date of the n-th commit newExtracted makes. Its
// committer date is 12 hours later, so a build that read the committer date
// would not match.
func commitDate(n int) time.Time {
	return time.Date(2026, 1, n, 0, 0, 0, 0, time.UTC)
}

// writeLock writes lock as JSON to a file and returns its path.
func writeLock(t *testing.T, lock build.Lock) string {
	t.Helper()
	bs, err := json.Marshal(lock)
	if err != nil {
		t.Fatalf("marshal lock: %v", err)
	}
	path := filepath.Join(t.TempDir(), "lock.json")
	if err := os.WriteFile(path, bs, 0o600); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	return path
}

// assertNoScratch fails if a scratch db of dbpath was left behind.
func assertNoScratch(t *testing.T, dbpath string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(filepath.Dir(dbpath), fmt.Sprintf(".%s.build-*", filepath.Base(dbpath))))
	if err != nil {
		t.Fatal(err)
	}
	if len(matches) > 0 {
		t.Errorf("scratch db left behind: %v", matches)
	}
}

// assertEmptyDir fails if the work directory still holds anything.
func assertEmptyDir(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	if len(entries) > 0 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("%s not cleaned up: %v", dir, names)
	}
}

// newExtracted makes a repository shaped like vuls-data-extracted-<name>:
// datasource.json at the root declaring id, n commits on nightly (main at
// the same tip), one stray commit on another branch, and the annotated tag v1
// on the first commit.
func newExtracted(t *testing.T, name, id string, n int) extracted {
	t.Helper()

	dir := filepath.Join(t.TempDir(), fmt.Sprintf("vuls-data-extracted-%s", name))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	run := func(date time.Time, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = append(os.Environ(), fmt.Sprintf("GIT_AUTHOR_DATE=%s", date.Format(time.RFC3339)), fmt.Sprintf("GIT_COMMITTER_DATE=%s", date.Add(12*time.Hour).Format(time.RFC3339)), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		bs, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", cmd.String(), err, bs)
		}
		return strings.TrimSpace(string(bs))
	}

	run(commitDate(1), "init", "-q", "-b", "nightly")

	// datasource.json carries the commit number in its name, so the
	// datasource read back from the db tells which commit's tree was
	// restored and added.
	writeDataSource := func(i int) {
		t.Helper()
		ds := datasourceTypes.DataSource{
			ID:   sourceTypes.SourceID(id),
			Name: func() *string { s := fmt.Sprintf("%s %d", name, i); return &s }(),
		}
		bs, err := json.Marshal(ds)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "datasource.json"), bs, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	e := extracted{dir: dir}
	for i := 1; i <= n; i++ {
		writeDataSource(i)
		if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte(fmt.Sprintf("%s %d\n", name, i)), 0o644); err != nil {
			t.Fatal(err)
		}
		run(commitDate(i), "add", "-A")
		run(commitDate(i), "commit", "-q", "-m", fmt.Sprintf("extract %d", i))
		e.nightly = append(e.nightly, run(commitDate(i), "rev-parse", "HEAD"))
	}
	run(commitDate(n), "branch", "main")
	run(commitDate(n), "tag", "-a", "-m", "v1", "v1", e.nightly[0])
	e.tag = run(commitDate(n), "rev-parse", "v1")

	run(commitDate(n+1), "switch", "-q", "-c", "stray", e.nightly[0])
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("stray\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run(commitDate(n+1), "add", "-A")
	run(commitDate(n+1), "commit", "-q", "-m", "stray")
	e.stray = run(commitDate(n+1), "rev-parse", "HEAD")
	run(commitDate(n+1), "switch", "-q", "nightly")

	return e
}

// source is a lock row for the extracted repository name, as pushExtracted
// publishes it.
func (f fixture) source(name, branch, commit string) build.Source {
	return build.Source{Name: name, Type: build.SourceTypeDotgit, Dotgit: &build.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-%s", f.registry, name), Branch: branch, Commit: commit}}
}

// pushExtracted packs the repository's .git as a dotgit and pushes it to
// <registry>:vuls-data-extracted-<name>, the way vuls-data-db publishes.
func pushExtracted(t *testing.T, registry, name, dir string) {
	t.Helper()

	dotgit := filepath.Join(t.TempDir(), fmt.Sprintf("vuls-data-extracted-%s.tar.zst", name))
	if err := compress.Compress(dir, dotgit, compress.WithRoot(fmt.Sprintf("vuls-data-extracted-%s", name))); err != nil {
		t.Fatalf("compress %s: %v", name, err)
	}
	if err := registryPush.Push(fmt.Sprintf("%s:vuls-data-extracted-%s", registry, name), dotgit, "token", registryPush.WithForce(true)); err != nil {
		t.Fatalf("push %s: %v", name, err)
	}
}

func datasources(t *testing.T, dbpath string) map[sourceTypes.SourceID]datasourceTypes.DataSource {
	t.Helper()

	s, err := (&session.Config{Type: "boltdb", Path: dbpath, Options: session.StorageOptions{BoltDB: bolt.DefaultOptions}}).New()
	if err != nil {
		t.Fatalf("new db connection: %v", err)
	}
	if err := s.Storage().Open(); err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer s.Storage().Close()

	dss, err := s.Storage().GetDataSources()
	if err != nil {
		t.Fatalf("get datasources: %v", err)
	}
	m := make(map[sourceTypes.SourceID]datasourceTypes.DataSource, len(dss))
	for _, ds := range dss {
		m[ds.ID] = ds
	}
	return m
}

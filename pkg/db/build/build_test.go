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
	dataTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/data"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"

	"github.com/MaineK00n/vuls2/pkg/db/build"
	dbLock "github.com/MaineK00n/vuls2/pkg/db/lock"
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
	// tree is the hash of the tree of the head of nightly.
	tree string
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
		name string
		lock dbLock.Lock
		want map[sourceTypes.SourceID]dataSource
		// wantRoot, when set, is the datasources the root CVE-2026-0001
		// lists, in the order the db keeps: the last added first. Every
		// source in the fixture carries that root, so the order shows the
		// order the sources were added in.
		wantRoot []sourceTypes.SourceID
		wantErr  string
	}{
		{
			// The tree added must be the pinned commit's, not the head's.
			name: "source pinned behind the branch head",
			lock: dbLock.Lock{Sources: []dbLock.Source{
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
			lock: dbLock.Lock{Sources: []dbLock.Source{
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
			lock: dbLock.Lock{Sources: []dbLock.Source{
				func() dbLock.Source {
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
			lock: dbLock.Lock{Sources: []dbLock.Source{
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
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "alpha", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "nightly"}},
				{Name: "beta", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-beta", f.registry), Branch: "stray"}},
				f.source("gamma", "nightly", f.gamma.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[1], Date: commitDate(2), Name: "alpha 2"},
				"beta":  {Commit: f.beta.stray, Date: commitDate(2), Name: "beta 1"},
				"gamma": {Commit: f.gamma.nightly[0], Date: commitDate(1), Name: "gamma 1"},
			},
		},
		{
			// A tag is not a branch: refs/heads/v1 names a branch only, so
			// the pull does not fall back to the tag v1.
			name: "tag as the branch of a source without a commit",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "alpha", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "v1"}},
			}},
			wantErr: fmt.Sprintf("pull %s:vuls-data-extracted-alpha at the head of branch v1", f.registry),
		},
		{
			// The branch is named after the hash of eta's first commit, but
			// is at the head of nightly: the tree added and the commit
			// recorded are the head's, not the first commit's.
			name: "branch named after a commit's hash",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "eta", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-eta", f.registry), Branch: f.eta.nightly[0]}},
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"eta": {Commit: f.eta.nightly[1], Date: commitDate(2), Name: "eta 2"},
			},
		},
		{
			// The branch is named after a hash no object has: it is checked
			// out as a branch, not looked up as a commit.
			name: "branch named after a missing hash",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "eta", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-eta", f.registry), Branch: "0123456789abcdef0123456789abcdef01234567"}},
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"eta": {Commit: f.eta.nightly[1], Date: commitDate(2), Name: "eta 2"},
			},
		},
		{
			// git switch takes refs/heads/main for the branch named
			// refs/heads/main, at the stray commit, but the head of main is
			// the head of nightly.
			name: "branch beside a branch named after its ref",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "eta", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-eta", f.registry), Branch: "main"}},
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"eta": {Commit: f.eta.nightly[1], Date: commitDate(2), Name: "eta 2"},
			},
		},
		{
			// A branch is named after the pinned commit's hash, at the head
			// of nightly: the tree added is the pinned commit's, not the
			// branch's.
			name: "commit that a branch is named after",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("eta", "nightly", f.eta.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"eta": {Commit: f.eta.nightly[0], Date: commitDate(1), Name: "eta 1"},
			},
		},
		{
			// The hash of an annotated tag resolves to a commit on nightly,
			// but is refused rather than built at that commit.
			name: "annotated tag's hash as the commit",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.tag),
			}},
			wantErr: "is not a commit's own full hash",
		},
		{
			// The hash of a tree is in the dotgit, but names no commit, so
			// the pull finds no commit of that hash.
			name: "tree's hash as the commit",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.tree),
			}},
			wantErr: fmt.Sprintf("at %s: %s^{commit} is not in", f.alpha.tree, f.alpha.tree),
		},
		{
			name: "unknown branch without a commit",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "alpha", Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-alpha", f.registry), Branch: "release"}},
			}},
			wantErr: "at the head of branch release",
		},
		{
			name: "commit outside the branch",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.stray),
			}},
			wantErr: "commit not reachable from branch",
		},
		{
			name: "commit missing from the repository",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", "0123456789abcdef0123456789abcdef01234567"),
			}},
			wantErr: "whose history may have been truncated or rewritten",
		},
		{
			name: "unknown branch",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "release", f.alpha.nightly[0]),
			}},
			wantErr: "check refs/heads/release exists: branch not found",
		},
		{
			name: "missing repository",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("zeta", "nightly", f.alpha.nightly[0]),
			}},
			wantErr: "fetch manifest",
		},
		{
			// The sources before the failure have been added to the scratch
			// db; it must not end up at dbpath.
			name: "missing repository after others",
			lock: dbLock.Lock{Sources: []dbLock.Source{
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
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.nightly[1]),
				f.source("delta", "nightly", f.delta.nightly[0]),
				f.source("beta", "nightly", f.beta.nightly[0]),
			}},
			wantErr: "add delta",
		},
		{
			// A dir is added as it is, between the dotgits, in lock order:
			// the root all three carry lists them last added first. Its
			// datasource.json is not stamped, so the db records no commit or
			// date for it.
			name: "dir between dotgits",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.nightly[0]),
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: func() string {
					dir := newDir(t, "local", `{"id": "local", "name": "local 1"}`)
					if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(dir, "data", "CVE-2026-0001.json"), []byte(`{"id": "CVE-2026-0001", "data_source": {"id": "local"}}`), 0o644); err != nil {
						t.Fatal(err)
					}
					return dir
				}()}},
				f.source("beta", "nightly", f.beta.nightly[0]),
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"alpha": {Commit: f.alpha.nightly[0], Date: commitDate(1), Name: "alpha 1"},
				"local": {Name: "local 1"},
				"beta":  {Commit: f.beta.nightly[0], Date: commitDate(1), Name: "beta 1"},
			},
			wantRoot: []sourceTypes.SourceID{"beta", "local", "alpha"},
		},
		{
			// A git work tree is a dir like any other: its files are added as
			// they are on disk, the uncommitted datasource.json included, and
			// .git is not read.
			name: "dir in a git work tree with an uncommitted change",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "epsilon", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: func() string {
					e := newExtracted(t, "epsilon", "epsilon", 1)
					if err := os.WriteFile(filepath.Join(e.dir, "datasource.json"), []byte(`{"id": "epsilon", "name": "epsilon uncommitted"}`), 0o644); err != nil {
						t.Fatal(err)
					}
					return e.dir
				}()}},
			}},
			want: map[sourceTypes.SourceID]dataSource{
				"epsilon": {Name: "epsilon uncommitted"},
			},
		},
		{
			// Dirs are checked before anything is pulled: zeta's repository
			// is missing too, but the dir after it fails first.
			name: "missing dir",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("zeta", "nightly", f.alpha.nightly[0]),
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: filepath.Join(t.TempDir(), "missing")}},
			}},
			wantErr: "local: dir",
		},
		{
			name: "dir without datasource.json",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: t.TempDir()}},
			}},
			wantErr: "datasource.json: no such file or directory",
		},
		{
			name: "dir whose datasource.json has no id",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: newDir(t, "local", `{"name": "local 1"}`)}},
			}},
			wantErr: "id is empty",
		},
		{
			name: "dir that is a file",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: filepath.Join(newDir(t, "local", `{"id": "local", "name": "local 1"}`), "datasource.json")}},
			}},
			wantErr: "is not a directory",
		},
		{
			// Two dirs with one id are found with the dirs, before anything
			// is pulled: zeta's repository is missing too, and comes first.
			name: "dirs with the same id",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("zeta", "nightly", f.alpha.nightly[0]),
				{Name: "local-a", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: newDir(t, "local-a", `{"id": "local", "name": "local a"}`)}},
				{Name: "local-b", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: newDir(t, "local-b", `{"id": "local", "name": "local b"}`)}},
			}},
			wantErr: `dirs of local-a and local-b both have datasource id "local"`,
		},
		{
			// The dir declares alpha's id, as delta does above.
			name: "dir with the id of a dotgit",
			lock: dbLock.Lock{Sources: []dbLock.Source{
				f.source("alpha", "nightly", f.alpha.nightly[1]),
				{Name: "local", Type: dbLock.SourceTypeDir, Dir: &dbLock.Dir{Path: newDir(t, "local", `{"id": "alpha", "name": "local 1"}`)}},
			}},
			wantErr: "add local",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbpath := filepath.Join(t.TempDir(), "vuls.db")
			work := filepath.Join(t.TempDir(), "work")

			err := runBuild(t, tt.lock, build.WithDBPath(dbpath), build.WithDir(work))

			// However the build ends, no scratch db or extracted tree is
			// left behind. A build that stops at the dirs, before anything
			// is pulled, has not made the work directory at all.
			assertNoScratch(t, dbpath)
			if _, err := os.Lstat(work); err == nil {
				assertEmptyDir(t, work)
			} else if !os.IsNotExist(err) {
				t.Fatal(err)
			}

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
			if tt.wantRoot != nil {
				if diff := cmp.Diff(tt.wantRoot, rootSources(t, dbpath, "CVE-2026-0001")); diff != "" {
					t.Errorf("datasources of root CVE-2026-0001 (-want +got):\n%s", diff)
				}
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
		lock := dbLock.Lock{Sources: []dbLock.Source{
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
		lock := dbLock.Lock{Sources: []dbLock.Source{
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
		lock := dbLock.Lock{Sources: []dbLock.Source{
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
		lock := dbLock.Lock{Sources: []dbLock.Source{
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

func TestBuild_Dir(t *testing.T) {
	// writeFile writes content to path, making its directory.
	writeFile := func(t *testing.T, path, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// name returns the name of the datasource id holds in the db.
	name := func(t *testing.T, dbpath string, id sourceTypes.SourceID) string {
		t.Helper()
		ds, ok := datasources(t, dbpath)[id]
		if !ok || ds.Name == nil {
			t.Fatalf("datasource %q is not in the db", id)
		}
		return *ds.Name
	}

	t.Run("relative path from the lock's directory", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "locks", "extracted", "local", "datasource.json"), `{"id": "local", "name": "lock directory"}`)
		writeFile(t, filepath.Join(dir, "extracted", "local", "datasource.json"), `{"id": "local", "name": "current directory"}`)
		writeFile(t, filepath.Join(dir, "locks", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "extracted/local"}}]}`)
		t.Chdir(dir)
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build(filepath.Join("locks", "lock.json"), build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "lock directory" {
			t.Errorf("datasource name = %q, want %q", got, "lock directory")
		}
		// The dir is left as it was: not stamped, not removed.
		bs, err := os.ReadFile(filepath.Join(dir, "locks", "extracted", "local", "datasource.json"))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(bs); got != `{"id": "local", "name": "lock directory"}` {
			t.Errorf("datasource.json = %s, want it unchanged", got)
		}
	})

	t.Run("relative path through a symlink and ..", func(t *testing.T) {
		// alias/.. is the parent of alias's target, as the kernel resolves
		// it, not the lock's directory, as a lexical clean would have it.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "a", "src", "datasource.json"), `{"id": "local", "name": "kernel"}`)
		writeFile(t, filepath.Join(dir, "locks", "src", "datasource.json"), `{"id": "local", "name": "lexical"}`)
		if err := os.MkdirAll(filepath.Join(dir, "a", "b"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(filepath.Join(dir, "a", "b"), filepath.Join(dir, "locks", "alias")); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "locks", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "alias/../src"}}]}`)
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build(filepath.Join(dir, "locks", "lock.json"), build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "kernel" {
			t.Errorf("datasource name = %q, want %q", got, "kernel")
		}
	})

	t.Run("relative path from the directory a symlinked lock is in", func(t *testing.T) {
		// The paths in a lock are taken from where it lives, however it is
		// reached.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "repo", "extracted", "local", "datasource.json"), `{"id": "local", "name": "lock's directory"}`)
		writeFile(t, filepath.Join(dir, "links", "extracted", "local", "datasource.json"), `{"id": "local", "name": "symlink's directory"}`)
		writeFile(t, filepath.Join(dir, "repo", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "extracted/local"}}]}`)
		if err := os.Symlink(filepath.Join(dir, "repo", "lock.json"), filepath.Join(dir, "links", "lock.json")); err != nil {
			t.Fatal(err)
		}
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build(filepath.Join(dir, "links", "lock.json"), build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "lock's directory" {
			t.Errorf("datasource name = %q, want %q", got, "lock's directory")
		}
	})

	t.Run("relative path with .. from a current directory reached through a symlink", func(t *testing.T) {
		// The current directory is entered through links/cwd, so $PWD names
		// the symlink. ../src is taken from where it really is, real/cwd, as
		// the kernel takes it, not from links, as a lexical clean of $PWD
		// would have it.
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "real", "src", "datasource.json"), `{"id": "local", "name": "kernel"}`)
		writeFile(t, filepath.Join(dir, "links", "src", "datasource.json"), `{"id": "local", "name": "lexical"}`)
		writeFile(t, filepath.Join(dir, "real", "cwd", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "../src"}}]}`)
		if err := os.Symlink(filepath.Join(dir, "real", "cwd"), filepath.Join(dir, "links", "cwd")); err != nil {
			t.Fatal(err)
		}
		t.Chdir(filepath.Join(dir, "links", "cwd"))
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build("lock.json", build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "kernel" {
			t.Errorf("datasource name = %q, want %q", got, "kernel")
		}
	})

	t.Run("relative path with .. for stdin from a current directory reached through a symlink", func(t *testing.T) {
		// As above, for a lock on stdin, whose paths are taken from the
		// current directory itself.
		dir, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(dir, "real", "src", "datasource.json"), `{"id": "local", "name": "kernel"}`)
		writeFile(t, filepath.Join(dir, "links", "src", "datasource.json"), `{"id": "local", "name": "lexical"}`)
		writeFile(t, filepath.Join(dir, "real", "cwd", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "../src"}}]}`)
		if err := os.Symlink(filepath.Join(dir, "real", "cwd"), filepath.Join(dir, "links", "cwd")); err != nil {
			t.Fatal(err)
		}
		t.Chdir(filepath.Join(dir, "links", "cwd"))
		stdin, err := os.Open(filepath.Join(dir, "real", "cwd", "lock.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		original := os.Stdin
		os.Stdin = stdin
		t.Cleanup(func() { os.Stdin = original })
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build("-", build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "kernel" {
			t.Errorf("datasource name = %q, want %q", got, "kernel")
		}
	})

	t.Run("relative path from the current directory for stdin", func(t *testing.T) {
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "locks", "extracted", "local", "datasource.json"), `{"id": "local", "name": "lock directory"}`)
		writeFile(t, filepath.Join(dir, "extracted", "local", "datasource.json"), `{"id": "local", "name": "current directory"}`)
		writeFile(t, filepath.Join(dir, "locks", "lock.json"), `{"sources": [{"name": "local", "type": "dir", "dir": {"path": "extracted/local"}}]}`)
		t.Chdir(dir)
		stdin, err := os.Open(filepath.Join(dir, "locks", "lock.json"))
		if err != nil {
			t.Fatal(err)
		}
		defer stdin.Close()
		original := os.Stdin
		os.Stdin = stdin
		t.Cleanup(func() { os.Stdin = original })
		dbpath := filepath.Join(t.TempDir(), "vuls.db")

		if err := build.Build("-", build.WithDBPath(dbpath), build.WithDir(t.TempDir())); err != nil {
			t.Fatalf("Build() error = %v", err)
		}
		if got := name(t, dbpath, "local"); got != "current directory" {
			t.Errorf("datasource name = %q, want %q", got, "current directory")
		}
	})
}

// fixture is a registry serving the extracted repositories the tests build
// from: alpha with two commits on nightly, beta and gamma with one each,
// delta, which declares alpha's datasource id, and eta with two commits on
// nightly and branches whose names read as other revisions (see
// newFixture).
type fixture struct {
	registry                       string
	alpha, beta, gamma, delta, eta extracted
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
		eta:      newExtracted(t, "eta", "eta", 2),
	}
	// eta has a branch named after the hash of its first commit and one
	// named after a hash of no object, both at the head of nightly, and a
	// branch named refs/heads/main, whose ref is refs/heads/refs/heads/main,
	// at its stray commit.
	for ref, commit := range map[string]string{
		fmt.Sprintf("refs/heads/%s", f.eta.nightly[0]):        f.eta.nightly[1],
		"refs/heads/0123456789abcdef0123456789abcdef01234567": f.eta.nightly[1],
		"refs/heads/refs/heads/main":                          f.eta.stray,
	} {
		cmd := exec.Command("git", "-C", f.eta.dir, "update-ref", ref, commit)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if bs, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", cmd.String(), err, bs)
		}
	}
	for name, e := range map[string]extracted{"alpha": f.alpha, "beta": f.beta, "gamma": f.gamma, "delta": f.delta, "eta": f.eta} {
		pushExtracted(t, f.registry, name, e.dir)
	}
	return f
}

// runBuild writes lock to a file, runs Build on it and fails the test if it
// does not return in time, so a scheduling bug shows up as a failure rather
// than a hung test.
func runBuild(t *testing.T, lock dbLock.Lock, opts ...build.Option) error {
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
func writeLock(t *testing.T, lock dbLock.Lock) string {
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

// newDir makes a directory named name holding only the given datasource.json,
// for a dir source, and returns its path.
func newDir(t *testing.T, name, datasource string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "datasource.json"), []byte(datasource), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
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
// datasource.json at the root declaring id, the root CVE-2026-0001 under
// data/ in id's name, n commits on nightly (main at the same tip), one stray
// commit on another branch, and the annotated tag v1 on the first commit.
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

	// Every source carries the root CVE-2026-0001, which then lists them in
	// the order they were added.
	if err := os.Mkdir(filepath.Join(dir, "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "data", "CVE-2026-0001.json"), fmt.Appendf(nil, `{"id": "CVE-2026-0001", "data_source": {"id": %q}}`, id), 0o644); err != nil {
		t.Fatal(err)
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
	e.tree = run(commitDate(n), "rev-parse", "HEAD^{tree}")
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
func (f fixture) source(name, branch, commit string) dbLock.Source {
	return dbLock.Source{Name: name, Type: dbLock.SourceTypeDotgit, Dotgit: &dbLock.Dotgit{Repository: fmt.Sprintf("%s:vuls-data-extracted-%s", f.registry, name), Branch: branch, Commit: commit}}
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

// rootSources returns the datasources the root id lists in the db, in the
// order the db keeps: the last added first.
func rootSources(t *testing.T, dbpath string, id dataTypes.RootID) []sourceTypes.SourceID {
	t.Helper()

	s, err := (&session.Config{Type: "boltdb", Path: dbpath, Options: session.StorageOptions{BoltDB: bolt.DefaultOptions}}).New()
	if err != nil {
		t.Fatalf("new db connection: %v", err)
	}
	if err := s.Storage().Open(); err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer s.Storage().Close()

	r, err := s.Storage().GetRoot(id)
	if err != nil {
		t.Fatalf("get root %s: %v", id, err)
	}
	ids := make([]sourceTypes.SourceID, 0, len(r.DataSources))
	for _, ds := range r.DataSources {
		ids = append(ids, ds.ID)
	}
	return ids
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

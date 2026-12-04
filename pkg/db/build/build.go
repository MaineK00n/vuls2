package build

import (
	"encoding/json/v2"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/pkg/errors"
	bolt "go.etcd.io/bbolt"
	"oras.land/oras-go/v2/registry/remote"

	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/contains"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/pull"
	"github.com/MaineK00n/vuls-data-update/pkg/dotgit/show"
	datasourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource"
	repositoryTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/datasource/repository"
	sourceTypes "github.com/MaineK00n/vuls-data-update/pkg/extract/types/source"

	dbAdd "github.com/MaineK00n/vuls2/pkg/db/add"
	dbInit "github.com/MaineK00n/vuls2/pkg/db/init"
	"github.com/MaineK00n/vuls2/pkg/db/session"
	utilos "github.com/MaineK00n/vuls2/pkg/util/os"
)

type options struct {
	dbtype      string
	dbpath      string
	storageopts session.StorageOptions

	dir string

	debug bool
}

type Option interface {
	apply(*options)
}

type dbtypeOption string

func (o dbtypeOption) apply(opts *options) {
	opts.dbtype = string(o)
}

func WithDBType(dbtype string) Option {
	return dbtypeOption(dbtype)
}

type dbpathOption string

func (o dbpathOption) apply(opts *options) {
	opts.dbpath = string(o)
}

func WithDBPath(dbpath string) Option {
	return dbpathOption(dbpath)
}

type storageoptsOption session.StorageOptions

func (o storageoptsOption) apply(opts *options) {
	opts.storageopts = session.StorageOptions(o)
}

func WithStorageOptions(storageopts session.StorageOptions) Option {
	return storageoptsOption(storageopts)
}

type dirOption string

func (o dirOption) apply(opts *options) {
	opts.dir = string(o)
}

// WithDir sets the directory under which the build creates its own work
// directory: the dotgits are pulled into it, each tree is removed as soon
// as it has been added, and the work directory is removed when Build
// returns. It defaults to the vuls cache directory, where the db goes by
// default, rather than the system temporary directory, which may be tmpfs
// and would hold the largest trees in memory. Empty means the system
// temporary directory.
func WithDir(dir string) Option {
	return dirOption(dir)
}

type debugOption bool

func (o debugOption) apply(opts *options) {
	opts.debug = bool(o)
}

func WithDebug(debug bool) Option {
	return debugOption(debug)
}

// Build reads the lock at lockPath ("-" reads stdin), initializes a db and
// adds every source of the lock, one source at a time in lock order. A dotgit
// is added at its commit, or at the head of its branch for one without a
// commit: pull the dotgit with the tree of the commit written out, check that
// the commit belongs to the source's branch, add it and remove it. A dir is
// added from its directory as it is, and left in place.
// Adding in lock order makes the data in the db the same for the same lock: a
// vulnerability root lists its sources in the order they were added. The file
// itself is not the same byte for byte, as LastModified and the page layout
// vary.
//
// The db is built in a temporary file next to dbpath and renamed to dbpath
// only when every source has been added and verified, so a build that returns
// an error leaves no half-built db behind. A process killed by a signal skips
// that cleanup and may leave the work directory and the scratch db behind.
func Build(lockPath string, opts ...Option) error {
	options := &options{
		dbtype:      "boltdb",
		dbpath:      filepath.Join(utilos.UserCacheDir(), "vuls.db"),
		storageopts: session.StorageOptions{BoltDB: bolt.DefaultOptions},
		dir:         utilos.UserCacheDir(),
		debug:       false,
	}
	for _, o := range opts {
		o.apply(options)
	}

	if options.dbtype != "boltdb" {
		return errors.Errorf("unexpected dbtype. accepts: %q, actual: %q", []string{"boltdb"}, options.dbtype)
	}

	lock, err := readLock(lockPath)
	if err != nil {
		return errors.Wrap(err, "read lock")
	}
	// A dir is read where it is, so it is checked now: a missing directory
	// or datasource.json fails before anything is pulled, not after the
	// dotgits listed before it.
	dirs, err := resolveDirs(lockPath, lock)
	if err != nil {
		return errors.Wrap(err, "resolve dirs")
	}

	// The scratch db is renamed to dbpath at the end, so dbpath must name a
	// file: "out/" would only fail at that rename, after every source.
	switch _, base := filepath.Split(options.dbpath); base {
	case "", ".", "..":
		return errors.Errorf("db %s does not name a file", options.dbpath)
	}
	// The db file must not exist yet, so that nothing is overwritten. Lstat,
	// so that a dangling symlink counts as existing.
	if _, err := os.Lstat(options.dbpath); err == nil {
		return errors.Errorf("db %s already exists", options.dbpath)
	} else if !os.IsNotExist(err) {
		return errors.Wrapf(err, "lstat %s", options.dbpath)
	}

	// Every invocation gets its own work directory, under options.dir (the
	// system temporary directory when empty), and removes it when Build
	// returns, error or not, so a failure cannot leave extracted trees behind.
	if options.dir != "" {
		if err := os.MkdirAll(options.dir, 0755); err != nil {
			return errors.Wrapf(err, "mkdir %s", options.dir)
		}
	}
	created, err := os.MkdirTemp(options.dir, "vuls-db-build-*")
	if err != nil {
		return errors.Wrap(err, "mkdir temp")
	}
	// The kernel resolves "alias/../work" through the symlink, while
	// filepath.Join cleans it lexically to "work". Resolve the created
	// directory once so that the pulls and the cleanup below all
	// use the directory that was actually created.
	workdir, err := filepath.EvalSymlinks(created)
	if err != nil {
		if rerr := os.RemoveAll(created); rerr != nil {
			slog.Warn("Failed to remove work directory", slog.String("dir", created), slog.String("err", rerr.Error()))
		}
		return errors.Wrapf(err, "resolve %s", created)
	}
	defer func() {
		if err := os.RemoveAll(workdir); err != nil {
			slog.Warn("Failed to remove work directory", slog.String("dir", workdir), slog.String("err", err.Error()))
		}
	}()

	// The db is built at target, a scratch file unique to this invocation so
	// concurrent builds of the same dbpath cannot touch each other's, renamed
	// over dbpath at the end. It must sit in the directory dbpath is renamed
	// into, or the final rename can cross filesystems. filepath.Dir would
	// clean "alias/../vuls.db" lexically to "." while the kernel follows
	// alias, so split without cleaning, and resolve the directory once it
	// exists: the scratch db then sits where Rename lands, and the db init,
	// which makes filepath.Dir of its path, finds that directory in place
	// instead of making one next to alias.
	dir, base := filepath.Split(options.dbpath)
	if dir == "" {
		dir = "."
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		return errors.Wrapf(err, "mkdir %s", dir)
	}
	dir, err = filepath.EvalSymlinks(dir)
	if err != nil {
		return errors.Wrapf(err, "resolve the directory of %s", options.dbpath)
	}
	f, err := os.CreateTemp(dir, fmt.Sprintf(".%s.build-*", base))
	if err != nil {
		return errors.Wrapf(err, "create scratch db in %s", dir)
	}
	target := f.Name()
	// The scratch db is renamed away on success; on any other exit, a failed
	// close included, it must not be left next to dbpath.
	defer func() {
		if err := os.RemoveAll(target); err != nil && !os.IsNotExist(err) {
			slog.Warn("Failed to remove scratch db", slog.String("dbpath", target), slog.String("err", err.Error()))
		}
	}()
	if err := f.Close(); err != nil {
		return errors.Wrapf(err, "close %s", target)
	}

	slog.Info("Initialize DB", slog.String("dbpath", target))
	if err := dbInit.Init(dbInit.WithDBType(options.dbtype), dbInit.WithDBPath(target), dbInit.WithStorageOptions(options.storageopts), dbInit.WithDebug(options.debug)); err != nil {
		return errors.Wrap(err, "init db")
	}

	// built is the lock with every dotgit at the commit it was built at,
	// which a dotgit without a commit learns from its pull. A dir is kept as
	// it is. The db is verified against it.
	built := Lock{Sources: slices.Clone(lock.Sources)}
	ids := make([]sourceTypes.SourceID, len(lock.Sources))
	for i, s := range lock.Sources {
		var (
			root   string
			remove bool
		)
		switch s.Type {
		case SourceTypeDotgit:
			r, id, commit, err := checkout(workdir, s.Name, *s.Dotgit)
			if err != nil {
				return errors.Wrapf(err, "checkout %s", s.Name)
			}
			root, ids[i] = r, id
			// The tree is this build's, written out under the work
			// directory: removed before the next pull, so that one dotgit
			// and one tree are on disk at a time.
			remove = true
			// A copy, so that the lock read keeps its own dotgit.
			d := *s.Dotgit
			d.Commit = commit
			built.Sources[i].Dotgit = &d
			slog.Info("Add", slog.String("name", s.Name), slog.String("id", string(id)), slog.String("commit", commit))
		case SourceTypeDir:
			// The directory is the caller's: added as it is, and neither
			// stamped nor removed.
			root, ids[i] = dirs[i].root, dirs[i].id
			slog.Info("Add", slog.String("name", s.Name), slog.String("id", string(dirs[i].id)), slog.String("dir", dirs[i].root))
		default:
			return errors.Errorf("%s: unexpected type. expected: %q, actual: %q", s.Name, knownSourceTypes, s.Type)
		}

		start := time.Now()
		if err := dbAdd.Add(root, dbAdd.WithDBType(options.dbtype), dbAdd.WithDBPath(target), dbAdd.WithStorageOptions(options.storageopts), dbAdd.WithDebug(options.debug)); err != nil {
			return errors.Wrapf(err, "add %s", s.Name)
		}
		slog.Info("Added", slog.String("name", s.Name), slog.Duration("elapsed", time.Since(start).Round(time.Millisecond)))

		if remove {
			if err := os.RemoveAll(root); err != nil {
				return errors.Wrapf(err, "remove %s", root)
			}
		}
	}

	slog.Info("Verify datasources")
	if err := verify(options, target, built, ids); err != nil {
		return errors.Wrap(err, "verify")
	}

	if err := os.Rename(target, options.dbpath); err != nil {
		return errors.Wrapf(err, "rename %s to %s", target, options.dbpath)
	}
	slog.Info("Built", slog.String("dbpath", options.dbpath), slog.Int("sources", len(lock.Sources)))

	return nil
}

// readLock reads and validates the lock at path, or from stdin for "-".
func readLock(path string) (Lock, error) {
	if path == "-" {
		l, err := ReadLock(os.Stdin)
		if err != nil {
			return Lock{}, errors.Wrap(err, "read stdin")
		}
		return l, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return Lock{}, errors.Wrapf(err, "open %s", path)
	}
	defer f.Close()
	l, err := ReadLock(f)
	if err != nil {
		return Lock{}, errors.Wrapf(err, "read %s", path)
	}
	return l, nil
}

// checkout pulls the dotgit of the source name into workdir with the tree of
// its commit written out, checks that the commit is on its branch, and
// stamps datasource.json with the commit and its author date. A dotgit
// without a commit takes the head of its branch. It returns the repository
// root, the source ID datasource.json declares and the commit.
//
// The branch is checked after the tree is written, as pkg/dotgit checks a
// commit out only as part of a pull. A commit that is not in the dotgit
// already fails the pull, so only one that is there but off the branch
// costs a tree write.
func checkout(workdir, name string, d Dotgit) (string, sourceTypes.SourceID, string, error) {
	ref, err := remote.NewRepository(d.Repository)
	if err != nil {
		return "", "", "", errors.Wrapf(err, "parse %s", d.Repository)
	}
	root := filepath.Join(workdir, ref.Reference.Registry, ref.Reference.Repository, ref.Reference.Reference)

	// The revision is the commit, or for a dotgit without one the head of
	// its branch, refs/heads/<branch>. pull is told to check out
	// <revision>^{object}, which no branch or tag can be named, as a ref
	// name has no "^". pull hands it to git switch --detach, which reads it
	// by the rules of rev-parse, as show reads the revision, so the tree
	// written is the one of the commit recorded. A bare name would be read
	// by rules of pull's own instead, which may take a branch named after a
	// full hash for the commit of that hash, or the reverse, and fall back
	// from a missing branch to a tag of its name. ^{object} names the object
	// the revision does, so that pull tells an object that is not there
	// from one that is there but is no commit, such as a tree, as it does
	// for a bare hash: with ^{commit}, it would take a tree for an object
	// that is not there.
	revision, at := d.Commit, d.Commit
	if d.Commit == "" {
		revision, at = fmt.Sprintf("refs/heads/%s", d.Branch), fmt.Sprintf("the head of branch %s", d.Branch)
	}

	slog.Info("Pull", slog.String("name", name), slog.String("repository", d.Repository), slog.String("branch", d.Branch), slog.String("at", at))
	start := time.Now()
	if err := pull.Pull(d.Repository, pull.WithDir(workdir), pull.WithCheckout(fmt.Sprintf("%s^{object}", revision)), pull.WithRestore(true)); err != nil {
		return "", "", "", errors.Wrapf(err, "pull %s at %s", d.Repository, at)
	}
	c, err := show.Show(root, revision)
	if err != nil {
		return "", "", "", errors.Wrapf(err, "show %s in %s", revision, d.Repository)
	}
	// A pinned commit is checked as the lock spells it, so that a hash
	// which only resolves to a commit, such as an annotated tag's, is
	// refused rather than built at that commit.
	commit := d.Commit
	if commit == "" {
		commit = c.Hash
	}
	if err := contains.Contains(root, commit, contains.WithBranch(d.Branch)); err != nil {
		return "", "", "", errors.Wrapf(err, "check %s is on %s in %s", commit, d.Branch, d.Repository)
	}
	id, err := stampDataSource(filepath.Join(root, "datasource.json"), commit, c.AuthorTime)
	if err != nil {
		return "", "", "", errors.Wrap(err, "stamp datasource.json")
	}
	slog.Info("Pulled", slog.String("name", name), slog.String("id", string(id)), slog.String("commit", commit), slog.Duration("elapsed", time.Since(start).Round(time.Millisecond)))

	return root, id, commit, nil
}

// dirSource is a dir source as the build reads it: its directory, resolved,
// and the id its datasource.json declares.
type dirSource struct {
	root string
	id   sourceTypes.SourceID
}

// resolveDirs resolves the directory of every dir source of lock, keyed by its
// index in lock.Sources, and reads the id its datasource.json declares; two
// dirs with one id are refused here rather than at the second one's add. A
// relative path is taken from the directory the lock file is in, a symlink to
// it followed, so that the paths in a lock name the same directories however
// the lock is reached; for "-", from the current directory. The path is not
// cleaned lexically, so "alias/../x" follows alias, as the kernel does.
func resolveDirs(lockPath string, lock Lock) (map[int]dirSource, error) {
	var (
		base     string
		resolved bool
	)
	dirs := make(map[int]dirSource)
	names := make(map[sourceTypes.SourceID]string)
	for i, s := range lock.Sources {
		if s.Type != SourceTypeDir {
			continue
		}
		path := s.Dir.Path
		if !filepath.IsAbs(path) {
			if !resolved && lockPath != "-" {
				p, err := filepath.EvalSymlinks(lockPath)
				if err != nil {
					return nil, errors.Wrapf(err, "resolve %s", lockPath)
				}
				base = fmt.Sprintf("%s%c", filepath.Dir(p), filepath.Separator)
			}
			resolved = true
			path = base + path
		}
		root, err := realDir(path)
		if err != nil {
			return nil, errors.Wrapf(err, "%s: dir %s", s.Name, s.Dir.Path)
		}
		fi, err := os.Stat(root)
		if err != nil {
			return nil, errors.Wrapf(err, "%s: stat %s", s.Name, root)
		}
		if !fi.IsDir() {
			return nil, errors.Errorf("%s: dir %s is not a directory", s.Name, s.Dir.Path)
		}
		ds, err := readDataSource(filepath.Join(root, "datasource.json"))
		if err != nil {
			return nil, errors.Wrapf(err, "%s: dir %s", s.Name, s.Dir.Path)
		}
		if prev, ok := names[ds.ID]; ok {
			return nil, errors.Errorf("dirs of %s and %s both have datasource id %q", prev, s.Name, ds.ID)
		}
		names[ds.ID] = s.Name
		dirs[i] = dirSource{root: root, id: ds.ID}
	}
	return dirs, nil
}

// realDir returns dir as an absolute path with every symlink resolved, as the
// kernel resolves it: EvalSymlinks resolves each symlink before the ".." after
// it, so "alias/.." is the parent of where alias points, not ".". A relative
// dir is put after the working directory by hand, as filepath.Abs and Join
// clean "wd/../x" lexically: the working directory may be named through a
// symlink (Getwd returns $PWD), and the kernel takes ".." from where it is.
func realDir(dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		wd, err := os.Getwd()
		if err != nil {
			return "", errors.Wrap(err, "getwd")
		}
		dir = fmt.Sprintf("%s%c%s", wd, filepath.Separator, dir)
	}
	resolved, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return "", errors.Wrapf(err, "resolve %s", dir)
	}
	return resolved, nil
}

// readDataSource reads a datasource.json, which must declare an id.
func readDataSource(path string) (datasourceTypes.DataSource, error) {
	bs, err := os.ReadFile(path)
	if err != nil {
		return datasourceTypes.DataSource{}, errors.Wrapf(err, "read %s", path)
	}
	var ds datasourceTypes.DataSource
	if err := json.Unmarshal(bs, &ds); err != nil {
		return datasourceTypes.DataSource{}, errors.Wrapf(err, "unmarshal %s", path)
	}
	if ds.ID == "" {
		return datasourceTypes.DataSource{}, errors.Errorf("%s: id is empty", path)
	}
	return ds, nil
}

// stampDataSource records the checked-out commit and its date as the
// extracted repository of datasource.json, and returns the source ID. This
// is what the previous Makefile-driven build did with jq before vuls db add.
func stampDataSource(path, commit string, date time.Time) (sourceTypes.SourceID, error) {
	ds, err := readDataSource(path)
	if err != nil {
		return "", err
	}
	if ds.Extracted == nil {
		ds.Extracted = &repositoryTypes.Repository{}
	}
	ds.Extracted.Commit = commit
	ds.Extracted.Date = &date

	f, err := os.Create(path)
	if err != nil {
		return "", errors.Wrapf(err, "create %s", path)
	}
	defer f.Close()
	if err := json.MarshalWrite(f, ds); err != nil {
		return "", errors.Wrapf(err, "marshal %s", path)
	}
	return ds.ID, nil
}

// verify reads the datasources back from the db and checks them against
// lock, which Build gives with every dotgit at the commit it was built at, so
// that a dotgit without a commit is checked too: every source is there under
// the ID its datasource.json declared (ids, in lock order), a dotgit at its
// commit, and nothing else is.
func verify(options *options, dbpath string, lock Lock, ids []sourceTypes.SourceID) error {
	s, err := (&session.Config{
		Type:    options.dbtype,
		Path:    dbpath,
		Debug:   options.debug,
		Options: options.storageopts,
	}).New()
	if err != nil {
		return errors.Wrap(err, "new db connection")
	}
	if err := s.Storage().Open(); err != nil {
		return errors.Wrap(err, "open db connection")
	}
	defer s.Storage().Close()

	dss, err := s.Storage().GetDataSources()
	if err != nil {
		return errors.Wrap(err, "get datasources")
	}
	byID := make(map[sourceTypes.SourceID]datasourceTypes.DataSource, len(dss))
	for _, ds := range dss {
		byID[ds.ID] = ds
	}

	seen := make(map[sourceTypes.SourceID]string, len(lock.Sources))
	for i, src := range lock.Sources {
		id := ids[i]
		if prev, ok := seen[id]; ok {
			return errors.Errorf("%s and %s both have datasource id %q", prev, src.Name, id)
		}
		seen[id] = src.Name

		ds, ok := byID[id]
		if !ok {
			return errors.Errorf("%s: datasource %q is not in the db", src.Name, id)
		}
		if src.Type != SourceTypeDotgit {
			continue
		}
		if ds.Extracted == nil || ds.Extracted.Commit != src.Dotgit.Commit {
			return errors.Errorf("%s: datasource %q has commit %q, lock has %q", src.Name, id, func() string {
				if ds.Extracted == nil {
					return ""
				}
				return ds.Extracted.Commit
			}(), src.Dotgit.Commit)
		}
	}
	if len(byID) != len(lock.Sources) {
		return errors.Errorf("db has %d datasources, lock has %d", len(byID), len(lock.Sources))
	}

	return nil
}

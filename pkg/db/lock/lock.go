// Package lock is the lock file that vuls db build builds a db from: its
// format, and its reads, changes and writes. The commands of vuls db lock,
// which read, change and check one, are its subpackages show, add, remove,
// set, bump and verify.
package lock

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/pkg/errors"
	"oras.land/oras-go/v2/registry/remote"
)

// Lock is the recipe a vuls db is built from: every data source in the db and
// where its data comes from, such as an extracted dotgit pinned to one commit
// or a local directory.
// The sources are added in the order listed, which the db reflects: a
// vulnerability root lists its sources in the order they were added.
//
// A lock names data only. Which vuls binary builds it and where the result is
// published are the caller's concern.
type Lock struct {
	// Sources lists the data sources of the db.
	Sources []Source `json:"sources"`
}

// SourceType is the kind of a Source: it names the object of the Source the
// build reads.
type SourceType string

const (
	// SourceTypeDotgit is a source whose data is an extracted dotgit in an
	// OCI registry, read from Source.Dotgit.
	SourceTypeDotgit SourceType = "dotgit"
	// SourceTypeDir is a source whose data is a local directory, read from
	// Source.Dir.
	SourceTypeDir SourceType = "dir"
)

// knownSourceTypes lists the types a lock may name, for error messages.
var knownSourceTypes = []SourceType{SourceTypeDotgit, SourceTypeDir}

// Source is one data source of a Lock. Type names the object the build reads
// for it.
type Source struct {
	// Name identifies the source's row in the lock (e.g. "alma-errata").
	Name string `json:"name"`
	// Type is the kind of the source, and names its object (e.g. "dotgit"
	// for Dotgit).
	Type SourceType `json:"type"`
	// Dotgit is where a source of type "dotgit" comes from.
	Dotgit *Dotgit `json:"dotgit,omitzero"`
	// Dir is where a source of type "dir" comes from.
	Dir *Dir `json:"dir,omitzero"`
}

// Dotgit is a source's extracted dotgit: pulled from an OCI registry and
// checked out at one commit of one branch.
type Dotgit struct {
	// Repository is the OCI reference, with a tag, the dotgit is pulled from
	// (e.g. "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alma-errata").
	Repository string `json:"repository"`
	// Branch is the extracted branch the commit must belong to (e.g. "main"
	// or "nightly"). A commit that is not an ancestor of the branch is
	// refused. Each source names its own, so one db can take a source from
	// main and the others from nightly.
	Branch string `json:"branch"`
	// Commit is the full 40-hex SHA the dotgit is checked out at. Without
	// one (omitted or empty), the source follows its branch: the build
	// takes the head of the branch in the dotgit it pulls, so the same lock
	// can build different data at different times. The build logs the
	// commit it took and records it in the db, as it does a pinned one.
	Commit string `json:"commit,omitzero"`
	// Hold tells whatever maintains the lock not to move this commit:
	// someone put the source at it on purpose. It needs a commit. The build
	// does not read it, and a held source is built at its commit like any
	// other. It is part of the format so that a lock carrying it is not
	// refused for an unknown member.
	Hold bool `json:"hold,omitzero"`
}

// Dir is a source's local directory, laid out as the tree of an extracted
// repository (datasource.json at its root, the data under data/) and added as
// it is: for example a data source being considered, which has no extracted
// repository yet. The build neither pulls nor changes it, and whether it is a
// git work tree makes no difference: the files on disk are added, uncommitted
// changes included. Nothing pins what it holds, so a lock with a dir source
// does not by itself build the same db again.
type Dir struct {
	// Path is the directory. A relative path is taken from the directory the
	// lock file is in (a symlink to the lock is followed), or from the
	// current directory for a lock read from stdin.
	Path string `json:"path"`
}

var commitRegexp = regexp.MustCompile(`^[0-9a-f]{40}$`)

// validBranchName applies the rules of git check-ref-format --branch to a
// branch name, so that "refs/heads/<branch>" names a branch and not a
// revision expression: "nightly~1" or "nightly^{commit}" would otherwise
// resolve, and the build would pin to something other than a branch head.
// "HEAD" is refused as git refuses it, and so is "@", which --branch would
// expand to the current branch instead of taking as a name.
func validBranchName(name string) bool {
	if name == "" || name == "@" || name == "HEAD" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "/") || strings.HasSuffix(name, "/") || strings.HasSuffix(name, ".") || strings.HasSuffix(name, ".lock") {
		return false
	}
	if strings.Contains(name, "..") || strings.Contains(name, "@{") || strings.Contains(name, "//") || strings.Contains(name, "/.") || strings.HasPrefix(name, ".") {
		return false
	}
	for _, r := range name {
		if r <= 0x20 || r == 0x7f || strings.ContainsRune("~^:?*[\\", r) {
			return false
		}
	}
	for _, component := range strings.Split(name, "/") {
		if strings.HasSuffix(component, ".lock") {
			return false
		}
	}
	return true
}

// Read parses and validates a lock. Unknown members are rejected so a
// typo in a hand-edited lock fails here rather than being silently ignored.
func Read(r io.Reader) (Lock, error) {
	var l Lock
	if err := json.UnmarshalRead(r, &l, json.RejectUnknownMembers(true)); err != nil {
		return Lock{}, errors.Wrap(err, "unmarshal lock")
	}
	if err := l.Validate(); err != nil {
		return Lock{}, errors.Wrap(err, "validate lock")
	}
	return l, nil
}

// Validate checks that the lock can be built from: at least one source, each
// with a unique name and a known type, and the object that type names. For a
// dotgit: a unique repository with a tag, a branch, and either a full commit
// SHA or no commit (and then no hold). For a dir: a path. Only the object the
// type names is checked; whether a dir's directory is there is checked by the
// build, before anything is pulled.
func (l Lock) Validate() error {
	if len(l.Sources) == 0 {
		return errors.New("sources is empty")
	}
	names := make(map[string]struct{}, len(l.Sources))
	repositories := make(map[string]struct{}, len(l.Sources))
	for i, s := range l.Sources {
		if s.Name == "" {
			return errors.Errorf("sources[%d]: name is empty", i)
		}
		if _, ok := names[s.Name]; ok {
			return errors.Errorf("sources[%d]: duplicate name %q", i, s.Name)
		}
		names[s.Name] = struct{}{}

		switch s.Type {
		case SourceTypeDotgit:
			if s.Dotgit == nil {
				return errors.Errorf("sources[%d] (%s): type %q without a %q object", i, s.Name, s.Type, "dotgit")
			}
			if err := s.Dotgit.validate(); err != nil {
				return errors.Wrapf(err, "sources[%d] (%s): dotgit", i, s.Name)
			}
			if _, ok := repositories[s.Dotgit.Repository]; ok {
				return errors.Errorf("sources[%d] (%s): dotgit: duplicate repository %q", i, s.Name, s.Dotgit.Repository)
			}
			repositories[s.Dotgit.Repository] = struct{}{}
		case SourceTypeDir:
			if s.Dir == nil {
				return errors.Errorf("sources[%d] (%s): type %q without a %q object", i, s.Name, s.Type, "dir")
			}
			if s.Dir.Path == "" {
				return errors.Errorf("sources[%d] (%s): dir: path is empty", i, s.Name)
			}
		case "":
			return errors.Errorf("sources[%d] (%s): type is empty", i, s.Name)
		default:
			return errors.Errorf("sources[%d] (%s): unexpected type. expected: %q, actual: %q", i, s.Name, knownSourceTypes, s.Type)
		}
	}

	return nil
}

// Pinned validates l and checks that every source of l is a dotgit with a
// commit, which builds the same data for as long as its commit stays on its
// branch. A dir holds whatever is on disk at the build, and a dotgit without
// a commit follows its branch, so neither is pinned.
func (l Lock) Pinned() error {
	if err := l.Validate(); err != nil {
		return errors.Wrap(err, "validate lock")
	}

	var unpinned []string
	for _, s := range l.Sources {
		switch {
		case s.Type == SourceTypeDotgit && s.Dotgit != nil && s.Dotgit.Commit != "":
		case s.Type == SourceTypeDotgit:
			unpinned = append(unpinned, fmt.Sprintf("%s (a dotgit without a commit)", s.Name))
		default:
			unpinned = append(unpinned, fmt.Sprintf("%s (type %q)", s.Name, s.Type))
		}
	}
	if len(unpinned) > 0 {
		return errors.Errorf("not pinned: %s", strings.Join(unpinned, ", "))
	}
	return nil
}

// validate checks a dotgit: a repository with a tag, a branch, and either a
// full commit SHA or no commit (and then no hold).
func (d Dotgit) validate() error {
	if d.Repository == "" {
		return errors.New("repository is empty")
	}
	// The reference must parse as the OCI client that pulls it parses it
	// (lowercase repository path, valid host), so that a bad reference
	// fails when the lock is read, not partway through a build.
	ref, err := remote.NewRepository(d.Repository)
	if err != nil {
		return errors.Wrapf(err, "invalid OCI reference %q", d.Repository)
	}
	// A tag, not a digest: the commit pins the content, and the pull lays
	// the dotgit out under <host>/<repository>/<tag>.
	if err := ref.Reference.ValidateReferenceAsTag(); err != nil {
		return errors.Errorf("unexpected repository. expected: %q, actual: %q", "<host>/<repository>:<tag>", d.Repository)
	}
	// The host becomes a directory under the work directory, and the pull
	// removes that directory before it fetches anything: "." or ".." would
	// point it outside the work directory.
	if ref.Reference.Registry == "." || ref.Reference.Registry == ".." {
		return errors.Errorf("unexpected repository host. expected: %q, actual: %q", "<host> (not . or ..)", ref.Reference.Registry)
	}

	if d.Branch == "" {
		return errors.New("branch is empty")
	}
	if !validBranchName(d.Branch) {
		return errors.Errorf("unexpected branch. expected: %q, actual: %q", "<branch name> (git check-ref-format --branch)", d.Branch)
	}

	if d.Commit == "" {
		// A hold keeps a dotgit at its commit; one that follows its branch
		// has none to keep.
		if d.Hold {
			return errors.New("hold without a commit")
		}
		return nil
	}
	if !commitRegexp.MatchString(d.Commit) {
		return errors.Errorf("unexpected commit. expected: %q, actual: %q", "40 lowercase hex digits (or no commit to follow the branch)", d.Commit)
	}

	return nil
}

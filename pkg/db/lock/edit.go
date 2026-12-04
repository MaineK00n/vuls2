package lock

import (
	"fmt"
	"slices"
	"strings"

	"github.com/pkg/errors"
)

// Select returns a lock of the sources of l named, in the order of l: a lock
// that builds those sources alone. Every name must be a source of l.
func (l Lock) Select(names ...string) (Lock, error) {
	if len(names) == 0 {
		return Lock{}, errors.New("no source names")
	}
	var missing []string
	for _, name := range names {
		if slices.ContainsFunc(l.Sources, func(s Source) bool { return s.Name == name }) {
			continue
		}
		if q := fmt.Sprintf("%q", name); !slices.Contains(missing, q) {
			missing = append(missing, q)
		}
	}
	if len(missing) > 0 {
		return Lock{}, errors.Errorf("no source named %s", strings.Join(missing, ", "))
	}

	var selected Lock
	for _, s := range l.Sources {
		if slices.Contains(names, s.Name) {
			selected.Sources = append(selected.Sources, s)
		}
	}
	return selected, nil
}

// Add adds s to l, before the first source whose name sorts after s's, so
// that a lock in name order stays in name order. Where s goes matters: the
// sources are added to the db in the order of the lock, and a vulnerability
// root lists its sources last added first. A source whose name, or for a
// dotgit whose repository, l has already is refused, and so is a lock with s
// added that does not validate otherwise. l is left as it was.
func (l Lock) Add(s Source) (Lock, error) {
	if err := l.Validate(); err != nil {
		return Lock{}, errors.Wrap(err, "validate lock")
	}
	for _, t := range l.Sources {
		if t.Name == s.Name {
			return Lock{}, errors.Errorf("a source named %q already exists", s.Name)
		}
		if s.Type == SourceTypeDotgit && s.Dotgit != nil && t.Type == SourceTypeDotgit && t.Dotgit.Repository == s.Dotgit.Repository {
			return Lock{}, errors.Errorf("%s already names repository %s", t.Name, s.Dotgit.Repository)
		}
	}

	i := slices.IndexFunc(l.Sources, func(t Source) bool { return t.Name > s.Name })
	if i < 0 {
		i = len(l.Sources)
	}
	added := Lock{Sources: slices.Insert(slices.Clone(l.Sources), i, s)}
	if err := added.Validate(); err != nil {
		return Lock{}, errors.Wrapf(err, "validate lock with %q added", s.Name)
	}
	return added, nil
}

// Remove removes the source name from l, and returns the source removed. The
// only source of l is not removed: a lock has at least one. l is left as it
// was.
func (l Lock) Remove(name string) (Lock, Source, error) {
	if err := l.Validate(); err != nil {
		return Lock{}, Source{}, errors.Wrap(err, "validate lock")
	}
	i := slices.IndexFunc(l.Sources, func(s Source) bool { return s.Name == name })
	if i < 0 {
		return Lock{}, Source{}, errors.Errorf("no source named %q", name)
	}
	if len(l.Sources) == 1 {
		return Lock{}, Source{}, errors.Errorf("%s is the only source: a lock has at least one", name)
	}
	return Lock{Sources: slices.Delete(slices.Clone(l.Sources), i, i+1)}, l.Sources[i], nil
}

// Expect is a dotgit source as the caller judged it. A field left empty
// expects nothing; one that is set has to equal the source's, so that a
// write judged against the source as it was is refused once the source has
// changed:
//   - Repository and Branch say which source was judged. Set and Bump write
//     neither, so they are checked whether or not the source is written.
//   - Commit says where the source was. It is checked only when the source
//     is to be changed (moved, held or released): a source already as asked
//     is left as it is whatever Commit says, so that a write that went
//     through can be repeated.
type Expect struct {
	// Commit is the commit the source is at: the commit a move is from.
	Commit string
	// Repository is the repository the source's dotgit names.
	Repository string
	// Branch is the branch the source's dotgit names.
	Branch string
}

// checkSource checks that d, the dotgit of the source name, names the
// repository and the branch of e.
func (e Expect) checkSource(name string, d Dotgit) error {
	if e.Repository != "" && d.Repository != e.Repository {
		return errors.Errorf("%s names repository %s, not %s", name, d.Repository, e.Repository)
	}
	if e.Branch != "" && d.Branch != e.Branch {
		return errors.Errorf("%s is on branch %s, not %s", name, d.Branch, e.Branch)
	}
	return nil
}

// checkCommit checks that d, the dotgit of the source name, is at the commit
// of e.
func (e Expect) checkCommit(name string, d Dotgit) error {
	if e.Commit != "" && d.Commit != e.Commit {
		if d.Commit == "" {
			return errors.Errorf("%s follows its branch, not at %s", name, e.Commit)
		}
		return errors.Errorf("%s is at %s, not at %s", name, d.Commit, e.Commit)
	}
	return nil
}

// Hold is what Set does with the hold of the source it sets.
type Hold int

const (
	// HoldKeep leaves the hold as it is. A held source is then not moved:
	// someone put it at its commit on purpose, and moving it takes saying
	// whether it stays held.
	HoldKeep Hold = iota
	// HoldSet holds the source at the commit set.
	HoldSet
	// HoldRelease releases the source.
	HoldRelease
)

// Change is what Set or Bump did to a source: its dotgit before and after.
// The two are the same when the source was left as it was.
type Change struct {
	Before Dotgit
	After  Dotgit
}

// Written reports whether the source changed.
func (c Change) Written() bool {
	return c.Before != c.After
}

// Set sets the commit of the dotgit source name, for someone who has judged
// the commit: it may come before the commit the source is at, and a source
// that follows its branch is pinned to it. hold says what becomes of the
// source's hold; a held source is moved only when hold says. The source has
// to match expect, as Expect says: a source that is already as asked is left
// as it is, whatever commit expect has.
//
// Set does not look at the dotgit: whether the commit is on the source's
// branch is checked by vuls db build. l is left as it was.
func (l Lock) Set(name, commit string, hold Hold, expect Expect) (Lock, Change, error) {
	i, before, err := l.dotgit(name, commit, expect)
	if err != nil {
		return Lock{}, Change{}, err
	}

	after := before
	after.Commit = commit
	switch hold {
	case HoldKeep:
	case HoldSet:
		after.Hold = true
	case HoldRelease:
		after.Hold = false
	default:
		return Lock{}, Change{}, errors.Errorf("unexpected hold %d", hold)
	}

	if err := expect.checkSource(name, before); err != nil {
		return Lock{}, Change{}, err
	}
	if after == before {
		return l, Change{Before: before, After: after}, nil
	}
	if err := expect.checkCommit(name, before); err != nil {
		return Lock{}, Change{}, err
	}
	if before.Hold && hold == HoldKeep {
		return Lock{}, Change{}, errors.Errorf("%s is held at %s: moving it takes saying whether it stays held", name, before.Commit)
	}

	return l.with(i, after), Change{Before: before, After: after}, nil
}

// Bump moves the commit of the dotgit source name, for whatever maintains the
// lock, such as a job that moves each source to the commit its extract made.
// A held source is left as it is, as its hold asks, and so is a source
// already at the commit; neither is an error. A source that follows its
// branch has no commit to move, and is refused. The source has to match
// expect, as Expect says: a source left as it is may be at another commit
// than expect has.
//
// Bump does not look at the dotgit: that the commit is on the source's
// branch and comes after the commit the source is at is for the caller to
// check. l is left as it was.
func (l Lock) Bump(name, commit string, expect Expect) (Lock, Change, error) {
	i, before, err := l.dotgit(name, commit, expect)
	if err != nil {
		return Lock{}, Change{}, err
	}

	if err := expect.checkSource(name, before); err != nil {
		return Lock{}, Change{}, err
	}
	if before.Commit == "" {
		return Lock{}, Change{}, errors.Errorf("%s follows its branch: it has no commit to move", name)
	}
	if before.Hold || before.Commit == commit {
		return l, Change{Before: before, After: before}, nil
	}
	if err := expect.checkCommit(name, before); err != nil {
		return Lock{}, Change{}, err
	}

	after := before
	after.Commit = commit
	return l.with(i, after), Change{Before: before, After: after}, nil
}

// dotgit validates l, commit and expect, and returns the index and the dotgit
// of the dotgit source name.
func (l Lock) dotgit(name, commit string, expect Expect) (int, Dotgit, error) {
	if err := l.Validate(); err != nil {
		return 0, Dotgit{}, errors.Wrap(err, "validate lock")
	}
	if !commitRegexp.MatchString(commit) {
		return 0, Dotgit{}, errors.Errorf("unexpected commit. expected: %q, actual: %q", "40 lowercase hex digits", commit)
	}
	if expect.Commit != "" && !commitRegexp.MatchString(expect.Commit) {
		return 0, Dotgit{}, errors.Errorf("unexpected commit to expect. expected: %q, actual: %q", "40 lowercase hex digits", expect.Commit)
	}

	i := slices.IndexFunc(l.Sources, func(s Source) bool { return s.Name == name })
	if i < 0 {
		return 0, Dotgit{}, errors.Errorf("no source named %q", name)
	}
	if s := l.Sources[i]; s.Type != SourceTypeDotgit {
		return 0, Dotgit{}, errors.Errorf("%s is of type %q, not %q: only a dotgit has a commit", name, s.Type, SourceTypeDotgit)
	}
	return i, *l.Sources[i].Dotgit, nil
}

// with returns a copy of l with the dotgit of the source at i replaced by d.
// The copy shares nothing with l that Set or Bump replaces.
func (l Lock) with(i int, d Dotgit) Lock {
	c := Lock{Sources: slices.Clone(l.Sources)}
	c.Sources[i].Dotgit = &d
	return c
}

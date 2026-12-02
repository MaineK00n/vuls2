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

// Expect is a dotgit source as the caller saw it. Set and Bump write the
// source only while it still matches: each field that is not empty must
// equal the source's, so that a write judged against the source as it was is
// refused once the source has changed.
type Expect struct {
	// Commit is the commit the source is at: the commit a move is from.
	Commit string
	// Repository is the repository the source's dotgit names.
	Repository string
	// Branch is the branch the source's dotgit names.
	Branch string
}

// check checks d, the dotgit of the source name, against e.
func (e Expect) check(name string, d Dotgit) error {
	if e.Commit != "" && d.Commit != e.Commit {
		if d.Commit == "" {
			return errors.Errorf("%s follows its branch, not at %s", name, e.Commit)
		}
		return errors.Errorf("%s is at %s, not at %s", name, d.Commit, e.Commit)
	}
	if e.Repository != "" && d.Repository != e.Repository {
		return errors.Errorf("%s names repository %s, not %s", name, d.Repository, e.Repository)
	}
	if e.Branch != "" && d.Branch != e.Branch {
		return errors.Errorf("%s is on branch %s, not %s", name, d.Branch, e.Branch)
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
// source's hold; a held source is moved only when hold says. A source that is
// already as asked is left as it is, whatever expect says. Otherwise the
// source has to match expect.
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
	if after == before {
		return l, Change{Before: before, After: after}, nil
	}

	if err := expect.check(name, before); err != nil {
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
// branch has no commit to move, and is refused. Otherwise the source has to
// match expect.
//
// Bump does not look at the dotgit: that the commit is on the source's
// branch and comes after the commit the source is at is for the caller to
// check. l is left as it was.
func (l Lock) Bump(name, commit string, expect Expect) (Lock, Change, error) {
	i, before, err := l.dotgit(name, commit, expect)
	if err != nil {
		return Lock{}, Change{}, err
	}

	if before.Commit == "" {
		return Lock{}, Change{}, errors.Errorf("%s follows its branch: it has no commit to move", name)
	}
	if before.Hold || before.Commit == commit {
		return l, Change{Before: before, After: before}, nil
	}

	if err := expect.check(name, before); err != nil {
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

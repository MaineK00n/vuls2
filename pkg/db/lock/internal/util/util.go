// Package util holds what the commands of vuls db lock share: reading the
// lock they are given, printing it or writing it over the lock file, and
// logging a source.
package util

import (
	"io"
	"log/slog"

	"github.com/pkg/errors"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

// Read reads and validates the lock at path, or from stdin for "-".
func Read(path string, stdin io.Reader) (lock.Lock, error) {
	if path != "-" {
		return lock.ReadFile(path)
	}
	if stdin == nil {
		return lock.Lock{}, errors.New("invalid stdin. reader: nil")
	}
	l, err := lock.Read(stdin)
	if err != nil {
		return lock.Lock{}, errors.Wrap(err, "read stdin")
	}
	return l, nil
}

// Print prints l to stdout.
func Print(l lock.Lock, stdout io.Writer) error {
	if stdout == nil {
		return errors.New("invalid stdout. writer: nil")
	}
	return l.Encode(stdout)
}

// Output prints l to stdout, or with write writes it over the lock file at
// path.
func Output(path string, l lock.Lock, write bool, stdout io.Writer) error {
	if !write {
		return Print(l, stdout)
	}
	return lock.WriteFile(path, l)
}

// OutputChange is Output for a lock whose source c changed. A lock whose
// source was left as it was is not written, so that the file stays as it is
// on disk.
func OutputChange(path string, l lock.Lock, c lock.Change, write bool, stdout io.Writer) error {
	if write && !c.Written() {
		return nil
	}
	return Output(path, l, write, stdout)
}

// SourceAttrs returns what to log of s, a source of a lock that validates:
// its name and type, and where its type says its data comes from.
func SourceAttrs(s lock.Source) []any {
	attrs := []any{slog.String("name", s.Name), slog.String("type", string(s.Type))}
	switch s.Type {
	case lock.SourceTypeDotgit:
		attrs = append(attrs, slog.String("repository", s.Dotgit.Repository), slog.String("branch", s.Dotgit.Branch), slog.String("commit", s.Dotgit.Commit), slog.Bool("hold", s.Dotgit.Hold))
	case lock.SourceTypeDir:
		attrs = append(attrs, slog.String("path", s.Dir.Path))
	}
	return attrs
}

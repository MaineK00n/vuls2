// Package util holds what the commands of vuls db lock share: reading the
// lock they are given, and printing it or writing it over the lock file.
package util

import (
	"io"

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
// path. A lock whose source was left as it was (c) is not written, so that
// the file stays as it is on disk.
func Output(path string, l lock.Lock, c lock.Change, write bool, stdout io.Writer) error {
	if !write {
		return Print(l, stdout)
	}
	if !c.Written() {
		return nil
	}
	return lock.WriteFile(path, l)
}

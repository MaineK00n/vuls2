package lock

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/pkg/errors"
)

// ReadFile reads and validates the lock at path.
func ReadFile(path string) (Lock, error) {
	f, err := os.Open(path)
	if err != nil {
		return Lock{}, errors.Wrapf(err, "open %s", path)
	}
	defer f.Close()
	l, err := Read(f)
	if err != nil {
		return Lock{}, errors.Wrapf(err, "read %s", path)
	}
	return l, nil
}

// Encode validates l and writes it in the one form every lock that vuls db
// lock writes takes: two-space indented, one member per line, the members in
// the order of the types above, and a newline at the end. A lock in this form
// reads back to the same bytes, so changing one source changes only its own
// lines.
func (l Lock) Encode(w io.Writer) error {
	if err := l.Validate(); err != nil {
		return errors.Wrap(err, "validate lock")
	}
	bs, err := json.Marshal(l, jsontext.WithIndent("  "))
	if err != nil {
		return errors.Wrap(err, "marshal lock")
	}
	if _, err := w.Write(append(bs, '\n')); err != nil {
		return errors.Wrap(err, "write lock")
	}
	return nil
}

// WriteFile writes l over the lock at path, as Encode writes it. It writes and
// syncs a file next to the lock and renames it over the lock, so that a reader
// sees the old lock or the new one and never a part of either:
//   - A symlink at path is followed and stays.
//   - The new file takes the permission bits of the lock, but not its owner,
//     ACLs or extended attributes, and another hard link to the lock keeps
//     the old lock.
//   - The directory of the lock has to be writable.
//   - A kill can leave the file next to the lock behind, named after it:
//     ".<name of the lock>.<random digits>".
func WriteFile(path string, l Lock) error {
	var buf bytes.Buffer
	if err := l.Encode(&buf); err != nil {
		return errors.Wrap(err, "encode lock")
	}

	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		return errors.Wrapf(err, "resolve %s", path)
	}
	info, err := os.Stat(target)
	if err != nil {
		return errors.Wrapf(err, "stat %s", target)
	}

	f, err := os.CreateTemp(filepath.Dir(target), fmt.Sprintf(".%s.*", filepath.Base(target)))
	if err != nil {
		return errors.Wrapf(err, "create a file next to %s", target)
	}
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(f.Name())
		}
	}()
	if _, err := f.Write(buf.Bytes()); err != nil {
		_ = f.Close()
		return errors.Wrapf(err, "write %s", f.Name())
	}
	if err := f.Chmod(info.Mode().Perm()); err != nil {
		_ = f.Close()
		return errors.Wrapf(err, "chmod %s", f.Name())
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return errors.Wrapf(err, "sync %s", f.Name())
	}
	if err := f.Close(); err != nil {
		return errors.Wrapf(err, "close %s", f.Name())
	}
	if err := os.Rename(f.Name(), target); err != nil {
		return errors.Wrapf(err, "rename %s to %s", f.Name(), target)
	}
	renamed = true

	return nil
}

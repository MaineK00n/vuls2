// Package test holds what the tests of the vuls db lock commands share.
package test

import (
	"bytes"
	"errors"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// WriteLock writes lock to a file in a directory of its own, unless lock is
// empty, and returns the path of the file.
func WriteLock(t *testing.T, lock string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db.lock.json")
	if lock != "" {
		if err := os.WriteFile(path, []byte(lock), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// CheckLock checks that the file at path is want, if a lock was written there.
func CheckLock(t *testing.T, path, lock, want string) {
	t.Helper()
	if lock == "" {
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if diff := cmp.Diff(want, string(got)); diff != "" {
		t.Errorf("lock file mismatch (-want +got):\n%s", diff)
	}
}

// Stdio returns a stdin that reads stdin, and a stdout that prints to the
// returned buffer, or with closed takes nothing.
func Stdio(stdin string, closed bool) (*bytes.Buffer, io.Reader, io.Writer) {
	var buf bytes.Buffer
	var stdout io.Writer = &buf
	if closed {
		stdout = closedWriter{}
	}
	return &buf, strings.NewReader(stdin), stdout
}

// CaptureLog sends the default logger, which the commands log to, into the
// returned buffer without the time, until t ends.
func CaptureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	logger, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		// SetDefault sent the log package to the handler; put it back.
		log.SetOutput(writer)
		log.SetFlags(flags)
	})

	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{
		ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey && len(groups) == 0 {
				return slog.Attr{}
			}
			return a
		},
	})))
	return &buf
}

// ReadOnly makes dir read-only until t ends, so that no file can be created
// in it. root creates files in it all the same, so t is skipped for root.
func ReadOnly(t *testing.T, dir string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("root creates files in a read-only directory")
	}
	if err := os.Chmod(dir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Error(err)
		}
	})
}

// closedWriter is a stdout that takes nothing.
type closedWriter struct{}

func (closedWriter) Write([]byte) (int, error) {
	return 0, errors.New("stdout is closed")
}

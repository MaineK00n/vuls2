package lock_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
)

// TestShow runs Show on the lock at lockPath, LOCK for the file lock is
// written to. wantLock is the file after the run.
func TestShow(t *testing.T) {
	tests := []struct {
		name         string
		lock         string
		lockPath     string
		names        []string
		stdin        string
		closedStdout bool
		opts         []lock.Option
		wantStdout   string
		wantLock     string
		wantErr      string
	}{
		{
			name:     "prints the lock in the form every write takes",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			wantStdout: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "0123456789abcdef0123456789abcdef01234567"
      }
    }
  ]
}
`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
		},
		{
			name:     "prints the lock of the sources named",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			names:    []string{"local"},
			wantStdout: `{
  "sources": [
    {
      "name": "local",
      "type": "dir",
      "dir": {
        "path": "./extracted/local"
      }
    }
  ]
}
`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
		},
		{
			name:     "reads stdin",
			lockPath: "-",
			stdin:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}]}`,
			wantStdout: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "main"
      }
    }
  ]
}
`,
		},
		{
			name:     "refuses a name not in the lock",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			names:    []string{"beta"},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `no source named "beta"`,
		},
		{
			name:         "reports a lock it could not print",
			lock:         `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath:     "LOCK",
			closedStdout: true,
			wantLock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:      "write lock: stdout is closed",
		},
		{
			name:     "refuses a nil stdin",
			lockPath: "-",
			stdin:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}]}`,
			opts:     []lock.Option{lock.WithStdin(nil)},
			wantErr:  "invalid stdin. reader: nil",
		},
		{
			name:     "refuses a nil stdout",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			opts:     []lock.Option{lock.WithStdout(nil)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "invalid stdout. writer: nil",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeLock(t, tt.lock)
			stdout, opts := stdio(tt.stdin, tt.closedStdout)

			err := lock.Show(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.names, append(opts, tt.opts...)...)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Show() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Show() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantStdout, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			checkLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

// TestSet runs Set on the lock at lockPath, LOCK for the file lock is written
// to. wantLock is the file after the run.
func TestSet(t *testing.T) {
	tests := []struct {
		name         string
		lock         string
		lockPath     string
		source       string
		commit       string
		stdin        string
		closedStdout bool
		readOnlyDir  bool
		opts         []lock.Option
		wantStdout   string
		wantLock     string
		wantErr      string
		wantErrIs    error
		wantLog      string
	}{
		{
			name:     "prints the lock and leaves the file",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			wantStdout: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
		},
		{
			name:     "writes the file, with every expectation met",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"), lock.WithIfBranch("nightly"), lock.WithWrite(true)},
			wantLock: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
		},
		{
			name:     "holds the source with HoldSet",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "89abcdef0123456789abcdef0123456789abcdef"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "0123456789abcdef0123456789abcdef01234567",
			opts:     []lock.Option{lock.WithFrom("89abcdef0123456789abcdef0123456789abcdef"), lock.WithHold(lock.HoldSet), lock.WithWrite(true)},
			wantLock: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "hold": true
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Set name=alpha from=89abcdef0123456789abcdef0123456789abcdef to=0123456789abcdef0123456789abcdef01234567 hold=true\n",
		},
		{
			name:     "releases the source with HoldRelease",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithHold(lock.HoldRelease), lock.WithWrite(true)},
			wantLock: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
		},
		{
			name:     "does not move a held source without a hold to say",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantErr:  "alpha is held at 0123456789abcdef0123456789abcdef01234567: moving it takes saying whether it stays held",
		},
		{
			// Nothing to write: the file stays as it is on disk, in its own
			// form.
			name:     "leaves the file of a source already as asked",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "0123456789abcdef0123456789abcdef01234567",
			opts:     []lock.Option{lock.WithFrom("89abcdef0123456789abcdef0123456789abcdef"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567 hold=false\n",
		},
		{
			name:     "refuses a source moved since it was judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "refuses a source in another repository than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "refuses a source on another branch than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithIfBranch("main"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha is on branch nightly, not main",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:         "reports a lock it could not print",
			lockPath:     "-",
			source:       "alpha",
			commit:       "89abcdef0123456789abcdef0123456789abcdef",
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			closedStdout: true,
			wantErr:      "write lock: stdout is closed",
		},
		{
			// Refused before stdin is read: it does not even hold a lock.
			name:     "refuses to write a lock read from stdin, before reading it",
			lockPath: "-",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			stdin:    "",
			opts:     []lock.Option{lock.WithWrite(true)},
			wantErr:  "no lock file to write: the lock is read from stdin",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:        "reports a lock it could not write",
			lock:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath:    "LOCK",
			source:      "alpha",
			commit:      "89abcdef0123456789abcdef0123456789abcdef",
			readOnlyDir: true,
			opts:        []lock.Option{lock.WithWrite(true)},
			wantLock:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErrIs:   fs.ErrPermission,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeLock(t, tt.lock)
			if tt.readOnlyDir {
				readOnly(t, filepath.Dir(path))
			}
			stdout, opts := stdio(tt.stdin, tt.closedStdout)
			logged := captureLog(t)

			err := lock.Set(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, tt.commit, append(opts, tt.opts...)...)
			switch {
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Set() error = %v, wantErr %q", err, tt.wantErr)
				}
			case tt.wantErrIs != nil:
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("Set() error = %v, want an error that is %v", err, tt.wantErrIs)
				}
			case err != nil:
				t.Fatalf("Set() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantStdout, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantLog, logged.String()); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
			}
			checkLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

// TestBump runs Bump on the lock at lockPath, LOCK for the file lock is
// written to. wantLock is the file after the run.
func TestBump(t *testing.T) {
	tests := []struct {
		name         string
		lock         string
		lockPath     string
		source       string
		commit       string
		stdin        string
		closedStdout bool
		readOnlyDir  bool
		opts         []lock.Option
		wantStdout   string
		wantLock     string
		wantErr      string
		wantErrIs    error
		wantLog      string
	}{
		{
			name:     "writes the file, with every expectation met",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"), lock.WithIfBranch("nightly"), lock.WithWrite(true)},
			wantLock: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Bumped name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef\n",
		},
		{
			name:     "leaves a held source and the file",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=WARN msg=\"Held, left as it is\" name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			name:     "refuses a source moved since it was judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "refuses a source in another repository than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "refuses a source on another branch than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithIfBranch("main"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha is on branch nightly, not main",
		},
		{
			name:     "reads stdin and prints the lock",
			lockPath: "-",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			stdin:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantStdout: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Bumped name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef\n",
		},
		{
			// Without WithWrite the lock is printed whether or not it changed,
			// so that bump ... > new.lock.json always has a lock to write.
			name:     "prints a lock with a held source as it is",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []lock.Option{lock.WithFrom("0123456789abcdef0123456789abcdef01234567")},
			wantStdout: `{
  "sources": [
    {
      "name": "alpha",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha",
        "branch": "nightly",
        "commit": "0123456789abcdef0123456789abcdef01234567",
        "hold": true
      }
    }
  ]
}
`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=WARN msg=\"Held, left as it is\" name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			name:     "leaves the file of a source already at the commit",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "0123456789abcdef0123456789abcdef01234567",
			opts:     []lock.Option{lock.WithFrom("1111111111111111111111111111111111111111"), lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			// The hold left nothing out: the source is where Bump would put it.
			name:     "warns of nothing for a held source already at the commit",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "0123456789abcdef0123456789abcdef01234567",
			opts:     []lock.Option{lock.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:         "reports a lock it could not print",
			lockPath:     "-",
			source:       "alpha",
			commit:       "89abcdef0123456789abcdef0123456789abcdef",
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			closedStdout: true,
			wantErr:      "write lock: stdout is closed",
		},
		{
			// Refused before stdin is read: it does not even hold a lock.
			name:     "refuses to write a lock read from stdin, before reading it",
			lockPath: "-",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			stdin:    "",
			opts:     []lock.Option{lock.WithWrite(true)},
			wantErr:  "no lock file to write: the lock is read from stdin",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:        "reports a lock it could not write",
			lock:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath:    "LOCK",
			source:      "alpha",
			commit:      "89abcdef0123456789abcdef0123456789abcdef",
			readOnlyDir: true,
			opts:        []lock.Option{lock.WithWrite(true)},
			wantLock:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErrIs:   fs.ErrPermission,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeLock(t, tt.lock)
			if tt.readOnlyDir {
				readOnly(t, filepath.Dir(path))
			}
			stdout, opts := stdio(tt.stdin, tt.closedStdout)
			logged := captureLog(t)

			err := lock.Bump(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, tt.commit, append(opts, tt.opts...)...)
			switch {
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Bump() error = %v, wantErr %q", err, tt.wantErr)
				}
			case tt.wantErrIs != nil:
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("Bump() error = %v, want an error that is %v", err, tt.wantErrIs)
				}
			case err != nil:
				t.Fatalf("Bump() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantStdout, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantLog, logged.String()); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
			}
			checkLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

// TestVerify runs Verify on the lock at lockPath, LOCK for the file lock is
// written to, in wantLog too.
func TestVerify(t *testing.T) {
	tests := []struct {
		name     string
		lock     string
		lockPath string
		stdin    string
		opts     []lock.Option
		wantErr  string
		wantLog  string
	}{
		{
			name:     "a lock",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			wantLog:  "level=INFO msg=Verified lock=LOCK sources=2 pinned=false\n",
		},
		{
			name:     "a pinned lock, with WithPinned",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			lockPath: "LOCK",
			opts:     []lock.Option{lock.WithPinned(true)},
			wantLog:  "level=INFO msg=Verified lock=LOCK sources=1 pinned=true\n",
		},
		{
			name:     "a lock with a dotgit that follows its branch and a dir, with WithPinned",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			opts:     []lock.Option{lock.WithPinned(true)},
			wantErr:  `not pinned: alpha (a dotgit without a commit), local (type "dir")`,
		},
		{
			name:     "an invalid lock from stdin",
			lockPath: "-",
			stdin:    `{"sources": []}`,
			wantErr:  "read stdin: validate lock: sources is empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeLock(t, tt.lock)
			_, opts := stdio(tt.stdin, false)
			logged := captureLog(t)

			err := lock.Verify(strings.ReplaceAll(tt.lockPath, "LOCK", path), append(opts, tt.opts...)...)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Verify() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Verify() error = %v", err)
			}

			if diff := cmp.Diff(strings.ReplaceAll(tt.wantLog, "LOCK", path), logged.String()); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
			}
			checkLock(t, path, tt.lock, tt.lock)
		})
	}
}

// writeLock writes lock to a file in a directory of its own, unless lock is
// empty, and returns the path of the file.
func writeLock(t *testing.T, lock string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "db.lock.json")
	if lock != "" {
		if err := os.WriteFile(path, []byte(lock), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

// readOnly makes dir read-only until t ends, so that no file can be created
// in it. root creates files in it all the same, so t is skipped for root.
func readOnly(t *testing.T, dir string) {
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

// checkLock checks that the file at path is want, if a lock was written there.
func checkLock(t *testing.T, path, lock, want string) {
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

// stdio returns the options that read stdin and print to the returned buffer,
// or with closed to a stdout that takes nothing.
func stdio(stdin string, closed bool) (*bytes.Buffer, []lock.Option) {
	var stdout bytes.Buffer
	var w io.Writer = &stdout
	if closed {
		w = closedWriter{}
	}
	return &stdout, []lock.Option{lock.WithStdin(strings.NewReader(stdin)), lock.WithStdout(w)}
}

// captureLog sends the default logger, which the commands log to, into the
// returned buffer without the time, until t ends.
func captureLog(t *testing.T) *bytes.Buffer {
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

// closedWriter is a stdout that takes nothing.
type closedWriter struct{}

func (closedWriter) Write([]byte) (int, error) {
	return 0, errors.New("stdout is closed")
}

package remove_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
	"github.com/MaineK00n/vuls2/pkg/db/lock/remove"
)

// TestRemove runs Remove on the lock at lockPath, LOCK for the file lock is
// written to. wantLock is the file after the run.
func TestRemove(t *testing.T) {
	tests := []struct {
		name         string
		lock         string
		lockPath     string
		source       string
		stdin        string
		closedStdout bool
		readOnlyDir  bool
		opts         []remove.Option
		wantStdout   string
		wantLock     string
		wantErr      string
		wantErrIs    error
		wantLog      string
	}{
		{
			name:     "prints the lock without a dotgit, and leaves the file",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "beta", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "89abcdef0123456789abcdef0123456789abcdef", "hold": true}}]}`,
			lockPath: "LOCK",
			source:   "beta",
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
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "beta", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "89abcdef0123456789abcdef0123456789abcdef", "hold": true}}]}`,
			wantLog:  "level=INFO msg=Removed name=beta type=dotgit repository=ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta branch=nightly commit=89abcdef0123456789abcdef0123456789abcdef hold=true\n",
		},
		{
			name:     "writes the file, without a dir",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			source:   "local",
			opts:     []remove.Option{remove.WithWrite(true)},
			wantLock: `{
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
			wantLog: "level=INFO msg=Removed name=local type=dir path=./extracted/local\n",
		},
		{
			name:     "reads stdin",
			lockPath: "-",
			source:   "alpha",
			stdin:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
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
			wantLog: "level=INFO msg=Removed name=alpha type=dotgit repository=ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha branch=main commit=\"\" hold=false\n",
		},
		{
			name:     "refuses a name the lock does not have",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			source:   "beta",
			opts:     []remove.Option{remove.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  `no source named "beta"`,
		},
		{
			name:     "refuses the only source",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			opts:     []remove.Option{remove.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha is the only source: a lock has at least one",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:         "reports a lock it could not print",
			lockPath:     "-",
			source:       "local",
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			closedStdout: true,
			wantErr:      "write lock: stdout is closed",
		},
		{
			// Refused before stdin is read: it does not even hold a lock.
			name:     "refuses to write a lock read from stdin, before reading it",
			lockPath: "-",
			source:   "local",
			stdin:    "",
			opts:     []remove.Option{remove.WithWrite(true)},
			wantErr:  "no lock file to write: the lock is read from stdin",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:        "reports a lock it could not write",
			lock:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath:    "LOCK",
			source:      "local",
			readOnlyDir: true,
			opts:        []remove.Option{remove.WithWrite(true)},
			wantLock:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErrIs:   fs.ErrPermission,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := test.WriteLock(t, tt.lock)
			if tt.readOnlyDir {
				test.ReadOnly(t, filepath.Dir(path))
			}
			stdout, stdin, w := test.Stdio(tt.stdin, tt.closedStdout)
			opts := []remove.Option{remove.WithStdin(stdin), remove.WithStdout(w)}
			logged := test.CaptureLog(t)

			err := remove.Remove(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, append(opts, tt.opts...)...)
			switch {
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Remove() error = %v, wantErr %q", err, tt.wantErr)
				}
			case tt.wantErrIs != nil:
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("Remove() error = %v, want an error that is %v", err, tt.wantErrIs)
				}
			case err != nil:
				t.Fatalf("Remove() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantStdout, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantLog, logged.String()); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
			}
			test.CheckLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

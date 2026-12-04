package add_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
	"github.com/MaineK00n/vuls2/pkg/db/lock/add"
	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
)

// TestAdd runs Add on the lock at lockPath, LOCK for the file lock is written
// to. wantLock is the file after the run.
func TestAdd(t *testing.T) {
	tests := []struct {
		name         string
		lock         string
		lockPath     string
		source       string
		stdin        string
		closedStdout bool
		readOnlyDir  bool
		opts         []add.Option
		wantStdout   string
		wantLock     string
		wantErr      string
		wantErrIs    error
		wantLog      string
	}{
		{
			name:     "prints the lock with a dotgit added in name order, and leaves the file",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "gamma", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			lockPath: "LOCK",
			source:   "beta",
			opts:     []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithCommit("89abcdef0123456789abcdef0123456789abcdef")},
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
    },
    {
      "name": "beta",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef"
      }
    },
    {
      "name": "gamma",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma",
        "branch": "nightly",
        "commit": "1111111111111111111111111111111111111111"
      }
    }
  ]
}
`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "gamma", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-gamma", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLog:  "level=INFO msg=Added name=beta type=dotgit repository=ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta branch=nightly commit=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
		},
		{
			name:     "writes the file, with a held dotgit added",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "beta",
			opts:     []add.Option{add.WithSourceType(lock.SourceTypeDotgit), add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithCommit("89abcdef0123456789abcdef0123456789abcdef"), add.WithHold(true), add.WithWrite(true)},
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
    },
    {
      "name": "beta",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
        "branch": "nightly",
        "commit": "89abcdef0123456789abcdef0123456789abcdef",
        "hold": true
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Added name=beta type=dotgit repository=ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta branch=nightly commit=89abcdef0123456789abcdef0123456789abcdef hold=true\n",
		},
		{
			name:     "writes the file, with a dir added",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "local",
			opts:     []add.Option{add.WithSourceType(lock.SourceTypeDir), add.WithPath("./extracted/local"), add.WithWrite(true)},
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
    },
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
			wantLog: "level=INFO msg=Added name=local type=dir path=./extracted/local\n",
		},
		{
			name:     "reads stdin, with a dotgit that follows its branch added",
			lockPath: "-",
			source:   "beta",
			stdin:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			opts:     []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("main")},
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
    },
    {
      "name": "beta",
      "type": "dotgit",
      "dotgit": {
        "repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
        "branch": "main"
      }
    }
  ]
}
`,
			wantLog: "level=INFO msg=Added name=beta type=dotgit repository=ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta branch=main commit=\"\" hold=false\n",
		},
		{
			name:     "refuses a path for a dotgit",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "beta",
			opts:     []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithPath("./extracted/beta"), add.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "a dotgit source has no path",
		},
		{
			// Refused before stdin is read: it does not even hold a lock.
			name:     "refuses what a dotgit has for a dir, before reading the lock",
			lockPath: "-",
			source:   "local",
			stdin:    "",
			opts:     []add.Option{add.WithSourceType(lock.SourceTypeDir), add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-local"), add.WithBranch("nightly"), add.WithCommit("89abcdef0123456789abcdef0123456789abcdef"), add.WithHold(true), add.WithPath("./extracted/local")},
			wantErr:  "a dir source has no repository, branch, commit, hold",
		},
		{
			name:     "refuses a type that is neither",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "beta",
			opts:     []add.Option{add.WithSourceType(lock.SourceType("git")), add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `validate lock with "beta" added: sources[1] (beta): unexpected type. expected: ["dotgit" "dir"], actual: "git"`,
		},
		{
			name:     "refuses a name the lock has",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			opts:     []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-2"), add.WithBranch("nightly"), add.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `a source named "alpha" already exists`,
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:         "reports a lock it could not print",
			lockPath:     "-",
			source:       "beta",
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			closedStdout: true,
			opts:         []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly")},
			wantErr:      "write lock: stdout is closed",
		},
		{
			// Refused before stdin is read: it does not even hold a lock.
			name:     "refuses to write a lock read from stdin, before reading it",
			lockPath: "-",
			source:   "beta",
			stdin:    "",
			opts:     []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithWrite(true)},
			wantErr:  "no lock file to write: the lock is read from stdin",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:        "reports a lock it could not write",
			lock:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath:    "LOCK",
			source:      "beta",
			readOnlyDir: true,
			opts:        []add.Option{add.WithRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), add.WithBranch("nightly"), add.WithWrite(true)},
			wantLock:    `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
			opts := []add.Option{add.WithStdin(stdin), add.WithStdout(w)}
			logged := test.CaptureLog(t)

			err := add.Add(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, append(opts, tt.opts...)...)
			switch {
			case tt.wantErr != "":
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Add() error = %v, wantErr %q", err, tt.wantErr)
				}
			case tt.wantErrIs != nil:
				if !errors.Is(err, tt.wantErrIs) {
					t.Fatalf("Add() error = %v, want an error that is %v", err, tt.wantErrIs)
				}
			case err != nil:
				t.Fatalf("Add() error = %v", err)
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

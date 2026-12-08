package bump_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock/bump"
	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
)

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
		opts         []bump.Option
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
			opts:     []bump.Option{bump.WithFrom("0123456789abcdef0123456789abcdef01234567"), bump.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"), bump.WithIfBranch("nightly"), bump.WithWrite(true)},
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
			opts:     []bump.Option{bump.WithFrom("0123456789abcdef0123456789abcdef01234567"), bump.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=WARN msg=\"Held, left as it is\" name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			name:     "refuses a source moved since it was judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []bump.Option{bump.WithFrom("0123456789abcdef0123456789abcdef01234567"), bump.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "refuses a source in another repository than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []bump.Option{bump.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), bump.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "refuses a source on another branch than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []bump.Option{bump.WithIfBranch("main"), bump.WithWrite(true)},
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
			opts:     []bump.Option{bump.WithFrom("0123456789abcdef0123456789abcdef01234567")},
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
			opts:     []bump.Option{bump.WithFrom("1111111111111111111111111111111111111111"), bump.WithWrite(true)},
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
			opts:     []bump.Option{bump.WithWrite(true)},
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
			opts:     []bump.Option{bump.WithWrite(true)},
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
			opts:        []bump.Option{bump.WithWrite(true)},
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
			opts := []bump.Option{bump.WithStdin(stdin), bump.WithStdout(w)}
			logged := test.CaptureLog(t)

			err := bump.Bump(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, tt.commit, append(opts, tt.opts...)...)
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
			test.CheckLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

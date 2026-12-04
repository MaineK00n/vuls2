package set_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock"
	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
	"github.com/MaineK00n/vuls2/pkg/db/lock/set"
)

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
		opts         []set.Option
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
			opts:     []set.Option{set.WithFrom("0123456789abcdef0123456789abcdef01234567"), set.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha"), set.WithIfBranch("nightly"), set.WithWrite(true)},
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
			opts:     []set.Option{set.WithFrom("89abcdef0123456789abcdef0123456789abcdef"), set.WithHold(lock.HoldSet), set.WithWrite(true)},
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
			opts:     []set.Option{set.WithFrom("0123456789abcdef0123456789abcdef01234567"), set.WithHold(lock.HoldRelease), set.WithWrite(true)},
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
			opts:     []set.Option{set.WithFrom("0123456789abcdef0123456789abcdef01234567"), set.WithWrite(true)},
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
			opts:     []set.Option{set.WithFrom("89abcdef0123456789abcdef0123456789abcdef"), set.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567 hold=false\n",
		},
		{
			name:     "refuses a source moved since it was judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []set.Option{set.WithFrom("0123456789abcdef0123456789abcdef01234567"), set.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "refuses a source in another repository than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []set.Option{set.WithIfRepository("ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta"), set.WithWrite(true)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "refuses a source on another branch than the one judged",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			source:   "alpha",
			commit:   "89abcdef0123456789abcdef0123456789abcdef",
			opts:     []set.Option{set.WithIfBranch("main"), set.WithWrite(true)},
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
			opts:     []set.Option{set.WithWrite(true)},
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
			opts:        []set.Option{set.WithWrite(true)},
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
			opts := []set.Option{set.WithStdin(stdin), set.WithStdout(w)}
			logged := test.CaptureLog(t)

			err := set.Set(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.source, tt.commit, append(opts, tt.opts...)...)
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
			test.CheckLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

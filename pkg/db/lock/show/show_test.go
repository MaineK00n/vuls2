package show_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
	"github.com/MaineK00n/vuls2/pkg/db/lock/show"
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
		opts         []show.Option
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
			opts:     []show.Option{show.WithStdin(nil)},
			wantErr:  "invalid stdin. reader: nil",
		},
		{
			name:     "refuses a nil stdout",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			lockPath: "LOCK",
			opts:     []show.Option{show.WithStdout(nil)},
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "invalid stdout. writer: nil",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := test.WriteLock(t, tt.lock)
			stdout, stdin, w := test.Stdio(tt.stdin, tt.closedStdout)
			opts := []show.Option{show.WithStdin(stdin), show.WithStdout(w)}

			err := show.Show(strings.ReplaceAll(tt.lockPath, "LOCK", path), tt.names, append(opts, tt.opts...)...)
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
			test.CheckLock(t, path, tt.lock, tt.wantLock)
		})
	}
}

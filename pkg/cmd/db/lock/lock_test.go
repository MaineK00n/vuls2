package lock_test

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	lockCmd "github.com/MaineK00n/vuls2/pkg/cmd/db/lock"
)

// TestNewCmd runs vuls db lock with a lock file at LOCK in args and wantErr.
// lock is the file before the run, and wantLock the file after it.
func TestNewCmd(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		stdin      string
		lock       string
		wantStdout string
		wantLock   string
		wantErr    string
	}{
		{
			name: "show prints the lock in the form every write takes",
			args: []string{"show", "LOCK"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
			name: "show prints the lock of the sources named",
			args: []string{"show", "LOCK", "local"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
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
			name:  "show reads stdin",
			args:  []string{"show", "-"},
			stdin: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}]}`,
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
			name:     "show refuses a name not in the lock",
			args:     []string{"show", "LOCK", "beta"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `db lock show: no source named "beta"`,
		},
		{
			name: "set prints the lock and leaves the file",
			args: []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name: "set -w writes the file",
			args: []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "--if-branch", "nightly", "-w"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name: "set --hold holds the source",
			args: []string{"set", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "--from", "89abcdef0123456789abcdef0123456789abcdef", "--hold", "-w"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "89abcdef0123456789abcdef0123456789abcdef"}}]}`,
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
		},
		{
			name: "set --hold=false releases the source",
			args: []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "--hold=false", "-w"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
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
		},
		{
			name:     "set without --hold does not move a held source",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantErr:  "db lock set: alpha is held at 0123456789abcdef0123456789abcdef01234567: moving it takes saying whether it stays held",
		},
		{
			// Nothing to write: the file stays as it is on disk, in its own
			// form.
			name:     "set -w of a source already as asked leaves the file",
			args:     []string{"set", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "--from", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
		},
		{
			name:     "set refuses a source in another repository than the one judged",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock set: alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:    "set -w refuses stdin",
			args:    []string{"set", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			stdin:   `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr: "db lock set: -w writes over the lock file, and stdin is none",
		},
		{
			name: "bump -w moves the source",
			args: []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "--if-branch", "nightly", "-w"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name:     "bump -w leaves a held source and the file",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
		},
		{
			name:     "bump refuses a source moved since it was judged",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "db lock bump: alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "bump refuses a source on another branch than the one judged",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch", "main", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: alpha is on branch nightly, not main",
		},
		{
			name:  "bump reads stdin and prints the lock",
			args:  []string{"bump", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef"},
			stdin: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name:    "bump -w refuses stdin",
			args:    []string{"bump", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			stdin:   `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr: "db lock bump: -w writes over the lock file, and stdin is none",
		},
		{
			name:     "verify a lock",
			args:     []string{"verify", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
		},
		{
			name:     "verify --pinned a pinned lock",
			args:     []string{"verify", "--pinned", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
		},
		{
			name:     "verify --pinned a lock with a dotgit that follows its branch and a dir",
			args:     []string{"verify", "--pinned", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  `db lock verify: not pinned: alpha (a dotgit without a commit), local (type "dir")`,
		},
		{
			name:    "verify an invalid lock from stdin",
			args:    []string{"verify", "-"},
			stdin:   `{"sources": []}`,
			wantErr: "db lock verify: read stdin: validate lock: sources is empty",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "db.lock.json")
			if tt.lock != "" {
				if err := os.WriteFile(path, []byte(tt.lock), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			args := make([]string, 0, len(tt.args))
			for _, a := range tt.args {
				args = append(args, strings.ReplaceAll(a, "LOCK", path))
			}

			// As under vuls (pkg/cmd/root), which prints the error itself.
			cmd := lockCmd.NewCmd()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs(args)
			cmd.SetIn(strings.NewReader(tt.stdin))
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			cmd.SetErr(io.Discard)

			err := cmd.Execute()
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("Execute() error = %v, wantErr %q", err, tt.wantErr)
				}
			} else if err != nil {
				t.Fatalf("Execute() error = %v", err)
			}

			if diff := cmp.Diff(tt.wantStdout, stdout.String()); diff != "" {
				t.Errorf("stdout mismatch (-want +got):\n%s", diff)
			}
			if tt.lock != "" {
				got, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if diff := cmp.Diff(tt.wantLock, string(got)); diff != "" {
					t.Errorf("lock file mismatch (-want +got):\n%s", diff)
				}
			}
		})
	}
}

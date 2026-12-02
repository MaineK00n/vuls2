package lock_test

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
		wantLog    string
		// closedStdout makes every write to stdout fail.
		closedStdout bool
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
			wantLog:  "",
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
			wantLog:  "",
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
			wantLog: "",
		},
		{
			name:     "show refuses a name not in the lock",
			args:     []string{"show", "LOCK", "beta"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `db lock show: no source named "beta"`,
			wantLog:  "",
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
			wantLog:  "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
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
			wantLog: "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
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
			wantLog: "level=INFO msg=Set name=alpha from=89abcdef0123456789abcdef0123456789abcdef to=0123456789abcdef0123456789abcdef01234567 hold=true\n",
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
			wantLog: "level=INFO msg=Set name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef hold=false\n",
		},
		{
			name:     "set without --hold does not move a held source",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantErr:  "db lock set: alpha is held at 0123456789abcdef0123456789abcdef01234567: moving it takes saying whether it stays held",
			wantLog:  "",
		},
		{
			// Nothing to write: the file stays as it is on disk, in its own
			// form.
			name:     "set -w of a source already as asked leaves the file",
			args:     []string{"set", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "--from", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567 hold=false\n",
		},
		{
			name:     "set refuses a source in another repository than the one judged",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock set: alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
			wantLog:  "",
		},
		{
			name:     "set refuses an empty --from",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "db lock set: --from is empty: leave it out to expect nothing",
			wantLog:  "",
		},
		{
			// Nothing is logged for a lock that was not put out.
			name:         "set reports a lock it could not print",
			args:         []string{"set", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef"},
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			closedStdout: true,
			wantErr:      "db lock set: write lock: stdout is closed",
			wantLog:      "",
		},
		{
			name:    "set -w refuses stdin",
			args:    []string{"set", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			stdin:   `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr: "db lock set: -w writes over the lock file, and stdin is none",
			wantLog: "",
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
			wantLog: "level=INFO msg=Bumped name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef\n",
		},
		{
			name:     "bump -w leaves a held source and the file",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=WARN msg=\"Held, left as it is\" name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			name:     "bump refuses a source moved since it was judged",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "db lock bump: alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
			wantLog:  "",
		},
		{
			name:     "bump refuses a source on another branch than the one judged",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch", "main", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: alpha is on branch nightly, not main",
			wantLog:  "",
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
			wantLog: "level=INFO msg=Bumped name=alpha from=0123456789abcdef0123456789abcdef01234567 to=89abcdef0123456789abcdef0123456789abcdef\n",
		},
		{
			name:     "bump refuses an empty --if-repository",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: --if-repository is empty: leave it out to expect nothing",
			wantLog:  "",
		},
		{
			name:     "bump refuses an empty --if-branch",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch=", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: --if-branch is empty: leave it out to expect nothing",
			wantLog:  "",
		},
		{
			// Without -w the lock is printed whether or not it changed, so
			// that bump ... > new.lock.json always has a lock to write.
			name: "bump prints a lock with a held source as it is",
			args: []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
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
			name:     "bump -w of a source already at the commit leaves the file",
			args:     []string{"bump", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "--from", "1111111111111111111111111111111111111111", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			// The hold left nothing out: the source is where bump would put it.
			name:     "bump -w of a held source already at the commit warns of nothing",
			args:     []string{"bump", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=INFO msg=Unchanged name=alpha commit=0123456789abcdef0123456789abcdef01234567\n",
		},
		{
			name:         "bump reports a lock it could not print",
			args:         []string{"bump", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef"},
			stdin:        `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			closedStdout: true,
			wantErr:      "db lock bump: write lock: stdout is closed",
			wantLog:      "",
		},
		{
			name:    "bump -w refuses stdin",
			args:    []string{"bump", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			stdin:   `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr: "db lock bump: -w writes over the lock file, and stdin is none",
			wantLog: "",
		},
		{
			name:     "verify a lock",
			args:     []string{"verify", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLog:  "level=INFO msg=Verified lock=LOCK sources=2 pinned=false\n",
		},
		{
			name:     "verify --pinned a pinned lock",
			args:     []string{"verify", "--pinned", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLog:  "level=INFO msg=Verified lock=LOCK sources=1 pinned=true\n",
		},
		{
			name:     "verify --pinned a lock with a dotgit that follows its branch and a dir",
			args:     []string{"verify", "--pinned", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  `db lock verify: not pinned: alpha (a dotgit without a commit), local (type "dir")`,
			wantLog:  "",
		},
		{
			name:    "verify an invalid lock from stdin",
			args:    []string{"verify", "-"},
			stdin:   `{"sources": []}`,
			wantErr: "db lock verify: read stdin: validate lock: sources is empty",
			wantLog: "",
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

			logged := captureLog(t)

			// As under vuls (pkg/cmd/root), which prints the error itself.
			cmd := lockCmd.NewCmd()
			cmd.SilenceErrors = true
			cmd.SilenceUsage = true
			cmd.SetArgs(args)
			cmd.SetIn(strings.NewReader(tt.stdin))
			var stdout bytes.Buffer
			cmd.SetOut(&stdout)
			if tt.closedStdout {
				cmd.SetOut(closedWriter{})
			}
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
			if diff := cmp.Diff(strings.ReplaceAll(tt.wantLog, "LOCK", path), logged.String()); diff != "" {
				t.Errorf("log mismatch (-want +got):\n%s", diff)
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

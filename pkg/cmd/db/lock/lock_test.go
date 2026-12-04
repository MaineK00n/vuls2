package lock_test

import (
	"bytes"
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

// TestNewCmd checks that each command hands its arguments and flags to its
// package under pkg/db/lock, where what they do is tested. It runs vuls db
// lock with a lock file at LOCK in args. lock is the file before the run, and
// wantLock the file after it.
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
			name: "show passes the names",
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
			name:  "show passes stdin and stdout",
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
			name:     "show names itself in its error",
			args:     []string{"show", "LOCK", "beta"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `db lock show: no source named "beta"`,
		},
		{
			name:    "show refuses no lock",
			args:    []string{"show"},
			wantErr: "requires at least 1 arg(s), only received 0",
		},
		{
			name: "add passes the name, the dotgit flags and --write",
			args: []string{"add", "LOCK", "beta", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "--branch", "nightly", "--commit", "89abcdef0123456789abcdef0123456789abcdef", "--hold", "--write"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name: "add passes --type and --path",
			args: []string{"add", "LOCK", "local", "--type", "dir", "--path", "./extracted/local", "-w"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			// Without --type, --commit and --hold: a dotgit that follows its
			// branch.
			name:  "add passes stdin and stdout",
			args:  []string{"add", "-", "beta", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "--branch", "main"},
			stdin: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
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
		},
		{
			name:     "add refuses an empty --commit",
			args:     []string{"add", "LOCK", "beta", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "--branch", "nightly", "--commit", "", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `invalid argument "" for "--commit" flag: empty: leave the flag out to follow the branch`,
		},
		{
			// Given empty or false, a flag has no value to show it was
			// given: it is refused on its presence.
			name:     "add refuses --repository for a dir, given empty",
			args:     []string{"add", "LOCK", "local", "--type", "dir", "--path", "./extracted/local", "--repository=", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "if any flags in the group [path repository] are set none of the others can be; [path repository] were all set",
		},
		{
			name:     "add refuses --branch for a dir",
			args:     []string{"add", "LOCK", "local", "--type", "dir", "--path", "./extracted/local", "--branch", "nightly", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "if any flags in the group [path branch] are set none of the others can be; [branch path] were all set",
		},
		{
			name:     "add refuses --commit for a dir",
			args:     []string{"add", "LOCK", "local", "--type", "dir", "--path", "./extracted/local", "--commit", "89abcdef0123456789abcdef0123456789abcdef", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "if any flags in the group [path commit] are set none of the others can be; [commit path] were all set",
		},
		{
			name:     "add refuses --hold=false for a dir",
			args:     []string{"add", "LOCK", "local", "--type", "dir", "--path", "./extracted/local", "--hold=false", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "if any flags in the group [path hold] are set none of the others can be; [hold path] were all set",
		},
		{
			name:     "add refuses --path for a dotgit, given empty",
			args:     []string{"add", "LOCK", "beta", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "--branch", "nightly", "--path=", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "if any flags in the group [path branch] are set none of the others can be; [branch path] were all set",
		},
		{
			name:     "add names itself in its error",
			args:     []string{"add", "LOCK", "alpha", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha-2", "--branch", "nightly", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `db lock add: a source named "alpha" already exists`,
		},
		{
			name:     "add refuses an argument more",
			args:     []string{"add", "LOCK", "beta", "gamma", "--repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "--branch", "nightly", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "accepts 2 arg(s), received 3",
		},
		{
			name: "remove passes the name and --write",
			args: []string{"remove", "LOCK", "beta", "--write"},
			lock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "beta", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "89abcdef0123456789abcdef0123456789abcdef"}}]}`,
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
		},
		{
			name:  "remove passes stdin and stdout",
			args:  []string{"remove", "-", "alpha"},
			stdin: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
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
		},
		{
			name:     "remove names itself in its error",
			args:     []string{"remove", "LOCK", "beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  `db lock remove: no source named "beta"`,
		},
		{
			name:     "remove refuses an argument more",
			args:     []string{"remove", "LOCK", "alpha", "local", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  "accepts 2 arg(s), received 3",
		},
		{
			name: "set passes the source, the commit, --hold and --write",
			args: []string{"set", "LOCK", "alpha", "0123456789abcdef0123456789abcdef01234567", "--from", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "--if-branch", "nightly", "--hold", "--write"},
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
			name:     "set without --hold keeps the hold",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567", "hold": true}}]}`,
			wantErr:  "db lock set: alpha is held at 0123456789abcdef0123456789abcdef01234567: moving it takes saying whether it stays held",
		},
		{
			name:     "set passes --from",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "db lock set: alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "set passes --if-repository",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock set: alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "set passes --if-branch",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch", "main", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock set: alpha is on branch nightly, not main",
		},
		{
			name:  "set passes stdin and stdout",
			args:  []string{"set", "-", "alpha", "89abcdef0123456789abcdef0123456789abcdef"},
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
			name:     "set refuses an empty --from",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  `invalid argument "" for "--from" flag: empty: leave the flag out to expect nothing`,
		},
		{
			name:     "set refuses an argument more",
			args:     []string{"set", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "accepts 3 arg(s), received 4",
		},
		{
			name: "bump passes the source, the commit and --write",
			args: []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "--if-branch", "nightly", "--write"},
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
			name:     "bump passes --from",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--from", "0123456789abcdef0123456789abcdef01234567", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "1111111111111111111111111111111111111111"}}]}`,
			wantErr:  "db lock bump: alpha is at 1111111111111111111111111111111111111111, not at 0123456789abcdef0123456789abcdef01234567",
		},
		{
			name:     "bump passes --if-repository",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: alpha names repository ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha, not ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta",
		},
		{
			name:     "bump passes --if-branch",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch", "main", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "db lock bump: alpha is on branch nightly, not main",
		},
		{
			name:  "bump passes stdin and stdout",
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
			name:     "bump refuses an empty --if-repository",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-repository", "", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-beta", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `invalid argument "" for "--if-repository" flag: empty: leave the flag out to expect nothing`,
		},
		{
			name:     "bump refuses an empty --if-branch",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "--if-branch=", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  `invalid argument "" for "--if-branch" flag: empty: leave the flag out to expect nothing`,
		},
		{
			name:     "bump refuses an argument more",
			args:     []string{"bump", "LOCK", "alpha", "89abcdef0123456789abcdef0123456789abcdef", "beta", "-w"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "accepts 3 arg(s), received 4",
		},
		{
			name:     "verify passes the lock",
			args:     []string{"verify", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
		},
		{
			name:     "verify passes --pinned",
			args:     []string{"verify", "--pinned", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			wantErr:  `db lock verify: not pinned: alpha (a dotgit without a commit), local (type "dir")`,
		},
		{
			name:    "verify passes stdin",
			args:    []string{"verify", "-"},
			stdin:   `{"sources": []}`,
			wantErr: "db lock verify: read stdin: validate lock: sources is empty",
		},
		{
			name:     "verify refuses a second lock",
			args:     []string{"verify", "LOCK", "LOCK"},
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantLock: `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "nightly", "commit": "0123456789abcdef0123456789abcdef01234567"}}]}`,
			wantErr:  "accepts 1 arg(s), received 2",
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

			discardLog(t)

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

// discardLog drops what the commands log until t ends: the packages under
// pkg/db/lock, where the logs are tested, log to the default logger.
func discardLog(t *testing.T) {
	t.Helper()
	logger, writer, flags := slog.Default(), log.Writer(), log.Flags()
	t.Cleanup(func() {
		slog.SetDefault(logger)
		// SetDefault sent the log package to the handler; put it back.
		log.SetOutput(writer)
		log.SetFlags(flags)
	})
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

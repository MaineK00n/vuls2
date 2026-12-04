package verify_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/lock/internal/test"
	"github.com/MaineK00n/vuls2/pkg/db/lock/verify"
)

// TestVerify runs Verify on the lock at lockPath, LOCK for the file lock is
// written to, in wantLog too.
func TestVerify(t *testing.T) {
	tests := []struct {
		name     string
		lock     string
		lockPath string
		stdin    string
		opts     []verify.Option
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
			opts:     []verify.Option{verify.WithPinned(true)},
			wantLog:  "level=INFO msg=Verified lock=LOCK sources=1 pinned=true\n",
		},
		{
			name:     "a lock with a dotgit that follows its branch and a dir, with WithPinned",
			lock:     `{"sources": [{"name": "alpha", "type": "dotgit", "dotgit": {"repository": "ghcr.io/vulsio/vuls-data-db:vuls-data-extracted-alpha", "branch": "main"}}, {"name": "local", "type": "dir", "dir": {"path": "./extracted/local"}}]}`,
			lockPath: "LOCK",
			opts:     []verify.Option{verify.WithPinned(true)},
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
			path := test.WriteLock(t, tt.lock)
			_, stdin, _ := test.Stdio(tt.stdin, false)
			opts := []verify.Option{verify.WithStdin(stdin)}
			logged := test.CaptureLog(t)

			err := verify.Verify(strings.ReplaceAll(tt.lockPath, "LOCK", path), append(opts, tt.opts...)...)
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
			test.CheckLock(t, path, tt.lock, tt.lock)
		})
	}
}

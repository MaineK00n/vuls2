package push_test

import (
	"bytes"
	"context"
	"io"
	"log"
	"log/slog"
	"math"
	"net"
	"net/http"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/MaineK00n/vuls2/pkg/db/push"
)

// TestNewHTTPClient sends a PUT that carries a db, as Push sends the db,
// through a transport that answers each attempt with the given answers, one
// per attempt and the last one for every attempt after. It checks the body
// that each attempt carried, what the client gives back and what it logs.
// TestNewHTTPClient_wait checks the waits.
func TestNewHTTPClient(t *testing.T) {
	type answer struct {
		status int
		err    error
	}
	tests := []struct {
		name  string
		retry int
		// wait is 0, so that the test does not wait, but where it is given.
		wait    time.Duration
		answers []answer
		// canceled cancels the context of the request before it is sent.
		canceled   bool
		wantBodies []string
		wantStatus int
		wantErr    bool
		wantLog    string
	}{
		{
			name:       "unavailable twice",
			retry:      4,
			answers:    []answer{{status: http.StatusServiceUnavailable}, {status: http.StatusServiceUnavailable}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
level=WARN msg="Retry a request to the registry" retry=2 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
`,
		},
		{
			name:       "unavailable every time",
			retry:      4,
			answers:    []answer{{status: http.StatusServiceUnavailable}},
			wantBodies: []string{"db", "db", "db", "db", "db"},
			wantStatus: http.StatusServiceUnavailable,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
level=WARN msg="Retry a request to the registry" retry=2 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
level=WARN msg="Retry a request to the registry" retry=3 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
level=WARN msg="Retry a request to the registry" retry=4 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
`,
		},
		{
			name:       "unavailable every time, no retry",
			retry:      0,
			answers:    []answer{{status: http.StatusServiceUnavailable}},
			wantBodies: []string{"db"},
			wantStatus: http.StatusServiceUnavailable,
			wantLog:    "",
		},
		{
			name:       "unavailable every time, a negative number of retries, as no retry",
			retry:      -1,
			answers:    []answer{{status: http.StatusServiceUnavailable}},
			wantBodies: []string{"db"},
			wantStatus: http.StatusServiceUnavailable,
			wantLog:    "",
		},
		{
			name:       "unavailable once, a negative wait, as no wait",
			retry:      4,
			wait:       -time.Second,
			answers:    []answer{{status: http.StatusServiceUnavailable}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=503
`,
		},
		{
			name:       "too many requests once",
			retry:      4,
			answers:    []answer{{status: http.StatusTooManyRequests}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=429
`,
		},
		{
			name:       "request timeout once",
			retry:      4,
			answers:    []answer{{status: http.StatusRequestTimeout}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 status=408
`,
		},
		{
			name:       "not found, which a retry does not change",
			retry:      4,
			answers:    []answer{{status: http.StatusNotFound}, {status: http.StatusOK}},
			wantBodies: []string{"db"},
			wantStatus: http.StatusNotFound,
			wantLog:    "",
		},
		{
			name:       "unauthorized, which auth.Client answers with a token, not a retry",
			retry:      4,
			answers:    []answer{{status: http.StatusUnauthorized}, {status: http.StatusOK}},
			wantBodies: []string{"db"},
			wantStatus: http.StatusUnauthorized,
			wantLog:    "",
		},
		{
			name:       "EOF before an answer, which oras does not retry",
			retry:      4,
			answers:    []answer{{err: io.EOF}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 err=EOF
`,
		},
		{
			name:       "a refused connection, which oras does not retry",
			retry:      4,
			answers:    []answer{{err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.ECONNREFUSED)}}, {status: http.StatusOK}},
			wantBodies: []string{"db", "db"},
			wantStatus: http.StatusOK,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 err="dial tcp: connect: connection refused"
`,
		},
		{
			name:       "an error before an answer every time",
			retry:      2,
			answers:    []answer{{err: io.EOF}},
			wantBodies: []string{"db", "db", "db"},
			wantErr:    true,
			wantLog: `level=WARN msg="Retry a request to the registry" retry=1 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 err=EOF
level=WARN msg="Retry a request to the registry" retry=2 wait=0s url=https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00 err=EOF
`,
		},
		{
			name:       "canceled by the caller",
			retry:      4,
			answers:    []answer{{err: io.EOF}},
			canceled:   true,
			wantBodies: []string{"db"},
			wantErr:    true,
			wantLog:    "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var bodies []string
			originalTransport := http.DefaultTransport
			http.DefaultTransport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
				bs, err := io.ReadAll(r.Body)
				if err != nil {
					t.Errorf("read body: %v", err)
				}
				a := tt.answers[min(len(bodies), len(tt.answers)-1)]
				bodies = append(bodies, string(bs))
				if a.err != nil {
					return nil, a.err
				}
				return &http.Response{StatusCode: a.status, Body: http.NoBody, Request: r}, nil
			})
			t.Cleanup(func() {
				http.DefaultTransport = originalTransport
			})

			logged := captureLog(t)

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			if tt.canceled {
				cancel()
			}

			req, err := http.NewRequestWithContext(ctx, http.MethodPut, "https://ghcr.io/v2/vulsio/vuls-nightly-db/blobs/uploads/00?_state=secret", strings.NewReader("db"))
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			resp, err := push.NewHTTPClient(tt.retry, tt.wait).Do(req)
			if err == nil {
				defer resp.Body.Close()
			}
			switch {
			case err != nil && !tt.wantErr:
				t.Errorf("unexpected err: %v", err)
			case err == nil && tt.wantErr:
				t.Error("expected error has not occurred")
			case err == nil && resp.StatusCode != tt.wantStatus:
				t.Errorf("status = %d, want %d", resp.StatusCode, tt.wantStatus)
			}

			if diff := cmp.Diff(tt.wantBodies, bodies); diff != "" {
				t.Errorf("bodies. (-expected +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantLog, logged.String()); diff != "" {
				t.Errorf("log. (-expected +got):\n%s", diff)
			}
		})
	}
}

// TestNewHTTPClient_wait asks the retry policy of a request in the client how
// long it waits before a retry, so that the waits are checked without sleeping
// through them. A wait is given or taken a tenth, so a case gives a range.
func TestNewHTTPClient_wait(t *testing.T) {
	tests := []struct {
		name    string
		retry   int
		wait    time.Duration
		resp    *http.Response
		attempt int
		// wantNoRetry is that the policy retries no more; wantMin and wantMax
		// are left out then.
		wantNoRetry bool
		wantMin     time.Duration
		wantMax     time.Duration
	}{
		{
			name:    "the first retry of a 503, by default",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 0,
			wantMin: 5 * time.Second,
			wantMax: 5500 * time.Millisecond,
		},
		{
			name:    "the second retry of a 503, by default",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 1,
			wantMin: 9 * time.Second,
			wantMax: 11 * time.Second,
		},
		{
			name:    "the third retry of a 503, by default",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 2,
			wantMin: 18 * time.Second,
			wantMax: 22 * time.Second,
		},
		{
			name:    "the fourth retry of a 503, by default, up to 40 seconds",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 3,
			wantMin: 36 * time.Second,
			wantMax: 40 * time.Second,
		},
		{
			name:        "no fifth retry of a 503, by default",
			retry:       4,
			wait:        5 * time.Second,
			resp:        &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt:     4,
			wantNoRetry: true,
		},
		{
			name:        "a 404, which a retry does not change",
			retry:       4,
			wait:        5 * time.Second,
			resp:        &http.Response{StatusCode: http.StatusNotFound},
			attempt:     0,
			wantNoRetry: true,
		},
		{
			name:    "a 429 that says to wait 30 seconds",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"30"}}},
			attempt: 0,
			wantMin: 30 * time.Second,
			wantMax: 30 * time.Second,
		},
		{
			name:    "a 429 that says to wait a second, as long as the first wait",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"1"}}},
			attempt: 0,
			wantMin: 5 * time.Second,
			wantMax: 5 * time.Second,
		},
		{
			name:    "a 429 that says to wait an hour, up to 40 seconds",
			retry:   4,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"3600"}}},
			attempt: 0,
			wantMin: 40 * time.Second,
			wantMax: 40 * time.Second,
		},
		{
			name:    "the eleventh of 32 retries, whose longest wait overflows a Duration",
			retry:   32,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 10,
			wantMin: 4608 * time.Second,
			wantMax: 5632 * time.Second,
		},
		{
			// The backoff of oras overflows a Duration here, after a wait of
			// 170 years before the retry before, and the wait falls back to
			// the first one. What the cap has to keep is that it is a retry.
			name:    "the last of 32 retries",
			retry:   32,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 31,
			wantMin: 5 * time.Second,
			wantMax: time.Duration(math.MaxInt64),
		},
		{
			name:    "the eleventh of 56 retries",
			retry:   56,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 10,
			wantMin: 4608 * time.Second,
			wantMax: 5632 * time.Second,
		},
		{
			name:    "the last of 1000 retries",
			retry:   1000,
			wait:    5 * time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 999,
			wantMin: 5 * time.Second,
			wantMax: time.Duration(math.MaxInt64),
		},
		{
			name:    "no wait, for a 503",
			retry:   4,
			wait:    0,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 0,
			wantMin: 0,
			wantMax: 0,
		},
		{
			name:    "no wait, for a 429 that says to wait 30 seconds",
			retry:   4,
			wait:    0,
			resp:    &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"30"}}},
			attempt: 0,
			wantMin: 0,
			wantMax: 0,
		},
		{
			name:    "no wait, for a 429 that says to wait 30 seconds, of 64 retries",
			retry:   64,
			wait:    0,
			resp:    &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": []string{"30"}}},
			attempt: 0,
			wantMin: 0,
			wantMax: 0,
		},
		{
			name:    "a negative wait, as no wait",
			retry:   4,
			wait:    -time.Second,
			resp:    &http.Response{StatusCode: http.StatusServiceUnavailable},
			attempt: 0,
			wantMin: 0,
			wantMax: 0,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The policy logs each retry it asks for, which TestNewHTTPClient
			// checks.
			captureLog(t)

			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, "https://ghcr.io/token", nil)
			if err != nil {
				t.Fatalf("new request: %v", err)
			}
			p, err := push.Policy(push.NewHTTPClient(tt.retry, tt.wait), req)
			if err != nil {
				t.Fatalf("policy: %v", err)
			}

			got, err := p.Retry(tt.attempt, tt.resp, nil)
			if err != nil {
				t.Fatalf("retry: %v", err)
			}
			switch {
			case tt.wantNoRetry && got >= 0:
				t.Errorf("Retry(%d) = %v, want no retry", tt.attempt, got)
			case !tt.wantNoRetry && (got < tt.wantMin || got > tt.wantMax):
				t.Errorf("Retry(%d) = %v, want between %v and %v", tt.attempt, got, tt.wantMin, tt.wantMax)
			}
		})
	}
}

// roundTripperFunc is a function as an http.RoundTripper.
type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// captureLog sends the default logger, which the client logs its retries to,
// into the returned buffer without the time, until t ends.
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

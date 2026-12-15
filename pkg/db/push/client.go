package push

import (
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"time"

	"oras.land/oras-go/v2/registry/remote/retry"
)

// newHTTPClient returns the HTTP client that Push talks to the registry, and
// to its token service, through. It keeps retrying for longer than the one of
// oras, and retries every request that fails before an answer, as the client
// of the dotgit commands of vuls-data-update (pkg/dotgit/registry/util/oras),
// which vuls db build pulls with, does.
//
// ghcr.io, and its token service as well, at times answer 503 for a while, of
// half a minute and more. The retry policy of oras retries a request answered
// with a 5xx, a 408 or a 429, and the request for a token goes through it too,
// but it gives up after 5 retries that wait about 7 seconds in all. Here the
// first retry waits wait, and each one after twice as long, give or take a
// tenth, for retry retries: 75 seconds in all with the 5 seconds and the 4
// retries that Push takes by default. vuls db push runs in CI, where waiting
// longer costs little. A 429 that says how long to wait is waited for as long,
// but no less than the first of those waits and no more than the last. A retry
// of 0, or less, retries nothing, and a wait of 0, or less, retries at once.
//
// Every request of Push can be sent again, as it has no body or one in memory:
// the db is read whole before it is sent, and oras keeps in memory the
// manifest that repo.Tag sends, as the client is under an auth.Client. What
// the client cannot retry is an answer whose body breaks off after it is given
// back, which the caller reads, such as the manifest that repo.Tag fetches.
// Each retry is logged at Warn.
func newHTTPClient(retry int, wait time.Duration) *http.Client {
	return &http.Client{
		Transport: &transport{
			retry: max(retry, 0),
			wait:  max(wait, 0),
		},
	}
}

// retryable is the retry predicate of the client. An answer is retried as oras
// retries it: a 5xx, a 408 or a 429. A request that fails before an answer is
// retried whatever the failure, where oras retries only a timeout, a
// connection reset and an unexpected EOF: not an EOF, which a server that
// closes the connection before it answers leaves, nor an HTTP/2 stream error.
// What the caller canceled is not retried either way (see loggingPolicy).
//
// The cost is that a failure a retry does not fix, such as a refused
// connection, a name that does not resolve or a certificate that is not
// trusted, takes all the retries, 75 seconds by default, before it is
// returned. vuls db push runs in CI against ghcr.io, where such a failure is
// rare and a transient one is not.
func retryable(resp *http.Response, err error) (bool, error) {
	if err != nil {
		return true, nil
	}
	return retry.DefaultPredicate(resp, nil)
}

// transport is retry.Transport with the retry policy of the client.
type transport struct {
	retry int
	wait  time.Duration
}

func (t *transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return (&retry.Transport{
		Policy: func() retry.Policy {
			return t.policy(req)
		},
	}).RoundTrip(req)
}

// policy returns the retry policy of req. It is one of req, so that it can log
// the URL of a request that failed before an answer, and see whether the
// caller canceled it.
func (t *transport) policy(req *http.Request) retry.Policy {
	return &loggingPolicy{
		GenericPolicy: retry.GenericPolicy{
			Retryable: retryable,
			Backoff:   retry.ExponentialBackoff(t.wait, 2, 0.1),
			MinWait:   t.wait,
			MaxWait:   maxWait(t.wait, t.retry),
			MaxRetry:  t.retry,
		},
		req: req,
	}
}

// maxWait is the wait before the last of retry retries: wait, doubled for each
// retry after the first. Where doubling that many times overflows a Duration,
// from 32 retries of 5 seconds on, it is the longest Duration instead. A cap
// that wrapped would be negative for some counts, such as 32, which oras reads
// as no retry, and zero for others, such as 56 and more, which waits not at
// all. No wait stays no wait however many the retries, so that the cap holds
// a 429 that says how long to wait to no wait as well.
func maxWait(wait time.Duration, retry int) time.Duration {
	if wait <= 0 {
		return 0
	}
	// A shift by a negative count panics, hence the max for no retry.
	shift := max(retry-1, 0)
	if shift >= 63 || wait > time.Duration(math.MaxInt64)>>shift {
		return time.Duration(math.MaxInt64)
	}
	return wait << shift
}

// loggingPolicy is GenericPolicy for req, but does not retry what the caller
// of req canceled, or let run past its deadline, and logs each retry it asks
// for, so that the log of vuls db push says what it went through.
type loggingPolicy struct {
	retry.GenericPolicy

	req *http.Request
}

func (p *loggingPolicy) Retry(attempt int, resp *http.Response, err error) (time.Duration, error) {
	if p.req.Context().Err() != nil {
		return -1, nil
	}

	wait, perr := p.GenericPolicy.Retry(attempt, resp, err)
	if perr != nil || wait < 0 {
		return wait, perr
	}

	// The query is left out: a URL that the registry hands out, such as the
	// one of a blob upload, may carry a token in it.
	attrs := []any{slog.Int("retry", attempt+1), slog.Duration("wait", wait), slog.String("url", (&url.URL{Scheme: p.req.URL.Scheme, Host: p.req.URL.Host, Path: p.req.URL.Path}).String())}
	if resp != nil {
		attrs = append(attrs, slog.Int("status", resp.StatusCode))
	}
	if err != nil {
		attrs = append(attrs, slog.String("err", err.Error()))
	}
	slog.Warn("Retry a request to the registry", attrs...)

	return wait, nil
}

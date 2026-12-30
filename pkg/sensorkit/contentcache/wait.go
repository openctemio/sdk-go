package contentcache

import (
	"context"
	"math/rand/v2"
	"net/http"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
)

// The platform refuses content reads over its budget with 429 and says in
// Retry-After when to come back. The fetcher waits that long, plus a random
// part, so sensors behind one address do not all come back in the same
// second. Every wait is bounded: whatever a header says, one wait, the waits
// of one request, of one install and of one sync each have a limit, so a
// platform that refuses everything delays neither a job nor the next list of
// revoked packs for long.
const (
	minWait = time.Second
	// maxWait bounds one wait, the random part included.
	maxWait = 15 * time.Second
	// requestWaits bounds the waits of one request outside an install, and
	// those of one way to install a pack (file by file, or whole).
	requestWaits = 30 * time.Second
	// syncWaits bounds the waits of all packs of one sync together.
	syncWaits = 2 * time.Minute
)

// waitFor is how long to wait before a request is sent again: what
// Retry-After says, but at least minWait, doubled with every refusal of the
// same request (the value may be missing, not readable or in the past), and
// up to half as long again at random (at least a second); at most maxWait.
func waitFor(retryAfter string, refusals int) time.Duration {
	d := max(adapt.ParseRetryAfter(retryAfter, time.Now()), minWait<<min(refusals, 3))
	// The random part stays when the value is too large: every sensor would
	// otherwise wait exactly maxWait.
	d = min(d, maxWait*2/3)
	return d + time.Duration(rand.Int64N(int64(max(d/2, time.Second)))) //nolint:gosec // jitter, not a secret
}

// waits is the time that may still be spent waiting; it is shared by the
// requests of one piece of work and counts against its parent's too.
type waits struct {
	parent *waits
	mu     sync.Mutex
	left   time.Duration
}

type waitsKey struct{}

// withWaits bounds the waits of the requests made with the context.
func withWaits(ctx context.Context, limit time.Duration) context.Context {
	parent, _ := ctx.Value(waitsKey{}).(*waits)
	return context.WithValue(ctx, waitsKey{}, &waits{parent: parent, left: limit})
}

// take spends d, or nothing when d is more than what is left.
func (w *waits) take(d time.Duration) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if d > w.left || (w.parent != nil && !w.parent.take(d)) {
		return false
	}
	w.left -= d
	return true
}

func refusedForRate(resp *http.Response) bool {
	return resp.StatusCode == http.StatusTooManyRequests
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

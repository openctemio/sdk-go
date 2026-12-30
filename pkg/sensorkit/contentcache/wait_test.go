package contentcache

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// limited puts a rate limit in front of the fake platform: refuse says
// whether a request is refused, and header is the Retry-After it gets.
func limited(p *platform, refuse func(r *http.Request) bool, header string) *atomic.Int64 {
	var refused atomic.Int64
	next := p.srv.Config.Handler
	p.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse(r) {
			refused.Add(1)
			if header != "" {
				w.Header().Set("Retry-After", header)
			}
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
	return &refused
}

// clock records the waits instead of sleeping them.
type clock struct {
	mu    sync.Mutex
	waits []time.Duration
}

func (c *clock) sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.waits = append(c.waits, d)
	c.mu.Unlock()
	return ctx.Err()
}

func (c *clock) total() (sum time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, d := range c.waits {
		sum += d
	}
	return sum
}

func openWith(t *testing.T, f *fixture, fetch *HTTPFetcher) *Cache {
	t.Helper()
	c, err := Open(filepath.Join(t.TempDir(), "c"), Options{TenantID: "tenant-a", TenantKeys: f.cache.opts.TenantKeys, Fetch: fetch})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = removeTree(c.Root()) })
	return c
}

// An update that goes over the platform's budget waits as long as the
// platform says and goes on: the files it has are not fetched again and the
// whole pack is not downloaded.
func TestRefusedFileIsFetchedAfterTheWait(t *testing.T) {
	f, p, clk := newFixture(t), newPlatform(t), &clock{}
	var n atomic.Int64
	refused := limited(p, func(r *http.Request) bool {
		return strings.Contains(r.URL.Path, "/files/") && n.Add(1)%5 == 0
	}, "2")
	fetch := p.fetcher()
	fetch.sleep = clk.sleep
	c := openWith(t, f, fetch)
	if _, err := c.Install(context.Background(), p.publish(t, f, corpus(100, nil))); err != nil {
		t.Fatal(err)
	}
	full, changed := p.bytes("pack"), map[int]string{}
	for i := range 30 {
		changed[i] = "# changed\n"
	}
	if _, err := c.Install(context.Background(), p.publish(t, f, corpus(100, changed))); err != nil {
		t.Fatal(err)
	}
	if p.bytes("pack") != full || c.Stats().DeltaInstalls != 1 {
		t.Fatalf("the whole pack was downloaded: %+v", c.Stats())
	}
	if refused.Load() == 0 || int64(len(clk.waits)) != refused.Load() {
		t.Fatalf("%d refusals, %d waits", refused.Load(), len(clk.waits))
	}
	for _, d := range clk.waits {
		if d < 2*time.Second || d > 3*time.Second {
			t.Fatalf("waited %s for Retry-After: 2", d)
		}
	}
}

// A header that is missing, not readable, in the past or absurd neither
// stalls the update nor turns into a loop without a pause.
func TestWaitIsBoundedWhateverTheHeaderSays(t *testing.T) {
	far := time.Now().Add(48 * time.Hour).UTC().Format(http.TimeFormat)
	past := time.Now().Add(-time.Hour).UTC().Format(http.TimeFormat)
	for _, header := range []string{"", "0", "-5", "soon", "1.5", past, "86400", "99999999999999999999", far} {
		t.Run(header, func(t *testing.T) {
			f, p, clk := newFixture(t), newPlatform(t), &clock{}
			refused := limited(p, func(*http.Request) bool { return true }, header)
			fetch := p.fetcher()
			fetch.sleep = clk.sleep
			_, _, err := fetch.Desired(context.Background())
			if err == nil || !strings.Contains(err.Error(), "429") {
				t.Fatalf("err = %v", err)
			}
			if len(clk.waits) == 0 || refused.Load() != int64(len(clk.waits))+1 {
				t.Fatalf("%d requests, %d waits", refused.Load(), len(clk.waits))
			}
			for _, d := range clk.waits {
				if d < time.Second || d > maxWait {
					t.Fatalf("one wait of %s", d)
				}
			}
			if clk.total() > requestWaits {
				t.Fatalf("waited %s for one request", clk.total())
			}
			// The same for an install, which asks again for the whole pack.
			clk.waits = nil
			if _, err := openWith(t, f, fetch).Install(context.Background(), p.publish(t, f, corpus(5, nil))); err == nil {
				t.Fatal("installed from a platform that refuses everything")
			}
			if clk.total() > 2*requestWaits {
				t.Fatalf("waited %s for one install", clk.total())
			}
		})
	}
}

// Sensors that were refused in the same second do not come back in the same
// second.
func TestWaitsAreSpread(t *testing.T) {
	seen := map[int64]int{}
	for range 400 {
		d := waitFor("10", 0)
		if d < 10*time.Second || d > maxWait {
			t.Fatalf("wait %s for Retry-After: 10", d)
		}
		seen[int64(d/(500*time.Millisecond))]++
	}
	if len(seen) < 8 {
		t.Fatalf("400 sensors come back in %d half seconds", len(seen))
	}
	for at, n := range seen {
		if n > 100 {
			t.Fatalf("%d of 400 sensors come back in half second %d", n, at)
		}
	}
}

// A platform that refuses everything does not hold a sync, and with it the
// next list of revoked packs, for a wait per pack.
func TestSyncWaitsAreBoundedForAllPacksTogether(t *testing.T) {
	f, p, clk := newFixture(t), newPlatform(t), &clock{}
	limited(p, func(*http.Request) bool { return true }, "10")
	fetch := p.fetcher()
	fetch.sleep = clk.sleep
	var packs []Pack
	for i := range 40 {
		packs = append(packs, p.publish(t, f, map[string]string{"a.yaml": fmt.Sprint(i)}))
	}
	rep := openWith(t, f, fetch).Sync(context.Background(), packs, nil)
	if len(rep.Failed) != len(packs) {
		t.Fatalf("%d of %d failed", len(rep.Failed), len(packs))
	}
	if clk.total() == 0 || clk.total() > syncWaits {
		t.Fatalf("waited %s in one sync, at most %s wanted", clk.total(), syncWaits)
	}
}

// The list of wanted packs carries the revoked ones. A platform that refuses
// every content request delays it by at most requestWaits in each sync, and
// a list that was received is applied before any wait for a pack.
func TestRevocationsDoNotWaitForPacks(t *testing.T) {
	f, p, clk := newFixture(t), newPlatform(t), &clock{}
	var refuseList, refusePacks atomic.Bool
	limited(p, func(r *http.Request) bool {
		if strings.HasSuffix(r.URL.Path, "/desired") {
			return refuseList.Load()
		}
		return refusePacks.Load()
	}, "10")
	fetch := p.fetcher()
	c := openWith(t, f, fetch)
	old := p.publish(t, f, map[string]string{"a.yaml": "old"})
	if _, err := c.Install(context.Background(), old); err != nil {
		t.Fatal(err)
	}

	// The state of the revoked pack at each wait.
	var heldAtWait []bool
	var usable []error
	fetch.sleep = func(ctx context.Context, d time.Duration) error {
		_, held := c.Path(old.Digest)
		_, release, err := c.Acquire(old.Digest)
		if err == nil {
			release()
		}
		clk.mu.Lock()
		heldAtWait, usable = append(heldAtWait, held), append(usable, err)
		clk.mu.Unlock()
		return clk.sleep(ctx, d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	wake := make(chan struct{}, 1)
	type result struct {
		rep SyncReport
		err error
	}
	done := make(chan result, 1)
	go c.Prefetch(ctx, fetch, time.Hour, wake, func(r SyncReport, err error) { done <- result{r, err} })
	syncOnce := func() result {
		t.Helper()
		clk.mu.Lock()
		clk.waits, heldAtWait, usable = nil, nil, nil
		clk.mu.Unlock()
		wake <- struct{}{}
		select {
		case r := <-done:
			return r
		case <-time.After(30 * time.Second):
			t.Fatal("no sync")
			return result{}
		}
	}

	next := p.publish(t, f, map[string]string{"a.yaml": "new"})
	p.mu.Lock()
	p.desired = DesiredState{Packs: []Pack{next}, Revoked: []string{old.Digest}}
	p.mu.Unlock()
	refuseList.Store(true)
	refusePacks.Store(true)
	for range 3 {
		if r := syncOnce(); r.err == nil {
			t.Fatal("a refused list gave a sync")
		}
		if clk.total() == 0 || clk.total() > requestWaits {
			t.Fatalf("one sync waited %s for the list, at most %s wanted", clk.total(), requestWaits)
		}
	}

	refuseList.Store(false)
	r := syncOnce()
	if r.err != nil || len(r.rep.Failed) != 1 || len(r.rep.Removed) != 1 {
		t.Fatalf("report %+v, %v", r.rep, r.err)
	}
	if len(heldAtWait) == 0 {
		t.Fatal("no wait for the refused pack")
	}
	for i := range heldAtWait {
		if heldAtWait[i] || !errors.Is(usable[i], ErrRevoked) {
			t.Fatalf("at wait %d the revoked pack was held %v, use %v", i, heldAtWait[i], usable[i])
		}
	}
}

// The end of the task, or of the sensor, ends a wait at once.
func TestWaitEndsWithTheContext(t *testing.T) {
	p := newPlatform(t)
	limited(p, func(*http.Request) bool { return true }, "10")
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	start := time.Now()
	if _, _, err := p.fetcher().Desired(ctx); !errors.Is(err, context.Canceled) || time.Since(start) > 5*time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
	// A wait the caller has no time for is not begun: the refusal is the answer.
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start = time.Now()
	if _, _, err := p.fetcher().Desired(ctx); err == nil || !strings.Contains(err.Error(), "429") || time.Since(start) > time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

// Only a refusal for the rate is asked again: other answers are final.
func TestOtherAnswersAreNotAskedAgain(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusNotFound, http.StatusInternalServerError} {
		p, clk := newPlatform(t), &clock{}
		var n atomic.Int64
		p.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			n.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
		})
		fetch := p.fetcher()
		fetch.sleep = clk.sleep
		if _, _, err := fetch.Desired(context.Background()); err == nil || n.Load() != 1 || len(clk.waits) != 0 {
			t.Fatalf("%d: %d requests, %d waits, %v", status, n.Load(), len(clk.waits), err)
		}
	}
}

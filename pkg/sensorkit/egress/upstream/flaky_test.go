package upstream

import (
	"bufio"
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"
)

// flakyProxy is a one-endpoint HTTP proxy that fails a share of the
// connections it is asked to set up, the way a real pool's proxy does: a
// few single refusals, and short bursts in which it refuses everything
// (a restart, an overloaded moment). Time is the test's clock.
type flakyProxy struct {
	mu        sync.Mutex
	now       time.Time
	rng       *rand.Rand
	single    float64       // chance of one refused connection
	burst     float64       // chance that a burst starts at a connection
	burstLen  time.Duration // how long a burst lasts
	downUntil time.Time
	attempts  int
	refused   int
}

func (f *flakyProxy) clock() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.now
}

func (f *flakyProxy) advance(d time.Duration) {
	f.mu.Lock()
	f.now = f.now.Add(d)
	f.mu.Unlock()
}

func (f *flakyProxy) dial(context.Context, string, string) (net.Conn, error) {
	f.mu.Lock()
	f.attempts++
	if f.now.Before(f.downUntil) {
		f.refused++
		f.mu.Unlock()
		return nil, errors.New("connect: connection refused")
	}
	if f.rng.Float64() < f.burst {
		f.downUntil = f.now.Add(f.burstLen)
		f.refused++
		f.mu.Unlock()
		return nil, errors.New("connect: connection refused")
	}
	if f.rng.Float64() < f.single {
		f.refused++
		f.mu.Unlock()
		return nil, errors.New("read: connection reset by peer")
	}
	f.mu.Unlock()
	client, server := net.Pipe()
	go func() {
		defer func() { _ = server.Close() }()
		req, err := http.ReadRequest(bufio.NewReader(server))
		if err != nil || req.Method != http.MethodConnect {
			return
		}
		_, _ = server.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n"))
	}()
	return client, nil
}

// TestFlakyProxyDoesNotLoseConnections reproduces a one-proxy pool whose
// proxy fails about 2 % of the connections it sets up (UAT: 2.1 % of
// tunnels, a third of pooled jobs ending partial). Before transient retries
// and the hold, every refusal was a lost connection and three in a row
// closed the only endpoint for 30 s, so a short burst cost thousands of
// connections. Now a refusal is retried once after a short pause, the only
// endpoint half-opens after a few seconds, and connections wait for it
// instead of failing: well under 0.5 % of connections are lost.
func TestFlakyProxyDoesNotLoseConnections(t *testing.T) {
	const conns = 20000
	f := &flakyProxy{
		now:      time.Unix(1_000_000, 0),
		rng:      rand.New(rand.NewPCG(7, 551)),
		single:   0.018,
		burst:    0.0004,
		burstLen: 400 * time.Millisecond,
	}
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, newNetmap(), func(o *Options) {
		o.dialer = f.dial
		o.now = f.clock
		o.sleep = func(ctx context.Context, d time.Duration) error {
			f.advance(d)
			return ctx.Err()
		}
	})
	lost := 0
	for range conns {
		// 100 new connections a second.
		f.advance(10 * time.Millisecond)
		c, err := p.Dial(context.Background(), "tcp", "203.0.113.7:443")
		if err != nil {
			lost++
			continue
		}
		_ = c.Close()
	}
	rate := float64(f.refused) / float64(f.attempts)
	t.Logf("proxy refused %d of %d attempts (%.2f %%); lost %d of %d connections (%.3f %%)",
		f.refused, f.attempts, 100*rate, lost, conns, 100*float64(lost)/conns)
	if rate < 0.015 {
		t.Fatalf("the proxy failed only %.2f %% of attempts: the test does not exercise a flaky proxy", 100*rate)
	}
	if float64(lost) >= 0.005*conns {
		t.Fatalf("lost %d of %d connections (%.2f %%), want under 0.5 %%", lost, conns, 100*float64(lost)/conns)
	}
	r := p.Report()
	if len(r.Endpoints) != 1 || r.Endpoints[0].OK != int64(conns-lost) {
		t.Fatalf("report %+v, want %d connections carried", r, conns-lost)
	}
}

// TestTransientRefusalIsRetriedOnTheSameEndpoint: one refused connection is
// tried again through the same endpoint after a pause, and the refusal
// counts nothing against the endpoint when the retry works.
func TestTransientRefusalIsRetriedOnTheSameEndpoint(t *testing.T) {
	target := echoServer(t)
	tp := httpProxy(t, 200, "", "", "")
	n := newNetmap()
	n.add("10.0.0.1:3128", tp.addr())
	var pauses []time.Duration
	failNext := true
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, n, func(o *Options) {
		inner := n.dial
		o.dialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if failNext {
				failNext = false
				return nil, errors.New("connect: connection refused")
			}
			return inner(ctx, network, addr)
		}
		o.sleep = func(ctx context.Context, d time.Duration) error {
			pauses = append(pauses, d)
			return ctx.Err()
		}
	})
	c, err := p.Dial(context.Background(), "tcp", target.String())
	if err != nil {
		t.Fatalf("the retry did not carry the connection: %v", err)
	}
	_ = c.Close()
	if len(pauses) != 1 || pauses[0] < retryPauseMin || pauses[0] >= retryPauseMax {
		t.Fatalf("pauses %v, want one in [%v, %v)", pauses, retryPauseMin, retryPauseMax)
	}
	s := p.state[0]
	if s.down != 0 || s.consecutive != 0 || s.ok != 1 || s.okRate != 1 {
		t.Fatalf("a retried refusal counted against the endpoint: %+v", s)
	}
}

// TestTargetAnswerIsNotRetried: a target's answer through a working proxy
// (here 403 to CONNECT) is final and never tried twice.
func TestTargetAnswerIsNotRetried(t *testing.T) {
	tp := httpProxy(t, 403, "", "", "")
	n := newNetmap()
	n.add("10.0.0.1:3128", tp.addr())
	slept := 0
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, n, func(o *Options) {
		o.sleep = func(ctx context.Context, _ time.Duration) error { slept++; return ctx.Err() }
	})
	if _, err := p.Dial(context.Background(), "tcp", "203.0.113.7:443"); err == nil {
		t.Fatal("a refused CONNECT carried a connection")
	}
	if n.count("10.0.0.1:3128") != 1 || slept != 0 {
		t.Fatalf("%d attempts, %d pauses: a target answer was retried", n.count("10.0.0.1:3128"), slept)
	}
}

// TestHoldWaitsForTheOnlyEndpoint: while the only endpoint's breaker is
// open, a connection waits for its half-open probe instead of failing, and
// is carried when the proxy is back.
func TestHoldWaitsForTheOnlyEndpoint(t *testing.T) {
	target := echoServer(t)
	tp := httpProxy(t, 200, "", "", "")
	n := newNetmap()
	now := time.Unix(1_000_000, 0)
	var held time.Duration
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, n, func(o *Options) {
		o.now = func() time.Time { return now }
		o.jitter = func() float64 { return 0.5 }
		o.sleep = func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			held += d
			return ctx.Err()
		}
	})
	for range breakerThreshold {
		_, _ = p.Dial(context.Background(), "tcp", "203.0.113.7:443")
	}
	if p.state[0].openUntil.IsZero() {
		t.Fatal("breaker not open")
	}
	n.add("10.0.0.1:3128", tp.addr()) // the proxy is back
	held = 0
	c, err := p.Dial(context.Background(), "tcp", target.String())
	if err != nil {
		t.Fatalf("the connection failed instead of waiting for the endpoint: %v", err)
	}
	_ = c.Close()
	if held < soloBreakerBase-time.Millisecond || held > holdMax {
		t.Fatalf("held %v, want about %v", held, soloBreakerBase)
	}
}

// TestHoldEndsAtTheCallersDeadline: a connection never waits past its
// caller's deadline; it fails then, never direct.
func TestHoldEndsAtTheCallersDeadline(t *testing.T) {
	n := newNetmap()
	now := time.Unix(1_000_000, 0)
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, n, func(o *Options) {
		o.now = func() time.Time { return now }
		o.jitter = func() float64 { return 0.5 }
	})
	for range breakerThreshold {
		_, _ = p.Dial(context.Background(), "tcp", "203.0.113.7:443")
	}
	before := n.total()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second) // the breaker opens for 3 s
	defer cancel()
	_, err := p.Dial(ctx, "tcp", "203.0.113.7:443")
	if !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("err %v, want ErrNoEndpoint", err)
	}
	if n.total() != before || n.count("203.0.113.7:443") != 0 {
		t.Fatal("dialed while the breaker was open, or direct")
	}
}

// TestDeadEndpointStillFailsFast: a proxy that stays down is not waited for
// over and over: once its back-off passes holdMax, connections fail at once.
func TestDeadEndpointStillFailsFast(t *testing.T) {
	n := newNetmap()
	now := time.Unix(1_000_000, 0)
	p := newTestPool(t, Config{Mode: ModePool, PoolID: "p", AppliesTo: AppliesAll,
		Endpoints: []Endpoint{ep("a", SchemeHTTP, "10.0.0.1", 3128)}}, n, func(o *Options) {
		o.now = func() time.Time { return now }
		o.jitter = func() float64 { return 0.5 }
		o.sleep = func(ctx context.Context, d time.Duration) error {
			now = now.Add(d)
			return ctx.Err()
		}
	})
	for range 6 {
		_, _ = p.Dial(context.Background(), "tcp", "203.0.113.7:443")
	}
	if b := p.state[0].backoff; b <= holdMax {
		t.Fatalf("back-off %v did not grow past the hold", b)
	}
	before, start := n.total(), now
	if _, err := p.Dial(context.Background(), "tcp", "203.0.113.7:443"); !errors.Is(err, ErrNoEndpoint) {
		t.Fatalf("err %v", err)
	}
	if n.total() != before || now != start {
		t.Fatal("waited for or dialed an endpoint whose back-off is past the hold")
	}
}

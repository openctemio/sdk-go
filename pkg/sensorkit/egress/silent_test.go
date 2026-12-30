package egress

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
)

// silentTunnel asks the forwarder for a tunnel to target (host:port) and
// returns it once the forwarder answered.
func silentTunnel(proxy, target string, wait time.Duration) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", proxy, wait)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = c.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = c.Close()
		return nil, fmt.Errorf("status %d", resp.StatusCode)
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// plainClient is a tool's HTTP client with its own request timeout: a wait
// here longer than that is a failure of the host to the tool.
func plainClient(proxy string, timeout time.Duration) *http.Client {
	pu, _ := url.Parse("http://" + proxy)
	return &http.Client{Timeout: timeout, Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
}

// A healthy host, a tool that asks for more connections than the host has
// slots, and twice as many tunnels as slots on which the tool sends nothing
// (it waits for a greeting that a web server never sends): every request is
// answered within the tool's own timeout, nothing is refused and nothing is
// a gap. The silent tunnels held every slot before, the requests waited
// behind them, the tool timed out on each and gave the healthy host up.
func TestSilentTunnelsDoNotKeepRequestsWaiting(t *testing.T) {
	const slots = 4
	m := newMeter(t, false)
	pool := &dialCounter{}
	f, proxy := slotForwarderDial(t, slots, 3*time.Second, 40*time.Millisecond, pool.dial, "a.example.com")
	target := net.JoinHostPort("a.example.com", fmt.Sprint(m.port()))
	var silent []net.Conn
	for i := range 2 * slots {
		c, err := silentTunnel(proxy, target, 2*time.Second)
		if err != nil {
			t.Errorf("silent tunnel %d: %v", i, err)
			break
		}
		defer c.Close()
		silent = append(silent, c)
	}
	time.Sleep(150 * time.Millisecond)

	var mu sync.Mutex
	failed := 0
	var last error
	var wg sync.WaitGroup
	for range 3 * slots {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := plainClient(proxy, 2*time.Second)
			for range 5 {
				if err := fetchOK(c, m.url("a.example.com")); err != nil {
					mu.Lock()
					failed, last = failed+1, err
					mu.Unlock()
				}
			}
		}()
	}
	wg.Wait()
	total, _, _, _, maxIn := m.counts(time.Time{})
	peak, _ := pool.counts()
	t.Logf("MEASURED %d of %d requests answered, %d failed, at most %d in flight, %d connections open", total, 15*slots, failed, maxIn, peak)
	if failed != 0 || total != 15*slots {
		t.Errorf("%d requests failed (%v), %d of %d reached the host", failed, last, total, 15*slots)
	}
	if maxIn > slots {
		t.Errorf("%d requests in flight, the budget is %d", maxIn, slots)
	}
	if limit := slots + DefaultSilentFactor*slots; peak > limit {
		t.Errorf("%d connections open, at most %d may be", peak, limit)
	}
	if s := f.TargetRate().Summary(); s.GapsTotal != 0 {
		t.Errorf("a healthy host is a gap: %+v", s.Gaps)
	}
	// The silent tunnels still work: the tool may speak on one at any time.
	for i, c := range silent {
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n"); err != nil {
			t.Fatalf("tunnel %d: %v", i, err)
		}
		if b, _ := io.ReadAll(c); !strings.Contains(string(b), "200 OK") {
			t.Fatalf("tunnel %d answered %q", i, b)
		}
	}
}

// SECURITY: a silent tunnel cannot be used to get past the budget. Twice as
// many tunnels as slots open silently, then all speak at once: the requests
// in flight stay within the slots, and the connections open within the
// slots and the silent bound together, however many tunnels are asked for.
func TestSilentTunnelsStayWithinTheBudget(t *testing.T) {
	const slots = 2
	m := newMeter(t, false)
	m.delay = 60 * time.Millisecond
	pool := &dialCounter{}
	_, proxy := slotForwarderDial(t, slots, 3*time.Second, 40*time.Millisecond, pool.dial, "a.example.com")
	target := net.JoinHostPort("a.example.com", fmt.Sprint(m.port()))
	start := make(chan struct{})
	var opened, wg sync.WaitGroup
	for range 4 * slots {
		opened.Add(1)
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := silentTunnel(proxy, target, time.Second)
			opened.Done()
			if err != nil {
				return // over both bounds: it waited and left
			}
			defer c.Close()
			<-start
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
			_, _ = io.Copy(io.Discard, c)
		}()
	}
	opened.Wait()
	close(start)
	wg.Wait()
	total, _, _, _, maxIn := m.counts(time.Time{})
	peak, _ := pool.counts()
	t.Logf("MEASURED %d requests, at most %d in flight, %d connections open", total, maxIn, peak)
	if maxIn > slots {
		t.Errorf("%d requests in flight, the budget is %d", maxIn, slots)
	}
	if limit := slots + DefaultSilentFactor*slots; peak > limit {
		t.Errorf("%d connections open, at most %d may be", peak, limit)
	}
	if total != slots+DefaultSilentFactor*slots {
		t.Errorf("%d requests served, want one per open tunnel", total)
	}
}

// A connection that cannot get a slot is refused before the tool's own
// request timeout (Limits.WaitMax), so the tool reads the forwarder's
// refusal and not a host that does not answer, and the host is a gap.
func TestAWaitEndsBeforeTheToolsTimeout(t *testing.T) {
	m := newMeter(t, false)
	m.delay = 1500 * time.Millisecond
	scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
	f := New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, WaitMax: 300 * time.Millisecond})
	proxy := serve(t, f)
	first := make(chan error, 1)
	go func() { first <- fetchOK(plainClient(proxy, 5*time.Second), m.url("a.example.com")) }()
	time.Sleep(200 * time.Millisecond)
	begin := time.Now()
	resp, err := plainClient(proxy, time.Second).Get(m.url("a.example.com"))
	if err != nil {
		t.Fatalf("the tool timed out on our wait: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || time.Since(begin) > 800*time.Millisecond {
		t.Fatalf("status %d after %s", resp.StatusCode, time.Since(begin))
	}
	if err := <-first; err != nil {
		t.Fatalf("the request that held the slot: %v", err)
	}
	if s := f.TargetRate().Summary(); s.GapsTotal != 1 || s.Gaps[0].Reason != "slots_full" || s.Throttled != 0 {
		t.Fatalf("gaps %+v, throttled %d", s.Gaps, s.Throttled)
	}
}

// A client that reads the answer to CONNECT as an ordinary response (the
// raw HTTP client of a scan tool does, for the requests it must send byte
// for byte) finds its end: without a length it waited for the tunnel to
// close, never sent its request, and kept the tunnel open and silent.
func TestConnectAnswerHasAnEnd(t *testing.T) {
	m := newMeter(t, false)
	_, proxy := slotForwarderDial(t, 2, time.Second, 40*time.Millisecond, nil, "a.example.com")
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := fmt.Fprintf(c, "CONNECT a.example.com:%d HTTP/1.1\r\n\r\n", m.port()); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		t.Fatalf("the client waits for the end of the answer to CONNECT: %v", err)
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(br); !strings.Contains(string(b), "200 OK") {
		t.Fatalf("answer %q", b)
	}
}

// SECURITY: a tunnel that gave its slot back waits for one before its first
// byte leaves. With the host's only slot taken by a request, nothing of
// what the tool sends on the silent tunnel reaches the host until that
// request is done; and with no slot in time, nothing reaches it at all and
// the host is a gap.
func TestASilentTunnelWaitsForItsSlotBeforeItSends(t *testing.T) {
	for _, tc := range []struct {
		name  string
		wait  time.Duration
		holds time.Duration
		sent  bool
	}{
		{"a slot comes free", 3 * time.Second, 700 * time.Millisecond, true},
		{"no slot in time", 300 * time.Millisecond, 1500 * time.Millisecond, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			got := make(chan time.Time, 1)
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					go func() {
						defer c.Close()
						if n, _ := c.Read(make([]byte, 64)); n > 0 {
							got <- time.Now()
						}
					}()
				}
			}()
			f, proxy := slotForwarderDial(t, 1, tc.wait, 40*time.Millisecond, nil, "a.example.com")
			c, err := silentTunnel(proxy, fmt.Sprintf("a.example.com:%d", ln.Addr().(*net.TCPAddr).Port), time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			time.Sleep(200 * time.Millisecond)
			release, _, err := f.hostSlot(t.Context(), "a.example.com")
			if err != nil {
				t.Fatalf("the silent tunnel kept its slot: %v", err)
			}
			relAddr, _, err := f.hostSlot(t.Context(), "127.0.0.1")
			if err != nil {
				t.Fatalf("the silent tunnel kept its address's slot: %v", err)
			}
			if _, err := io.WriteString(c, "hello"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-got:
				t.Fatal("the tunnel's bytes left without a slot")
			case <-time.After(tc.holds):
			}
			freed := time.Now()
			release()
			relAddr()
			select {
			case at := <-got:
				if !tc.sent || at.Before(freed) {
					t.Fatalf("the tunnel's bytes left %s after the slot came free", at.Sub(freed))
				}
			case <-time.After(500 * time.Millisecond):
				if tc.sent {
					t.Fatal("the tunnel's bytes never left")
				}
			}
			gaps := f.TargetRate().Summary().Gaps
			if tc.sent != (len(gaps) == 0) {
				t.Fatalf("gaps %+v", gaps)
			}
		})
	}
}

// A host that accepts and never says a word is held to its own limits: it
// keeps at most the silent bound and the slots of its own, and the requests
// to another host of the job go on meanwhile.
func TestASilentHostHoldsOnlyItsOwnLimit(t *testing.T) {
	const slots = 2
	m := newMeterAt(t, false, "127.0.0.2", false)
	mute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer mute.Close()
	go func() {
		for {
			c, err := mute.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	scope := Scope{Names: map[string][]netip.Addr{"mute.example.com": {addr("127.0.0.1")}, "ok.example.com": {addr("127.0.0.2")}}}
	f := New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: slots, DialTimeout: 300 * time.Millisecond, SlotIdle: 40 * time.Millisecond})
	pool := &dialCounter{}
	f.Dial = pool.dial
	proxy := serve(t, f)
	open := 0
	for range 5 * slots {
		if c, err := silentTunnel(proxy, fmt.Sprintf("mute.example.com:%d", mute.Addr().(*net.TCPAddr).Port), time.Second); err == nil {
			defer c.Close()
			open++
		}
	}
	if limit := slots + DefaultSilentFactor*slots; open != limit {
		t.Errorf("%d tunnels open to the silent host, its limit is %d", open, limit)
	}
	for range 5 {
		if err := fetchOK(plainClient(proxy, time.Second), m.url("ok.example.com")); err != nil {
			t.Fatalf("the other host: %v", err)
		}
	}
}

// A host that answered and closed its side frees its slots although the
// tool keeps the tunnel open, and nothing the host sent is lost by that: a
// tool that reads slowly still gets every byte, and its end.
func TestAHalfClosedTunnelStillDeliversTheAnswer(t *testing.T) {
	const size = 8 << 20 // more than the sockets on the way hold
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Read(make([]byte, 64))
		_, _ = c.Write(bytes.Repeat([]byte("x"), size))
		_ = c.(*net.TCPConn).CloseWrite()
		_, _ = io.Copy(io.Discard, c) // until the forwarder closes
	}()
	f, proxy := slotForwarderDial(t, 1, time.Second, 40*time.Millisecond, nil, "a.example.com")
	c, err := silentTunnel(proxy, fmt.Sprintf("a.example.com:%d", ln.Addr().(*net.TCPAddr).Port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond) // the tool is slow: ten times SlotIdle
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.Copy(io.Discard, c)
	if err != nil || n != size {
		t.Fatalf("the tool got %d of %d bytes: %v", n, size, err)
	}
	// The tool's side is still open; the host's connection is not.
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the connection to the host stayed open")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	release, _, err := f.hostSlot(ctx, "a.example.com")
	if err != nil {
		t.Fatalf("the ended tunnel kept its slot: %v", err)
	}
	release()
}

// SECURITY: silent tunnels are no way around the rate either. The silent
// bound and the slots are filled with tunnels, time passes, and all speak at
// once: their requests reach the host at its rate, not in one burst on the
// tokens the tunnels took when they were opened.
func TestSilentTunnelsSpeakAtTheHostsRate(t *testing.T) {
	const slots, rps = 8, 8
	const tunnels = slots + DefaultSilentFactor*slots
	m := newMeter(t, false)
	scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
	f := New(scope, Limits{Rate: 1000, PerHostRate: rps, PerHostConns: slots, SlotIdle: 40 * time.Millisecond})
	proxy := serve(t, f)
	target := fmt.Sprintf("a.example.com:%d", m.port())
	var open []net.Conn
	for i := range tunnels {
		c, err := silentTunnel(proxy, target, 10*time.Second)
		if err != nil {
			t.Fatalf("tunnel %d: %v", i, err)
		}
		defer c.Close()
		open = append(open, c)
	}
	time.Sleep(time.Second)
	var wg sync.WaitGroup
	for _, c := range open {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c.SetDeadline(time.Now().Add(30 * time.Second))
			_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
			_, _ = io.Copy(io.Discard, c)
		}()
	}
	wg.Wait()
	total, peak, _, _, maxIn := m.counts(time.Time{})
	t.Logf("MEASURED %d requests, at most %d in one second at %d a second, at most %d in flight", total, peak, rps, maxIn)
	if total != tunnels {
		t.Errorf("%d of %d requests reached the host", total, tunnels)
	}
	if overBudget(peak, rps) {
		t.Errorf("%d requests in one second, the budget is %d", peak, rps)
	}
}

// SECURITY: a host whose breaker opened while a tunnel was silent gets
// nothing of what the tool then sends on it, and the slots the tunnel took
// for that are free again.
func TestASilentTunnelStopsAtAnOpenBreaker(t *testing.T) {
	m := newMeter(t, false)
	f, proxy := slotForwarderDial(t, 1, time.Second, 40*time.Millisecond, nil, "a.example.com")
	c, err := silentTunnel(proxy, fmt.Sprintf("a.example.com:%d", m.port()), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(150 * time.Millisecond)
	for range 5 {
		f.hostRate.Report("a.example.com", adapt.Event{Signal: adapt.Failed, Reason: adapt.ReasonTimeout})
	}
	if err := f.hostRate.Acquire(t.Context(), "a.example.com"); !errors.Is(err, adapt.ErrHostUnavailable) {
		t.Fatalf("the breaker is not open: %v", err)
	}
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: a.example.com\r\nConnection: close\r\n\r\n")
	if b, _ := io.ReadAll(c); len(b) != 0 {
		t.Errorf("the tunnel was answered: %q", b)
	}
	if total, _, _, _, _ := m.counts(time.Time{}); total != 0 {
		t.Errorf("%d requests reached a host whose breaker is open", total)
	}
	for _, key := range []string{"a.example.com", "127.0.0.1"} {
		ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
		release, _, err := f.hostSlot(ctx, key)
		cancel()
		if err != nil {
			t.Fatalf("the slot of %s was not given back: %v", key, err)
		}
		release()
	}
}

// A host may greet while the tunnel waits for its slot. The tunnel holds
// none then, so no other connection waits for it as for an unsure tunnel
// (slotPool.pending), and what the tool sent leaves once it has one.
func TestAGreetingWhileASilentTunnelWaits(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	greet, got := make(chan struct{}), make(chan string, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		<-greet
		_, _ = io.WriteString(c, "220 ready\r\n")
		b := make([]byte, 64)
		n, _ := c.Read(b)
		got <- string(b[:n])
	}()
	f, proxy := slotForwarderUnsure(t, 1, 3*time.Second, 40*time.Millisecond, 80*time.Millisecond, nil, "a.example.com")
	c, err := silentTunnel(proxy, fmt.Sprintf("a.example.com:%d", ln.Addr().(*net.TCPAddr).Port), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(150 * time.Millisecond)
	release, pool, err := f.hostSlot(t.Context(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "hello"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
	close(greet)
	time.Sleep(300 * time.Millisecond)
	f.hostMu.Lock()
	pending := pool.pending
	f.hostMu.Unlock()
	if pending != 0 {
		t.Errorf("a tunnel without a slot counts as pending (%d)", pending)
	}
	release()
	select {
	case s := <-got:
		if s != "hello" {
			t.Fatalf("the host got %q: the tunnel was closed before its first byte", s)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the tunnel's bytes never left")
	}
}

// The same greeting must not make the tunnel look idle once it has its
// slots: it would be closed for a waiting connection before its first byte
// left, and the request would be lost without a gap.
func TestAWokenTunnelIsNotIdle(t *testing.T) {
	f := New(Scope{}, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, SlotIdle: 40 * time.Millisecond})
	release, pool, err := f.hostSlot(t.Context(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	s := &connSlots{f: f, hostPool: pool, relHost: release, relAddr: func() {}}
	defer s.drop()
	if !s.hush(func() bool { return true }) {
		t.Fatal("the tunnel is not silent")
	}
	act := &tunnelActivity{}
	act.touch(false)
	act.touch(true) // the greeting, a while ago
	time.Sleep(60 * time.Millisecond)
	if err := s.wake(t.Context(), peerOf("a.example.com", ""), act); err != nil {
		t.Fatal(err)
	}
	s.park(func() bool { return act.quiet(f.limits.SlotIdle) })
	if s.parked || s.evicted {
		t.Fatal("the tunnel counts as idle before the tool's bytes left")
	}
}

// Nor while it waits for the rate: a tunnel that kept its slots (the silent
// bound is full) and whose host greets during that wait is neither closed
// for a waiting connection nor waited for as an unsure one.
func TestATunnelThatWaitsForTheRateIsNotIdle(t *testing.T) {
	f := New(Scope{}, Limits{Rate: 1000, PerHostRate: 1, PerHostConns: 1, SilentConns: -1, SlotIdle: 40 * time.Millisecond})
	release, pool, err := f.hostSlot(t.Context(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	s := &connSlots{f: f, hostPool: pool, relHost: release, relAddr: func() {}}
	defer s.drop()
	if s.hush(func() bool { return true }) {
		t.Fatal("the tunnel gave its slot back past the silent bound")
	}
	if err := f.hostRate.Acquire(t.Context(), "a.example.com"); err != nil {
		t.Fatal(err)
	}
	act := &tunnelActivity{}
	act.touch(false)
	begin := time.Now()
	woke := make(chan error, 1)
	go func() { woke <- s.wake(t.Context(), peerOf("a.example.com", ""), act) }()
	time.Sleep(50 * time.Millisecond)
	act.touch(true) // the greeting
	time.Sleep(100 * time.Millisecond)
	s.pend(func() bool { return act.quiet(f.limits.SlotIdle) })
	s.park(func() bool { return act.quiet(f.limits.SlotIdle) })
	f.hostMu.Lock()
	parked, pending := s.parked, s.pending
	f.hostMu.Unlock()
	if parked || pending {
		t.Errorf("idle %v, pending %v while its bytes wait for the rate", parked, pending)
	}
	if err := <-woke; err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(begin); waited < 500*time.Millisecond {
		t.Errorf("the first bytes left after %s, without a token of the rate", waited)
	}
}

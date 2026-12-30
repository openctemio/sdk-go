package egress

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
)

// shortPauses makes the breaker's pauses short for one test.
func shortPauses(t *testing.T) {
	t.Helper()
	old := adapt.TargetRate
	adapt.TargetRate.BreakerOpen = 100 * time.Millisecond
	adapt.TargetRate.BreakerOpenMax = 200 * time.Millisecond
	t.Cleanup(func() { adapt.TargetRate = old })
}

// A target whose port answers no dial is given up: past the third pause the
// tool's connection is reset, where every answer before, an error status
// included, told it that the host works. The host is a gap; its other port
// is scanned as before.
func TestADeadPortIsGivenUpWithAReset(t *testing.T) {
	shortPauses(t)
	m := newMeter(t, false)
	var dead atomic.Int64
	f, proxy := slotForwarderDial(t, 8, time.Second, 40*time.Millisecond, func(ctx context.Context, network, a string) (net.Conn, error) {
		if strings.HasSuffix(a, ":81") {
			dead.Add(1)
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}
		}
		return (&net.Dialer{}).DialContext(ctx, network, a)
	}, "a.example.com")
	client := plainClient(proxy, 2*time.Second)
	answers, reset := 0, false
	for begin := time.Now(); time.Since(begin) < 5*time.Second && !reset; time.Sleep(5 * time.Millisecond) {
		resp, err := client.Get("http://a.example.com:81/")
		if err != nil {
			if !errors.Is(err, syscall.ECONNRESET) {
				t.Fatalf("after %d answers: %v", answers, err)
			}
			reset = true
			continue
		}
		_ = resp.Body.Close()
		answers++
	}
	if !reset {
		t.Fatalf("never given up: %d answers, %d dials", answers, dead.Load())
	}
	if n := dead.Load(); n > int64(adapt.TargetRate.DeadPortDials)+4 {
		t.Errorf("%d dials to the dead port", n)
	}
	if _, err := silentTunnel(proxy, "a.example.com:81", time.Second); !errors.Is(err, syscall.ECONNRESET) {
		t.Errorf("CONNECT to the given up port: %v, want a reset", err)
	}
	s := f.TargetRate().Summary()
	if s.GapsTotal != 1 || s.Gaps[0].Host != "a.example.com" || s.Gaps[0].Reason != adapt.GapBreakerOpen {
		t.Errorf("gaps %+v", s.Gaps)
	}
	if err := fetchOK(client, m.url("a.example.com")); err != nil {
		t.Errorf("the healthy port: %v", err)
	}
}

// Two names of one address: the one whose service went silent is given up,
// the other one is scanned as before.
func TestAGivenUpNameLeavesTheOtherNamesOfItsAddress(t *testing.T) {
	shortPauses(t)
	m := newMeter(t, false)
	f, proxy := slotForwarderDial(t, 8, time.Second, 40*time.Millisecond, nil, "a.example.com", "b.example.com")
	client := plainClient(proxy, 2*time.Second)
	if err := fetchOK(client, m.url("a.example.com")); err != nil {
		t.Fatal(err)
	}
	f.TargetRate().Report("a.example.com", adapt.Event{Signal: adapt.Answered})
	begin := time.Now()
	for time.Since(begin) < 10*time.Second {
		err := f.TargetRate().Acquire(t.Context(), "a.example.com")
		if errors.Is(err, adapt.ErrGivenUp) {
			break
		}
		if err == nil {
			f.TargetRate().Report("a.example.com", adapt.Event{Signal: adapt.Failed, Reason: adapt.ReasonTimeout})
		} else {
			time.Sleep(20 * time.Millisecond)
		}
	}
	if _, err := client.Get(m.url("a.example.com")); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the given up name: %v, want a reset", err)
	}
	for range 5 {
		if err := fetchOK(client, m.url("b.example.com")); err != nil {
			t.Fatalf("the other name of the address: %v", err)
		}
	}
}

// abandonedSends send one request to a.example.com and read nothing after it.
var abandonedSends = map[string]func(c net.Conn, port int){
	"plain HTTP": func(c net.Conn, port int) {
		_, _ = fmt.Fprintf(c, "GET http://a.example.com:%d/ HTTP/1.1\r\nHost: a.example.com:%d\r\n\r\n", port, port)
	},
	"tunnel": func(c net.Conn, port int) {
		_, _ = fmt.Fprintf(c, "CONNECT a.example.com:%d HTTP/1.1\r\n\r\n", port)
		_, _ = http.ReadResponse(bufio.NewReader(c), nil)
		_, _ = io.WriteString(c, "\x16\x03\x01\x00\x01\x01")
	},
}

// onCloseConn calls onClose before its first Close.
type onCloseConn struct {
	*net.TCPConn
	once    sync.Once
	onClose func()
}

func (c *onCloseConn) Close() error {
	c.once.Do(c.onClose)
	return c.TCPConn.Close()
}

// abandon sends a request and leaves at once; the host's side of the connection
// is handed to service. The forwarder has one slot for the host.
// atClose is how many timeouts of the host were counted when the forwarder
// closed the connection to it, which is what gives the slot back.
func abandon(t *testing.T, patience time.Duration, send func(net.Conn, int), service func(c net.Conn, left <-chan struct{})) (f *Forwarder, atClose <-chan int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	accepted, left := make(chan struct{}), make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		close(accepted)
		service(c, left)
		<-t.Context().Done()
		_ = c.Close()
	}()
	scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
	f = New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, Patience: patience})
	counted := make(chan int, 1)
	f.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		return &onCloseConn{TCPConn: c.(*net.TCPConn), onClose: func() { counted <- timeoutsOf(f) }}, nil
	}
	c, err := net.Dial("tcp", serve(t, f))
	if err != nil {
		t.Fatal(err)
	}
	send(c, ln.Addr().(*net.TCPAddr).Port)
	_ = c.Close()
	close(left)
	select {
	case <-accepted: // the forwarder holds the slot
	case <-time.After(30 * time.Second):
		t.Fatal("the request never reached the service")
	}
	return f, counted
}

// timeoutsOf is how many timeouts of a.example.com are counted. Its address
// has a count of its own.
func timeoutsOf(f *Forwarder) int {
	for _, st := range f.TargetRate().Summary().HostStats {
		if st.Host == "a.example.com" {
			return st.Timeouts
		}
	}
	return 0
}

// A tool that gave a request up leaves nothing behind, on plain HTTP and on
// a tunnel: once the host had the tool's own timeout to answer in, the slot is
// free (it was held for UpstreamIdle, two minutes) and the host's silence
// counts. It is counted before the slot is free: whoever waits for the slot is
// decided on with it. A tool that left early does not shorten the host's time.
func TestARequestTheToolGaveUpFreesItsSlot(t *testing.T) {
	const patience = 300 * time.Millisecond
	for name, send := range abandonedSends {
		t.Run(name, func(t *testing.T) {
			begin := time.Now()
			f, atClose := abandon(t, patience, send, func(net.Conn, <-chan struct{}) {}) // never answers, never closes
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			release, _, err := f.hostSlot(ctx, "a.example.com")
			if err != nil {
				t.Fatalf("the slot is still held: %v", err)
			}
			defer release()
			if d := time.Since(begin); d < patience {
				t.Errorf("the host had only %v to answer in, want %v", d, patience)
			}
			if n := <-atClose; n != 1 {
				t.Errorf("%d timeouts counted when the slot was given back, want 1", n)
			}
			if n := timeoutsOf(f); n != 1 {
				t.Errorf("%d timeouts counted, want 1", n)
			}
		})
	}
}

// The tool left before its timeout and the host answered within it: the host
// did nothing wrong.
func TestAToolThatLeftEarlyIsNotTheHostsSilence(t *testing.T) {
	for name, send := range abandonedSends {
		t.Run(name, func(t *testing.T) {
			f, _ := abandon(t, time.Minute, send, func(c net.Conn, left <-chan struct{}) {
				_, _ = c.Read(make([]byte, 1024))
				<-left
				_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
				_ = c.Close()
			})
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			release, _, err := f.hostSlot(ctx, "a.example.com")
			if err != nil {
				t.Fatalf("the slot is still held: %v", err)
			}
			defer release()
			if n := timeoutsOf(f); n != 0 {
				t.Errorf("%d timeouts counted for a host that answered", n)
			}
		})
	}
}

// A tunnel that ended is closed for no other connection while what it said about
// the host is counted: its timeout counts once, and it is no "slots full" gap.
func TestAnEndedTunnelIsNotClosedForAnother(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0") // never answers
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
	f := New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, Patience: 100 * time.Millisecond})
	var sl *connSlots
	var victims []*connSlots
	f.Dial = func(ctx context.Context, network, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, a)
		if err != nil {
			return nil, err
		}
		return &onCloseConn{TCPConn: c.(*net.TCPConn), onClose: func() {
			// The slots are still held: another connection looks for one to close.
			sl.park(nil)
			f.hostMu.Lock()
			defer f.hostMu.Unlock()
			for _, p := range f.hostConns {
				if v := f.evictLocked(p); v != nil {
					victims = append(victims, v)
				}
			}
		}}, nil
	}
	up, rec, err := f.dial(t.Context(), "connect", "a.example.com", ln.Addr().(*net.TCPAddr).Port)
	if err != nil {
		t.Fatal(err)
	}
	sl = slotsOf(up)
	tool, side := net.Pipe()
	go func() {
		_, _ = io.WriteString(tool, "\x16\x03\x01\x00\x01\x01")
		_ = tool.Close()
	}()
	f.pipe(t.Context(), side, bufio.NewReader(side), up, rec)
	if len(victims) != 0 || sl.wasEvicted() {
		t.Error("the ended tunnel was closed for another connection")
	}
	if n := timeoutsOf(f); n != 1 {
		t.Errorf("%d timeouts counted, want 1", n)
	}
	for _, g := range f.TargetRate().Summary().Gaps {
		if g.Reason == adapt.GapSlotsFull {
			t.Errorf("gap %+v", g)
		}
	}
	if w, pending, idle, closing := poolCounts(f); w+pending+idle+closing != 0 {
		t.Errorf("left behind: %d waiting, %d pending, %d idle, %d closing", w, pending, idle, closing)
	}
}

// A connection that waits for the slot of a tunnel that ended gets it when it
// is given back, also when its own wait is over meanwhile.
func TestAWaiterGetsTheSlotOfAnEndedTunnel(t *testing.T) {
	const wait = 50 * time.Millisecond
	f := New(Scope{}, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, SlotIdle: time.Second, DialTimeout: wait})
	release, pool, err := f.hostSlot(t.Context(), "a.example.com")
	if err != nil {
		t.Fatal(err)
	}
	s := &connSlots{f: f, hostPool: pool, relHost: release, relAddr: func() {}}
	s.park(nil)
	if s.finish() {
		t.Fatal("closed for another connection before any waited")
	}
	got := make(chan error, 1)
	go func() {
		release, _, err := f.hostSlot(t.Context(), "a.example.com")
		if err == nil {
			release()
		}
		got <- err
	}()
	select {
	case err := <-got:
		t.Fatalf("the wait ended before the slot was free: %v", err)
	case <-time.After(4 * wait):
	}
	s.park(nil)
	s.pend(func() bool { return true })
	if s.finish() {
		t.Error("the ended tunnel was closed for the waiting connection")
	}
	s.drop()
	if err := <-got; err != nil {
		t.Errorf("the waiting connection: %v", err)
	}
	if w, pending, idle, closing := poolCounts(f); w+pending+idle+closing != 0 {
		t.Errorf("left behind: %d waiting, %d pending, %d idle, %d closing", w, pending, idle, closing)
	}
}

// A client that closed only its sending side still waits: its answer comes,
// late but within the tool's timeout.
func TestAHalfClosedRequestStillGetsItsAnswer(t *testing.T) {
	m := newMeter(t, false)
	m.delay = 300 * time.Millisecond
	scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
	f := New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, Patience: time.Second})
	proxy := serve(t, f)
	c, err := net.Dial("tcp", proxy)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: a.example.com\r\n\r\n", m.url("a.example.com"))
	_ = c.(*net.TCPConn).CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil || !strings.Contains(string(b), "200 OK") {
		t.Fatalf("answer %q, %v", b, err)
	}
}

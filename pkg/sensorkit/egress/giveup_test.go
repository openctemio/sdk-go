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

// A tool that gave a request up after its own timeout leaves nothing
// behind: the slot is free at once and the host's silence counts, on plain
// HTTP and on a tunnel. The slot was held for UpstreamIdle (two minutes).
func TestARequestTheToolGaveUpFreesItsSlot(t *testing.T) {
	const patience = 300 * time.Millisecond
	for name, send := range map[string]func(c net.Conn, port int){
		"plain HTTP": func(c net.Conn, port int) {
			_, _ = fmt.Fprintf(c, "GET http://a.example.com:%d/ HTTP/1.1\r\nHost: a.example.com:%d\r\n\r\n", port, port)
		},
		"tunnel": func(c net.Conn, port int) {
			_, _ = fmt.Fprintf(c, "CONNECT a.example.com:%d HTTP/1.1\r\n\r\n", port)
			_, _ = http.ReadResponse(bufio.NewReader(c), nil)
			_, _ = io.WriteString(c, "\x16\x03\x01\x00\x01\x01")
		},
	} {
		t.Run(name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			go func() {
				for {
					c, err := ln.Accept()
					if err != nil {
						return
					}
					defer c.Close() // never reads, never answers, never closes
				}
			}()
			scope := Scope{Names: map[string][]netip.Addr{"a.example.com": {addr("127.0.0.1")}}}
			f := New(scope, Limits{Rate: 1000, PerHostRate: 1000, PerHostConns: 1, Patience: patience})
			proxy := serve(t, f)
			c, err := net.Dial("tcp", proxy)
			if err != nil {
				t.Fatal(err)
			}
			send(c, ln.Addr().(*net.TCPAddr).Port)
			time.Sleep(patience + 20*time.Millisecond)
			_ = c.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
			defer cancel()
			release, _, err := f.hostSlot(ctx, "a.example.com")
			if err != nil {
				t.Fatalf("the slot is still held: %v", err)
			}
			release()
			st := f.TargetRate().Summary().HostStats
			if len(st) == 0 || st[0].Timeouts != 1 {
				t.Errorf("the host's silence did not count: %+v", st)
			}
		})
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

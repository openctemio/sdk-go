package adapt

import (
	"errors"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

// dialPort is one dial as the forwarder makes it: asked for, then answered
// or not. It reports whether the dial was let through.
func dialPort(c *HostRate, host string, port int, answers bool) error {
	if err := c.PortRefused(host, port); err != nil {
		return err
	}
	if err := c.AcquirePort(host, port); err != nil {
		return err
	}
	if answers {
		c.ReportDial(host, port, nil)
		return nil
	}
	c.ReportDial(host, port, os.ErrDeadlineExceeded)
	c.ReportNoAnswer(host, port)
	return nil
}

// A filtered port asked again and again before the first request to the
// healthy one: the filtered port is left alone, the host is not.
func TestAFilteredPortDoesNotTakeTheHostWithIt(t *testing.T) {
	c, _ := testCtl(t, 100)
	dials := 0
	for range 40 {
		if dialPort(c, "h", 5432, false) == nil {
			dials++
		}
	}
	if dials != TargetRate.DeadPortDials {
		t.Errorf("%d dials to the filtered port, want %d", dials, TargetRate.DeadPortDials)
	}
	for range 5 {
		if err := dialPort(c, "h", 443, true); err != nil {
			t.Fatalf("the healthy port: %v", err)
		}
	}
	if err := c.Acquire(t.Context(), "h"); err != nil {
		t.Fatalf("the host: %v", err)
	}
	if s := c.Summary(); s.Throttled != 0 || s.CircuitOpens != 0 {
		t.Fatalf("the filtered port slowed the host: %+v", s)
	}
}

// Dials to a port that was left alone never reached the host: what an
// earlier run found there was not looked at again. The host is a gap,
// though its other port answered.
func TestAPortLeftAloneIsAGapOfAHealthyHost(t *testing.T) {
	for name, healthyFirst := range map[string]bool{"healthy port first": true, "silent port first": false} {
		t.Run(name, func(t *testing.T) {
			c, _ := testCtl(t, 100)
			healthy := func() {
				if err := dialPort(c, "h", 8080, true); err != nil {
					t.Fatal(err)
				}
				c.Report("h", Event{Signal: Answered})
			}
			if healthyFirst {
				healthy()
			}
			for range 12 {
				_ = dialPort(c, "h", 80, false)
				_ = dialPort(c, "h", 21, false)
			}
			healthy()
			s := c.Summary()
			if s.GapsTotal != 1 || s.Gaps[0].Host != "h" || s.Gaps[0].Reason != GapBreakerOpen || s.Gaps[0].Cause != GapCauseNoAnswer {
				t.Fatalf("gaps %+v, want the host", s.Gaps)
			}
			if d := s.Gaps[0].Detail; !strings.Contains(d, "21, 80") || strings.Contains(d, "8080") {
				t.Errorf("detail %q does not name the ports", d)
			}
		})
	}
}

// A port that failed fewer times was dialed every time: nothing was kept
// from it, and a filtered port is no gap.
func TestAFilteredPortThatWasAlwaysDialedIsNoGap(t *testing.T) {
	c, _ := testCtl(t, 100)
	_ = dialPort(c, "h", 443, true)
	for range TargetRate.DeadPortDials - 1 {
		if err := dialPort(c, "h", 5432, false); err != nil {
			t.Fatal(err)
		}
	}
	if s := c.Summary(); s.GapsTotal != 0 {
		t.Fatalf("gaps %+v", s.Gaps)
	}
}

// A scan of many ports, each tried three times, leaves none alone.
func TestAPortScanIsNotADeadPort(t *testing.T) {
	c, _ := testCtl(t, 100)
	for range 3 {
		for port := 1; port <= 3000; port++ {
			if err := dialPort(c, "h", port, false); err != nil {
				t.Fatalf("port %d: %v", port, err)
			}
		}
	}
	if s := c.Summary(); s.GapsTotal != 0 {
		t.Fatalf("gaps %+v", s.Gaps)
	}
	if n := len(c.hosts["h"].deadPorts); n > TargetRate.MaxDeadPorts {
		t.Fatalf("%d ports remembered", n)
	}
}

// A dead host with one target port: left alone after ten dials, one dial
// after each pause, given up after the third pause began, and a gap.
func TestADeadHostIsGivenUpThroughItsPort(t *testing.T) {
	c, clk := testCtl(t, 100)
	dials, gaveUp := 0, time.Duration(0)
	start := *clk
	for clk.Sub(start) < 30*time.Minute {
		err := dialPort(c, "h", 80, false)
		switch {
		case err == nil:
			dials++
		case !errors.Is(err, ErrHostUnavailable):
			t.Fatal(err)
		case errors.Is(err, ErrGivenUp) && gaveUp == 0:
			gaveUp = clk.Sub(start)
		}
		*clk = clk.Add(time.Second)
	}
	if gaveUp == 0 || gaveUp > 90*time.Second {
		t.Errorf("given up after %s", gaveUp)
	}
	if dials > 30 {
		t.Errorf("%d dials in half an hour, at most one per pause may be made", dials)
	}
	s := c.Summary()
	if s.GapsTotal != 1 || s.Gaps[0].Host != "h" || s.Gaps[0].Reason != GapBreakerOpen || s.Gaps[0].Cause != GapCauseNoAnswer || !strings.Contains(s.Gaps[0].Detail, "port 80") {
		t.Fatalf("gaps %+v", s.Gaps)
	}
}

// A port that opens later is found by the dial after a pause and is then
// as good as any; the dials refused before make the host a gap.
func TestAPortThatOpensLater(t *testing.T) {
	c, clk := testCtl(t, 100)
	for range 12 {
		_ = dialPort(c, "h", 80, false)
	}
	*clk = clk.Add(20 * time.Second)
	if err := c.AcquirePort("h", 80); err != nil {
		t.Fatalf("the dial after the pause: %v", err)
	}
	if err := c.AcquirePort("h", 80); err == nil {
		t.Fatal("a second dial went out before the first ended")
	}
	c.ReportDial("h", 80, nil)
	for range 20 {
		if err := dialPort(c, "h", 80, true); err != nil {
			t.Fatal(err)
		}
	}
	if s := c.Summary(); s.GapsTotal != 1 {
		t.Fatalf("the dials refused while it was left alone are no gap: %+v", s)
	}
}

// A refusal is an answer: the port is closed, not silent.
func TestARefusedDialIsAnAnswer(t *testing.T) {
	c, _ := testCtl(t, 100)
	for i := range 60 {
		if i%5 == 4 {
			c.ReportDial("h", 80, os.NewSyscallError("connect", syscall.ECONNREFUSED))
			continue
		}
		if err := dialPort(c, "h", 80, false); err != nil {
			t.Fatal(err)
		}
	}
}

// Hosts past the bound share one state: a dead one says nothing about the
// port of another.
func TestDeadPortsOfHostsPastTheBound(t *testing.T) {
	c, _ := testCtl(t, 100)
	for i := range TargetRate.MaxHosts {
		c.ReportDial("h"+string(rune('a'+i%26))+time.Duration(i).String(), 443, nil)
	}
	for range 30 {
		_ = dialPort(c, "dead", 80, false)
	}
	if err := c.PortRefused("other", 80); err != nil {
		t.Fatal(err)
	}
}

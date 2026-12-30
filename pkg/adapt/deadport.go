package adapt

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

// ErrGivenUp is the error, besides ErrHostUnavailable, of a connection
// refused because the host, or the port, was given up for the rest of the
// task. A tool that is told so by a closed connection, not by an answer,
// counts it as the failure it is and leaves the target alone.
var ErrGivenUp = errors.New("adapt: given up for this task")

// Details of a host with a port that was left alone (deadPort): none of its
// ports accepted a connection, or another one did.
const (
	GapDetailNoAnswer   = "no connection was accepted; dials to port %s stayed without an answer"
	GapDetailSilentPort = "port %s never answered and was left alone; other ports were scanned"
)

// maxGapPorts bounds the ports a gap's detail names.
const maxGapPorts = 5

// deadPort is a port of a host that never accepted a connection in this
// task and whose dials got no answer (a timeout, or no route). It is what
// ReportDial leaves alone, since a scan of ports meets thousands of
// filtered ones: only the same port dialed again and again counts, and only
// that port is refused. Other ports of the host are dialed as before.
type deadPort struct {
	fails     int // in a row
	trips     int
	openUntil time.Time
	probing   bool
	probeAt   time.Time
	lastFail  time.Time
	refused   int // dials refused since the first trip
}

// ReportNoAnswer records a dial to host:port that got no answer: a timeout,
// or no route to the host. TargetRate.DeadPortDials of them in a row on a
// port that never accepted a connection leave that port alone for a pause
// that doubles as a breaker's does, with one dial after each pause.
func (c *HostRate) ReportNoAnswer(host string, port int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	h := c.state(host, now)
	if h == c.overflow {
		return // hosts past MaxHosts share this state: one says nothing about another
	}
	for _, p := range h.openPorts {
		if p == port {
			return // ReportDial counts it: the port answered before
		}
	}
	d := h.deadPorts[port]
	if d == nil {
		if h.deadPorts == nil {
			h.deadPorts = map[int]*deadPort{}
		}
		c.dropDeadPortLocked(h)
		d = &deadPort{}
		h.deadPorts[port] = d
	}
	d.lastFail = now
	if d.trips > 0 && !d.probing {
		return // a dial that started before the pause
	}
	d.fails++
	if d.trips == 0 && d.fails < c.b.DeadPortDials {
		return
	}
	d.trips++
	d.probing = false
	pause := c.b.BreakerOpenMax
	if d.trips < 8 {
		pause = min(pause, c.b.BreakerOpen<<(d.trips-1))
	}
	d.openUntil = now.Add(time.Duration(float64(pause) * (1 + c.b.BreakerJitter*(2*c.jitter()-1))))
}

// dropDeadPortLocked keeps the ports remembered per host bounded: the one
// that failed longest ago and is not left alone goes.
func (c *HostRate) dropDeadPortLocked(h *hostState) {
	if len(h.deadPorts) < c.b.MaxDeadPorts {
		return
	}
	oldest, found := 0, false
	for p, d := range h.deadPorts {
		if d.trips == 0 && (!found || d.lastFail.Before(h.deadPorts[oldest].lastFail)) {
			oldest, found = p, true
		}
	}
	if !found {
		for oldest = range h.deadPorts {
			break
		}
	}
	delete(h.deadPorts, oldest)
}

// PortRefused is why a dial to host:port must not be made now, nil when it
// may. It changes nothing; AcquirePort asks again right before the dial.
func (c *HostRate) PortRefused(host string, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.portRefusedLocked(host, port, false)
}

// AcquirePort is PortRefused for a dial that follows at once: after a pause
// it lets one dial through and refuses the others until that one ended.
func (c *HostRate) AcquirePort(host string, port int) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.portRefusedLocked(host, port, true)
}

func (c *HostRate) portRefusedLocked(host string, port int, dial bool) error {
	now := c.now()
	h := c.state(host, now)
	d := h.deadPorts[port]
	if d == nil || d.trips == 0 {
		return nil
	}
	if !now.Before(d.openUntil) && (!d.probing || now.Sub(d.probeAt) >= c.b.ProbeTimeout) {
		if dial {
			d.probing, d.probeAt = true, now
		}
		return nil
	}
	d.refused++
	if d.trips >= c.b.BreakerMaxTrips {
		return fmt.Errorf("%w: %w: port %d of %s never accepted a connection", ErrHostUnavailable, ErrGivenUp, port, host)
	}
	return fmt.Errorf("%w: port %d of %s does not answer; left alone for %s", ErrHostUnavailable, port, host, max(0, d.openUntil.Sub(now)).Round(time.Second))
}

// portOpenedLocked forgets the failures of a port that accepted a
// connection. Dials refused before that were part of the scan of a live
// port: the host is a gap.
func (c *HostRate) portOpenedLocked(h *hostState, port int) {
	d := h.deadPorts[port]
	if d == nil {
		return
	}
	delete(h.deadPorts, port)
	if d.refused > 0 {
		c.lose(h, GapBreakerOpen, fmt.Sprintf("port %d did not answer for a while; %d connections were refused meanwhile", port, d.refused))
	}
}

// deadPortGapLocked makes a host a gap when one of its ports was left alone:
// connections to that port were kept from the host, so what an earlier run
// found there was not looked at again. A gap names a host, not a port, so
// the whole host counts as not covered, also when other ports answered.
func (c *HostRate) deadPortGapLocked(h *hostState) {
	var ports []int
	for p, d := range h.deadPorts {
		if d.trips > 0 {
			ports = append(ports, p)
		}
	}
	if len(ports) == 0 {
		return
	}
	slices.Sort(ports)
	names := make([]string, 0, maxGapPorts+1)
	for i, p := range ports {
		if i == maxGapPorts {
			names = append(names, fmt.Sprintf("and %d more", len(ports)-i))
			break
		}
		names = append(names, strconv.Itoa(p))
	}
	detail := GapDetailNoAnswer
	if len(h.openPorts) > 0 || h.connected {
		detail = GapDetailSilentPort
	}
	c.setGap(h, GapBreakerOpen, fmt.Sprintf(detail, strings.Join(names, ", ")))
	if h.gap == GapBreakerOpen && h.gapCause == "" {
		h.gapCause = GapCauseNoAnswer
	}
}

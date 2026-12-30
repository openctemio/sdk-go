// Package egress is a task's way out to the network: a forwarder that every
// connection of a confined tool goes through (RFC-060 in openctemio/openctem
// api/docs/rfcs; the forwarder RFC-034 designs for proxied zones is the same
// one).
//
// A Forwarder serves HTTP CONNECT, absolute-form HTTP and SOCKS5 on a
// listener the caller gives it (a unix socket the task's relay reaches, or a
// loopback port), and answers DNS queries for the names it admits. For every
// connection it:
//
//   - checks the destination against the task's Scope: a name must be an
//     admitted target (dialed at the addresses pinned at admission, never
//     resolved again) or a vendor host (resolved now, public addresses only);
//     an address must be in an admitted prefix or be one an admitted name is
//     pinned to (a tool that resolves a target through the forwarder's DNS
//     and dials the address it got, as a port scanner does); metadata,
//     link-local, multicast and unspecified addresses are refused whatever
//     the scope says;
//   - applies the rate limit: connections per second for the task, and an
//     adaptive rate per destination host (adapt.HostRate) that backs off
//     on 429/503 (honoring Retry-After), resets, timeouts, failed TLS
//     handshakes and blocks, and never goes above the task's ceiling;
//     a host it cannot cover is a coverage gap (Forwarder.TargetRate).
//     A host is counted under its canonical form and also under the
//     address it is dialed at (hostbudget.go); a request on a connection
//     the forwarder reads, and each further request it can tell apart on a
//     tunnel it passes through, waits for the rate too (tunnel.go);
//   - records the destination, the verdict and the bytes (Record).
//
// Forwarder.Dial may send the connections through an organization's proxy
// pool (package egress/upstream): the checks above run first, the pool
// only chooses the path to the address they allowed (TargetHost, Record's
// Endpoint, UpstreamError).
//
// The forwarder enforces nothing by itself: a tool reaches the network only
// through it when the sandbox leaves it no other route (a network namespace
// with no interface but loopback; RFC-060 §4.2). Without that, it is a
// proxy a well-behaved tool uses, and the record still shows what it did.
//
// Stability: Experimental (docs/STABILITY.md).
package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/contract/addrscope"
	"golang.org/x/time/rate"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/internal/absname"
	"github.com/openctemio/sdk-go/pkg/reach"
	"github.com/openctemio/sdk-go/pkg/reqlog"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/scopelimit"
	"github.com/openctemio/sdk-go/pkg/webscope"
)

// Scope is what a task may reach.
type Scope struct {
	// Names are the admitted target names, each with the addresses the
	// admission resolved and checked. A connection to a name goes to these
	// addresses only: the name is never resolved again (no rebinding).
	Names map[string][]netip.Addr
	// Prefixes are the admitted address ranges (IP and CIDR targets). The
	// pinned addresses of Names are admitted too, each one alone and with
	// the limits of the names pinned to it.
	Prefixes []netip.Prefix
	// Vendor are hosts the tool's manifest may reach besides its targets
	// (permissions.vendor_hosts): resolved at connect time, public
	// addresses only.
	Vendor []string
	// Ports, when not empty, are the only destination ports allowed.
	Ports []int
	// AnyPublic admits any name or address that resolves to public
	// addresses only (a tool whose network class reaches the internet
	// through the sensor's egress): loopback, private, link-local and
	// metadata addresses stay refused, and every destination is still
	// recorded.
	AnyPublic bool
	// DNSOnly answers DNS for the admitted names and refuses every
	// connection, to the admitted names too (a tool whose network is DNS
	// resolution learns records; it never reaches a host).
	DNSOnly bool
	// Limits are the port, protocol and path limits of the task's targets
	// (from the job's signed statement). A limited host, and every address
	// a limited name is pinned to, is reached only on an allowed port; on a
	// port whose limits name path prefixes every HTTP request is checked
	// (TLS is terminated with the forwarder's own authority) and one
	// outside the prefixes is refused and recorded.
	Limits []scopelimit.Limit
	// Web is the job's web scope: when set, every connection is guarded
	// (TLS terminated as for a path limit), each HTTP request outside the
	// scope is refused and recorded, and anything that is not HTTP/1.x is
	// refused. WebTargets are the job's target hosts, the hosts of a web
	// scope that names none.
	Web        *webscope.Scope
	WebTargets []string
	// OOB is the task's out-of-band interaction server (nil: none), reached
	// only through its own narrow path (OOBServer).
	OOB *OOBServer
	// Identity, when set, is put on every HTTP request of the task here:
	// every connection is guarded as with Web (TLS terminated with the
	// forwarder's authority, anything that is not HTTP/1.x refused), so no
	// request reaches a target without it. For a tool that cannot carry
	// the job's identification itself (identity.go).
	Identity *Identity
}

// Verdicts of a Record.
const (
	Allowed = "allowed"
	Refused = "refused"
)

// Record is one destination a task asked for.
type Record struct {
	Time     time.Time `json:"time"`
	Protocol string    `json:"protocol"` // connect, http, socks5, dns
	Host     string    `json:"host"`
	Port     int       `json:"port,omitempty"`
	Addr     string    `json:"addr,omitempty"`
	Verdict  string    `json:"verdict"`
	Reason   string    `json:"reason,omitempty"`
	BytesOut int64     `json:"bytes_out,omitempty"`
	BytesIn  int64     `json:"bytes_in,omitempty"`
	// Endpoint is the id of the upstream proxy endpoint that carried the
	// connection (a connection Dial returned as an EndpointConn), empty
	// for a direct one.
	Endpoint string `json:"endpoint,omitempty"`
}

// ErrRefused is the error of a destination outside the scope.
var ErrRefused = errors.New("egress: destination refused")

// Limits bound a forwarder. Zero fields take the defaults.
type Limits struct {
	// Rate is connections per second for the task (0: 100).
	Rate float64
	// PerHostRate is the ceiling of the adaptive rate to one host and to
	// one address: connections, requests on a connection the forwarder
	// reads, and the further requests it counts on a tunnel it passes
	// through (tunnel.go), per second (0: Rate). The rate starts below it
	// and never exceeds it.
	PerHostRate float64
	// PerHostConns is how many connections to one host, and to one
	// address, may carry requests at once (0: no bound besides MaxConns):
	// the host budget's requests in flight (adapt.HostBudget.Inflight). A
	// connection holds its slots for as long as it is open, but for a
	// tunnel on which the tool has sent nothing (SilentConns). A connection over the
	// bound closes the oldest idle connection of the host (or address)
	// whose slots it needs and takes them (SlotIdle); when none is idle it
	// waits for one to end, at most DialTimeout and WaitMax, and is then refused, and
	// the host is reported as a coverage gap (adapt.GapSlotsFull).
	PerHostConns int
	// SlotIdle is how long a kept-alive connection may be quiet after the
	// host's answer before it counts as idle: a connection that waits for
	// its slots may then close it (0: DefaultSlotIdle; negative: no
	// connection is ever closed for another, it waits until one ends). A
	// tunnel whose answer the forwarder cannot be sure ended counts as idle
	// only after UnsureSlotIdle.
	SlotIdle time.Duration
	// SilentConns is how many tunnels to one host, and to one address, on
	// which the tool has sent nothing yet may be open besides the
	// PerHostConns slots (0: DefaultSilentFactor times PerHostConns;
	// negative: none). Such a tunnel carries no request: a tool that waits
	// for a service's greeting holds it for as long as it waits, and a
	// request would wait behind it. It gives its slot back after SlotIdle
	// and takes one again before its first byte is passed on
	// (connSlots.hush, connSlots.wake).
	SilentConns int
	// Patience is the tool's own request timeout (0: not known). A tool that
	// closes its side after waiting that long for a host's first byte gave
	// the request up: the connection to the host ends then instead of holding
	// its slots until UpstreamIdle, and the host is told apart from one that
	// answers (a timeout, adapt.Failed).
	Patience time.Duration
	// WaitMax bounds the whole time one connection waits for its slots and
	// for the rate (0: DialTimeout for a slot, no bound for the rate). Set
	// it below the tool's own request timeout: the tool's clock runs while
	// the connection waits here, and a tool that times out on it counts a
	// failure of a host that was never asked. Past it the connection is
	// refused and the host is a coverage gap (adapt.GapSlotsFull).
	WaitMax time.Duration
	// MaxConns is how many connections may be open at once (0: 256).
	MaxConns int
	// DialTimeout bounds one upstream dial (0: 15s).
	DialTimeout time.Duration
	// HandshakeTimeout bounds reading a request (0: 10s).
	HandshakeTimeout time.Duration
	// UpstreamIdle is how long an upstream connection may stay silent
	// before it is closed (0: DefaultUpstreamIdle; negative: no bound,
	// only the forwarder's context closes it).
	UpstreamIdle time.Duration
	// MaxRecords bounds the record kept in memory (0: 10000); further
	// records are counted, not kept.
	MaxRecords int
}

func (l Limits) withDefaults() Limits {
	if l.Rate <= 0 {
		l.Rate = 100
	}
	if l.PerHostRate <= 0 {
		l.PerHostRate = l.Rate
	}
	if l.MaxConns <= 0 {
		l.MaxConns = 256
	}
	if l.DialTimeout <= 0 {
		l.DialTimeout = 15 * time.Second
	}
	if l.HandshakeTimeout <= 0 {
		l.HandshakeTimeout = 10 * time.Second
	}
	switch {
	case l.UpstreamIdle == 0:
		l.UpstreamIdle = DefaultUpstreamIdle
	case l.UpstreamIdle < 0:
		l.UpstreamIdle = 0
	}
	switch {
	case l.SlotIdle == 0:
		l.SlotIdle = DefaultSlotIdle
	case l.SlotIdle < 0:
		l.SlotIdle = 0
	}
	switch {
	case l.SilentConns == 0:
		l.SilentConns = DefaultSilentFactor * max(l.PerHostConns, 0)
	case l.SilentConns < 0:
		l.SilentConns = 0
	}
	if l.MaxRecords <= 0 {
		l.MaxRecords = 10000
	}
	return l
}

// Forwarder is one task's forwarder. Create it with New.
type Forwarder struct {
	scope    Scope
	names    map[string][]netip.Addr
	prefixes []netip.Prefix
	// pinned maps every address an admitted name is pinned to back to those
	// names: the address alone is admitted (never its range), so a tool
	// that dials what the forwarder's DNS answered reaches exactly what the
	// name reaches.
	pinned map[netip.Addr][]string
	limits Limits
	// unsureIdle is UnsureSlotIdle (shorter in tests).
	unsureIdle time.Duration

	// Dial opens an upstream connection (default: a net.Dialer). The
	// address is always an IP and a port the scope allowed.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
	// LookupVendor resolves a vendor host (default: net.DefaultResolver).
	LookupVendor func(ctx context.Context, host string) ([]netip.Addr, error)
	// OnRecord, when set, receives every record as it happens.
	OnRecord func(Record)
	// SearchDomains are the host resolver's search domains (SearchDomains):
	// a query for a name that is not a target and ends in one of them is a
	// tool's resolver appending it to a target that did not resolve. It is
	// answered NXDOMAIN, never resolved, and not recorded as a refusal.
	SearchDomains []string
	// Upstream answers a DNS query of another type than A or AAAA for an
	// admitted name (UpstreamDNS; nil: such queries get an empty answer).
	Upstream func(ctx context.Context, query []byte) ([]byte, error)
	// Reach, when set, receives the outcome of every connection toward a
	// target (not toward a vendor host): reached, refused, no route,
	// timeout, a name that does not resolve.
	Reach *reach.Recorder
	// RunLog, when set, counts the connections and requests toward each
	// target host (not toward a vendor host), the proxy endpoints that
	// carried them, and the response classes the forwarder reads (the job's
	// run log, package runlog).
	RunLog *runlog.Recorder
	// Requests, when set, receives one line per connection and request
	// toward a target host (not toward a vendor host): the sensor's request
	// log (package reqlog). Tool names the task's tool in those lines.
	Requests *reqlog.Writer
	Tool     string

	scopeLimits scopelimit.Set
	addrLimits  map[netip.Addr][]string
	authority   tlsAuthority

	rate     *rate.Limiter
	hostRate *adapt.HostRate
	// webMu guards webRequests, the requests the task sent per host name
	// under its web scope's request cap (spendWebRequest).
	webMu       sync.Mutex
	webRequests map[string]int
	mu          sync.Mutex
	records     []Record
	dropped     int
	tally       Tally
	conns       chan struct{}
	// plain says, by host:port the task asked over plain HTTP, whether it
	// ever answered; plainShort: not all are in it (noanswer.go, under mu).
	plain      map[string]bool
	plainShort bool
	// hostConns are the per-host connection slots (Limits.PerHostConns);
	// hostMu also guards the waiters and idle connections of every pool
	// and the state of every connSlots.
	hostMu    sync.Mutex
	hostConns map[string]*slotPool
}

// ProtocolCanary is the Record protocol of the runtime's own canary request
// toward a target (DialTarget).
const ProtocolCanary = "canary"

// ErrHostBusy is the error of a connection that found every slot of its
// host taken for DialTimeout by connections that were not idle
// (Limits.PerHostConns).
var ErrHostBusy = errors.New("egress: the host's connections in flight are at the budget")

// hostSlot takes one of host's connection slots for a new connection,
// waiting at most DialTimeout for one. When every slot is taken it closes
// the oldest idle connection that holds one (slotPool.idle), at once and
// whenever another one goes idle while it waits, so the connections open
// to a host never exceed its slots and idle ones never keep a request
// waiting. A tunnel that is quiet but unsure (UnsureSlotIdle) is not idle
// yet: while one holds a slot of the pool when DialTimeout ends, the
// connection keeps waiting, at most UnsureSlotIdle longer, for it to count
// as idle and be closed; it also keeps waiting, briefly, while a
// connection closed for a waiter is freeing its slot. The wait ends with
// ctx (dialFor ends it when the client leaves). The returned func frees the
// slot (once). Without a per-host bound it returns at once with no pool.
func (f *Forwarder) hostSlot(ctx context.Context, host string) (func(), *slotPool, error) {
	if f.limits.PerHostConns <= 0 {
		return func() {}, nil, nil
	}
	f.hostMu.Lock()
	if f.hostConns == nil {
		f.hostConns = map[string]*slotPool{}
	}
	pool, ok := f.hostConns[host]
	if !ok {
		if len(f.hostConns) >= adapt.TargetRate.MaxHosts {
			// Past the bound every further host shares one set of slots.
			host = "*"
			pool, ok = f.hostConns[host]
		}
		if !ok {
			pool = &slotPool{ch: make(chan struct{}, f.limits.PerHostConns)}
			f.hostConns[host] = pool
		}
	}
	f.hostMu.Unlock()
	release, err := f.slotOf(ctx, pool)
	if err != nil {
		return nil, nil, err
	}
	return release, pool, nil
}

// slotOf takes one slot of pool, waiting as hostSlot says.
func (f *Forwarder) slotOf(ctx context.Context, pool *slotPool) (func(), error) {
	f.hostMu.Lock()
	select {
	case pool.ch <- struct{}{}:
		f.hostMu.Unlock()
		return pool.release(), nil
	default:
	}
	pool.waiters++
	victim := f.evictLocked(pool)
	f.hostMu.Unlock()
	waiting := true // under hostMu: this connection is counted in pool.waiters
	defer func() {
		f.hostMu.Lock()
		if waiting {
			pool.waiters--
		}
		f.hostMu.Unlock()
	}()
	victim.close()
	t := time.NewTimer(f.limits.DialTimeout)
	defer t.Stop()
	poll := max(f.limits.SlotIdle, 10*time.Millisecond)
	last := time.Now().Add(f.limits.DialTimeout + f.unsureIdle)
	for {
		select {
		case pool.ch <- struct{}{}:
			return pool.release(), nil
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.C:
		}
		left := time.Until(last)
		f.hostMu.Lock()
		switch {
		case pool.closing > 0 && left > -poll:
			// A connection was closed for a waiter and its slot is being
			// freed: wait for it rather than refuse with a slot coming free.
			f.hostMu.Unlock()
			t.Reset(poll)
			continue
		case pool.pending > 0 && left > 0:
			// An unsure tunnel holds a slot and is quiet: it counts as idle
			// within UnsureSlotIdle, and is then closed for this connection
			// (connSlots.park). Look again soon in case it carries a request
			// meanwhile instead.
			f.hostMu.Unlock()
			t.Reset(min(left, poll))
			continue
		}
		// Refused, unless a slot came free just now. The waiter count drops
		// in the same locked section, so no connection is closed later for
		// a connection that is no longer waiting.
		select {
		case pool.ch <- struct{}{}:
			f.hostMu.Unlock()
			return pool.release(), nil
		default:
		}
		pool.waiters--
		waiting = false
		f.hostMu.Unlock()
		return nil, ErrHostBusy
	}
}

// DialTarget opens a connection to host:port for the runtime's own canary
// request (adapt.Canary) on the path a tool's connection takes: the same
// scope check (an address literal included), the addresses pinned at
// admission (no name is resolved again) and the same upstream (the job's
// proxy pool), recorded with protocol "canary". The caller asked the host's
// rate controller itself (adapt.HostRate.AcquireProbe); the connection
// takes none of the host's connection slots and is not counted as the
// tool's in the tally or the reach summary.
func (f *Forwarder) DialTarget(ctx context.Context, host string, port int) (net.Conn, error) {
	c, rec, err := f.dial(ctx, ProtocolCanary, host, port)
	if err != nil {
		return nil, err
	}
	f.record(*rec)
	return c, nil
}

// PerHostLimits are the bounds one host is held to: the ceiling of its
// adaptive rate and the connections open at once (0: only MaxConns).
func (f *Forwarder) PerHostLimits() (rate float64, conns int) {
	return f.limits.PerHostRate, f.limits.PerHostConns
}

// Opaque reports whether the forwarder passes a connection to host:port
// through without reading it (no path limit, web scope or identification
// applies): the answers on it are invisible to the rate controller, which
// is what a canary is for.
func (f *Forwarder) Opaque(host string, port int) bool {
	return f.guardFor(host, port) == nil
}

// New returns the forwarder of one task. Names are normalized (lower case,
// no trailing dot); their pinned addresses join the admitted prefixes.
func New(scope Scope, limits Limits) *Forwarder {
	limits = limits.withDefaults()
	f := &Forwarder{scope: scope, limits: limits, unsureIdle: UnsureSlotIdle, names: map[string][]netip.Addr{}, pinned: map[netip.Addr][]string{},
		tally:    Tally{Targets: map[string]TargetTally{}},
		rate:     rate.NewLimiter(rate.Limit(limits.Rate), max(1, int(limits.Rate))),
		hostRate: adapt.NewHostRate(limits.PerHostRate),
		conns:    make(chan struct{}, limits.MaxConns)}
	for n, addrs := range scope.Names {
		key := normName(n)
		f.names[key] = append(f.names[key], addrs...)
	}
	for n, addrs := range f.names {
		for _, a := range addrs {
			if a = a.Unmap(); !alwaysRefused(a) && !slices.Contains(f.pinned[a], n) {
				f.pinned[a] = append(f.pinned[a], n)
			}
		}
	}
	f.prefixes = slices.Clone(scope.Prefixes)
	f.scopeLimits = scopelimit.NewSet(scope.Limits)
	f.indexLimits()
	return f
}

func normName(n string) string { return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".") }

// shown is how a normalised name appears in a record or a refusal reason:
// the root name (which normName reduces to "") as ".", so a log line never
// names an empty host. Admission still works on the normalised name.
func shown(h string) string {
	if h == "" {
		return "."
	}
	return h
}

// Key is the key Tally.Targets counts a target name under: lower case, no
// trailing dot, no brackets. An address or range target is counted under
// its prefix (netip.Prefix.String of the prefix in Scope.Prefixes).
func Key(host string) string { return normName(strings.Trim(host, "[]")) }

// alwaysRefused are addresses no scope can admit: cloud metadata and other
// link-local, multicast and unspecified addresses.
func alwaysRefused(a netip.Addr) bool {
	a = a.Unmap()
	return !a.IsValid() || a.IsUnspecified() || a.IsMulticast() || a.IsLinkLocalUnicast() ||
		a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() || slices.Contains(metadataAddrs, a)
}

// metadataAddrs are cloud metadata and host-agent addresses outside the
// link-local range.
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),   // AWS IMDS over IPv6
	netip.MustParseAddr("100.100.100.200"), // Alibaba Cloud metadata
	netip.MustParseAddr("168.63.129.16"),   // Azure host agent (wireserver)
}

// publicOnly refuses what a vendor host or an egress-proxy destination
// must never resolve to: besides alwaysRefused, every internal address of
// contract addrscope (the deny list the platform uses too): loopback, private,
// CGNAT, reserved ranges, and IPv6 addresses that carry an internal IPv4
// address (NAT64, 6to4, Teredo).
func publicOnly(a netip.Addr) bool {
	a = a.Unmap()
	return alwaysRefused(a) || addrscope.IsInternal(a) || !a.IsGlobalUnicast()
}

func (f *Forwarder) portAllowed(port int) bool {
	return port > 0 && port <= 65535 && (len(f.scope.Ports) == 0 || slices.Contains(f.scope.Ports, port))
}

func (f *Forwarder) inPrefixes(a netip.Addr) bool {
	a = a.Unmap()
	for _, p := range f.prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Resolve checks host:port and returns the addresses to dial, in order.
func (f *Forwarder) Resolve(ctx context.Context, host string, port int) ([]netip.Addr, error) {
	if f.scope.DNSOnly {
		return nil, fmt.Errorf("%w: the task may resolve names, not connect", ErrRefused)
	}
	if !f.portAllowed(port) {
		return nil, fmt.Errorf("%w: port %d not allowed", ErrRefused, port)
	}
	if !f.limitPortAllowed(host, port) {
		return nil, fmt.Errorf("%w: port %d of %s is outside the job's scope limits", ErrRefused, port, normName(host))
	}
	return f.resolveHost(ctx, host)
}

// resolveHost checks a host (any port) and returns its addresses.
func (f *Forwarder) resolveHost(ctx context.Context, host string) ([]netip.Addr, error) {
	h := normName(strings.Trim(host, "[]"))
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		switch {
		case alwaysRefused(a):
			return nil, fmt.Errorf("%w: %s is a link-local, metadata or reserved address", ErrRefused, a)
		case f.inPrefixes(a):
		case len(f.pinned[a]) > 0:
			// An address an admitted name is pinned to: the same address
			// and the same ports (Ports, and the limits indexLimits gave it)
			// as the name, nothing of its range.
		case f.scope.AnyPublic && !publicOnly(a):
		default:
			return nil, fmt.Errorf("%w: %s is not a target", ErrRefused, a)
		}
		return []netip.Addr{a}, nil
	}
	if addrs, ok := f.names[h]; ok {
		var out []netip.Addr
		for _, a := range addrs {
			if !alwaysRefused(a) {
				out = append(out, a.Unmap())
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: %s has no admitted address", ErrRefused, h)
		}
		return out, nil
	}
	if f.isVendor(h) || f.scope.AnyPublic {
		lookup := f.LookupVendor
		if lookup == nil {
			lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(ctx, "ip", absname.Of(host))
			}
		}
		addrs, err := lookup(ctx, h)
		if err != nil {
			return nil, fmt.Errorf("egress: resolve %s: %w", h, err)
		}
		var out []netip.Addr
		for _, a := range addrs {
			if !publicOnly(a) {
				out = append(out, a.Unmap())
			}
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("%w: %s resolves to no public address", ErrRefused, h)
		}
		return out, nil
	}
	return nil, fmt.Errorf("%w: %s is not a target", ErrRefused, shown(h))
}

func (f *Forwarder) isVendor(h string) bool {
	for _, v := range f.scope.Vendor {
		if normName(v) == h {
			return true
		}
	}
	return false
}

// TargetRate is the task's per-host rate controller: its Summary has the
// rates reached and the hosts whose coverage is incomplete (gaps). Set its
// OnChange before Serve to log the rate changes, and join the sensor-wide
// state with its Share (adapt.SensorRate) so the task shares each target's
// rate, Retry-After and edge-block cooldown with the sensor's other tasks.
func (f *Forwarder) TargetRate() *adapt.HostRate { return f.hostRate }

// allowRate waits for the task's rate and the host's adaptive rate (bounded
// by ctx); a host whose breaker is open is refused (adapt.ErrHostUnavailable).
func (f *Forwarder) allowRate(ctx context.Context, host string) error {
	if err := f.rate.Wait(ctx); err != nil {
		return err
	}
	return f.hostRate.Acquire(ctx, host)
}

// boundWait is ctx ended with ErrHostBusy after Limits.WaitMax.
func (f *Forwarder) boundWait(ctx context.Context) (context.Context, context.CancelFunc) {
	if f.limits.WaitMax <= 0 {
		return ctx, func() {}
	}
	return context.WithTimeoutCause(ctx, f.limits.WaitMax, ErrHostBusy)
}

// hostTurn waits for one of the host's slots, then for the task's and the
// host's rate. On an error no slot is held. A port left alone because it
// never answers (adapt.HostRate.ReportNoAnswer) is refused at once, and
// again after the wait: it may have been given up meanwhile, and after a
// pause one dial goes first.
func (f *Forwarder) hostTurn(wait context.Context, key string, port int) (func(), *slotPool, error) {
	if err := f.hostRate.PortRefused(key, port); err != nil {
		return nil, nil, err
	}
	release, pool, err := f.hostSlot(wait, key)
	if err != nil {
		return nil, nil, err
	}
	if err := f.allowRate(wait, key); err != nil {
		release()
		return nil, nil, err
	}
	if err := f.hostRate.AcquirePort(key, port); err != nil {
		release()
		return nil, nil, err
	}
	return release, pool, nil
}

// dial checks, rate-limits and dials host:port; it records the attempt.
func (f *Forwarder) dial(ctx context.Context, protocol, host string, port int) (net.Conn, *Record, error) {
	return f.dialWait(ctx, ctx, protocol, host, port)
}

// dialWait is dial whose waits for a connection slot and for the rate end
// with wait as well as with ctx (dialFor: the client left). A wait that
// wait ended opens no connection to the target and makes no coverage gap.
// The connection itself lives on ctx.
func (f *Forwarder) dialWait(ctx, wait context.Context, protocol, host string, port int) (net.Conn, *Record, error) {
	rec := &Record{Time: time.Now().UTC(), Protocol: protocol, Host: host, Port: port}
	canary := protocol == ProtocolCanary
	target := f.Reach
	toTarget := !f.isVendor(normName(host)) && !canary
	if !toTarget {
		target = nil
	}
	addrs, err := f.Resolve(ctx, host, port)
	if err != nil {
		if reach.Classify(err) == reach.DNSFailure {
			target.RecordErr(host, netip.Addr{}, port, err)
		}
		if errors.Is(err, ErrRefused) && !canary {
			f.count(host, false)
		}
		rec.Verdict, rec.Reason = Refused, err.Error()
		f.record(*rec)
		return nil, nil, err
	}
	if !canary {
		f.count(host, true)
	}
	// The host's connections in flight first (a wait there spends no rate),
	// then the task's and the host's rate. The canary waited for the
	// host's rate before it dialed and takes no slot: it is one connection
	// every few seconds, and it must not wait behind a tool that keeps
	// every slot taken, which is when its answer matters most.
	key := hostKey(host)
	release := func() {}
	var hostPool *slotPool
	if !canary {
		var cancel context.CancelFunc
		wait, cancel = f.boundWait(wait)
		defer cancel()
		release, hostPool, err = f.hostTurn(wait, key, port)
	}
	if err != nil {
		return nil, nil, f.waitEnded(wait, rec, key, err)
	}
	dial := f.Dial
	if dial == nil {
		d := &net.Dialer{}
		dial = d.DialContext
	}
	var lastErr error
	targetErr := false // lastErr is about the target, not about an upstream proxy
	rateErr := false   // lastErr is the address's slots refusing the connection, or the wait for its rate ending
	dctxBase := WithTargetHost(ctx, host)
	if _, ok := f.names[normName(host)]; ok {
		dctxBase = WithScopedName(dctxBase)
	}
	noAnswer := true           // no address answered a dial: each timed out or has no route
	var pathErr *UpstreamError // the last failure was the path's (UpstreamError.PathFault)
	for _, a := range addrs {
		// The address's own slot and rate: every name of the task that is
		// dialed at this address shares them (hostbudget.go). For a host
		// that is this address they are the host's, taken above. The
		// address only paces and bounds: it has no breaker to refuse with.
		releaseAddr := func() {}
		var addrPool *slotPool
		if ak := addrKey(a); !canary && ak != key {
			var aerr error
			if releaseAddr, addrPool, aerr = f.hostSlot(wait, ak); aerr == nil {
				if aerr = f.hostRate.AcquireAddr(wait, ak); aerr != nil {
					releaseAddr()
				}
			}
			if aerr != nil {
				lastErr, targetErr, pathErr, rateErr = aerr, false, nil, true
				if wait.Err() != nil {
					break
				}
				continue
			}
		}
		if wait.Err() != nil {
			// The client left while this connection waited: nobody would
			// use the connection, so none is opened.
			releaseAddr()
			lastErr, targetErr, pathErr, rateErr = context.Cause(wait), false, nil, true
			break
		}
		rateErr = false
		dctx, cancel := context.WithTimeout(dctxBase, f.limits.DialTimeout)
		c, err := dial(dctx, "tcp", net.JoinHostPort(a.String(), strconv.Itoa(port)))
		cancel()
		var ue *UpstreamError
		if !errors.As(err, &ue) {
			ue = nil
		}
		pathFault := ue != nil && ue.PathFault()
		if ctx.Err() == nil && !pathFault {
			recordReach(target, host, a, port, err, ue)
		}
		if err == nil {
			f.hostRate.ReportDial(key, port, nil)
			if ak := addrKey(a); ak != key {
				f.hostRate.ReportAddr(ak, adapt.Event{Signal: adapt.Connected})
			}
			rec.Verdict, rec.Addr = Allowed, a.String()
			if ec, ok := c.(EndpointConn); ok {
				rec.Endpoint = ec.UpstreamEndpoint()
			}
			f.noteRunLog(toTarget, host, a, rec.Endpoint)
			// The connection never outlives the forwarder's context, and a
			// silent host cannot hold it open (conn_bound.go).
			if canary {
				return bound(ctx, c, f.limits.UpstreamIdle), rec, nil
			}
			sl := &connSlots{f: f, hostPool: hostPool, addrPool: addrPool, relHost: release, relAddr: releaseAddr}
			bc := boundRelease(ctx, c, f.limits.UpstreamIdle, sl.drop)
			bc.slots = sl
			sl.up = bc
			return bc, rec, nil
		}
		releaseAddr()
		noAnswer = noAnswer && gotNoAnswer(err, ue)
		lastErr, targetErr, pathErr = err, !pathFault, nil
		if pathFault {
			pathErr = ue
		}
		if ue != nil && ue.Final {
			break
		}
	}
	// A path that failed says nothing about the target: the target's rate
	// is paced on what the target did only.
	release()
	if rateErr {
		return nil, nil, f.waitEnded(wait, rec, key, lastErr)
	}
	if ctx.Err() == nil && targetErr {
		f.reportFailedDial(key, port, lastErr, noAnswer && !canary)
	}
	if ctx.Err() == nil && pathErr != nil {
		// The connection never left through the pool: that part of the
		// host is not scanned, and the result must not read as "nothing
		// found" (the scan ends partial with the host as a gap).
		f.hostRate.MarkGap(key, adapt.GapProxyUnavailable,
			"the proxy pool could not carry a connection to port "+strconv.Itoa(port)+" ("+pathErr.Class+")")
	}
	rec.Verdict, rec.Reason = Allowed, "dial failed: "+lastErr.Error()
	f.record(*rec)
	return nil, nil, lastErr
}

// recordReach notes the outcome of one dial at the target (not of a fault on
// the way there). ue is what the upstream proxy said about the target, never
// the proxy's own address: the reach summary is shown with the run.
func recordReach(target *reach.Recorder, host string, a netip.Addr, port int, err error, ue *UpstreamError) {
	if ue == nil || !ue.TargetClass.Valid() {
		target.RecordErr(host, a, port, err)
		return
	}
	target.Record(reach.Observation{Target: host, Addr: a, Port: port, Class: ue.TargetClass,
		Detail: "through the proxy pool: " + string(ue.TargetClass)})
}

// gotNoAnswer reports whether a failed dial got no answer from the target: it
// timed out or found no route, seen here or by the upstream proxy (ue).
func gotNoAnswer(err error, ue *UpstreamError) bool {
	class := reach.Classify(err)
	if ue != nil {
		class = ue.TargetClass
	}
	return class == reach.Timeout || class == reach.NoRoute
}

// reportFailedDial feeds a dial that failed at the target to its state.
func (f *Forwarder) reportFailedDial(key string, port int, err error, noAnswer bool) {
	f.hostRate.ReportDial(key, port, err)
	if noAnswer {
		f.hostRate.ReportNoAnswer(key, port)
	}
}

// noteRunLog records a connection that opened toward a target (not a
// vendor host, not the canary) in the job's run log: the connection and
// its first request.
func (f *Forwarder) noteRunLog(toTarget bool, host string, a netip.Addr, endpoint string) {
	if !toTarget {
		return
	}
	f.RunLog.Connection(host, a, endpoint)
	f.RunLog.Request(host, a)
}

// logRequest writes one line to the job's request log, for a target host
// only: the request req sent at the time at and the status of its answer (0:
// none), or, without req, a connection or a further request on it that the
// forwarder passes on without reading it.
func (f *Forwarder) logRequest(kind string, rec *Record, at time.Time, req *http.Request, status int) {
	if f.Requests == nil || f.isVendor(normName(rec.Host)) {
		return
	}
	e := reqlog.Entry{At: at, Kind: kind, Host: rec.Host, Addr: rec.Addr, Port: rec.Port, Status: status, Tool: f.Tool, Endpoint: rec.Endpoint}
	if req != nil {
		e.Method = req.Method
		if req.URL != nil {
			e.Path = req.URL.EscapedPath()
		}
	}
	f.Requests.Add(e)
}

// waitEnded records a connection to host key that ended while it waited
// for a slot or the rate, with err, and returns the error to give the
// client. A connection refused for lack of a slot is a coverage gap of the
// host; one whose client left (wait ended, ctx not) is none: nobody was
// waiting for it.
func (f *Forwarder) waitEnded(wait context.Context, rec *Record, key string, err error) error {
	rec.Verdict, rec.Reason = Refused, "rate: "+err.Error()
	if cause := context.Cause(wait); wait.Err() != nil && errors.Is(cause, errClientLeft) {
		err = cause
		rec.Reason = err.Error()
	} else if errors.Is(err, ErrHostBusy) || f.waitedTooLong(wait, err) {
		err = ErrHostBusy
		rec.Reason = "rate: " + err.Error()
		f.busyGap(key)
	}
	f.record(*rec)
	return err
}

// waitedTooLong reports whether err ended a wait bounded by Limits.WaitMax
// because of that bound: it passed, or the rate has no token before it
// passes (rate.Limiter.Wait then fails at once). A host that is backed off
// is not a wait.
func (f *Forwarder) waitedTooLong(wait context.Context, err error) bool {
	if f.limits.WaitMax <= 0 || errors.Is(err, adapt.ErrHostUnavailable) {
		return false
	}
	return wait.Err() == nil || errors.Is(context.Cause(wait), ErrHostBusy)
}

func (f *Forwarder) record(r Record) {
	f.mu.Lock()
	if len(f.records) < f.limits.MaxRecords {
		f.records = append(f.records, r)
	} else {
		f.dropped++
	}
	cb := f.OnRecord
	f.mu.Unlock()
	if cb != nil {
		cb(r)
	}
}

// Records returns what the task asked for so far, and how many records
// were dropped over the limit.
func (f *Forwarder) Records() ([]Record, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.records), f.dropped
}

// Refusals returns the refused records.
func (f *Forwarder) Refusals() []Record {
	recs, _ := f.Records()
	var out []Record
	for _, r := range recs {
		if r.Verdict == Refused {
			out = append(out, r)
		}
	}
	return out
}

// Tally counts a task's connections the scope checked (connect, http and
// socks5; not DNS questions, not requests the guard read): allowed (the
// dial was attempted, whether it then succeeded or not) and refused by the
// scope. A connection refused by the rate (a host backed off) is in
// neither: that host is a coverage gap (TargetRate), not out of scope.
type Tally struct {
	Allowed int `json:"allowed"`
	Refused int `json:"refused"`
	// Targets counts the connections toward each target: under its name
	// (Key) for a name, also when it was dialed at one of its pinned
	// addresses, and under its prefix for an address or range target. A
	// destination that is no target is counted in Allowed/Refused only.
	Targets map[string]TargetTally `json:"targets,omitempty"`
}

// TargetTally is one target's connections.
type TargetTally struct {
	Allowed int `json:"allowed"`
	Refused int `json:"refused"`
}

// Unreached reports whether the scope refused every connection the tool
// made toward the target (at least one).
func (t TargetTally) Unreached() bool { return t.Refused > 0 && t.Allowed == 0 }

// count adds one connection toward host to the tally. The keys are bounded
// by the scope (its names and prefixes), whatever the tool asks for.
func (f *Forwarder) count(host string, allowed bool) {
	keys := f.targetKeys(host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if allowed {
		f.tally.Allowed++
	} else {
		f.tally.Refused++
	}
	for _, k := range keys {
		t := f.tally.Targets[k]
		if allowed {
			t.Allowed++
		} else {
			t.Refused++
		}
		f.tally.Targets[k] = t
	}
}

// targetKeys are the targets a connection to host counts toward: the
// admitted name; for an address, the names pinned to it and the admitted
// prefixes that contain it.
func (f *Forwarder) targetKeys(host string) []string {
	h := Key(host)
	if a, err := netip.ParseAddr(h); err == nil {
		a = a.Unmap()
		keys := slices.Clone(f.pinned[a])
		for _, p := range f.prefixes {
			if p.Contains(a) {
				keys = append(keys, p.String())
			}
		}
		return keys
	}
	if _, ok := f.names[h]; ok {
		return []string{h}
	}
	return nil
}

// Tally returns the task's connection counts so far.
func (f *Forwarder) Tally() Tally {
	f.mu.Lock()
	defer f.mu.Unlock()
	t := Tally{Allowed: f.tally.Allowed, Refused: f.tally.Refused, Targets: make(map[string]TargetTally, len(f.tally.Targets))}
	for k, v := range f.tally.Targets {
		t.Targets[k] = v
	}
	return t
}

// Package runlog collects a job's run log: what the job sent to each host
// (requests, connections, first and last request, response classes), the
// checks it ran and how its traffic left the sensor. The command result
// carries it in the metadata member "run_log" (Metadata), so the platform
// can answer "was this traffic ours?" when a target's owner asks about
// requests they saw (openctemio/openctem server/docs/architecture/
// scan-run-log.md).
//
// The sensor core fills what it measures itself: the egress forwarder of a
// confined task records every connection and request toward the job's
// hosts and the response classes it reads. A tool (built in or third
// party) adds the ids of the checks it ran (AddChecks), and may record the
// requests it sent when its traffic does not go through the forwarder.
//
// Never recorded: request or response bodies, headers, URLs, query strings,
// credentials, template bodies. The address the traffic left from is not
// reported either: the platform decides it from what it observed itself;
// the sensor only says how the traffic left (direct or through a proxy,
// and which proxy endpoints).
//
// Stability: Experimental (docs/STABILITY.md).
package runlog

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// MetaRunLog is the result metadata member a job's run log travels in.
const MetaRunLog = "run_log"

// Version is the wire format version of Summary.
const Version = 1

// Bounds of what a recorder keeps and a result carries.
const (
	// MaxHosts bounds the hosts kept apart; a further host is counted in
	// HostsTotal only.
	MaxHosts = 2000
	// MaxChecks bounds the check ids kept; ChecksTotal counts all.
	MaxChecks = 5000
	// MaxNotRun bounds the pairs of check and host kept in ChecksNotRun (a
	// check without hosts counts as one);
	// ChecksNotRunTotal counts all.
	MaxNotRun = 2000
	// MaxAddrs bounds the addresses kept per host.
	MaxAddrs = 16
	// MaxEndpoints bounds the proxy endpoint ids kept.
	MaxEndpoints = 64

	maxHostLen  = 256
	maxCheckLen = 128
	maxToolLen  = 64
)

// How a job's traffic left the sensor.
const (
	// ViaDirect: from the sensor host's own address.
	ViaDirect = "direct"
	// ViaProxy: through the organization's proxy pool.
	ViaProxy = "proxy"
)

// Status counts a host's responses by class.
type Status struct {
	S2xx  int64 `json:"2xx,omitempty"`
	S3xx  int64 `json:"3xx,omitempty"`
	S4xx  int64 `json:"4xx,omitempty"`
	S5xx  int64 `json:"5xx,omitempty"`
	Error int64 `json:"error,omitempty"`
}

// Host is what the job sent to one host.
type Host struct {
	Host        string    `json:"host"`
	Addrs       []string  `json:"addrs,omitempty"`
	Requests    int64     `json:"requests"`
	Connections int64     `json:"connections"`
	FirstAt     time.Time `json:"first_at"`
	LastAt      time.Time `json:"last_at"`
	Status      Status    `json:"status"`
	// ChecksTotal is set when the host got fewer checks than the job.
	ChecksTotal int `json:"checks_total,omitempty"`
}

// NotRun is a check that says nothing about the hosts named: none of its
// requests to them was answered. Without hosts the check could not be sent at
// all: it says nothing about any host of the job.
type NotRun struct {
	Check string   `json:"check"`
	Hosts []string `json:"hosts,omitempty"`
}

// Egress says how the traffic left.
type Egress struct {
	Via       string   `json:"via"`
	Endpoints []string `json:"endpoints,omitempty"`
}

// Summary is the wire form of a job's run log (MetaRunLog).
type Summary struct {
	V           int      `json:"v"`
	Tool        string   `json:"tool,omitempty"`
	ToolVersion string   `json:"tool_version,omitempty"`
	Egress      *Egress  `json:"egress,omitempty"`
	Checks      []string `json:"checks,omitempty"`
	ChecksTotal int      `json:"checks_total,omitempty"`
	// ChecksNotRun are the checks that got no answer, by host, and those that
	// could not be sent (no hosts). Absent: the tool does not say (an older
	// sensor, a tool that cannot tell). Empty: every check got an answer.
	// ChecksNotRunTotal counts the pairs of check and host, and one for a
	// check without hosts; above what the list holds, the list was cut.
	ChecksNotRun      []NotRun `json:"checks_not_run,omitzero"`
	ChecksNotRunTotal int      `json:"checks_not_run_total,omitempty"`

	Hosts      []Host `json:"hosts"`
	HostsTotal int    `json:"hosts_total"`
}

type hostState struct {
	Host
	addrs map[netip.Addr]bool
}

// Recorder collects a job's run log. It is safe for concurrent use; a nil
// *Recorder records nothing.
type Recorder struct {
	mu          sync.Mutex
	tool, ver   string
	via         string
	endpoints   map[string]bool
	checks      map[string]bool
	checksTotal int
	// notRun are the hosts by check; nil until a tool said which.
	notRun      map[string]map[string]bool
	notRunKept  int
	notRunTotal int
	// notSent are the checks that could not be sent at all.
	notSent map[string]bool
	hosts   map[string]*hostState
	// overflow counts hosts past MaxHosts.
	overflow map[string]bool
	now      func() time.Time
}

// NewRecorder returns an empty recorder.
func NewRecorder() *Recorder {
	return &Recorder{endpoints: map[string]bool{}, checks: map[string]bool{}, hosts: map[string]*hostState{},
		overflow: map[string]bool{}, now: time.Now}
}

// SetTool names the tool and its version. The first name set stays (a job
// runs one tool; a helper it starts does not rename it).
func (r *Recorder) SetTool(name, version string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tool != "" {
		return
	}
	r.tool, r.ver = cleanText(name, maxToolLen), cleanText(version, maxToolLen)
}

// SetVia says how the job's traffic left (ViaDirect or ViaProxy; anything
// else is ignored).
func (r *Recorder) SetVia(via string) {
	if r == nil || (via != ViaDirect && via != ViaProxy) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.via = via
}

// AddChecks adds the ids of checks the job ran (template, rule or probe
// ids). An id that is not letters, digits and . _ : / - (at most 128) is
// not kept.
func (r *Recorder) AddChecks(ids ...string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if !checkID(id) || r.checks[id] {
			continue
		}
		r.checksTotal++
		if len(r.checks) < MaxChecks {
			r.checks[id] = true
		}
	}
}

// SetChecksTotal records how many checks the job ran when the tool knows
// the count but not every id (the kept ids still count).
func (r *Recorder) SetChecksTotal(n int) {
	if r == nil || n <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.checksTotal = max(r.checksTotal, n)
}

// AddChecksNotRun records the checks a tool sent but got no answer to, by
// host, and those it could not send at all (without hosts: that wins over
// hosts named before or after). Call it also with none: it says that the tool
// can tell. total is the
// tool's own count of pairs, when it kept fewer than it saw (0: len). A pair
// that is not usable counts in the total only, so the reader sees that the
// list is short.
func (r *Recorder) AddChecksNotRun(list []NotRun, total int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.notRun == nil {
		r.notRun, r.notSent = map[string]map[string]bool{}, map[string]bool{}
	}
	seen := 0
	for _, n := range list {
		id := strings.TrimSpace(n.Check)
		if len(n.Hosts) == 0 {
			seen++
			r.addNotSent(id)
			continue
		}
		for _, host := range n.Hosts {
			seen++
			k := Key(host)
			if r.notSent[id] || r.notRun[id][k] {
				continue
			}
			r.notRunTotal++
			if !checkID(id) || k == "" || r.notRunKept >= MaxNotRun {
				continue
			}
			if r.notRun[id] == nil {
				r.notRun[id] = map[string]bool{}
			}
			r.notRun[id][k] = true
			r.notRunKept++
		}
	}
	r.notRunTotal += max(0, total-seen)
}

// addNotSent records a check that could not be sent, in place of the hosts
// recorded for it.
func (r *Recorder) addNotSent(id string) {
	if r.notSent[id] {
		return
	}
	r.notRunTotal++
	if had := len(r.notRun[id]); had > 0 {
		r.notRunTotal, r.notRunKept = r.notRunTotal-had, r.notRunKept-had
		delete(r.notRun, id)
	}
	if !checkID(id) || r.notRunKept >= MaxNotRun {
		return
	}
	r.notSent[id] = true
	r.notRunKept++
}

// Connection records one connection opened toward host (at addr, through
// the proxy endpoint endpoint when not empty).
func (r *Recorder) Connection(host string, addr netip.Addr, endpoint string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.host(host, addr); h != nil {
		h.Connections++
	}
	if endpoint = cleanText(endpoint, 64); endpoint != "" && len(r.endpoints) < MaxEndpoints {
		r.endpoints[endpoint] = true
		r.via = ViaProxy
	}
}

// Request records one request sent to host.
func (r *Recorder) Request(host string, addr netip.Addr) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if h := r.host(host, addr); h != nil {
		h.Requests++
	}
}

// Response records the status of one answer from host (0 or a value
// outside 100-599: no answer, counted as an error).
func (r *Recorder) Response(host string, status int) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	h := r.hosts[Key(host)]
	if h == nil {
		return
	}
	switch {
	case status >= 200 && status < 300:
		h.Status.S2xx++
	case status >= 300 && status < 400:
		h.Status.S3xx++
	case status >= 400 && status < 500:
		h.Status.S4xx++
	case status >= 500 && status < 600:
		h.Status.S5xx++
	case status >= 100 && status < 200:
	default:
		h.Status.Error++
	}
}

// host returns the state of host, creating it (nil past MaxHosts or for a
// host with nothing usable), and notes the time and the address.
func (r *Recorder) host(host string, addr netip.Addr) *hostState {
	k := Key(host)
	if k == "" {
		if !addr.IsValid() {
			return nil
		}
		k = addr.Unmap().String()
	}
	h, ok := r.hosts[k]
	if !ok {
		if len(r.hosts) >= MaxHosts {
			r.overflow[k] = true
			return nil
		}
		h = &hostState{Host: Host{Host: k}, addrs: map[netip.Addr]bool{}}
		r.hosts[k] = h
	}
	now := r.now().UTC()
	if h.FirstAt.IsZero() || now.Before(h.FirstAt) {
		h.FirstAt = now
	}
	if now.After(h.LastAt) {
		h.LastAt = now
	}
	if addr.IsValid() && len(h.addrs) < MaxAddrs {
		h.addrs[addr.Unmap()] = true
	}
	if a, err := netip.ParseAddr(k); err == nil {
		h.addrs[a] = true
	}
	return h
}

// Empty reports whether nothing was recorded.
func (r *Recorder) Empty() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.hosts) == 0 && len(r.overflow) == 0 && r.checksTotal == 0 && r.notRunTotal == 0
}

// Summary is what the recorder collected, hosts ordered by name.
func (r *Recorder) Summary() Summary {
	s := Summary{V: Version, Hosts: []Host{}}
	if r == nil {
		return s
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	s.Tool, s.ToolVersion = r.tool, r.ver
	if r.via != "" {
		s.Egress = &Egress{Via: r.via}
		for e := range r.endpoints {
			s.Egress.Endpoints = append(s.Egress.Endpoints, e)
		}
		sort.Strings(s.Egress.Endpoints)
	}
	for c := range r.checks {
		s.Checks = append(s.Checks, c)
	}
	sort.Strings(s.Checks)
	s.ChecksTotal = r.checksTotal
	if r.notRun != nil {
		s.ChecksNotRun, s.ChecksNotRunTotal = make([]NotRun, 0, len(r.notRun)+len(r.notSent)), r.notRunTotal
		for id := range r.notSent {
			s.ChecksNotRun = append(s.ChecksNotRun, NotRun{Check: id})
		}
		for id, hosts := range r.notRun {
			n := NotRun{Check: id}
			for h := range hosts {
				n.Hosts = append(n.Hosts, h)
			}
			sort.Strings(n.Hosts)
			s.ChecksNotRun = append(s.ChecksNotRun, n)
		}
		sort.Slice(s.ChecksNotRun, func(i, j int) bool { return s.ChecksNotRun[i].Check < s.ChecksNotRun[j].Check })
	}
	for _, h := range r.hosts {
		out := h.Host
		for a := range h.addrs {
			out.Addrs = append(out.Addrs, a.String())
		}
		sort.Strings(out.Addrs)
		s.Hosts = append(s.Hosts, out)
	}
	sort.Slice(s.Hosts, func(i, j int) bool { return s.Hosts[i].Host < s.Hosts[j].Host })
	s.HostsTotal = len(r.hosts) + len(r.overflow)
	return s
}

// Metadata is the result metadata of what the recorder collected (nil when
// it recorded nothing).
func (r *Recorder) Metadata() map[string]any {
	if r.Empty() {
		return nil
	}
	return map[string]any{MetaRunLog: r.Summary()}
}

// Key is the form a host is kept under: lower case, no brackets, no
// trailing dot, an address in its canonical form; "" when it is not a
// usable host name or address.
func Key(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.Trim(strings.TrimSpace(host), "[]")), ".")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	if h == "" || len(h) > maxHostLen {
		return ""
	}
	for _, c := range h {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
		case c > unicode.MaxASCII && unicode.IsLetter(c):
		default:
			return ""
		}
	}
	return h
}

func checkID(s string) bool {
	if s == "" || len(s) > maxCheckLen {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.', c == '_', c == ':', c == '/', c == '-':
		default:
			return false
		}
	}
	return true
}

// cleanText bounds s (cut on a rune boundary) and drops control characters.
func cleanText(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8Start(s[n]) {
		n--
	}
	return s[:n]
}

func utf8Start(b byte) bool { return b&0xC0 != 0x80 }

type ctxKey struct{}

// WithRecorder returns ctx carrying r: the job's tools and the sensor core
// record into it.
func WithRecorder(ctx context.Context, r *Recorder) context.Context {
	return context.WithValue(ctx, ctxKey{}, r)
}

// FromContext returns the job's recorder, or nil.
func FromContext(ctx context.Context) *Recorder {
	r, _ := ctx.Value(ctxKey{}).(*Recorder)
	return r
}

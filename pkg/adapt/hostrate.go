package adapt

import (
	"context"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/openctemio/contract/edgeprotect"
)

// HostRate is one task's per-host rate controller: additive increase,
// multiplicative decrease (AIMD) on each destination host, with a breaker
// per host. Its state belongs to one task: a forwarder creates it and drops
// it with the task. A task that joins the sensor-wide SensorRate (Share)
// also shares the host's rate with the sensor's other tasks, and the
// Retry-After and edge-block cooldowns with its own tenant's tasks only:
// nothing a host taught one tenant's task reaches another tenant's.
//
// Signals: a connection or an answer is health; 429 and 503 (with their
// Retry-After) are congestion; a timeout, a refused connection on a port
// that answered before, a failed TLS handshake and a reset from a host that
// never accepted a connection are failures; a reset on a connection the host
// accepted refuses that request (resetRefusal); a run of 403 answers after
// other answers, or of such resets, is a block. The rate never goes above
// the ceiling the caller gives (Ceiling of every limit) and never below
// TargetRate.Floor (or the ceiling, when that is lower).
//
// Whose evidence opens a breaker: only what the task's tool itself met.
// Push-back the forwarder read on the tool's own HTTP answers (429, 503, a
// block page), or failures of the tool's own connections, open it as
// before. A signal of the task's canary (Event.Probe) lowers the rate and
// never opens a breaker by itself: a host that recognizes the canary could
// otherwise end its own scan by answering only that one request. The
// canary's push-back opens the breaker together with connection-level
// evidence from the tool's traffic (CorroborateFailures failed or reset
// connections of the tool within CorroborateWindow of it), which is what a
// host that throttles HTTPS shows on tunnels nobody reads. HostStat.OpenedBy
// records which evidence opened a breaker.
//
// A host the controller cannot cover (the breaker refused connections to
// it, it kept pushing back at the floor, or it blocked the scan) is a
// coverage gap: the task completes and reports it (Gaps), it is not read
// as "no findings".
//
// The address names are reached at (AcquireAddr, ReportAddr) has a rate and
// nothing else. One address commonly serves many unrelated sites (a CDN
// edge, shared hosting, an ingress), and what one of them answers says
// nothing about the others: push-back, a block or challenge page, a
// Retry-After and failed connections reported for an address lower that
// address's rate (never below the floor, and it recovers on clean windows
// like any rate) and do nothing more. They open no breaker, start no
// cooldown, hold no request and make no gap. Breakers, cooldowns and
// Retry-After holds exist per host name only.
type HostRate struct {
	b       TargetRateBounds
	ceiling float64
	floor   float64

	// now and jitter are replaced in tests.
	now    func() time.Time
	jitter func() float64
	// OnChange, when set, receives every rate or breaker change (called
	// without the controller's lock held).
	OnChange func(Change)

	mu       sync.Mutex
	hosts    map[string]*hostState
	overflow *hostState

	// shared is the sensor-wide state the task joined (Share; nil: the
	// task paces itself alone), tenant the organization of its job.
	shared *SensorRate
	tenant string
	// budget is the per-host budget the ceiling came from (SetBudget), for
	// the summary; canary what the task's canary saw (SetCanary).
	budget  *HostBudget
	canary  *CanarySummary
	limited string
}

// SetLimited records why the task's pacing is limited (a PacingLimited
// value), for the Summary.
func (c *HostRate) SetLimited(why string) {
	c.mu.Lock()
	c.limited = why
	c.mu.Unlock()
}

// SetBudget records the per-host budget the controller's ceiling came from,
// so the task's Summary states it. It does not move the ceiling.
func (c *HostRate) SetBudget(b HostBudget) {
	c.mu.Lock()
	c.budget = &b
	c.mu.Unlock()
}

// SetCanary records what the task's canary saw, for the Summary.
func (c *HostRate) SetCanary(s CanarySummary) {
	c.mu.Lock()
	c.canary = &s
	c.mu.Unlock()
}

// Share makes the task share target state with every other task of the
// sensor (SensorRate): the host's rate (fair share per tenant), the
// tenant's Retry-After and cooldowns. tenant is the organization of the
// task's job ("" on a sensor of one organization). Call it before the
// first Acquire.
func (c *HostRate) Share(s *SensorRate, tenant string) {
	c.mu.Lock()
	c.shared, c.tenant = s, tenant
	c.mu.Unlock()
}

// Signal is what one connection or answer said about its host.
type Signal int

const (
	// Connected: a connection was established.
	Connected Signal = iota + 1
	// Answered: the host answered (an HTTP response other than 403, 429
	// or 503, or a tunnel that ended cleanly after the host sent data).
	Answered
	// Congested: 429 or 503 (Event.RetryAfter set when the host sent one).
	Congested
	// Forbidden: a 403 answer.
	Forbidden
	// Failed: a reset, a timeout, a refused connection on a port that
	// answered before, or a failed TLS handshake (Event.Reason says which).
	Failed
)

// Event is one signal about a host.
type Event struct {
	Signal     Signal
	Reason     string
	RetryAfter time.Duration
	// Edge is the edge protection verdict of the answer (zero: none was
	// made). On a Forbidden event whose verdict stops the request (a
	// vendor challenge or block page) the host is a block from its first
	// answer: the vendor marker is evidence a bare 403 is not.
	Edge edgeprotect.Verdict
	// Opaque marks an Answered signal that only says bytes came back on a
	// tunnel the sender could not read (HTTPS passed through): the host is
	// alive, but what it answered is unknown, so it does not end a run of
	// push-back answers.
	Opaque bool
	// Probe marks a signal from the task's own canary request (Canary): a
	// plain GET of the origin, which the host can tell from the tool's
	// requests. Push-back on it lowers the host's rate; it opens the
	// breaker only together with failures of the tool's own connections
	// (corroborate), and its Retry-After is counted, never waited out by
	// the tool's connections. An ordinary answer to it ends the canary's
	// run of push-back and nothing else.
	Probe bool
}

// Reasons of an Event and of a Change.
const (
	ReasonTimeout    = "timeout"
	ReasonReset      = "reset"
	ReasonRefused    = "refused"
	ReasonTLS        = "tls_handshake"
	ReasonHTTP429    = "http_429"
	ReasonHTTP503    = "http_503"
	ReasonBlocked    = "blocked"
	ReasonCleanRun   = "clean_window"
	ReasonSlowStart  = "slow_start"
	ReasonOpened     = "breaker_open"
	ReasonHalfOpen   = "breaker_half_open"
	ReasonClosed     = "breaker_closed"
	ReasonGaveUp     = "breaker_gave_up"
	ReasonRetryAfter = "retry_after"
	// ReasonThrottled: a run of push-back answers with no ordinary answer
	// between them opened the host's breaker.
	ReasonThrottled = "throttled"
)

// Gap reasons: why a host's coverage is incomplete.
const (
	// GapBreakerOpen: the host stopped answering and the breaker refused
	// connections to it (or gave it up).
	GapBreakerOpen = "breaker_open"
	// GapRateFloor: the host kept pushing back at the lowest rate, or asked
	// to wait longer than a connection can be held.
	GapRateFloor = "rate_floor"
	// GapBlocked: the host answered with a block (a run of 403s).
	GapBlocked = "blocked"
	// GapProxyUnavailable: the job's proxy pool could not carry a
	// connection toward the host (every endpoint down or refusing our
	// credentials, or the proxy's rules refused the destination), so part
	// of the host was never scanned. It says nothing about the host.
	GapProxyUnavailable = "proxy_unavailable"
	// GapSlotsFull: the sensor's own per-host bound refused a connection:
	// every connection slot of the host's budget (or of the address it is
	// reached at, which other names of the task may share) stayed held by
	// connections with a request in flight for the whole wait, so a
	// request of the tool never left and part of the host was not scanned.
	// It says nothing about the host: it is the sensor's limit, never the
	// host pushing back, and it does not hold the host's findings. The run
	// is partial; the target keeps the outcome the tool gave it, and the
	// gap alone marks the host not covered.
	GapSlotsFull = "slots_full"
	// GapChecksUnanswered: more checks got no answer from the host than the
	// run log lists (runlog.MaxNotRun), so the host counts as not covered
	// instead. Like GapSlotsFull it changes no target's outcome.
	GapChecksUnanswered = "checks_unanswered"
)

// GapDetailSlotsFull is the detail of the GapSlotsFull gap.
const GapDetailSlotsFull = "a connection was refused: every connection slot of the host's budget stayed in use"

// Evidence that opened a host's breaker (HostStat.OpenedBy).
const (
	// EvidenceToolHTTP: push-back or a block the forwarder read on the
	// tool's own HTTP answers (429, 503, a run of 403, a vendor's page).
	EvidenceToolHTTP = "tool_http"
	// EvidenceToolConnection: failures of the tool's own connections
	// (timeouts, refused connections, failed TLS handshakes, resets).
	EvidenceToolConnection = "tool_connection"
	// EvidenceCanaryAndConnection: push-back on the canary's request
	// together with failures of the tool's own connections.
	EvidenceCanaryAndConnection = "canary_and_tool_connection"
)

// Gap is one host whose coverage is incomplete, and why.
type Gap struct {
	Host   string `json:"host"`
	Reason string `json:"reason"`
	Detail string `json:"detail,omitempty"`
	// Edge and Vendor say that an edge protection (a WAF or CDN) stopped the
	// task: Edge is "challenged" or "blocked" (edgeprotect.State), Vendor the
	// vendor. Additive: older receivers ignore them and still see Reason
	// "blocked".
	Edge   string `json:"edge,omitempty"`
	Vendor string `json:"vendor,omitempty"`
	// Cause and Cert say what a recheck of a breaker_open host found
	// (pkg/tlsprobe): Cause is one of the GapCause values, Cert a problem of
	// the certificate the host served (GapCert values, "" when it is fine or
	// none was seen). Additive: older receivers ignore them and still see
	// Reason "breaker_open".
	Cause string `json:"cause,omitempty"`
	Cert  string `json:"cert,omitempty"`
	// Observed marks a throttled gap that is an observation only: the
	// task's canary was answered with rate limits (429, 503) on a host
	// whose connections nobody reads, the host's breaker stayed closed and
	// the scan went on at a lower rate. What the tool was answered there
	// may have been the limit, not the application. Additive.
	Observed bool `json:"observed,omitempty"`
}

// Gap causes: what a recheck of a host the breaker gave up found.
const (
	// GapCauseHTTPReset: the host accepts the connection (and completes the
	// TLS handshake) but resets or closes it on every HTTP request. The
	// host is up; it refuses the scanner's requests (it may block the
	// scanner's address, or its backend is down).
	GapCauseHTTPReset = "http_reset"
	// GapCauseReset: the host accepts connections, then resets them; which
	// layer (the TLS handshake or the HTTP request) was not seen.
	GapCauseReset = "reset"
	// GapCauseTLSFailed: the host accepts the connection but the TLS
	// handshake fails.
	GapCauseTLSFailed = "tls_failed"
	// GapCauseRefused: the host refuses the connection (the port is closed).
	GapCauseRefused = "refused"
	// GapCauseNoAnswer: no answer at all (filtered, down, or no path).
	GapCauseNoAnswer = "no_answer"
	// GapCauseAnswered: the host answered the recheck; it failed the tool's
	// requests only for a while.
	GapCauseAnswered = "answered"
)

// Certificate problems a recheck saw (Gap.Cert).
const (
	GapCertExpired      = "expired"
	GapCertNotYetValid  = "not_yet_valid"
	GapCertNameMismatch = "name_mismatch"
	GapCertSelfSigned   = "self_signed"
)

// Change is one move of a host's rate or breaker.
type Change struct {
	Host   string  `json:"host"`
	From   float64 `json:"from"`
	To     float64 `json:"to"`
	Reason string  `json:"reason"`
}

// Summary is a task's target-rate outcome, for its result and its log.
type Summary struct {
	Ceiling float64 `json:"ceiling"`
	Floor   float64 `json:"floor"`
	Start   float64 `json:"start"`
	// Min is the lowest rate any host reached; Final the lowest rate a
	// host ended at.
	Min   float64 `json:"min"`
	Final float64 `json:"final"`
	Hosts int     `json:"hosts"`
	// Throttled hosts were slowed at least once; Unreachable hosts were
	// given up by their breaker.
	Throttled   int `json:"hosts_throttled"`
	Unreachable int `json:"hosts_unreachable"`
	// Gaps lists at most TargetRate.MaxGaps hosts; GapsTotal counts all.
	Gaps      []Gap `json:"gaps,omitempty"`
	GapsTotal int   `json:"gaps_total,omitempty"`
	// Budget is the per-host budget the task ran under (nil: the caller
	// gave only a ceiling). Additive, as every member below: an older
	// receiver ignores them.
	Budget *HostBudget `json:"budget,omitempty"`
	// Backoffs counts the times a host's rate was lowered, CircuitOpens the
	// times a host's breaker opened (or gave the host up), over all hosts.
	Backoffs     int `json:"backoffs,omitempty"`
	CircuitOpens int `json:"circuit_opens,omitempty"`
	// HostStats lists the hosts that were slowed or whose breaker opened
	// (at most TargetRate.MaxGaps, by name); HostStatsTotal counts all.
	HostStats      []HostStat `json:"host_stats,omitempty"`
	HostStatsTotal int        `json:"host_stats_total,omitempty"`
	// Canary is what the task's canary requests saw (nil: none ran).
	Canary *CanarySummary `json:"canary,omitempty"`
	// Limited says that the budget is enforced only in part for this task,
	// and why ("": a forwarder was in the path): one of the PacingLimited
	// values.
	Limited string `json:"pacing_limited,omitempty"`
}

// Why a task's pacing is limited (Summary.Limited).
const (
	// PacingLimitedNoForwarder: the task's network is not confined, so
	// nothing is in the path of the tool's connections. The tool's own
	// flags, derived from the budget, are the only enforcement; nothing
	// reads what the hosts answer, so there is no back-off and no canary.
	PacingLimitedNoForwarder = "no_forwarder"
)

// HostStat is one host's pacing outcome: where its rate ended, how often it
// was lowered and its breaker opened, and the push-back signals counted. It
// holds numbers only, never anything the host sent.
type HostStat struct {
	Host string `json:"host"`
	// Rate is the rate the host ended at, Min the lowest it reached.
	Rate float64 `json:"rate"`
	Min  float64 `json:"min"`
	// Backoffs and CircuitOpens are as in Summary, for this host.
	Backoffs     int `json:"backoffs,omitempty"`
	CircuitOpens int `json:"circuit_opens,omitempty"`
	// HTTP429 and HTTP503 count those answers; Resets and Timeouts the
	// connections the host reset or left unanswered; RetryAfterSeconds is
	// the longest Retry-After it asked for.
	HTTP429           int `json:"http_429,omitempty"`
	HTTP503           int `json:"http_503,omitempty"`
	Resets            int `json:"resets,omitempty"`
	Timeouts          int `json:"timeouts,omitempty"`
	RetryAfterSeconds int `json:"retry_after_seconds,omitempty"`
	// CanaryPushback counts the rate-limit answers (429, 503, a vendor's
	// rate-limit page) the task's canary got from the host.
	CanaryPushback int `json:"canary_pushback,omitempty"`
	// OpenedBy is the evidence that last opened the host's breaker (an
	// Evidence value; "": it never opened).
	OpenedBy string `json:"opened_by,omitempty"`
	// Address marks an entry that is the address several of the task's
	// host names are reached at, not a host a target names.
	Address bool `json:"address,omitempty"`
}

// ErrHostUnavailable is the error of a connection the breaker refused.
var ErrHostUnavailable = errors.New("adapt: host is backed off")

type breaker int

const (
	closed breaker = iota
	open
	halfOpen
	down
)

type hostState struct {
	name      string
	lim       *rate.Limiter
	rate      float64
	ssthresh  float64
	slowStart bool

	windowEnd    time.Time
	lastDecrease time.Time
	oks, bad     int

	fails       int
	brk         breaker
	trips       int
	openUntil   time.Time
	probeAt     time.Time
	probing     bool
	notBefore   time.Time
	floorStrike int
	answered    bool
	// connected: the host accepted a connection in this task. A reset on
	// a connection it accepted refuses that request (resetRefusal); it is
	// not the host going away.
	connected bool
	run403    int
	// runReset counts resets in a row from a host that accepted
	// connections (resetRefusal).
	runReset  int
	openPorts []int
	// deadPorts are the ports that never accepted a connection and whose
	// dials got no answer (deadport.go).
	deadPorts map[int]*deadPort

	min       float64
	throttled bool
	gap       string
	gapDetail string
	gapEdge   string
	gapVendor string
	gapCause  string
	// tripReason is the failure reason of the breaker's last trip.
	tripReason string

	// congRun counts push-back answers with no ordinary HTTP answer
	// between them, at most one per TargetRate.ThrottleSpacing;
	// lastCong is when the last one was counted.
	congRun  int
	lastCong time.Time
	// alias: the state is the address some of the task's names are reached
	// at, and no target names it as a host (AcquireAddr, ReportAddr). Only
	// its rate is used (addrSignal): it has no breaker, hold or gap.
	alias bool
	// probeRun counts the canary's push-back signals with no ordinary
	// answer to the canary between them; lastProbePush is when the last one
	// came and probeGap the gap it stands for. probeServed: the host
	// answered the canary ordinarily before.
	probeRun      int
	lastProbePush time.Time
	probeGap      string
	probeServed   bool
	// probeLimits counts the canary's rate-limit answers (429, 503) and
	// limitRun those in a row with no ordinary answer between them;
	// observed: such a run made the host a throttled gap (observeThrottle).
	probeLimits, limitRun int
	observed              bool
	// connFails counts failures of the tool's own connections no further
	// apart than CorroborateWindow; lastConnFail is when the last one came.
	connFails    int
	lastConnFail time.Time
	// openedBy is the evidence of the breaker's last trip.
	openedBy string
	// Counters of the host's pacing outcome (HostStat).
	backoffs, circuitOpens int
	n429, n503             int
	nReset, nTimeout       int
	maxRetryAfter          time.Duration
}

// count adds one push-back or failure signal to the host's counters.
func (h *hostState) count(reason string, retryAfter time.Duration) {
	switch reason {
	case ReasonHTTP429:
		h.n429++
	case ReasonHTTP503:
		h.n503++
	case ReasonReset:
		h.nReset++
	case ReasonTimeout:
		h.nTimeout++
	}
	h.maxRetryAfter = max(h.maxRetryAfter, retryAfter)
}

// throttleDetail is the detail of a throttled gap: counts only.
func (h *hostState) throttleDetail() string {
	parts := []string{"throttled by target:"}
	add := func(k string, n int) {
		if n > 0 {
			parts = append(parts, fmt.Sprintf("%s=%d", k, n))
		}
	}
	add("429", h.n429)
	add("503", h.n503)
	add("resets", h.nReset)
	add("timeouts", h.nTimeout)
	add("canary_pushback", h.probeLimits)
	if h.maxRetryAfter > 0 {
		parts = append(parts, "retry_after="+h.maxRetryAfter.Round(time.Second).String())
	}
	parts = append(parts, fmt.Sprintf("backoffs=%d", h.backoffs), fmt.Sprintf("circuit_opens=%d", h.circuitOpens))
	if h.openedBy != "" {
		parts = append(parts, "opened_by="+h.openedBy)
	}
	return strings.Join(parts, " ")
}

// NewHostRate returns the controller of one task with the given ceiling
// (Ceiling of every limit that applies; zero or less: the default).
func NewHostRate(ceiling float64) *HostRate {
	b := TargetRate
	if ceiling <= 0 {
		ceiling = b.DefaultCeiling
	}
	return &HostRate{b: b, ceiling: ceiling, floor: math.Min(b.Floor, ceiling),
		now: time.Now, jitter: rand.Float64, hosts: map[string]*hostState{}}
}

// Ceiling is the rate the controller never exceeds.
func (c *HostRate) Ceiling() float64 { return c.ceiling }

func (c *HostRate) start() float64 {
	return math.Max(c.floor, c.ceiling*c.b.StartFraction)
}

// state returns host's state (created on first use; past MaxHosts every
// new host shares one state). Called with c.mu held.
func (c *HostRate) state(host string, now time.Time) *hostState {
	return c.stateOf(host, now, false)
}

// stateOf is state for a host a target names (alias false) or for the
// address names are reached at (alias true). A state both use is a host.
func (c *HostRate) stateOf(host string, now time.Time, alias bool) *hostState {
	if h, ok := c.hosts[host]; ok {
		if !alias {
			h.alias = false
		}
		return h
	}
	h := c.newHost(host, now)
	if h != c.overflow && alias {
		h.alias = true
	}
	return h
}

func (c *HostRate) newHost(host string, now time.Time) *hostState {
	if len(c.hosts) >= c.b.MaxHosts {
		if c.overflow == nil {
			c.overflow = c.newState("*", now)
		}
		return c.overflow
	}
	h := c.newState(host, now)
	c.hosts[host] = h
	return h
}

func (c *HostRate) newState(host string, now time.Time) *hostState {
	r := c.start()
	return &hostState{name: host, rate: r, ssthresh: c.ceiling, slowStart: r < c.ceiling, min: r,
		lim: rate.NewLimiter(rate.Limit(r), 1), windowEnd: now.Add(c.b.Window)}
}

// Acquire waits until a connection (or a request) to host may start, bounded
// by ctx. It returns ErrHostUnavailable when the host's breaker is open or
// the host asked to wait longer than TargetRate.HoldMax.
func (c *HostRate) Acquire(ctx context.Context, host string) error {
	return c.acquire(ctx, host)
}

// AcquireAddr waits for the rate of the address a host is dialed at (addr:
// the address in canonical form, CanonicalHost): every name of the task
// that is reached at one address shares that address's rate, besides its
// own. Only the rate: it never refuses a connection. An address has no
// breaker, no Retry-After hold and no cooldown, also when a target names
// that address as a host and that host's own breaker is open (the names
// reached there are other sites). A caller acquires the name first, then
// the address; for a host that is itself that address the two are one
// state and one call is enough. The error is the context's.
func (c *HostRate) AcquireAddr(ctx context.Context, addr string) error {
	c.mu.Lock()
	now := c.now()
	h := c.stateOf(addr, now, true)
	var ch []Change
	c.advance(h, now, &ch)
	lim := h.lim
	shared, tenant := c.shared, c.tenant
	c.mu.Unlock()
	c.emit(ch)
	if err := lim.Wait(ctx); err != nil {
		return err
	}
	if shared != nil {
		// The tenant joins the address's sensor-wide rate. A cooldown or a
		// Retry-After a host of that name set is that host's, not the
		// address's: neither is read here.
		shared.admit(tenant, addr, c.ceiling)
		return shared.wait(ctx, tenant, addr)
	}
	return nil
}

// AcquireProbe asks whether the task's canary request to host may go now.
// It never waits and never opens or half-opens the breaker: it returns
// ErrHostUnavailable while the host's breaker is open (or the host was
// given up), while the host asked to wait (Retry-After) and during a
// cooldown, and the canary then tries again later. Once the breaker's open
// time is over the canary's request goes out, and an ordinary answer to it
// closes the breaker (probeSignal): health is evidence the canary may give,
// only push-back needs the tool's own traffic to confirm it. Otherwise it takes a token of the host's rate when
// one is free and lets the request go either way: a tool that keeps the
// rate's queue full (when the host was slowed to a request a second, a
// queue of eight is eight seconds) would otherwise silence the one request
// that reads what the host answers. The canary sends at most one request
// every CanaryPace.FailInterval, so that is the most it adds to the rate.
func (c *HostRate) AcquireProbe(_ context.Context, host string) error {
	c.mu.Lock()
	now := c.now()
	h := c.state(host, now)
	var ch []Change
	c.advance(h, now, &ch)
	held := h.brk == down || (h.brk == open && now.Before(h.openUntil)) || now.Before(h.notBefore)
	if !held && c.shared != nil {
		cool, nb := c.shared.admit(c.tenant, host, c.ceiling)
		held = !cool.until.IsZero() || now.Before(nb)
	}
	lim := h.lim
	c.mu.Unlock()
	c.emit(ch)
	if held {
		return fmt.Errorf("%w: %s is backed off; the canary waits", ErrHostUnavailable, host)
	}
	_ = lim.Allow()
	return nil
}

func (c *HostRate) acquire(ctx context.Context, host string) error {
	c.mu.Lock()
	now := c.now()
	h := c.state(host, now)
	var ch []Change
	c.advance(h, now, &ch)
	switch h.brk {
	case down:
		c.lose(h, GapBreakerOpen, "the host stopped answering")
		trips := h.trips // read under the lock: another request may trip the breaker
		c.mu.Unlock()
		c.emit(ch)
		return fmt.Errorf("%w: %w: %s gave up after %d breaker trips", ErrHostUnavailable, ErrGivenUp, host, trips)
	case open:
		if now.Before(h.openUntil) {
			c.lose(h, GapBreakerOpen, "the host stopped answering")
			left := h.openUntil.Sub(now).Round(time.Second)
			c.mu.Unlock()
			c.emit(ch)
			return fmt.Errorf("%w: %s breaker open for %s", ErrHostUnavailable, host, left)
		}
		h.brk, h.probing, h.probeAt = halfOpen, true, now
		ch = append(ch, Change{Host: h.name, From: h.rate, To: h.rate, Reason: ReasonHalfOpen})
	case halfOpen:
		if h.probing && now.Sub(h.probeAt) < c.b.ProbeTimeout {
			c.lose(h, GapBreakerOpen, "the host stopped answering")
			c.mu.Unlock()
			c.emit(ch)
			return fmt.Errorf("%w: %s breaker half-open, probe in flight", ErrHostUnavailable, host)
		}
		h.probing, h.probeAt = true, now
	}
	wait := h.notBefore.Sub(now)
	shared, tenant := c.shared, c.tenant
	if shared != nil {
		cool, nb := shared.admit(tenant, host, c.ceiling)
		if !cool.until.IsZero() {
			if cool.edge.State.Stops() {
				c.setEdgeGap(h, cool.edge)
			} else {
				c.setGap(h, GapBlocked, cool.detail)
			}
			c.mu.Unlock()
			c.emit(ch)
			return fmt.Errorf("%w: %s blocked the scan (%s); left alone for %s", ErrHostUnavailable, host, cool, cool.until.Sub(now).Round(time.Second))
		}
		if d := nb.Sub(now); d > wait {
			wait = d
		}
	}
	if wait > c.b.HoldMax {
		c.lose(h, GapRateFloor, "the host asked to wait "+wait.Round(time.Second).String())
		c.mu.Unlock()
		c.emit(ch)
		return fmt.Errorf("%w: %s asked to retry after %s", ErrHostUnavailable, host, wait.Round(time.Second))
	}
	lim := h.lim
	c.mu.Unlock()
	c.emit(ch)
	if wait > 0 {
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	if err := lim.Wait(ctx); err != nil {
		return err
	}
	if shared != nil {
		return shared.wait(ctx, tenant, host)
	}
	return nil
}

// Report feeds one signal about host to the controller.
func (c *HostRate) Report(host string, e Event) { c.report(host, e, false) }

// ReportAddr feeds one signal to the state of the address a host was
// dialed at (AcquireAddr): what a host answered on one of its names slows
// every name of the task that is reached at the same address, and does
// nothing else to them (addrSignal).
func (c *HostRate) ReportAddr(addr string, e Event) { c.report(addr, e, true) }

// addrSignal handles a signal reported for an address (ReportAddr), from
// the tool's connections or from the canary. Health counts toward the
// address's clean window; push-back (429, 503, a vendor's page, a
// Retry-After), a block and a failed connection lower the address's rate,
// at most once per window and never below the floor. A reset of one of the
// tool's connections at an address that accepted connections refuses one
// request, as it does for a host (resetRefusal): it is counted and does
// not lower the rate. Nothing here opens a breaker, sets a hold, starts a
// cooldown or makes a gap: the names of one address are separate sites,
// and one of them must not be able to stop the others. Called with c.mu
// held.
func (c *HostRate) addrSignal(h *hostState, now time.Time, e Event, ch *[]Change) {
	slow := func(reason string) {
		h.bad++
		c.lower(h, now, reason, ch)
		if c.shared != nil {
			c.shared.congested(c.tenant, h.name, 0)
		}
	}
	switch e.Signal {
	case Connected:
		h.oks++
		h.connected = true
	case Answered:
		h.oks++
		h.answered = true
		if c.shared != nil {
			c.shared.healthy(c.tenant, h.name)
		}
	case Congested:
		h.count(e.Reason, min(e.RetryAfter, c.b.RetryAfterMax))
		slow(e.Reason)
	case Forbidden:
		// A bare 403 of the tool's is an ordinary answer about one path; a
		// vendor's block or challenge page, and a 403 to the canary, slow
		// the address.
		if e.Edge.State.Stops() || e.Probe {
			slow(ReasonBlocked)
		}
	case Failed:
		h.count(e.Reason, 0)
		if e.Reason == ReasonReset && !e.Probe && (h.answered || h.connected) {
			return
		}
		slow(e.Reason)
	}
}

func (c *HostRate) report(host string, e Event, alias bool) {
	c.mu.Lock()
	now := c.now()
	h := c.stateOf(host, now, alias)
	var ch []Change
	c.advance(h, now, &ch)
	if alias {
		c.addrSignal(h, now, e, &ch)
		c.mu.Unlock()
		c.emit(ch)
		return
	}
	if e.Probe {
		c.probeSignal(h, now, e, &ch)
		c.mu.Unlock()
		c.emit(ch)
		return
	}
	switch e.Signal {
	case Connected:
		// A connection after failures is evidence enough to close a
		// half-open breaker; it does not clear the failure count (a host
		// that accepts and then resets every connection is a block after
		// BlockRun resets, resetRefusal).
		h.oks++
		h.connected = true
		c.close(h, &ch)
	case Answered:
		h.oks++
		h.fails, h.run403, h.runReset, h.answered = 0, 0, 0, true
		if !e.Opaque {
			// An ordinary HTTP answer ends a run of push-back; bytes on a
			// tunnel nobody read may have been more push-back.
			h.congRun = 0
		}
		c.close(h, &ch)
		if c.shared != nil {
			c.shared.answered(c.tenant, host)
		}
	case Congested:
		// The host is alive, only busy: a probe that got this closes the
		// breaker, and the rate comes down.
		h.bad++
		h.fails = 0
		h.count(e.Reason, min(e.RetryAfter, c.b.RetryAfterMax))
		c.close(h, &ch)
		if e.RetryAfter > 0 {
			nb := now.Add(min(e.RetryAfter, c.b.RetryAfterMax))
			if nb.After(h.notBefore) {
				h.notBefore = nb
			}
		}
		c.decrease(h, now, e.Reason, &ch)
		c.throttled(h, now, &ch)
		if c.shared != nil {
			c.shared.congested(c.tenant, host, e.RetryAfter)
		}
	case Forbidden:
		h.fails = 0
		c.close(h, &ch)
		if e.Edge.State.Stops() {
			// A vendor challenge or block page: the edge, not the service,
			// answered, and it will keep answering. No run of 403s is
			// needed, and none is expected of a first request.
			h.run403 = 0
			h.bad++
			c.setEdgeGap(h, e.Edge)
			c.decrease(h, now, ReasonBlocked, &ch)
			c.trip(h, now, ReasonBlocked, EvidenceToolHTTP, &ch)
			if c.shared != nil {
				c.shared.block(c.tenant, host, e.Edge, "")
			}
			break
		}
		if !h.answered {
			break
		}
		h.run403++
		if h.run403 >= c.b.BlockRun {
			h.run403 = 0
			h.bad++
			detail := fmt.Sprintf("%d consecutive 403 answers", c.b.BlockRun)
			c.setGap(h, GapBlocked, detail)
			c.decrease(h, now, ReasonBlocked, &ch)
			c.trip(h, now, ReasonBlocked, EvidenceToolHTTP, &ch)
			if c.shared != nil {
				c.shared.block(c.tenant, host, edgeprotect.Verdict{}, detail)
			}
		}
	case Failed:
		h.count(e.Reason, 0)
		// A failure of one of the tool's own connections: connection-level
		// evidence, which may confirm what the canary was answered.
		if now.Sub(h.lastConnFail) > c.b.CorroborateWindow {
			h.connFails = 0
		}
		h.connFails++
		h.lastConnFail = now
		if e.Reason == ReasonReset && (h.answered || h.connected) {
			c.resetRefusal(h, now, &ch)
		} else {
			h.bad++
			h.fails++
			c.decrease(h, now, e.Reason, &ch)
			if h.brk == halfOpen || (h.brk == closed && h.fails >= c.b.BreakerFailures) {
				c.trip(h, now, e.Reason, EvidenceToolConnection, &ch)
			}
		}
		c.corroborate(h, now, &ch)
	}
	c.mu.Unlock()
	c.emit(ch)
}

// probeSignal handles a signal of the task's canary request. Push-back
// lowers the host's rate (as push-back on the tool's requests does) and is
// remembered; it opens the breaker only when the tool's own connections
// fail too (corroborate). The canary's Retry-After is counted for the
// outcome and is not waited out by the tool's connections, and nothing here
// starts a cooldown of the host for the tenant's other tasks: one request
// the host can recognize must not be enough to stop a scan.
// Called with c.mu held.
func (c *HostRate) probeSignal(h *hostState, now time.Time, e Event, ch *[]Change) {
	push := func(gap, reason string) {
		h.bad++
		c.lower(h, now, reason, ch)
		h.probeRun++
		h.lastProbePush, h.probeGap = now, gap
		if c.shared != nil {
			c.shared.congested(c.tenant, h.name, 0)
		}
		c.corroborate(h, now, ch)
	}
	switch e.Signal {
	case Answered:
		h.oks++
		h.probeRun, h.limitRun, h.probeServed = 0, 0, true
		if h.brk == halfOpen || (h.brk == open && !now.Before(h.openUntil)) {
			// The open time is over and the host answers: the breaker
			// closes, as it does on an answer to the tool's own probe.
			h.brk, h.probing, h.fails = closed, false, 0
			*ch = append(*ch, Change{Host: h.name, From: h.rate, To: h.rate, Reason: ReasonClosed})
		}
	case Congested:
		h.count(e.Reason, min(e.RetryAfter, c.b.RetryAfterMax))
		push(GapThrottled, e.Reason)
		c.observeThrottle(h)
	case Forbidden:
		// A vendor's challenge or block page, or a 403 to a request the
		// host served before.
		push(GapBlocked, ReasonBlocked)
	case Failed:
		h.count(e.Reason, 0)
		if !h.probeServed {
			// A host that never answered the canary: nothing was taken
			// away, so it is no push-back; the rate comes down all the same.
			h.bad++
			c.lower(h, now, e.Reason, ch)
			return
		}
		push(GapThrottled, e.Reason)
	}
}

// observeThrottle counts one rate-limit answer (429, 503, a vendor's
// rate-limit page) to the canary. ObservedRun of them with no ordinary
// answer to the canary between them make the host a throttled gap that is
// an observation (Gap.Observed): the host limits requests on connections
// nobody reads, so what the tool was answered there may be the limit and
// not the application, and the result must say so. Nothing else follows
// from it: the breaker stays as it is, no connection is refused or held,
// and the scan of the host goes on at its lowered rate. Called with c.mu
// held.
func (c *HostRate) observeThrottle(h *hostState) {
	h.probeLimits++
	h.limitRun++
	if h.limitRun < c.b.ObservedRun || h.observed {
		return
	}
	h.observed = true
	c.setGap(h, GapThrottled, "")
}

// corroborate opens the host's breaker when the canary's push-back and
// failures of the tool's own connections came together: the canary's last
// answer was push-back, no longer than CorroborateWindow ago, and
// CorroborateFailures of the tool's connections failed within that window.
// Either alone does not: the canary alone never opens a breaker, and the
// tool's failures alone open it by their own rules (BreakerFailures,
// resetRefusal). Called with c.mu held.
func (c *HostRate) corroborate(h *hostState, now time.Time, ch *[]Change) {
	if h.probeRun == 0 || now.Sub(h.lastProbePush) > c.b.CorroborateWindow {
		return
	}
	if h.connFails < c.b.CorroborateFailures || now.Sub(h.lastConnFail) > c.b.CorroborateWindow {
		return
	}
	if h.brk == open || h.brk == down {
		return
	}
	n := h.connFails
	h.connFails, h.probeRun = 0, 0
	gap := h.probeGap
	if gap == "" {
		gap = GapThrottled
	}
	detail := ""
	if gap == GapBlocked {
		detail = fmt.Sprintf("the canary's request was refused and %d of the tool's connections failed", n)
	}
	c.setGap(h, gap, detail)
	c.trip(h, now, ReasonThrottled, EvidenceCanaryAndConnection, ch)
}

// throttled counts one push-back answer toward the host's run of them (at
// most one per ThrottleSpacing, so the answers to one burst count once).
// ThrottleRun of them with no ordinary HTTP answer between open the
// breaker: the host answers nothing but "slow down", so it is left alone
// for the breaker's open time, and at least as long as it asked
// (Retry-After, capped), and it is a coverage gap (GapThrottled) whose
// detail counts the signals. Called with c.mu held.
func (c *HostRate) throttled(h *hostState, now time.Time, ch *[]Change) {
	if h.congRun > 0 && now.Sub(h.lastCong) < c.b.ThrottleSpacing {
		return
	}
	h.congRun++
	h.lastCong = now
	if h.congRun < c.b.ThrottleRun {
		return
	}
	h.congRun = 0
	c.setGap(h, GapThrottled, "")
	c.trip(h, now, ReasonThrottled, EvidenceToolHTTP, ch)
	if h.brk == open && h.notBefore.After(h.openUntil) {
		h.openUntil = h.notBefore
	}
}

// resetRefusal handles a connection reset from a host that accepted
// connections (or answered) before in this task: an edge or an
// intrusion-prevention device that serves ordinary requests and resets the
// ones whose path or payload it dislikes. Such a host is up, and a reset
// refuses one request, as a 403 does, so it is handled as a 403 is:
//
//   - it never opens the breaker on its own (nuclei's first requests to a
//     host are mostly such paths, and a tunnel reports its answer only when
//     it ends, so a live host commonly resets several requests before the
//     task saw it answer);
//   - it does not lower the rate: halving on every refusal pinned such
//     hosts at the floor for the rest of the scan, where the tool's
//     requests wait here and run into the tool's own request timeout,
//     which nuclei counts toward the per-host error budget it then drops
//     the host on;
//   - BlockRun resets in a row with no answer between them make the host a
//     block (a host that resets everything is still left alone).
//
// A host that never accepted a connection in this task stays a failure
// (Failed), and a half-open probe that gets a reset trips again.
// Called with c.mu held.
func (c *HostRate) resetRefusal(h *hostState, now time.Time, ch *[]Change) {
	if h.brk == halfOpen {
		h.bad++
		c.trip(h, now, ReasonReset, EvidenceToolConnection, ch)
		return
	}
	h.runReset++
	if h.runReset < c.b.BlockRun {
		return
	}
	h.runReset = 0
	h.bad++
	detail := fmt.Sprintf("%d consecutive connection resets on connections the host accepted", c.b.BlockRun)
	c.setGap(h, GapBlocked, detail)
	c.decrease(h, now, ReasonBlocked, ch)
	c.trip(h, now, ReasonBlocked, EvidenceToolConnection, ch)
	if c.shared != nil {
		c.shared.block(c.tenant, h.name, edgeprotect.Verdict{}, detail)
	}
}

// ReportDial feeds the outcome of a connection attempt to host:port. A
// failure counts only on a port that accepted a connection before in this
// task: a closed or filtered port of a host is not push-back (a port scan
// meets thousands of them). Cancellation is not a signal.
func (c *HostRate) ReportDial(host string, port int, err error) {
	if err == nil {
		c.mu.Lock()
		h := c.state(host, c.now())
		if !slices.Contains(h.openPorts, port) && len(h.openPorts) < c.b.MaxOpenPorts {
			h.openPorts = append(h.openPorts, port)
		}
		c.portOpenedLocked(h, port)
		c.mu.Unlock()
		c.Report(host, Event{Signal: Connected})
		return
	}
	reason := FailureReason(err)
	if reason == "" {
		return
	}
	c.mu.Lock()
	h := c.state(host, c.now())
	known := slices.Contains(h.openPorts, port)
	if reason == ReasonRefused {
		delete(h.deadPorts, port) // the host answers there: closed, not silent
	}
	c.mu.Unlock()
	if known {
		c.Report(host, Event{Signal: Failed, Reason: reason})
	}
}

// ReportHTTP feeds one HTTP answer of host (status and its Retry-After
// header value).
func (c *HostRate) ReportHTTP(host string, status int, retryAfter string) {
	switch status {
	case http.StatusTooManyRequests:
		c.Report(host, Event{Signal: Congested, Reason: ReasonHTTP429, RetryAfter: ParseRetryAfter(retryAfter, c.now())})
	case http.StatusServiceUnavailable:
		c.Report(host, Event{Signal: Congested, Reason: ReasonHTTP503, RetryAfter: ParseRetryAfter(retryAfter, c.now())})
	case http.StatusForbidden:
		c.Report(host, Event{Signal: Forbidden})
	default:
		c.Report(host, Event{Signal: Answered})
	}
}

// ReportAddrResponse is ReportResponse for the state of the address a host
// was dialed at (ReportAddr).
func (c *HostRate) ReportAddrResponse(addr string, status int, retryAfter string, v edgeprotect.Verdict) {
	c.reportResponse(addr, status, retryAfter, v, true)
}

// ReportResponse is ReportHTTP with the edge verdict of the answer: a
// challenge or block page of a vendor's edge (verdict.State.Stops) is a block
// whatever its status (a challenge is sometimes a 503), and from the first
// answer; a vendor's rate-limit page is push-back whatever its status.
// Without such a verdict it behaves as ReportHTTP.
func (c *HostRate) ReportResponse(host string, status int, retryAfter string, v edgeprotect.Verdict) {
	c.reportResponse(host, status, retryAfter, v, false)
}

func (c *HostRate) reportResponse(host string, status int, retryAfter string, v edgeprotect.Verdict, alias bool) {
	ra := ParseRetryAfter(retryAfter, c.now())
	switch {
	case v.State.Stops():
		c.report(host, Event{Signal: Forbidden, Reason: ReasonBlocked, Edge: v}, alias)
	case status == http.StatusTooManyRequests:
		c.report(host, Event{Signal: Congested, Reason: ReasonHTTP429, RetryAfter: ra}, alias)
	case status == http.StatusServiceUnavailable:
		c.report(host, Event{Signal: Congested, Reason: ReasonHTTP503, RetryAfter: ra}, alias)
	case v.State == edgeprotect.RateLimited:
		// A vendor's rate-limit page under another status (a 403 or a 200)
		// is push-back all the same, never an ordinary answer.
		c.report(host, Event{Signal: Congested, Reason: ReasonHTTP429, RetryAfter: ra, Edge: v}, alias)
	case status == http.StatusForbidden:
		c.report(host, Event{Signal: Forbidden}, alias)
	default:
		c.report(host, Event{Signal: Answered}, alias)
	}
}

// advance closes the windows that ended before now: a window with health
// and no push-back raises the rate. Called with c.mu held.
func (c *HostRate) advance(h *hostState, now time.Time, ch *[]Change) {
	if now.Before(h.windowEnd) {
		return
	}
	if h.oks > 0 && h.bad == 0 && h.brk == closed {
		from := h.rate
		reason := ReasonCleanRun
		if h.slowStart {
			h.rate = math.Min(h.rate*2, h.ssthresh)
			reason = ReasonSlowStart
			if h.rate >= h.ssthresh {
				h.slowStart = false
			}
		} else {
			h.rate += c.ceiling * c.b.IncreaseFraction
		}
		c.set(h, from, reason, ch)
		if h.rate >= c.ceiling {
			h.floorStrike = 0
		}
	}
	h.oks, h.bad = 0, 0
	// Windows with no traffic do not stack up increases.
	h.windowEnd = now.Add(c.b.Window)
}

// decrease halves the rate, at most once per window. A push-back at the
// floor is a strike; FloorStrikes of them make the host a gap.
func (c *HostRate) decrease(h *hostState, now time.Time, reason string, ch *[]Change) {
	if !c.lower(h, now, reason, ch) {
		return
	}
	h.floorStrike++
	if h.floorStrike >= c.b.FloorStrikes {
		c.setGap(h, GapRateFloor, fmt.Sprintf("pushed back %d times at %.3g/s (%s)", h.floorStrike, c.floor, reason))
	}
}

// lower halves the rate, at most once per window, and reports whether the
// rate was at the floor already. It makes no gap: the canary's push-back
// lowers the rate through it and never makes a host a coverage gap alone
// (nothing of the tool's was refused).
func (c *HostRate) lower(h *hostState, now time.Time, reason string, ch *[]Change) (atFloor bool) {
	if !h.lastDecrease.IsZero() && now.Sub(h.lastDecrease) < c.b.Window {
		return false
	}
	h.lastDecrease = now
	h.throttled = true
	h.backoffs++
	h.slowStart = false
	atFloor = h.rate <= c.floor
	from := h.rate
	h.rate *= c.b.DecreaseFactor
	h.ssthresh = math.Max(c.floor, h.rate)
	c.set(h, from, reason, ch)
	return atFloor
}

// set clamps the rate to [floor, ceiling], applies it and records the
// change.
func (c *HostRate) set(h *hostState, from float64, reason string, ch *[]Change) {
	h.rate = math.Max(c.floor, math.Min(c.ceiling, h.rate))
	h.min = math.Min(h.min, h.rate)
	if h.rate == from {
		return
	}
	h.lim.SetLimit(rate.Limit(h.rate))
	*ch = append(*ch, Change{Host: h.name, From: from, To: h.rate, Reason: reason})
}

// trip opens the host's breaker (or gives the host up). evidence is what
// opened it (an Evidence value).
func (c *HostRate) trip(h *hostState, now time.Time, reason, evidence string, ch *[]Change) {
	if h.brk == down || h.brk == open {
		// Answers of connections opened before the breaker opened do not
		// trip it again.
		return
	}
	h.openedBy = evidence
	h.trips++
	h.circuitOpens++
	h.fails, h.probing = 0, false
	h.tripReason = reason
	if h.trips >= c.b.BreakerMaxTrips {
		h.brk = down
		c.setGap(h, GapBreakerOpen, fmt.Sprintf("given up after %d breaker trips (%s)", h.trips, reason))
		if h.gap == GapBreakerOpen {
			h.gapCause = gapCauseOf(reason)
		}
		*ch = append(*ch, Change{Host: h.name, From: h.rate, To: 0, Reason: ReasonGaveUp})
		return
	}
	d := c.b.BreakerOpen << (h.trips - 1)
	if d > c.b.BreakerOpenMax || d <= 0 {
		d = c.b.BreakerOpenMax
	}
	d = time.Duration(float64(d) * (1 + c.b.BreakerJitter*(2*c.jitter()-1)))
	h.brk, h.openUntil = open, now.Add(d)
	*ch = append(*ch, Change{Host: h.name, From: h.rate, To: 0, Reason: ReasonOpened + " (" + reason + ")"})
}

// close closes a half-open breaker after an answer.
func (c *HostRate) close(h *hostState, ch *[]Change) {
	if h.brk != halfOpen {
		return
	}
	h.brk, h.probing = closed, false
	*ch = append(*ch, Change{Host: h.name, From: h.rate, To: h.rate, Reason: ReasonClosed})
}

// lose records a connection the controller refused: the host's coverage is
// incomplete.
func (c *HostRate) lose(h *hostState, reason, detail string) {
	c.setGap(h, reason, detail)
	if reason == GapBreakerOpen && h.gap == GapBreakerOpen && h.gapCause == "" {
		h.gapCause = gapCauseOf(h.tripReason)
	}
}

// gapRank orders gap reasons: a host keeps its strongest one.
func gapRank(r string) int {
	switch r {
	case GapBlocked:
		return 6
	case GapThrottled:
		return 5
	case GapBreakerOpen:
		return 4
	case GapProxyUnavailable:
		return 3
	case GapRateFloor:
		return 2
	case GapSlotsFull, GapChecksUnanswered:
		// The weakest: anything the host itself did says more.
		return 1
	}
	return 0
}

// MarkGap records that part of host's coverage is missing for a reason the
// controller did not see itself (GapProxyUnavailable: the path failed, not
// the host). The host keeps its strongest gap; its rate and breaker do not
// move.
func (c *HostRate) MarkGap(host, reason, detail string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.setGap(c.state(host, c.now()), reason, detail)
}

// setEdgeGap makes the host a blocked gap that names the edge: it also sets
// the edge members on a blocked gap an earlier run of plain 403s made.
func (c *HostRate) setEdgeGap(h *hostState, v edgeprotect.Verdict) {
	c.setGap(h, GapBlocked, fmt.Sprintf("%s %s (%s)", v.Vendor, v.State, v.Signal))
	if h.gap == GapBlocked && h.gapEdge == "" {
		h.gapEdge, h.gapVendor = string(v.State), v.Vendor
		h.gapDetail = fmt.Sprintf("%s %s (%s)", v.Vendor, v.State, v.Signal)
	}
}

func (c *HostRate) setGap(h *hostState, reason, detail string) {
	if gapRank(reason) > gapRank(h.gap) {
		h.gap, h.gapDetail, h.gapCause = reason, detail, ""
	}
}

// gapCauseOf is the Gap.Cause of a host given up for failures of reason:
// a reset says the host accepted the connections (it is up and refuses
// them), a timeout that nothing answered, a refusal that the port is
// closed. Any other reason names no cause.
func gapCauseOf(reason string) string {
	switch reason {
	case ReasonReset:
		return GapCauseReset
	case ReasonTimeout:
		return GapCauseNoAnswer
	case ReasonRefused:
		return GapCauseRefused
	}
	return ""
}

func (c *HostRate) emit(ch []Change) {
	if len(ch) == 0 || c.OnChange == nil {
		return
	}
	for _, x := range ch {
		c.OnChange(x)
	}
}

// Rate is host's current rate (the start rate for a host not seen yet).
func (c *HostRate) Rate(host string) float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if h, ok := c.hosts[host]; ok {
		return h.rate
	}
	return c.start()
}

// Summary is the task's target-rate outcome so far.
func (c *HostRate) Summary() Summary {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := Summary{Ceiling: c.ceiling, Floor: c.floor, Start: c.start(), Min: c.start(), Final: c.start(), Budget: c.budget, Canary: c.canary, Limited: c.limited}
	states := make([]*hostState, 0, len(c.hosts)+1)
	for _, h := range c.hosts {
		states = append(states, h)
	}
	if c.overflow != nil {
		states = append(states, c.overflow)
	}
	slices.SortFunc(states, func(a, b *hostState) int { return strings.Compare(a.name, b.name) })
	first := true
	for _, h := range states {
		c.deadPortGapLocked(h)
		if !h.alias {
			s.Hosts++
		}
		if first || h.min < s.Min {
			s.Min = h.min
		}
		if first || h.rate < s.Final {
			s.Final = h.rate
		}
		first = false
		if h.throttled {
			s.Throttled++
		}
		if h.brk == down && !h.alias {
			s.Unreachable++
		}
		s.Backoffs += h.backoffs
		s.CircuitOpens += h.circuitOpens
		if h.backoffs > 0 || h.circuitOpens > 0 {
			s.HostStatsTotal++
			if len(s.HostStats) < c.b.MaxGaps {
				s.HostStats = append(s.HostStats, HostStat{Host: h.name, Rate: h.rate, Min: h.min,
					Backoffs: h.backoffs, CircuitOpens: h.circuitOpens, HTTP429: h.n429, HTTP503: h.n503,
					Resets: h.nReset, Timeouts: h.nTimeout, RetryAfterSeconds: int(h.maxRetryAfter / time.Second),
					CanaryPushback: h.probeLimits, OpenedBy: h.openedBy, Address: h.alias})
			}
		}
		if h.gap != "" && !h.alias {
			s.GapsTotal++
			if len(s.Gaps) < c.b.MaxGaps {
				detail := h.gapDetail
				if h.gap == GapThrottled {
					// The counts as they stand when the task ends.
					detail = h.throttleDetail()
				}
				s.Gaps = append(s.Gaps, Gap{Host: h.name, Reason: h.gap, Detail: detail, Edge: h.gapEdge, Vendor: h.gapVendor, Cause: h.gapCause,
					Observed: h.gap == GapThrottled && h.observed && h.circuitOpens == 0})
			}
		}
	}
	return s
}

// LimitedSummary is the target-rate outcome of a task that ran under budget
// b with nothing in the path of its connections: the budget (the limit that
// set it, what it lowered) and why the pacing is limited (a PacingLimited
// value). No host is listed: nothing observed one.
func LimitedSummary(b HostBudget, why string) Summary {
	c := NewHostRate(float64(b.RPS))
	c.SetBudget(b)
	c.SetLimited(why)
	return c.Summary()
}

// Gaps are the hosts whose coverage is incomplete (at most
// TargetRate.MaxGaps) and how many there are in all.
func (c *HostRate) Gaps() ([]Gap, int) {
	s := c.Summary()
	return s.Gaps, s.GapsTotal
}

// ParseRetryAfter reads a Retry-After value (delta seconds or an HTTP
// date), capped at TargetRate.RetryAfterMax; zero when absent or
// unreadable.
func ParseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.Atoi(v); err == nil {
		if n <= 0 {
			return 0
		}
		d = time.Duration(min(n, int(TargetRate.RetryAfterMax/time.Second))) * time.Second
	} else if t, err := http.ParseTime(v); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, TargetRate.RetryAfterMax)
}

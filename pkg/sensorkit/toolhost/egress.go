package toolhost

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/internal/toolrt"
	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/internal/absname"
	"github.com/openctemio/sdk-go/pkg/reach"
	"github.com/openctemio/sdk-go/pkg/reqlog"
	"github.com/openctemio/sdk-go/pkg/runlog"
	"github.com/openctemio/sdk-go/pkg/scopelimit"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/tool"
)

// HostResolver is a policy that returns the addresses it admitted for a
// host (*core.LocalPolicy does): a confined task's forwarder dials a
// target at those addresses only. Without one, the host is resolved when
// the task starts.
type HostResolver interface {
	AdmittedAddrs(ctx context.Context, host string) ([]netip.Addr, error)
}

// MaxEgressRecords is how many forwarder records an Outcome keeps.
const MaxEgressRecords = 1000

// maxEgressLogLines bounds the refusal lines a task logs.
const maxEgressLogLines = 20

// taskEgress is a confined task's forwarder (api RFC-060): its two unix
// sockets live in a task directory the sandbox hides from every task.
// forwarderStopGrace bounds the wait for a task's forwarder to stop.
var forwarderStopGrace = 10 * time.Second

type taskEgress struct {
	fw         *egress.Forwarder
	dir        string
	proxy, dns string
	cancel     context.CancelFunc
	wg         sync.WaitGroup
	once       sync.Once
	// stuck is set when the forwarder did not stop within
	// forwarderStopGrace: the task goes on without waiting for it.
	stuck bool
	// passive: the tool's network is vendor; it never connects to its
	// targets, so a refused connection says nothing about a target.
	passive bool
	// canary is the task's canary when the forwarder ends it (watch).
	canary *taskCanary

	// changes are the first rate changes (adapt.TargetRate.MaxChanges);
	// moreChanges counts the rest.
	chMu        sync.Mutex
	changes     []adapt.Change
	moreChanges int
}

// startEgress starts the forwarder of a task whose backend confines the
// network. A tool with network "none" gets none (no way out at all); a
// backend that does not confine gets none (nil, the task runs as before).
func (h *Host) startEgress(ctx context.Context, be executor.Backend, p *prepared) (*taskEgress, error) {
	if p.m.Permissions.Network == tool.NetNone || !be.Status().NetworkEnforced {
		if p.inject != nil {
			// prepare admitted the task because the forwarder adds its
			// identification: never run it without one (fail closed).
			return nil, fmt.Errorf("toolhost: the job's identification needs the task's forwarder, and the sandbox does not confine the network")
		}
	}
	if p.m.Permissions.Network == tool.NetNone {
		return nil, nil
	}
	if !be.Status().NetworkEnforced {
		if p.egress != nil {
			// prepare refused this already; never run a pooled task direct.
			return nil, fmt.Errorf("toolhost: the job's proxy pool needs a sandbox that confines the network")
		}
		return nil, nil
	}
	scope := h.taskScope(ctx, p.m, p.task)
	scope.OOB = p.oob
	scope.Identity = p.inject
	if p.m.Permissions.Network == tool.NetVendor {
		// The hosts the task's delivered provider keys may be sent to: a
		// keyed host is reachable only when its key was delivered.
		scope.Vendor = append(scope.Vendor, p.keyed...)
	}
	dir, err := executor.NewTaskDir("egress-")
	if err != nil {
		return nil, err
	}
	ceiling := h.rateCeiling(p)
	limits := egress.Limits{Rate: ceiling, PerHostRate: ceiling}
	if p.budget != nil {
		// The host's ceiling is the job's budget, not the task's rate over
		// all its hosts. What the forwarder holds to it, and what only the
		// tool's own flags hold, is in docs/host-budget.md.
		limits.PerHostRate = math.Min(ceiling, float64(p.budget.RPS))
		limits.PerHostConns = p.budget.Inflight
		// The tool's request timeout runs while its connection waits here:
		// the wait ends first, so a tool never counts it as the host's.
		limits.Patience = p.budget.Pacing().RequestTimeout
		limits.WaitMax = limits.Patience * 8 / 10
	}
	e := &taskEgress{dir: dir, proxy: filepath.Join(dir, "proxy.sock"), dns: filepath.Join(dir, "dns.sock"),
		fw: egress.New(scope, limits), passive: p.m.Permissions.Network == tool.NetVendor}
	if p.budget != nil {
		e.fw.TargetRate().SetBudget(*p.budget)
	}
	if h.lookupVendor != nil {
		e.fw.LookupVendor = h.lookupVendor
	}
	e.fw.Upstream = egress.UpstreamDNS("")
	e.fw.SearchDomains = egress.SearchDomains("")
	// The job's recorder when the caller set one (the command poller does),
	// so the result's reach summary covers the tool's connections too.
	e.fw.Reach = reach.FromContext(ctx)
	if e.fw.Reach == nil {
		e.fw.Reach = reach.NewRecorder()
	}
	// The job's run log (what the task sent to each host), when the caller
	// keeps one (the command poller does).
	e.fw.RunLog = runlog.FromContext(ctx)
	e.fw.RunLog.SetTool(p.m.Name, p.m.Version)
	// The job's request log, when the sensor keeps one.
	e.fw.Requests, e.fw.Tool = reqlog.FromContext(ctx), p.m.Name
	e.fw.TargetRate().OnChange = e.change
	// One view of each target for every task of the sensor: the host's
	// rate is shared, Retry-After and cooldowns per organization of the job.
	rates := h.TargetRates
	if rates == nil {
		rates = adapt.Process()
	}
	e.fw.TargetRate().Share(rates, core.JobTenantFromContext(ctx))
	if p.egress != nil {
		// The job's proxy pool carries every connection the scope allows;
		// the scope check, pinning and per-target rate run first.
		e.fw.Dial = p.egress.Dial
	}
	pl, err := net.Listen("unix", e.proxy)
	if err != nil {
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("toolhost: forwarder: %w", err)
	}
	dl, err := net.Listen("unix", e.dns)
	if err != nil {
		_ = pl.Close()
		_ = os.RemoveAll(dir)
		return nil, fmt.Errorf("toolhost: forwarder: %w", err)
	}
	fctx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	e.cancel = cancel
	e.wg.Add(2)
	go func() { defer e.wg.Done(); _ = e.fw.Serve(fctx, pl) }()
	go func() { defer e.wg.Done(); _ = e.fw.ServeDNSStream(fctx, dl) }()
	return e, nil
}

// proxyPath and dnsPath are the forwarder's sockets ("" without one).
func (e *taskEgress) proxyPath() string {
	if e == nil {
		return ""
	}
	return e.proxy
}

func (e *taskEgress) dnsPath() string {
	if e == nil {
		return ""
	}
	return e.dns
}

// stop ends the forwarder (once; later calls only read) and returns what
// it recorded.
// watch makes the forwarder end the task's canary c just before it stops
// (nil: the task has none).
func (e *taskEgress) watch(c *taskCanary) {
	if e != nil {
		e.canary = c
	}
}

func (e *taskEgress) stop() ([]egress.Record, int) {
	if e == nil {
		return nil, 0
	}
	e.once.Do(func() {
		// The canary ends first: it dials through the forwarder, and its
		// counts are part of the rate outcome.
		e.canary.end()
		e.cancel()
		// The forwarder closes every connection when its context ends, so
		// this wait is short; it is bounded anyway: a forwarder that does
		// not stop never holds the task (and its command) open.
		done := make(chan struct{})
		go func() { e.wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(forwarderStopGrace):
			e.stuck = true
		}
		_ = os.RemoveAll(e.dir)
	})
	recs, dropped := e.fw.Records()
	if len(recs) > MaxEgressRecords {
		dropped += len(recs) - MaxEgressRecords
		recs = recs[:MaxEgressRecords]
	}
	return recs, dropped
}

// finish stops the forwarder (nil: no-op), puts what it recorded and the
// task's target-rate outcome in out, settles as failed (egress_refused) the
// targets the scope refused every connection toward, and returns the log
// lines: refusals, the unreached targets, rate changes with their reason,
// and the rate summary with the coverage gaps.
func (e *taskEgress) finish(out *Outcome, targets []tool.Target) []LogLine {
	if e == nil {
		return nil
	}
	out.Egress, out.EgressDropped = e.stop()
	tally := e.fw.Tally()
	out.EgressTally = &tally
	unreached := 0
	if !e.passive {
		unreached = markEgressRefused(out, targets, tally)
	}
	s := e.fw.TargetRate().Summary()
	out.TargetRate = &s
	if !e.fw.Reach.Empty() {
		r := e.fw.Reach.Report()
		out.Reach = &r
	}
	lines := egressLog(out.Egress)
	if e.stuck {
		lines = append(lines, LogLine{Level: "warn",
			Msg:    fmt.Sprintf("the egress forwarder did not stop within %s; the task finished without waiting for it", forwarderStopGrace),
			Fields: map[string]any{"egress": "stop_timeout"}})
	}
	if unreached > 0 {
		lines = append(lines, LogLine{Level: "warn",
			Msg:    fmt.Sprintf("egress refused every connection toward %d of %d target(s): the sensor's network confinement did not let the tool reach them", unreached, len(targets)),
			Fields: map[string]any{"egress": "unreached", "targets_unreached": unreached, "connections_refused": tally.Refused, "connections_allowed": tally.Allowed}})
	}
	e.chMu.Lock()
	for _, c := range e.changes {
		lines = append(lines, rateChangeLine(c))
	}
	if e.moreChanges > 0 {
		lines = append(lines, LogLine{Level: "info", Msg: fmt.Sprintf("target rate changed %d more times", e.moreChanges)})
	}
	e.chMu.Unlock()
	if s.Hosts > 0 {
		lines = append(lines, LogLine{Level: "info",
			Msg: fmt.Sprintf("target rate: ceiling %.3g/s, start %.3g/s, lowest %.3g/s, %d host(s), %d throttled, %d unreachable",
				s.Ceiling, s.Start, s.Min, s.Hosts, s.Throttled, s.Unreachable),
			Fields: map[string]any{"target_rate_ceiling": s.Ceiling, "target_rate_min": s.Min, "hosts": s.Hosts,
				"hosts_throttled": s.Throttled, "hosts_unreachable": s.Unreachable, "coverage_gaps": s.GapsTotal}})
	}
	recordPacing(&s)
	lines = append(lines, budgetLines(&s)...)
	for i, g := range s.Gaps {
		if i == maxEgressLogLines {
			break
		}
		lines = append(lines, LogLine{Level: "warn", Msg: "coverage gap " + g.Host + " (" + g.Reason + "): " + g.Detail,
			Fields: map[string]any{"coverage_gap": g.Reason, "host": g.Host}})
	}
	return lines
}

// markEgressRefused settles as failed (tool.EgressRefused) every target the
// tool would otherwise report done although the scope refused each
// connection it made toward it: the tool never reached it, so "nothing
// found" would be a silent false negative. When the scope refused every
// connection of the task and allowed none, every done target is unreached,
// also those the refusals cannot be traced to (an address no target name
// is pinned to). A target the tool made no connection toward is left as
// the tool reported it. A task with an unreached target is at best
// partial. It returns how many targets it settled so.
func markEgressRefused(out *Outcome, targets []tool.Target, t egress.Tally) int {
	if t.Refused == 0 {
		return 0
	}
	all := t.Allowed == 0
	keys := make(map[string]string, len(targets))
	for _, tg := range targets {
		keys[tg.Ref] = scopeKey(tg)
	}
	n := 0
	for i := range out.Targets {
		to := &out.Targets[i]
		if to.State != tool.StateDone {
			continue
		}
		if !all && !t.Targets[keys[to.Ref]].Unreached() {
			continue
		}
		to.State, to.Class = tool.StateFailed, tool.EgressRefused
		to.Detail = "the sensor's network confinement refused every connection toward the target"
		n++
	}
	if n == 0 {
		return 0
	}
	if out.Status == tool.StatusOK {
		out.Status = tool.StatusPartial
	}
	markOutcomes(out)
	return n
}

// scopeKey is the key the forwarder counts a target's connections under
// (egress.Tally.Targets): its prefix for an address or range, else its
// host name. taskScope admits targets under the same keys.
func scopeKey(t tool.Target) string {
	if pfx, err := netip.ParsePrefix(strings.TrimSpace(t.Value)); err == nil {
		return pfx.Masked().String()
	}
	host := strings.Trim(t.Host(), "[]")
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()).String()
	}
	return egress.Key(host)
}

// change keeps a rate change for the task's log.
func (e *taskEgress) change(c adapt.Change) {
	e.chMu.Lock()
	defer e.chMu.Unlock()
	if len(e.changes) < adapt.TargetRate.MaxChanges {
		e.changes = append(e.changes, c)
		return
	}
	e.moreChanges++
}

// rateCeiling is the rate a confined task's forwarder never exceeds, for
// the task and per host: the lowest of the tool's own rate (its rate param,
// already capped by the local policy), the caller's (RunOptions.TargetRate)
// and the local policy's rate.max_rps. The platform's values reach the
// tool's rate param already lowered to the local maximum; nothing here can
// raise a limit.
func (h *Host) rateCeiling(p *prepared) float64 {
	c := adapt.Ceiling(egressRate(p.task.Config, p.m), p.targetRate)
	if rp, ok := h.Policy.(RatePolicy); ok {
		if capped := rp.CapRate(int(math.Ceil(c))); capped > 0 {
			c = math.Min(c, float64(capped))
		}
	}
	return c
}

// PortsPolicy is a Policy with a list of destination ports (*core.LocalPolicy,
// ports.allow): the forwarder connects a task to its targets on those ports
// only, so a tool cannot reach another one, however its settings or a
// redirect got it there.
type PortsPolicy interface {
	// AllowedPorts returns the allowed destination ports; nil: every port.
	AllowedPorts() []int
}

// taskScope is what a task may reach: its admitted targets (names at the
// addresses the policy admitted), the manifest's vendor hosts, or any
// public address for a tool that reaches the internet through the
// sensor's egress.
func (h *Host) taskScope(ctx context.Context, m tool.Manifest, task tool.Task) egress.Scope {
	s := egress.Scope{Names: map[string][]netip.Addr{}}
	switch m.Permissions.Network {
	case tool.NetTargets, tool.NetResolver:
		s.DNSOnly = m.Permissions.Network == tool.NetResolver
		if pp, ok := h.Policy.(PortsPolicy); ok {
			s.Ports = pp.AllowedPorts()
		}
		s.Limits = task.Limits
		s.Web = task.WebScope
		for _, t := range task.Targets {
			if task.WebScope != nil {
				if h := t.Host(); h != "" {
					s.WebTargets = append(s.WebTargets, h)
				}
			}
			if pfx, err := netip.ParsePrefix(strings.TrimSpace(t.Value)); err == nil {
				s.Prefixes = append(s.Prefixes, pfx.Masked())
				continue
			}
			host := strings.Trim(t.Host(), "[]")
			if host == "" {
				continue
			}
			if a, err := netip.ParseAddr(host); err == nil {
				a = a.Unmap()
				s.Prefixes = append(s.Prefixes, netip.PrefixFrom(a, a.BitLen()))
				continue
			}
			s.Names[host] = h.admittedAddrs(ctx, host)
		}
	case tool.NetVendor:
		s.Vendor = toolrt.VendorHosts(m, task.Config)
	case tool.NetEgressProxy:
		s.AnyPublic = true
	}
	return s
}

// checkLimits refuses a task whose scope limits it cannot enforce: limits
// that do not name the task's targets, a tool whose network class reaches
// more than its targets, or a sandbox that does not confine the network
// (the forwarder would then be a proxy the tool may ignore). Tool flags
// alone are never the enforcement.
func (h *Host) checkLimits(m tool.Manifest, task tool.Task) *tool.Error {
	if len(task.Limits) == 0 {
		return nil
	}
	values := make([]string, len(task.Targets))
	for i, t := range task.Targets {
		values[i] = t.Value
	}
	if err := scopelimit.Validate(task.Limits, values); err != nil {
		return tool.AsError(tool.Invalid("%v", err))
	}
	switch m.Permissions.Network {
	case tool.NetNone:
		return nil
	case tool.NetTargets, tool.NetResolver:
	case tool.NetVendor:
		// A vendor tool never connects to its targets (its scope admits
		// none of them, only its vendor hosts), so the targets' port and
		// path limits cannot be exceeded; the scope must still be enforced.
	default:
		return tool.AsError(tool.Refused(fmt.Sprintf("the job's targets are limited to some ports or paths; tool %s reaches the network as %q, not only its targets",
			m.Name, m.Permissions.Network)))
	}
	if !h.backend().Status().NetworkEnforced {
		return tool.AsError(tool.Refused("the job's targets are limited to some ports or paths; this sensor's sandbox does not confine the network, so the limits cannot be enforced"))
	}
	return nil
}

// checkUnconfined refuses a tool that contacts its targets (tier T1 and
// above) on a backend whose sandbox is not available unless the operator
// turned the sandbox off (executor.Status.RefusesActiveTools): such a tool
// would run without any confinement, and that is never silent. Passive (T0)
// tools still run.
func (h *Host) checkUnconfined(m tool.Manifest) *tool.Error {
	st := h.backend().Status()
	if !st.RefusesActiveTools() || !m.Tier.Exceeds(tool.T0) {
		return nil
	}
	why := "this host's tool sandbox is not fully enforced: " + strings.Join(st.FailedControls(), ", ")
	if d := st.UnconfinedDetail(); d != "" {
		why += " (" + d + ")"
	}
	return tool.AsError(tool.Refused(fmt.Sprintf("tool %s (tier %s) contacts its targets and %s, so it would run unconfined; "+
		"fix the sandbox (see the sensor log), or set SENSOR_SANDBOX=off to acknowledge running tools unconfined (%s)",
		m.Name, m.Tier, why, core.RefusalUnconfinedSandbox)))
}

// taskEgressDialer is the job's proxy pool for a task: the task's own, else
// the one on the job's context (core.WithEgressDialer), so every tool task
// of a pooled job uses it whatever path started it.
func taskEgressDialer(ctx context.Context, task tool.Task) core.EgressDialer {
	if task.Egress != nil {
		return task.Egress
	}
	return core.EgressDialerFrom(ctx)
}

// checkEgress refuses a task of a pooled job that would not run behind a
// forwarder that confines the network: its connections would go direct.
// A tool with network "none" makes none and runs.
func (h *Host) checkEgress(m tool.Manifest, d core.EgressDialer) *tool.Error {
	if d == nil || m.Permissions.Network == tool.NetNone {
		return nil
	}
	if !h.backend().Status().NetworkEnforced {
		return tool.AsError(tool.Refused(fmt.Sprintf("the job's traffic goes through a proxy pool; this sensor's sandbox does not confine the network, so tool %s could reach its targets directly (%s)",
			m.Name, core.RefusalEgressUnavailable)))
	}
	return nil
}

// admittedAddrs are the addresses a confined task's forwarder dials for an
// admitted name: never an address no check has seen. Admission checked the
// name with an earlier lookup, and the name may resolve elsewhere now (DNS
// rebinding), so every address of this lookup is checked again: by the
// policy's own AdmittedAddrs when it has one, else each address against
// the policy's target check. An address that fails is dropped; a name
// with none left is unreachable for the task. Without a policy (a CI run,
// whose admission checks no target either) the name is pinned as it
// resolves. On a shared sensor every address must also pass the job's zone
// rule.
func (h *Host) admittedAddrs(ctx context.Context, host string) []netip.Addr {
	if h.Shared {
		return sharedAddrs(ctx, h.policyAddrs(ctx, host))
	}
	return h.policyAddrs(ctx, host)
}

// policyAddrs are the addresses the policy admits for host (see
// admittedAddrs).
func (h *Host) policyAddrs(ctx context.Context, host string) []netip.Addr {
	if r, ok := h.Policy.(HostResolver); ok && r != nil {
		addrs, _ := r.AdmittedAddrs(ctx, host)
		return addrs
	}
	addrs, _ := lookupNetIP(ctx, "ip", absname.Of(host))
	pol := h.Policy
	if pol == nil {
		if !h.Shared {
			return addrs
		}
		// A shared sensor without a policy: the built-in deny list.
		pol = sharedPolicy{}
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		a = a.Unmap()
		if pol.CheckTarget(ctx, a.String()) == nil {
			out = append(out, a)
		}
	}
	return out
}

// lookupNetIP resolves a target name for admittedAddrs (tests replace it).
var lookupNetIP = net.DefaultResolver.LookupNetIP

// egressRate is the forwarder's connection rate: the tool's own rate
// setting (already capped by the local policy) when it has one, else a
// default high enough for a connect scan.
func egressRate(config json.RawMessage, m tool.Manifest) float64 {
	if m.Safety != nil && m.Safety.RateParam != "" {
		var cfg map[string]any
		if json.Unmarshal(config, &cfg) == nil {
			if v, ok := cfg[m.Safety.RateParam].(float64); ok && v > 0 {
				return v
			}
		}
	}
	return 1000
}

// egressLog turns the forwarder's refusals into the task's log lines: one
// line per distinct refusal (host, port, protocol and reason), with a count
// when it repeated, the first few distinct ones only (the outcome keeps
// every record), and a tail counting the distinct destinations left out.
func egressLog(recs []egress.Record) []LogLine {
	type key struct {
		host, protocol, reason string
		port                   int
	}
	var order []key
	counts := map[key]int{}
	for _, r := range recs {
		if r.Verdict != egress.Refused {
			continue
		}
		k := key{r.Host, r.Protocol, r.Reason, r.Port}
		if counts[k] == 0 {
			order = append(order, k)
		}
		counts[k]++
	}
	var out []LogLine
	for i, k := range order {
		if i == maxEgressLogLines {
			break
		}
		dest := k.host
		if k.port > 0 {
			dest = net.JoinHostPort(k.host, fmt.Sprint(k.port))
		}
		fields := map[string]any{"egress": "refused", "host": k.host, "port": k.port, "protocol": k.protocol}
		msg := "egress refused " + dest + " (" + k.protocol + "): " + k.reason
		if c := counts[k]; c > 1 {
			msg += fmt.Sprintf(" (x%d)", c)
			fields["count"] = c
		}
		out = append(out, LogLine{Level: "warn", Msg: msg, Fields: fields})
	}
	if more := len(order) - len(out); more > 0 {
		out = append(out, LogLine{Level: "warn", Msg: fmt.Sprintf("egress refused %d more destinations", more)})
	}
	return out
}

// egressRefusedVerdicts makes unverifiable (tool.CodeEgressRefused) the
// verdict of every retest item whose target the confinement refused every
// connection toward (markEgressRefused): the tool never reached the target,
// so whatever it concluded about it (and the template digest it claimed)
// is not trusted, and the platform is told the confinement is why.
func egressRefusedVerdicts(out *Outcome, items []tool.RetestItem) {
	if len(out.Verdicts) == 0 {
		return
	}
	refused := map[string]bool{}
	for _, to := range out.Targets {
		if to.State == tool.StateFailed && to.Class == tool.EgressRefused {
			refused[to.Ref] = true
		}
	}
	if len(refused) == 0 {
		return
	}
	target := make(map[string]string, len(items))
	for _, it := range items {
		target[it.Ref] = it.Target
	}
	for i, v := range out.Verdicts {
		if refused[target[v.Ref]] {
			out.Verdicts[i] = tool.RetestVerdict{Ref: v.Ref, Verdict: tool.Unverifiable, Code: tool.CodeEgressRefused,
				Detail: "the sensor's network confinement refused every connection toward the target"}
		}
	}
}

// forwarderIdentity is the identification a task's forwarder puts on every
// request: the headers, the query parameter, and each host's User-Agent.
func forwarderIdentity(id *tool.Identity) *egress.Identity {
	out := &egress.Identity{Headers: maps.Clone(id.Headers)}
	if id.Query != nil {
		out.QueryName, out.QueryValue = id.Query.Name, id.Query.Value
	}
	if id.UserAgent != "" || len(id.UserAgents) > 0 {
		out.UserAgent = id.UserAgentFor
	}
	return out
}

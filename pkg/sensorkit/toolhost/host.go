// Package toolhost is the runtime side of the tool contract: it runs one
// task of a tool (pkg/tool) out of process, inside the Executor sandbox
// (pkg/sensorkit/executor), and turns what the tool reports into a checked,
// stamped CTIS report.
//
// Stability: Beta (docs/STABILITY.md). The sensorkit task pipeline will be
// its main caller; until then a sensor calls it from its scanners.
//
// Three kinds of tool reach it, all out of process:
//
//   - a Go tool compiled into the sensor (RunBuiltin): the sensor binary is
//     re-executed as "<sensor> __openctem-tool <name>" (pkg/tool/adapter
//     Dispatch) and speaks adapter protocol v1;
//   - a tool that is its own program and speaks adapter protocol v1
//     (RunManifest, run.profile adapter);
//   - a CLI that writes CTIS or SARIF, with no code (RunManifest,
//     run.profile exec).
//
// Before anything starts, every task is admitted (Admit): the manifest's
// permissions intersected with the sensor-local policy (Host.Policy). A
// target the policy refuses is removed from the task and reported skipped
// (refused_by_policy); the tool never receives it.
//
// Whatever the tool does on its side, the host checks every message and
// record again: protocol limits (1 MiB lines, an invalid-message budget,
// the idle timeout and the task timeout), CTIS validity, the manifest's
// produces (undeclared output is quarantined), record and byte caps (the
// tool is stopped when it reaches them), control and bidi characters,
// artifacts confined to the task directory, and provenance stamped by the
// runtime. A retest task (tool.Retester) is admitted the same way, carries
// only items on admitted targets, may send verdicts but no records, and
// its Fixed verdicts stand only for targets reported done in a task that
// finished (Outcome.Verdicts). Only credentials the manifest declares are
// delivered, inside
// the run message (never as a file, never in the environment or argv),
// and their values are masked in everything the host keeps.
package toolhost

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/openctemio/ctis/v2/importer/mapping"
	"github.com/openctemio/sdk-go/internal/toolrt"
	"github.com/openctemio/sdk-go/internal/toolwire"
	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/reach"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/tool"
	"github.com/openctemio/sdk-go/pkg/tool/adapter"
)

// Protocol limits.
const (
	// MaxInvalidMessages is how many unreadable or refused messages an
	// adapter may send before it is stopped.
	MaxInvalidMessages = 1000
	// MaxStderr is how much of a tool's stderr is kept.
	MaxStderr = 64 << 10
	// MaxArtifactBytes bounds one artifact.
	MaxArtifactBytes = 64 << 20
	// MaxTargets bounds a task's targets.
	MaxTargets = 10000
	// MaxLogLines is how many log lines an Outcome keeps.
	MaxLogLines = 500
)

var (
	handshakeTimeout = 30 * time.Second
	cancelGrace      = 10 * time.Second
)

// Host runs tool tasks.
type Host struct {
	// lookupVendor resolves a vendor host in tests (nil: the system
	// resolver).
	lookupVendor func(ctx context.Context, host string) ([]netip.Addr, error)
	// Backend runs the task processes (nil: executor.Current()).
	Backend executor.Backend
	// Self is the sensor binary re-executed for compiled-in tools (""
	// this program). It must call adapter.Dispatch first in main.
	Self string
	// Sensor names the sensor in the provenance.
	Sensor string
	// RuntimeName and RuntimeVersion are announced to adapters.
	RuntimeName, RuntimeVersion string
	// Logger receives the tools' log lines, redacted (nil: kept in the
	// Outcome only).
	Logger *slog.Logger
	// LogSink also receives each of a task's log lines, redacted and
	// cleaned, with the context the task was run with (which carries the
	// platform command, core.CommandIDFromContext). It must not block.
	LogSink func(ctx context.Context, tool string, l LogLine)
	// Policy admits every task before it starts (see Admit): the
	// sensor-local policy. nil admits by the manifest alone.
	Policy Policy
	// ContentRoot is the sensor's content cache (api RFC-061): a task's
	// content packs must lie beneath it, and each task may read only its
	// own packs there (hide the root from tasks with executor
	// Config.Private). "": tasks with content packs are refused.
	ContentRoot string
	// Shared is the profile of a sensor that runs jobs of many tenants
	// (api RFC-100 §8): a task runs only on a backend that enforces every
	// sandbox control and confines its network; every target passes the
	// policy (the built-in deny list without one) and then the job's zone
	// rule (core.CheckSharedAddr), at admission and again for each address
	// pinned for the task's forwarder.
	Shared bool
	// TargetRates is the sensor-wide state every task forwarder shares
	// about a target host: its rate (fair share per tenant), and each
	// tenant's Retry-After and edge-block cooldowns (adapt.SensorRate).
	// nil: the process's one (adapt.Process).
	TargetRates *adapt.SensorRate
	// SecretFingerprintKey is the producer's HMAC key for secret
	// fingerprints (CTIS recipe ctis-fp/2: HMAC-SHA256(key, secret), at
	// least 16 bytes). Output parsed by the host (SARIF and the named
	// formats) gets a secret fingerprint only with a key; without one the
	// fingerprint stays empty and the platform computes its own. The key
	// never enters a report.
	SecretFingerprintKey []byte
	// Governor admits every tool launch under host pressure, scales the
	// start handshake to the measured stall and counts transient start
	// failures (research/318; resource.Manager.Governor). nil: launches
	// start at once and the handshake waits the base 30 s. Either way a
	// transient start failure is tried once more.
	Governor Governor
}

// RunOptions adjust one task.
type RunOptions struct {
	// Credentials the operator stored for this tool. Only those the
	// manifest declares are delivered; a declared required one that is
	// missing fails the task before it starts. In a platform job the
	// organization's values (the job's signed secret list, fetched per
	// task) win over them, and they fill a slot only where the list's
	// local policy allows it; never on a shared sensor (credentials.go).
	Credentials map[string]string
	// WritePaths the task may write besides its directory (a built-in
	// tool's cache).
	WritePaths []string
	// Limits override the sandbox's default limits (zero: defaults).
	Limits executor.Limits
	// Env are extra environment variables, added to the scanner allowlist.
	Env map[string]string
	// Progress receives progress, at most once a second.
	Progress func(done, total int, msg string)
	// Trusted says the operator installed this adapter (RunManifest). An
	// untrusted adapter runs only on a backend that enforces the network
	// class in required mode.
	Trusted bool
	// Dir is the manifest's directory: a relative program in run.argv is
	// resolved against it.
	Dir string
	// Mode is the sensor mode the task runs in (daemon or runner; "": not
	// checked against the manifest's modes).
	Mode tool.Mode
	// TargetRate is the request rate the caller allows the task (requests
	// per second; 0: not set), for a tool whose rate is not its config's
	// safety.rate_param (a built-in scanner's own effective limit). The
	// forwarder's per-host adaptive rate stays under the lowest of this,
	// the tool's rate param and the local policy's rate.max_rps.
	TargetRate float64
	// HostBudget is the per-host budget of the task's job
	// (adapt.ResolveBudget; nil: none, the task runs under TargetRate
	// alone). For a tool that connects to its targets, a confined task's
	// forwarder then holds each host and each address to it (rate and
	// connections in flight; what it holds on a tunnel it passes through is
	// in egress/tunnel.go), a canary request per host reads what the host
	// answers where the forwarder cannot, and the outcome's TargetRate
	// states the budget, the limit that set it, the values that were asked
	// for and did not apply, and the back-off and breaker counts. Without
	// a forwarder the tool's own flags are the enforcement and the outcome
	// says the pacing is limited (budget.go). The tool host works on a
	// copy: what it lowers itself is in the outcome's budget, not here.
	//
	// A tool whose manifest says it connects to its targets (network
	// targets) is refused without a valid budget (ErrNoHostBudget): no
	// path may start such a tool unpaced because its caller forgot the
	// budget.
	HostBudget *adapt.HostBudget
	// PortProbes says the tool probes ports and its caller paces it in
	// packets per second from the budget's level (adapt.Pacing.ProbePPS),
	// through the tool's own rate setting: a port probe is not a request,
	// so the forwarder does not hold the task's hosts to the budget's
	// requests per second and connections in flight (the task's rate
	// bounds it, as without a budget), and no canary runs. HostBudget is
	// still required. For a port scanner compiled into the sensor; a tool
	// described only by its manifest never gets it.
	PortProbes bool
	// Watch bounds the run (watch.go): a zero field takes the job's
	// (core.RunWatchFrom of the task's context), then the default; a
	// negative one turns that check off.
	Watch core.RunWatch
	// OOB is the task's out-of-band interaction server, set by the sensor
	// from its operator's configuration (never from a job). A confined
	// task's forwarder carries the interaction API to it and adds its token
	// (egress.OOBServer); the token never reaches the tool. Without a
	// forwarder (a sandbox that does not confine the network) it is unused.
	OOB *egress.OOBServer
}

// TargetOutcome is one target's outcome.
type TargetOutcome struct {
	Ref    string           `json:"ref"`
	Value  string           `json:"value"`
	State  tool.TargetState `json:"state"`
	Class  tool.ErrorClass  `json:"class,omitempty"`
	Detail string           `json:"detail,omitempty"`
}

// Stats are what the host accepted and refused.
type Stats struct {
	Records     int            `json:"records"`
	Bytes       int64          `json:"bytes"`
	Capped      bool           `json:"capped,omitempty"`
	Quarantined map[string]int `json:"quarantined,omitempty"`
	Invalid     int            `json:"invalid,omitempty"`
	// ContractViolations counts records that miss the task capability's
	// contract (required paths, allowed outputs).
	ContractViolations int `json:"contract_violations,omitempty"`
}

// LogLine is one line a tool logged (redacted).
type LogLine struct {
	Level  string         `json:"level"`
	Msg    string         `json:"msg"`
	Fields map[string]any `json:"fields,omitempty"`
}

// Artifact is a file a tool produced, verified (size and digest) and read.
type Artifact struct {
	Name      string
	MediaType string
	SHA256    string
	Data      []byte
}

// Outcome is how a task ended. Report holds every accepted record, also
// for a failed task.
type Outcome struct {
	Report    *ctis.Report
	Status    tool.Status
	Err       *tool.Error
	Targets   []TargetOutcome
	Stats     Stats
	Logs      []LogLine
	Artifacts []Artifact
	// Verdicts of a retest task, one per item in task order (see
	// tool.Retester): an item whose target the policy refused, an item
	// without a verdict, and Fixed on a target not reported done or in a
	// task that did not finish are Unverifiable.
	Verdicts []tool.RetestVerdict
	// Unfinished are the targets (values, in task order) a run that
	// stopped part-way never reached; the run is partial and delivers what
	// it settled. Empty when the run finished.
	Unfinished []string
	Sandbox    executor.Status
	Stderr     string
	ExitCode   int
	Duration   time.Duration
	// Egress is what a confined task asked its forwarder for (api
	// RFC-060): every destination, allowed or refused, at most
	// MaxEgressRecords; EgressDropped counts the rest. Nil when the task's
	// network was not confined.
	Egress        []egress.Record
	EgressDropped int
	// EgressTally counts the task's connections the forwarder's scope
	// allowed and refused, in all and per target (nil when the task's
	// network was not confined). A target the scope refused every
	// connection toward is failed with tool.EgressRefused in Targets.
	EgressTally *egress.Tally
	// TargetRate is a confined task's per-host rate outcome: the ceiling,
	// the rates reached, and the hosts it could not fully cover (Gaps: the
	// task still completes; the hosts are reported, not read as "no
	// findings"). Nil when the task's network was not confined.
	TargetRate *adapt.Summary
	// Reach is what a confined task's connections toward its targets
	// showed (reached, port closed, no route, timeout, no such name); the
	// job result carries it (reach.Recorder.Metadata). Nil when the task's
	// network was not confined or it dialed nothing.
	Reach *reach.Report
	// Attempts is how many times the task was started (1, or 2 after a
	// transient start failure); Transient is why the first start failed
	// ("" when it did not): slow_start, handshake_timeout, oom_kill or
	// start_eagain.
	Attempts  int
	Transient string
	// Identity is the identification the task's requests carried: the
	// User-Agent, the headers (secret-looking values masked) with where each
	// came from, and the query parameter with whether the tool applied it.
	// The result carries it (core.MetaHTTPIdentity) so the platform shows
	// what a scan was sent with. Nil when the task carried none.
	Identity *tool.AppliedIdentity
	// startKind is how this attempt's start failed ("" when it did not).
	startKind string
}

// ReportJSON is the report as JSON (a scanner's raw output for the
// existing parsers: the generic CTIS parser reads it as it is).
func (o *Outcome) ReportJSON() ([]byte, error) { return json.Marshal(o.Report) }

// RunBuiltin runs one task of a tool compiled into this sensor: the binary
// is re-executed as "<self> __openctem-tool <name>" in the sandbox.
func (h *Host) RunBuiltin(ctx context.Context, t tool.Tool, task tool.Task, o RunOptions) (*Outcome, error) {
	self := h.Self
	if self == "" {
		exe, err := os.Executable()
		if err != nil {
			return nil, fmt.Errorf("toolhost: find this program: %w", err)
		}
		self = exe
	}
	m := t.Manifest().Normalized()
	return h.lifecycle(ctx, m, task, func() (*Outcome, error) {
		return h.withRetry(ctx, m, func() (*Outcome, error) {
			return h.run(ctx, m, task, o, []string{self, adapter.ToolArg, m.Name}, "built-in (re-executed, adapter protocol v1)")
		})
	})
}

// lifecycle runs one task and logs, to the task's command log (LogSink),
// which tool ran and how it ended: the line an operator looks for first.
func (h *Host) lifecycle(ctx context.Context, m tool.Manifest, task tool.Task, run func() (*Outcome, error)) (*Outcome, error) {
	if h.LogSink == nil {
		return run()
	}
	start := time.Now()
	started := map[string]any{"tool": m.Name, "tool_version": m.Version, "targets": len(task.Targets), "capability": task.Capability}
	if mg, _ := effectiveHTTP(m, h.Policy, orgPolicyFor(m, task), sendsHTTPToTargets(m, task), taskHosts(task)); mg != nil && mg.eff.String() != "" {
		s := mg.eff.String()
		// What the tool's requests look like to the targets (tool.yaml http),
		// recorded with the task.
		started["http"] = s
	}
	h.LogSink(ctx, m.Name, LogLine{Level: "info", Msg: fmt.Sprintf("Tool %s %s started", m.Name, m.Version), Fields: started})
	out, err := run()
	fields := map[string]any{"tool": m.Name, "duration_ms": time.Since(start).Milliseconds()}
	switch {
	case err != nil:
		h.LogSink(ctx, m.Name, LogLine{Level: "error", Msg: fmt.Sprintf("Tool %s could not run", m.Name), Fields: fields})
		return out, err
	case out == nil:
		return out, err
	}
	fields["status"] = string(out.Status)
	fields["exit_code"] = out.ExitCode
	fields["records"] = out.Stats.Records
	level := "info"
	if out.Err != nil {
		fields["error_class"] = string(out.Err.Class)
		level = "warn"
		if out.Status == tool.StatusFailed {
			level = "error"
		}
	}
	h.LogSink(ctx, m.Name, LogLine{Level: level, Msg: fmt.Sprintf("Tool %s finished: %s", m.Name, out.Status), Fields: fields})
	return out, err
}

// RunManifest runs one task of a tool described by a manifest file: an
// adapter (run.profile adapter) or a CLI (run.profile exec).
func (h *Host) RunManifest(ctx context.Context, m tool.Manifest, task tool.Task, o RunOptions) (*Outcome, error) {
	m = m.Normalized()
	if m.Run == nil {
		return nil, errors.New("toolhost: the manifest has no run section")
	}
	if !o.Trusted {
		st := h.backend().Status()
		if !st.NetworkEnforced || st.Mode != executor.ModeRequired {
			return nil, tool.Refused("an untrusted adapter runs only on a sandbox backend that enforces its network class in required mode")
		}
	}
	argv := slices.Clone(m.Run.Argv)
	if o.Dir != "" && !filepath.IsAbs(argv[0]) && strings.ContainsRune(argv[0], filepath.Separator) {
		argv[0] = filepath.Join(o.Dir, argv[0])
	}
	return h.lifecycle(ctx, m, task, func() (*Outcome, error) {
		return h.withRetry(ctx, m, func() (*Outcome, error) {
			if m.Run.Profile == tool.ProfileExec {
				return h.runExec(ctx, m, task, o, argv)
			}
			return h.run(ctx, m, task, o, argv, "adapter (adapter protocol v1)")
		})
	})
}

func (h *Host) backend() executor.Backend {
	if h.Backend != nil {
		return h.Backend
	}
	return executor.Current()
}

// prepared is a task checked and ready to start.
type prepared struct {
	m     tool.Manifest
	task  tool.Task
	creds []toolwire.Credential
	// scrub removes the delivered values from every output (nil: none).
	scrub *scrubber
	// keyed are the hosts delivered provider keys may be sent to: a vendor
	// task's forwarder admits them besides its manifest's vendor hosts.
	keyed   []string
	workdir string
	asm     *toolrt.Assembler
	// refused are the targets the policy refused (never sent to the tool).
	refused []TargetOutcome
	// timeout is the task's run time after admission.
	timeout time.Duration
	// asked are the retest items as asked; refusedItems those on refused
	// targets (never sent to the tool).
	asked        []tool.RetestItem
	refusedItems map[string]bool
	// rateLine says the local policy changed the rate (nil: it did not).
	rateLine *LogLine
	// credLines say how the task's credentials were resolved (never a
	// value): sources, gates, a failed fetch.
	credLines []LogLine
	// targetRate is RunOptions.TargetRate.
	targetRate float64
	// budget is the task's per-host budget (budgetOf; nil: none);
	// budgetLine says it changed the tool's rate key (nil: it did not).
	budget     *adapt.HostBudget
	budgetLine *LogLine
	// oob is RunOptions.OOB.
	oob *egress.OOBServer
	// mapping turns an exec tool's json or jsonl output into CTIS.
	mapping *mapping.Mapping
	// notes are the runtime's own log lines for the outcome (parser
	// issues), bounded.
	notes []LogLine
	// contentPaths are the task's content packs, granted read-only.
	contentPaths []string
	// egress is the job's proxy pool: the forwarder's Dial hook (nil:
	// direct).
	egress core.EgressDialer
	// applied is the identification the task's requests carry (nil: none).
	applied *tool.AppliedIdentity
	// inject is the identification the task's forwarder puts on every
	// request, for a tool that cannot (nil: the tool carries it).
	inject *egress.Identity
	// secretKey is Host.SecretFingerprintKey.
	secretKey []byte
}

// prepare checks the manifest and the task (targets, config), admits it
// against the policy, checks the credentials and makes the task directory.
// Nothing exists on disk and no credential is read before the task is
// admitted.
func (h *Host) prepare(ctx context.Context, m tool.Manifest, task tool.Task, o RunOptions) (*prepared, *tool.Error, error) {
	if err := m.Validate(); err != nil {
		return nil, nil, err
	}
	if task.ID == "" {
		task.ID = fmt.Sprintf("task-%d", time.Now().UnixNano())
	}
	if ierr := checkTargets(m, task.Targets); ierr != nil {
		return nil, ierr, nil
	}
	if ierr := toolrt.CheckRetest(m, task); ierr != nil {
		return nil, ierr, nil
	}
	// Limits the task cannot keep, and an unconfined active tool, are refused.
	if ierr := cmp.Or(h.checkLimits(m, task), h.checkUnconfined(m)); ierr != nil {
		return nil, ierr, nil
	}
	egressDialer := taskEgressDialer(ctx, task)
	if ierr := h.checkEgress(m, egressDialer); ierr != nil {
		return nil, ierr, nil
	}
	task, ierr := admitContract(m, task)
	if ierr != nil {
		return nil, ierr, nil
	}
	cfg, ierr := effectiveConfig(m, task.Config)
	if ierr != nil {
		return nil, ierr, nil
	}
	// A tool that can connect to its targets is refused without a per-host
	// budget (budget.go), read on the effective configuration: a vendor
	// tool's ${config.<key>} vendor hosts are named there.
	if ierr := requireBudget(m, tool.Task{Targets: task.Targets, Config: cfg}, o); ierr != nil {
		return nil, ierr, nil
	}
	cfg, rateLine, err := capRate(m, cfg, h.Policy)
	if err != nil {
		return nil, tool.AsError(tool.Invalid("%v", err)), nil
	}
	budget := budgetOf(m, tool.Task{Targets: task.Targets, Config: cfg}, o)
	cfg, budgetLine, err := capBudgetRate(m, cfg, budget, task.Targets, confines(h.backend(), m))
	if err != nil {
		return nil, tool.AsError(tool.Invalid("%v", err)), nil
	}
	task.Config = cfg
	pol := h.Policy
	if m.Permissions.Sandbox == tool.SandboxBrowser {
		// A browser runs a target's scripts: only where every control holds
		// and the task's network namespace leads to its forwarder alone.
		if st := h.backend().Status(); !st.NetworkEnforced || st.Mode != executor.ModeRequired || !st.Complete() {
			return nil, refusedErr("%s runs a web browser: only on a sandbox that enforces every control in required mode and confines the network", m.Name), nil
		}
	}
	if h.Shared {
		if st := h.backend().Status(); !st.NetworkEnforced || st.Mode != executor.ModeRequired {
			return nil, tool.AsError(tool.Refused("a shared sensor runs tools only on a sandbox that enforces every control and confines the network")), nil
		}
		pol = sharedPolicy{inner: h.Policy}
	}
	adm, ierr := Admit(ctx, m, task, pol, o.Mode)
	if ierr != nil {
		return nil, ierr, nil
	}
	task = adm.Task
	// The job's identification is checked at this boundary before any of
	// it reaches a request header or an argv element: an invalid one
	// refuses the task, never stripped.
	if err := task.OrgHTTP.Validate(); err != nil {
		return nil, refusedErr("the job's identification is invalid: %v", err), nil
	}
	// A task that sends no HTTP to its targets gets none of the
	// organization's identification: not in Task.Identity, not in its http
	// settings (Context.HTTP defaults, {{http.user_agent}},
	// {{http.headers:-flag}}), so it never reaches a passive source, a
	// vendor API or a registry. The organization's TLS rule still applies.
	org := orgPolicyFor(m, task)
	mg, ierr := effectiveHTTP(m, h.Policy, org, sendsHTTPToTargets(m, task), taskHosts(task))
	if ierr != nil {
		return nil, ierr, nil
	}
	task.Identity = mg.identity
	if err := task.Identity.Validate(); err != nil {
		return nil, refusedErr("the job's identification is invalid: %v", err), nil
	}
	task.HTTP, task.OrgHTTP = mg.eff, nil
	applied := mg.applied
	// The forwarder can carry the identification for a tool that cannot
	// only where it is the tool's sole way out: a sandbox that confines
	// the network of a tool that reaches its targets.
	canInject := m.Permissions.Network == tool.NetTargets && h.backend().Status().NetworkEnforced
	inject, ierr := checkIdentity(m, task, canInject)
	if ierr != nil {
		return nil, ierr, nil
	}
	var injected *egress.Identity
	if applied != nil && task.Identity != nil {
		applied.Carrier = tool.CarrierTool
	}
	if inject {
		injected = forwarderIdentity(task.Identity)
		applied.Carrier = tool.CarrierForwarder
		// The forwarder sets each host's own User-Agent on every request.
		applied.UserAgentReason = ""
	}
	contentPaths, err := tool.CheckTaskContent(m, task, h.ContentRoot)
	if err != nil {
		return nil, tool.AsError(err), nil
	}
	task.Egress = nil // kept in prepared only: it never travels with the task
	p := &prepared{secretKey: h.SecretFingerprintKey, m: m, task: task, refused: adm.Refused, timeout: adm.Timeout, asked: task.Retest, rateLine: rateLine, contentPaths: contentPaths,
		targetRate: o.TargetRate, budget: budget, budgetLine: budgetLine, egress: egressDialer, applied: applied, oob: o.OOB, inject: injected}
	if task.IsRetest() && len(adm.Refused) > 0 {
		// A retest never reaches a target the policy refused: its items
		// are not sent and end unverifiable.
		refused := map[string]bool{}
		for _, r := range adm.Refused {
			refused[r.Ref] = true
		}
		p.refusedItems = map[string]bool{}
		kept := task.Retest[:0:0]
		for _, it := range task.Retest {
			if refused[it.Target] {
				p.refusedItems[it.Ref] = true
				continue
			}
			kept = append(kept, it)
		}
		p.task.Retest = kept
	}
	ts, ierr := h.secretsFor(ctx, m, p.task, o.Credentials)
	if ierr != nil {
		return nil, ierr, nil
	}
	p.creds, p.keyed, p.credLines = ts.creds, ts.keyed, ts.lines
	p.scrub = newScrubber(ts.values)
	// Under the task root, which the sandbox hides from every other task.
	dir, err := executor.NewTaskDir("tool-")
	if err != nil {
		return nil, nil, fmt.Errorf("toolhost: task directory: %w", err)
	}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		dir = r
	}
	p.workdir = dir
	// A wordlist slot becomes one file in the task directory (the task's
	// own copy of the content list: the caller's is not changed).
	p.task.Content = slices.Clone(p.task.Content)
	consumed, werr := composeWordlists(m, &p.task, dir, &p.notes)
	if werr != nil {
		_ = os.RemoveAll(dir)
		return nil, werr, nil
	}
	p.contentPaths = withoutPaths(p.contentPaths, consumed)
	p.asm = toolrt.NewAssembler(m, p.task, toolrt.NewChecker(m))
	return p, nil, nil
}

// taskEnv is the environment a task starts with: the tool's own vendor
// namespace (envOwner) on an organization's sensor; on a shared sensor no
// vendor namespace at all (the operator's tool accounts are never spent on
// an organization's task), whatever the operator allowed by name.
func (h *Host) taskEnv(m tool.Manifest, set map[string]string) []string {
	env := core.ScannerEnvironFor(envOwner(m), set)
	if h.Shared {
		env = core.WithoutVendorEnv(env)
	}
	return env
}

// taskSetEnv is the variables the caller sets for the task, without any
// vendor namespace on a shared sensor.
func (h *Host) taskSetEnv(set map[string]string) map[string]string {
	if !h.Shared || len(set) == 0 {
		return set
	}
	out := make(map[string]string, len(set))
	for k, v := range set {
		if !core.VendorEnvName(k) {
			out[k] = v
		}
	}
	return out
}

// envOwner is the tool whose vendor environment namespace the task gets
// (core.ScannerEnvironFor): a tool compiled into the sensor gets its own; a
// program the operator installed (a run section) gets none, and receives
// the credentials its manifest declares in the run message.
func envOwner(m tool.Manifest) string {
	if m.Run != nil {
		return ""
	}
	return m.Name
}

func checkTargets(m tool.Manifest, targets []tool.Target) *tool.Error {
	if len(targets) > MaxTargets {
		return tool.AsError(tool.Invalid("%d targets, more than %d", len(targets), MaxTargets))
	}
	if m.Class == tool.TargetScan && len(targets) == 0 {
		return tool.AsError(tool.Invalid("a target-scan task needs targets"))
	}
	seen := map[string]bool{}
	for i, t := range targets {
		if t.Ref == "" || seen[t.Ref] {
			return tool.AsError(tool.Invalid("target %d: a unique ref is required", i))
		}
		seen[t.Ref] = true
		if strings.TrimSpace(t.Value) == "" || strings.IndexFunc(t.Value, unicode.IsControl) >= 0 || len(t.Value) > 4096 {
			return tool.AsError(tool.Invalid("target %q: empty, too long or with control characters", t.Ref))
		}
		if t.Type != "" && len(m.Consumes) > 0 && !slices.Contains(m.Consumes, t.Type) {
			return tool.AsError(tool.Invalid("target %q: %s does not consume %s", t.Ref, m.Name, t.Type))
		}
	}
	return nil
}

// effectiveConfig validates the task's configuration against the schema
// and fills the defaults.
func effectiveConfig(m tool.Manifest, raw json.RawMessage) (json.RawMessage, *tool.Error) {
	schema, err := m.ConfigSchema()
	if err != nil {
		return nil, tool.AsError(tool.Invalid("config schema: %v", err))
	}
	raw = bytes.TrimSpace(raw)
	empty := len(raw) == 0 || string(raw) == "{}" || string(raw) == "null"
	if schema == nil {
		if !empty {
			return nil, tool.AsError(tool.Invalid("%s takes no configuration", m.Name))
		}
		return json.RawMessage("{}"), nil
	}
	if empty {
		raw = []byte("{}")
	}
	if err := schema.ValidateJSON(raw); err != nil {
		return nil, tool.AsError(tool.Invalid("%v", err))
	}
	var given map[string]any
	if err := json.Unmarshal(raw, &given); err != nil {
		return nil, tool.AsError(tool.Invalid("%v", err))
	}
	merged := schema.Defaults()
	for k, v := range given {
		if sub, ok := v.(map[string]any); ok {
			if def, ok := merged[k].(map[string]any); ok {
				for sk, sv := range sub {
					def[sk] = sv
				}
				continue
			}
		}
		merged[k] = v
	}
	b, err := json.Marshal(merged)
	if err != nil {
		return nil, tool.AsError(tool.Invalid("%v", err))
	}
	return b, nil
}

func (p *prepared) redact(s string) string { return p.scrub.String(s) }

// forget drops the task's credentials once it ended (best effort: the
// values were strings, which Go does not let us overwrite).
func (p *prepared) forget() {
	for i := range p.creds {
		p.creds[i] = toolwire.Credential{}
	}
	p.creds = nil
	p.scrub.wipe()
}

// redactRequests removes the task's secrets from an out-of-process tool's
// request lines (URL and error class), as from its verdict detail.
func (p *prepared) redactRequests(in []tool.RequestResult) []tool.RequestResult {
	if len(in) == 0 || p.scrub == nil {
		return in
	}
	out := make([]tool.RequestResult, len(in))
	for i, r := range in {
		r.URL, r.Error = p.redact(r.URL), p.redact(r.Error)
		out[i] = r
	}
	return out
}

// failedOutcome is the outcome of a task refused before it started.
func (h *Host) failedOutcome(m tool.Manifest, task tool.Task, e *tool.Error) *Outcome {
	asm := toolrt.NewAssembler(m, task, toolrt.NewChecker(m))
	out := &Outcome{Status: tool.StatusFailed, Err: e, Report: asm.Report(time.Now().UTC()), ExitCode: -1}
	for _, it := range task.Retest {
		detail := "the retest did not run"
		if e != nil {
			detail += ": " + string(e.Class)
		}
		out.Verdicts = append(out.Verdicts, tool.RetestVerdict{Ref: it.Ref, Verdict: tool.Unverifiable, Detail: detail})
	}
	if e != nil && e.Class == tool.RefusedByPolicy {
		out.Status = tool.StatusFailed
	}
	h.stamp(out, m, task, "not started")
	return out
}

func (h *Host) stamp(out *Outcome, m tool.Manifest, task tool.Task, execution string) {
	toolrt.Stamp(out.Report, toolrt.Provenance{
		Tool: m.Name, ToolVersion: m.Version, ManifestDigest: m.Digest(), Protocol: toolwire.Version,
		Execution: execution, Sandbox: out.Sandbox, Network: string(m.Permissions.Network), Sensor: h.Sensor,
		Attempt: task.Attempt, Status: out.Status, Records: out.Stats.Records,
		Quarantined: out.Stats.Quarantined, Invalid: out.Stats.Invalid, Capped: out.Stats.Capped,
		Capability: task.Capability, ContractViolations: out.Stats.ContractViolations,
	})
}

// session is one running adapter task.
type session struct {
	h   *Host
	p   *prepared
	o   RunOptions
	out *Outcome
	// ctx is the context the task was run with (for LogSink).
	ctx context.Context

	invalid  int
	lastProg time.Time
	result   *toolwire.Result
	logMu    sync.Mutex
	// budgetStop is set when the task was stopped because the job's own
	// time budget ran out (its context's deadline) or the platform asked
	// for what it finished (core.ErrStoppedByPlatform), not by a cancel.
	budgetStop bool
	// stopDetail says why a stop that keeps the settled targets happened
	// ("": the job's time budget).
	stopDetail string

	// The run watch (watch.go).
	watch      core.RunWatch
	cpu        *core.ProcessCPU
	lastActive time.Time
	cpuMark    time.Duration
	cpuMarkAt  time.Time
	settledAt  time.Time
	// watchStop is why the watch stopped the tool ("": it did not).
	watchStop string
	// handshake is the start handshake timeout of this task.
	handshake time.Duration
	// oom is set when the kernel killed the tool for memory: "oom_kill"
	// (the host's) or "oom_envelope" (the task's own limit).
	oom string
}

// run runs an adapter-protocol task.
func (h *Host) run(ctx context.Context, m tool.Manifest, task tool.Task, o RunOptions, argv []string, execution string) (*Outcome, error) {
	start := time.Now()
	p, ierr, err := h.prepare(ctx, m, task, o)
	if err != nil {
		return nil, err
	}
	if ierr != nil {
		return h.failedOutcome(m, task, ierr), nil
	}
	defer func() { _ = os.RemoveAll(p.workdir) }()
	defer p.forget()

	inR, inW, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		_ = inR.Close()
		_ = inW.Close()
		return nil, err
	}
	defer func() { _ = inW.Close(); _ = outR.Close() }()
	stderr := &cappedBuffer{max: MaxStderr}
	be := h.backend()
	eg, err := h.startEgress(ctx, be, p)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return nil, err
	}
	defer eg.stop()
	canary := h.startCanary(ctx, p, eg)
	defer canary.end()
	cpu := &core.ProcessCPU{}
	t, err := be.Prepare(executor.TaskSpec{
		ID: m.Name, Argv: argv, Env: h.taskEnv(m, o.Env), SetEnv: h.taskSetEnv(o.Env), Dir: p.workdir,
		WritePaths: append([]string{p.workdir}, o.WritePaths...), ReadPaths: append(executor.ReadPathsFrom(ctx), p.contentPaths...), Limits: o.Limits,
		Network: networkClass(m.Permissions.Network), Stdin: inR, Stdout: outW, Stderr: stderr,
		Hooks: executor.ProcessHooks{Configure: core.ConfigureScannerProcess, Started: func(cmd *exec.Cmd) {
			core.ApplyScannerPriority(cmd)
			// The tool's CPU time, with the processes it starts (liveness).
			if cmd != nil && cmd.Process != nil {
				core.TrackProcess(ctx, cmd.Process.Pid)
				cpu.Track(cmd.Process.Pid)
			}
		}, Finished: core.ReapScannerProcess},
		EgressProxy: eg.proxyPath(), EgressDNS: eg.dnsPath(), Envelope: envelopeFor(m),
		Browser: m.Permissions.Sandbox == tool.SandboxBrowser, Passive: !m.Tier.Exceeds(tool.T0),
	})
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("toolhost: %w", err)
	}
	defer func() { _ = t.Cleanup() }()

	_, idle, _, maxRecords := m.Resources.Limits()
	timeout := p.timeout
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !task.Deadline.IsZero() {
		var c context.CancelFunc
		runCtx, c = context.WithDeadline(runCtx, task.Deadline)
		defer c()
	}
	// The process gets its own context: a cancel is a protocol cancel
	// first (the tool may stop cleanly within the grace), then a kill.
	procCtx, procCancel := context.WithTimeout(context.WithoutCancel(ctx), timeout+3*cancelGrace)
	defer procCancel()
	// The launch waits while the sensor's host is overloaded (Governor).
	release, err := h.admit(ctx, m)
	if err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return nil, err
	}
	defer release()
	// Measured after the admission: the start handshake waits longer on a
	// host that stalls.
	handshake := h.handshakeTimeout()
	if err := t.Start(procCtx); err != nil {
		_ = inR.Close()
		_ = outW.Close()
		return nil, fmt.Errorf("toolhost: start %s: %w", m.Name, err)
	}
	_ = inR.Close()
	_ = outW.Close()

	s := &session{h: h, p: p, o: o, out: &Outcome{Sandbox: be.Status()}, ctx: ctx,
		watch: watchFor(o.Watch, core.RunWatchFrom(ctx)), cpu: cpu, handshake: handshake}
	_, _, maxBytes, _ := m.Resources.Limits()
	stopReason, stopClass := s.drive(runCtx, ctx, t, toolwire.NewWriter(inW), outR, idle, maxRecords, maxBytes)
	_ = inW.Close()

	waitDone := make(chan *executor.Result, 1)
	go func() {
		res, _ := t.Wait()
		waitDone <- res
	}()
	var res *executor.Result
	select {
	case res = <-waitDone:
	case <-time.After(cancelGrace):
		t.Kill("did not exit after its result")
		// A killed process is reaped at once; the wait is bounded anyway so
		// nothing the tool left behind can hold the task open.
		select {
		case res = <-waitDone:
		case <-time.After(cancelGrace):
		}
	}
	s.finish(res, stopReason, stopClass, stderr, start, execution)
	recordUsage(ctx, res, s.oom != "")
	// The canary ends first: its counts are part of the rate outcome.
	canary.end()
	lines := unconfinedBudget(p, eg, s.out)
	for _, l := range append(lines, eg.finish(s.out, p.task.Targets)...) {
		s.log(l.Level, l.Msg, l.Fields)
	}
	egressRefusedVerdicts(s.out, p.asked)
	return s.out, nil
}

func networkClass(n tool.Network) executor.NetworkClass {
	switch n {
	case tool.NetNone:
		return executor.NetworkNone
	case tool.NetTargets:
		return executor.NetworkTargetsOnly
	case tool.NetEgressProxy:
		return executor.NetworkEgressProxy
	case tool.NetResolver:
		return executor.NetworkResolver
	}
	return executor.NetworkAny
}

type lineOrErr struct {
	line []byte
	err  error
}

// drive speaks the protocol until the result, a protocol violation, the
// idle timeout, the task timeout or a cancel. It returns why it stopped
// the tool ("" when the tool sent its result).
func (s *session) drive(runCtx, parent context.Context, t executor.Task, w *toolwire.Writer, out io.Reader,
	idle time.Duration, maxRecords int, maxBytes int64) (string, tool.ErrorClass) {
	lines := make(chan lineOrErr, 64)
	go func() {
		r := toolwire.NewReader(out)
		for {
			line, err := r.Next()
			lines <- lineOrErr{line, err}
			if err != nil {
				close(lines)
				return
			}
		}
	}()
	m, p := s.p.m, s.p
	hello := toolwire.Hello{Envelope: toolwire.Env(toolwire.TypeHello), Protocol: []int{toolwire.Version},
		Runtime:  toolwire.RuntimeInfo{Name: firstNonEmpty(s.h.RuntimeName, "openctem-sensor"), Version: s.h.RuntimeVersion, OS: runtime.GOOS, Arch: runtime.GOARCH},
		Limits:   toolwire.Limits{MaxLine: toolwire.MaxLine, MaxRecords: maxRecords, MaxOutputBytes: maxBytes, MaxArtifactBytes: MaxArtifactBytes},
		Features: toolwire.Features}
	if err := w.Write(hello); err != nil {
		return "the tool did not read its input: " + err.Error(), tool.ToolCrashed
	}
	const (
		stHello = iota
		stManifest
		stRunning
	)
	state := stHello
	hs := cmp.Or(s.handshake, handshakeTimeout)
	timer := time.NewTimer(hs)
	defer timer.Stop()
	reset := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}
	stop := func(reason string, class tool.ErrorClass) (string, tool.ErrorClass) {
		t.Kill(reason)
		return reason, class
	}
	canceled := false
	var cancelAt <-chan time.Time
	var watchTick <-chan time.Time
	if iv := s.watchInterval(); iv > 0 {
		tk := time.NewTicker(iv)
		defer tk.Stop()
		watchTick = tk.C
	}
	for {
		select {
		case now := <-watchTick:
			if state != stRunning || canceled {
				continue
			}
			if why := s.watchdog(now); why != "" {
				// A protocol cancel first (the tool may stop cleanly and keep
				// what it settled), then a kill after the grace.
				s.watchStop = why
				canceled = true
				_ = w.Write(toolwire.Cancel{Envelope: toolwire.Env(toolwire.TypeCancel), Reason: "stopped by the sensor: " + why})
				cancelAt = time.After(cancelGrace)
			}
		case <-runCtx.Done():
			if parent.Err() != nil {
				if !canceled && (errors.Is(parent.Err(), context.DeadlineExceeded) || errors.Is(context.Cause(parent), core.ErrStoppedByPlatform)) {
					// The job's time budget, or the platform asking for
					// what the run finished, not a cancel: what the tool
					// settled before it is kept (finish).
					s.budgetStop = true
					if errors.Is(context.Cause(parent), core.ErrStoppedByPlatform) {
						s.stopDetail = "stopped by the platform: the task stalled"
					}
				}
				if !canceled {
					canceled = true
					_ = w.Write(toolwire.Cancel{Envelope: toolwire.Env(toolwire.TypeCancel), Reason: "canceled"})
					cancelAt = time.After(cancelGrace)
				}
				runCtx = context.Background() // keep reading until the result or the grace ends
				continue
			}
			return stop("task timeout", tool.Timeout)
		case <-cancelAt:
			return stop("canceled (did not stop within the grace period)", tool.Canceled)
		case <-timer.C:
			if state != stRunning {
				return stop(s.noHandshake(hs), tool.ToolCrashed)
			}
			return stop("no message for "+idle.String()+" (idle timeout)", tool.Timeout)
		case le, ok := <-lines:
			if !ok || le.err != nil {
				if le.err != nil && errors.Is(le.err, toolwire.ErrLineTooLong) {
					return stop("a message larger than 1 MiB", tool.OutputRejected)
				}
				if canceled {
					return "canceled", tool.Canceled
				}
				return exitedNoResult, tool.ToolCrashed
			}
			if state == stRunning {
				reset(idle)
			}
			env, err := toolwire.Peek(le.line)
			if err == nil && state == stRunning && env.Type != toolwire.TypeHeartbeat {
				// Anything but a heartbeat is the tool doing work (watch.go).
				s.lastActive = time.Now()
			}
			if err != nil || env.V != toolwire.Version {
				if s.bad() {
					return stop("too many invalid messages", tool.OutputRejected)
				}
				continue
			}
			switch state {
			case stHello:
				var hr toolwire.HelloReply
				if env.Type != toolwire.TypeHello || toolwire.Decode(le.line, &hr) != nil {
					return stop("the first message is not hello", tool.ToolCrashed)
				}
				if hr.Protocol != toolwire.Version {
					return stop(fmt.Sprintf("protocol %d is not supported", hr.Protocol), tool.ToolCrashed)
				}
				if err := w.Write(toolwire.Envelope{V: toolwire.Version, Type: toolwire.TypeDescribe}); err != nil {
					return stop("the tool closed its input", tool.ToolCrashed)
				}
				state = stManifest
			case stManifest:
				if env.Type != toolwire.TypeManifest {
					if s.bad() {
						return stop("too many invalid messages", tool.OutputRejected)
					}
					continue
				}
				var mm toolwire.ManifestMsg
				if toolwire.Decode(le.line, &mm) != nil {
					return stop("unreadable manifest", tool.OutputRejected)
				}
				var self tool.Manifest
				d := json.NewDecoder(bytes.NewReader(mm.Manifest))
				d.DisallowUnknownFields()
				// How the tool is started is the runtime's business; the
				// rest must match the file exactly.
				want := m
				want.Run, self.Run = nil, nil
				if d.Decode(&self) != nil || func() bool { self.Run = nil; return self.Normalized().Digest() != want.Digest() }() {
					return stop("the tool describes itself differently from its manifest", tool.OutputRejected)
				}
				run := toolwire.Run{Envelope: toolwire.Env(toolwire.TypeRun), Task: toolwire.RunTask{Task: p.task, Workdir: p.workdir, Credentials: p.creds}}
				if err := w.Write(run); err != nil {
					return stop("the tool closed its input", tool.ToolCrashed)
				}
				state = stRunning
				s.lastActive, s.cpuMarkAt = time.Now(), time.Now()
				reset(idle)
			case stRunning:
				if res, stopNow, reason, class := s.handle(env, le.line); stopNow {
					return stop(reason, class)
				} else if res != nil {
					s.result = res
					return "", ""
				}
			}
		}
	}
}

func (s *session) bad() bool {
	s.invalid++
	return s.invalid > MaxInvalidMessages
}

// handle processes one message of a running task.
func (s *session) handle(env toolwire.Envelope, line []byte) (res *toolwire.Result, stop bool, reason string, class tool.ErrorClass) {
	asm, chk := s.p.asm, s.p.asm.Checker()
	refuse := func(why string) (*toolwire.Result, bool, string, tool.ErrorClass) {
		s.log("warn", "refused output: "+why, nil)
		if s.bad() {
			return nil, true, "too many invalid messages", tool.OutputRejected
		}
		return nil, false, "", ""
	}
	// Every message the tool sends is scrubbed of the task's secrets before
	// it is read: records, evidence, report info and logs alike.
	line = s.p.scrub.JSONLine(line)
	switch env.Type {
	case toolwire.TypeRecord:
		if s.p.task.IsRetest() {
			return refuse("a retest task reports verdicts, not records")
		}
		var rec toolwire.Record
		if toolwire.Decode(line, &rec) != nil {
			return refuse("unreadable record")
		}
		if rec.Target != "" {
			if _, ok := asm.LookupTarget(rec.Target); !ok {
				return refuse("record for a target not in the task")
			}
		}
		known, err := addRecord(asm, rec.Kind, rec.Target, rec.Data)
		if !known {
			return refuse("unknown record kind")
		}
		if err == nil && s.ctx != nil {
			// An accepted record: the job's output moves (liveness).
			core.RecordOutput(s.ctx, 1, len(rec.Data))
		}
		switch {
		case errors.Is(err, tool.ErrOutputLimit):
			return nil, true, "output limit reached", tool.ResourceExhausted
		case errors.Is(err, tool.ErrUndeclaredOutput):
			s.log("warn", "quarantined: "+s.p.redact(err.Error()), nil)
		case err != nil:
			return refuse(s.p.redact(err.Error()))
		}
	case toolwire.TypeReportInfo:
		var ri toolwire.ReportInfoMsg
		if toolwire.Decode(line, &ri) != nil {
			return refuse("unreadable report info")
		}
		info, err := chk.InfoJSON(ri.Info)
		if err != nil {
			return refuse(s.p.redact(err.Error()))
		}
		asm.SetInfo(info)
	case toolwire.TypeTargetStatus:
		var ts toolwire.TargetStatus
		if toolwire.Decode(line, &ts) != nil {
			return refuse("unreadable target status")
		}
		e := ts.Error.ToError()
		if e != nil {
			e.Detail = s.p.redact(toolrt.CleanString(e.Detail))
		}
		if err := asm.Target(ts.Target, ts.Status, e); err != nil {
			return refuse(err.Error())
		}
		// A target the tool settled counts as finished for the job's
		// progress (the heartbeat's done count; core.Progress).
		if s.ctx != nil {
			core.TargetDone(s.ctx, s.p.targetValue(ts.Target))
		}
	case toolwire.TypeLog:
		var l toolwire.Log
		if toolwire.Decode(line, &l) != nil {
			return refuse("unreadable log")
		}
		s.log(l.Level, l.Msg, l.Fields)
	case toolwire.TypeProgress:
		var pr toolwire.Progress
		if toolwire.Decode(line, &pr) == nil && s.o.Progress != nil && time.Since(s.lastProg) >= time.Second {
			s.lastProg = time.Now()
			s.o.Progress(max(pr.Done, 0), max(pr.Total, 0), s.p.redact(toolrt.CleanString(truncate(pr.Msg, 512))))
		}
	case toolwire.TypeArtifact:
		var a toolwire.Artifact
		if toolwire.Decode(line, &a) != nil {
			return refuse("unreadable artifact")
		}
		art, err := readArtifact(s.p.workdir, a)
		if err != nil {
			return refuse("artifact: " + err.Error())
		}
		if s.p.scrub != nil {
			if data := s.p.scrub.Bytes(art.Data); !bytes.Equal(data, art.Data) {
				art.Data, art.SHA256 = data, sha256Hex(data)
			}
		}
		s.out.Artifacts = append(s.out.Artifacts, art)
	case toolwire.TypeVerdict:
		var v toolwire.VerdictMsg
		if toolwire.Decode(line, &v) != nil {
			return refuse("unreadable verdict")
		}
		if err := asm.Verdict(v.Item, tool.VerdictReport{Verdict: v.Verdict, Detail: s.p.redact(toolrt.CleanString(v.Detail)),
			Code: wireVerdictCode(v.Code), Evidence: v.Evidence, TemplateDigest: v.TemplateDigest, Requests: s.p.redactRequests(v.Requests)}); err != nil {
			return refuse(s.p.redact(err.Error()))
		}
	case toolwire.TypeHeartbeat:
	case toolwire.TypeResult:
		var r toolwire.Result
		if toolwire.Decode(line, &r) != nil {
			return refuse("unreadable result")
		}
		return &r, false, "", ""
	default:
		// Unknown types are ignored (a newer adapter).
	}
	return nil, false, "", ""
}

func (s *session) log(level, msg string, fields map[string]any) {
	msg = s.p.redact(toolrt.CleanString(truncate(msg, 8<<10)))
	clean := map[string]any{}
	for k, v := range fields {
		if len(clean) >= 32 {
			break
		}
		if str, ok := v.(string); ok {
			v = s.p.redact(toolrt.CleanString(truncate(str, 8<<10)))
		} else if b, err := json.Marshal(v); err == nil {
			v = s.p.redact(toolrt.CleanString(truncate(string(b), 8<<10)))
		}
		clean[toolrt.CleanString(truncate(k, 128))] = v
	}
	switch level {
	case "debug", "info", "warn", "error":
	default:
		level = "info"
	}
	line := LogLine{Level: level, Msg: msg, Fields: clean}
	s.logMu.Lock()
	if len(s.out.Logs) < MaxLogLines {
		s.out.Logs = append(s.out.Logs, line)
	}
	s.logMu.Unlock()
	if sink := s.h.LogSink; sink != nil && s.ctx != nil {
		sink(s.ctx, s.p.m.Name, line)
	}
	if l := s.h.Logger; l != nil {
		lv := map[string]slog.Level{"debug": slog.LevelDebug, "info": slog.LevelInfo, "warn": slog.LevelWarn, "error": slog.LevelError}[level]
		args := []any{"tool", s.p.m.Name, "task", s.p.task.ID}
		for k, v := range clean {
			args = append(args, k, v)
		}
		l.Log(context.Background(), lv, msg, args...)
	}
}

// finish computes the outcome.
func (s *session) finish(res *executor.Result, stopReason string, stopClass tool.ErrorClass, stderr *cappedBuffer, start time.Time, execution string) {
	out, p := s.out, s.p
	out.Duration = time.Since(start)
	out.ExitCode = -1
	if res != nil {
		out.ExitCode = res.ExitCode
		out.Sandbox = res.Sandbox
		if (stopReason == "" || stopReason == exitedNoResult) && s.result == nil && oomLike(res) {
			// Killed by nobody we know of: the kernel's OOM killer. Its own
			// envelope's limit is no transient (the tool needs more memory).
			out.startKind = startOOM
			stopReason, stopClass = "killed for lack of memory (SIGKILL)", tool.ToolCrashed
			if res.EnvelopeOOM {
				out.startKind = ""
				s.oom = "oom_envelope"
				stopReason = "killed at its memory limit (the tool's resources.memory)"
			} else {
				s.oom = "oom_kill"
			}
		}
	}
	raw, cut := stderr.Raw()
	out.Stderr = p.redact(toolrt.CleanString(raw))
	if cut {
		// A value straddling the cap leaves a prefix of itself: drop it.
		out.Stderr = p.scrub.trimPartial(out.Stderr) + "\n[output cut]"
	}
	var runErr *tool.Error
	switch {
	case stopReason != "":
		runErr = &tool.Error{Class: stopClass, Retryable: stopClass.Retryable(), Detail: stopReason}
	case s.result != nil && (s.result.Status == tool.StatusFailed || s.result.Status == tool.StatusCanceled):
		runErr = s.result.Error.ToError()
		if runErr == nil {
			runErr = &tool.Error{Class: tool.ToolError, Detail: "the tool reported a failure"}
		}
		if s.result.Status == tool.StatusCanceled {
			runErr = &tool.Error{Class: tool.Canceled, Detail: "canceled"}
		}
		runErr.Detail = p.redact(toolrt.CleanString(runErr.Detail))
	}
	if s.budgetStop && runErr != nil && runErr.Class == tool.Canceled {
		runErr = &tool.Error{Class: tool.Timeout, Retryable: true, Detail: cmp.Or(s.stopDetail, "the job's time budget ran out")}
	}
	if !s.budgetStop && s.watchStop != "" && runErr != nil && runErr.Class == tool.Canceled {
		runErr = s.watchOutcome()
	}
	stoppedPartway := false
	switch {
	case runErr != nil && runErr.Class == tool.ResourceExhausted:
		// Stopped at the output limit: what was accepted is delivered.
		out.Status = tool.StatusPartial
		stoppedPartway = true
	case runErr != nil && keepsSettled(runErr.Class) && !p.task.IsRetest() && p.asm.Done() > 0:
		// Stopped part-way (the tool crashed or failed, or a time limit
		// hit) after it settled some targets: those targets' accepted
		// records are delivered and the rest are listed as unfinished, so
		// one bad target or a late crash never discards the finished work.
		out.Status = tool.StatusPartial
		stoppedPartway = true
	default:
		out.Status = p.asm.Status(runErr)
		if runErr == nil && s.result != nil && s.result.Status == tool.StatusPartial {
			out.Status = tool.StatusPartial
		}
	}
	if runErr != nil && s.oom != "" {
		runErr.StartFailure = s.oom
	}
	out.Err = runErr
	out.Report = p.asm.Report(time.Now().UTC())
	if stoppedPartway {
		markUnfinished(out, p.asm.Unfinished())
	}
	st := p.asm.Checker().Stats()
	out.Stats = Stats{Records: st.Records, Bytes: st.Bytes, Capped: st.Capped, Quarantined: st.Quarantined, Invalid: st.Invalid + s.invalidMessages()}
	for _, r := range p.asm.Results() {
		to := TargetOutcome{Ref: r.Target.Ref, Value: r.Target.Value, State: r.State}
		if r.Error != nil {
			to.Class, to.Detail = r.Error.Class, r.Error.Detail
		}
		out.Targets = append(out.Targets, to)
	}
	p.checkContract(out)
	p.addRefused(out)
	markOutcomes(out)
	out.Verdicts = p.verdicts(runErr)
	if p.budgetLine != nil {
		out.Logs = append(out.Logs, *p.budgetLine)
	}
	if p.rateLine != nil {
		out.Logs = append(out.Logs, *p.rateLine)
	}
	out.Logs = append(out.Logs, p.credLines...)
	out.Identity = p.applied
	s.h.stamp(out, p.m, p.task, execution)
}

// keepsSettled reports whether a run stopped with class still delivers the
// targets it settled: a crash, a tool failure or a time limit. A cancel
// (the platform took the task back, or the sensor is stopping), a policy
// refusal and rejected output (a tool that broke the protocol) never do.
func keepsSettled(class tool.ErrorClass) bool {
	switch class {
	case tool.ToolCrashed, tool.ToolError, tool.Timeout:
		return true
	}
	return false
}

// markUnfinished lists the targets a partial run never reached, in the
// outcome and the report (metadata.targets, state unfinished; the coverage
// is then partial: nothing may be auto-resolved from targets that were not
// scanned).
func markUnfinished(out *Outcome, unfinished []tool.Target) {
	if len(unfinished) == 0 || out.Report == nil {
		return
	}
	values := make([]string, 0, len(unfinished))
	for _, t := range unfinished {
		values = append(values, t.Value)
	}
	out.Unfinished = values
	out.Report.Metadata.CoverageType = ctis.CoveragePartial
}

// markOutcomes writes each target's outcome into the report of a run that
// delivers (ok or partial) as CTIS metadata.targets, replacing what the
// tool wrote there: done, failed with its class, skipped (refused or
// excluded) or unfinished. A failed or canceled run delivers nothing, so it
// carries none.
func markOutcomes(out *Outcome) {
	if out.Report == nil || (out.Status != tool.StatusOK && out.Status != tool.StatusPartial) {
		return
	}
	list := make([]ctis.TargetOutcome, 0, len(out.Targets)+len(out.Unfinished))
	seen := make(map[string]bool, cap(list))
	for _, t := range out.Targets {
		if o, ok := toolrt.TargetOutcomeOf(t.Value, t.State, t.Class); ok && !seen[o.Target] {
			seen[o.Target] = true
			list = append(list, o)
		}
	}
	for _, v := range out.Unfinished {
		if v != "" && !seen[v] {
			seen[v] = true
			list = append(list, ctis.TargetOutcome{Target: v, State: ctis.TargetUnfinished})
		}
	}
	if len(list) == 0 {
		return
	}
	out.Report.Metadata.Targets = list
}

// wireVerdictCode is the verdict code an out-of-process tool may give: a
// runtime-only code (egress_refused) is a claim about the sensor's
// confinement the tool's word cannot prove, so it is dropped; the host sets
// it itself (egressRefusedVerdicts).
func wireVerdictCode(c tool.VerdictCode) tool.VerdictCode {
	if c.RuntimeOnly() {
		return ""
	}
	return c
}

// verdicts are the final verdicts in the order of the task as it was asked
// (before admission removed items on refused targets).
func (p *prepared) verdicts(runErr *tool.Error) []tool.RetestVerdict {
	asked := p.asked
	if len(asked) == 0 {
		return nil
	}
	got := map[string]tool.RetestVerdict{}
	for _, v := range p.asm.Verdicts(runErr) {
		got[v.Ref] = v
	}
	out := make([]tool.RetestVerdict, 0, len(asked))
	for _, it := range asked {
		if p.refusedItems[it.Ref] {
			out = append(out, tool.RetestVerdict{Ref: it.Ref, Verdict: tool.Unverifiable, Detail: "the local policy refused the target"})
			continue
		}
		out = append(out, got[it.Ref])
	}
	return out
}

// addRefused reports the targets the policy refused; a task that ran on
// the rest is at best partial.
func (p *prepared) addRefused(out *Outcome) {
	if len(p.refused) == 0 {
		return
	}
	out.Targets = append(out.Targets, p.refused...)
	if out.Status == tool.StatusOK {
		out.Status = tool.StatusPartial
	}
}

func (s *session) invalidMessages() int { return max(s.invalid, 0) }

// readArtifact opens an artifact beneath the task directory (no symlink
// escape), checks its size and digest and reads it.
func readArtifact(workdir string, a toolwire.Artifact) (Artifact, error) {
	if a.Name == "" || len(a.Name) > 128 || strings.ContainsAny(a.Name, "/\\\x00") {
		return Artifact{}, errors.New("invalid name")
	}
	if a.Size < 0 || a.Size > MaxArtifactBytes {
		return Artifact{}, fmt.Errorf("larger than %d bytes", MaxArtifactBytes)
	}
	rel := filepath.Clean(filepath.FromSlash(a.Path))
	if filepath.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return Artifact{}, errors.New("path outside the task directory")
	}
	full := filepath.Join(workdir, rel)
	resolved, err := filepath.EvalSymlinks(full)
	if err != nil {
		return Artifact{}, errors.New("not found")
	}
	if resolved != full || !strings.HasPrefix(resolved, workdir+string(filepath.Separator)) {
		return Artifact{}, errors.New("path escapes the task directory (symlink)")
	}
	data, digest, err := readRegular(resolved, a.Size)
	if err != nil {
		return Artifact{}, err
	}
	if !strings.EqualFold(digest, a.SHA256) {
		return Artifact{}, errors.New("digest mismatch")
	}
	return Artifact{Name: toolrt.CleanString(a.Name), MediaType: toolrt.CleanString(truncate(a.MediaType, 128)), SHA256: digest, Data: data}, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// cappedBuffer keeps the first max bytes written to it.
type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
	cut bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.cut = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.cut = true
	}
	return len(p), nil
}

func (c *cappedBuffer) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.buf.String()
	if c.cut {
		s += "\n[output cut]"
	}
	return s
}

// Raw is what was kept, without the cut marker, and whether output was cut.
func (c *cappedBuffer) Raw() (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String(), c.cut
}

func (c *cappedBuffer) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Len()
}

func (c *cappedBuffer) Overflowed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cut
}

func (c *cappedBuffer) Bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.buf.Bytes())
}

// targetValue is the value of the task target with ref (the ref itself when
// no target has it): progress names targets by the job's own values.
func (p *prepared) targetValue(ref string) string {
	for _, t := range p.task.Targets {
		if t.Ref == ref {
			return t.Value
		}
	}
	return ref
}

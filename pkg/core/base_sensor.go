package core

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openctemio/sdk-go/pkg/ctis"
	"github.com/openctemio/sdk-go/pkg/netctx"
)

// =============================================================================
// BaseSensor - Base implementation for sensors
// =============================================================================

// BaseSensor provides a base implementation for sensors.
// Embed this in your custom sensor to get common functionality.
type BaseSensor struct {
	name     string
	version  string
	hostname string
	region   string

	// Components
	scanners   map[string]Scanner
	collectors map[string]Collector
	pusher     Pusher
	parsers    *ParserRegistry

	// Configuration
	scanInterval      time.Duration
	collectInterval   time.Duration
	heartbeatInterval time.Duration
	targets           []string

	// State
	status   *SensorStatus
	statusMu sync.RWMutex
	running  bool
	stopCh   chan struct{}
	wg       sync.WaitGroup

	// Verbose output
	verbose bool

	// doorbell, when set, makes the heartbeat announce the doorbell and act
	// on the platform's hints (see SetDoorbell).
	doorbell *Doorbell

	// authGate turns rejected heartbeats (401/403) into a capped backoff,
	// stops command polling while the key is rejected and logs connection
	// trouble without verbose mode (see AuthGate).
	authGate *AuthGate

	// firstHeartbeatNext is the delay FirstHeartbeat returned; the heartbeat
	// loop waits it instead of sending at once (guarded by statusMu).
	firstHeartbeatNext time.Duration
	firstHeartbeatSent bool

	// assetResolver names the asset a scheduled scan's findings belong to
	// (see SetAssetResolver).
	assetResolver AssetResolver

	// capReporter supplies the capability report on every heartbeat (see
	// SetCapabilityReporter); nil reports the tool registry.
	capReporter CapabilityReporter

	// tools is the sensor's tool registry: AddScanner and AddCollector
	// register into it, and it is the default capability report (see
	// Tools).
	tools *ToolRegistry

	// loadReporter supplies the active and maximum jobs on every heartbeat
	// (see SetLoadReporter).
	loadReporter LoadReporter
	// localStore reports the local data on every heartbeat
	// (SetLocalStoreReporter).
	localStore func() *LocalStoreReport

	// heartbeatObserver is told the outcome of every heartbeat
	// (SetHeartbeatObserver).
	heartbeatObserver func(HeartbeatOutcome)

	// manifest is the registration state of the sensor manifest (api
	// RFC-033, manifest.go).
	manifest manifestState

	// control measures the heartbeat loop (ControlStats, api RFC-035).
	control controlTracker

	// localPolicy is the sensor-local policy every heartbeat and manifest
	// reports (SetLocalPolicy); nil reports nothing.
	localPolicy atomic.Pointer[LocalPolicy]
	// posture is what the manifest reports as the sensor's posture
	// (SetPosture); nil reports nothing.
	posture atomic.Pointer[SensorPosture]
	// network supplies the manifest's network report
	// (SetNetworkReporter); nil reports none.
	network atomic.Pointer[networkReporterBox]

	// configReport is the delivery state of the config report
	// (config_report_sync.go).
	configReport configReportState
}

// LocalPolicyPausedMessage is the heartbeat message while the sensor
// owner's kill switch is engaged.
const LocalPolicyPausedMessage = "paused by local policy"

// SetLocalPolicy makes every heartbeat and manifest report lp (api RFC-040
// §5.7): its state ("enforced" or "absent"), digest and summary, never its
// ranges. The platform receives it only when it lists the "local_policy"
// feature on hello. While lp's kill switch is engaged the heartbeat message
// is LocalPolicyPausedMessage. Enforcement is the command poller's and the
// executor's (CommandPoller.SetLocalPolicy); this only reports. Call before
// Start.
func (a *BaseSensor) SetLocalPolicy(lp *LocalPolicy) {
	a.localPolicy.Store(lp)
}

// SetPosture makes every manifest report p (SensorPosture: the platform
// TLS pin and the tool sandbox), to a platform that lists the "posture"
// feature. nil reports nothing. Call before Start.
func (a *BaseSensor) SetPosture(p *SensorPosture) {
	a.posture.Store(p)
}

// Posture is what SetPosture set (nil: none).
func (a *BaseSensor) Posture() *SensorPosture { return a.posture.Load() }

// NetworkReporter supplies the sensor's network self-description
// (netctx.Watcher implements it). Report returns nil until the first
// detection, and never modifies a report it returned.
type NetworkReporter interface {
	Report() *netctx.Report
}

type networkReporterBox struct{ r NetworkReporter }

// SetNetworkReporter makes every manifest carry r's latest report, to a
// platform that lists the "network" feature. A changed report changes the
// manifest digest, so the next heartbeat registers the manifest again. nil
// reports none.
func (a *BaseSensor) SetNetworkReporter(r NetworkReporter) {
	if r == nil {
		a.network.Store(nil)
		return
	}
	a.network.Store(&networkReporterBox{r: r})
}

// withLocalPolicy puts the local policy report on a heartbeat.
func (a *BaseSensor) withLocalPolicy(status *SensorStatus) {
	lp := a.localPolicy.Load()
	if lp == nil || status == nil {
		return
	}
	status.LocalPolicy = lp.Report()
	if status.LocalPolicy.KillSwitch {
		status.Message = LocalPolicyPausedMessage
	}
}

// manifestState is what a BaseSensor knows about its registered manifest.
type manifestState struct {
	mu sync.Mutex
	// local is the digest of the manifest last registered, platform the
	// digest the platform returned for it (echoed on every heartbeat).
	local, platform string
	// requested: a heartbeat answer asked for the manifest again.
	requested bool
	// retryAt delays a registration after a failure.
	retryAt time.Time
	// policy is the platform's policy (api RFC-033 §6.12), nil until a
	// platform says it; omit lets heartbeats leave the inventory out.
	policy *ManifestPolicy
	omit   bool
	// policyVersion is the config_version the policy was read under;
	// seenVersion the latest one a heartbeat answered. They differ when the
	// administrator changed something: the policy is read again.
	policyVersion, seenVersion string
}

// manifestRetryDelay is how long a failed registration waits; the heartbeat
// keeps reporting meanwhile.
const manifestRetryDelay = time.Minute

// syncManifest registers the sensor's manifest when the platform accepts
// one and it is new, changed or asked for, re-reads the policy when the
// platform's config_version moved, and puts the platform's digest on the
// heartbeat. Once the platform acknowledged the manifest with
// omit_inventory the heartbeat is made slim: the tool inventory is left
// out and only each tool's content freshness is sent (api RFC-033 §6.12). It
// never fails the heartbeat: without a registration the platform derives
// the manifest from the heartbeat itself.
func (a *BaseSensor) syncManifest(ctx context.Context, status *SensorStatus) {
	mp, ok := a.pusher.(ManifestPusher)
	if !ok || status == nil || status.Tools == nil {
		return
	}
	model := ""
	switch {
	case status.Capacity != nil:
		model = ConcurrencyModelDynamic
	case status.MaxConcurrentJobs > 0:
		model = ConcurrencyModelFixed
	}
	m := BuildManifest(status, status.Resources, model)
	if p := a.posture.Load(); p != nil {
		m.Posture = p
	}
	if nb := a.network.Load(); nb != nil {
		m.Network = nb.r.Report()
	}
	local, err := m.Digest()
	if err != nil {
		return
	}

	st := &a.manifest
	st.mu.Lock()
	defer st.mu.Unlock()
	if local == st.local && !st.requested {
		a.refreshPolicyLocked(ctx)
		if !st.requested {
			status.ManifestDigest = st.platform
			if st.omit {
				slimHeartbeat(status)
			}
			return
		}
	}
	now := time.Now()
	if now.Before(st.retryAt) {
		// Changed but backing off: the old digest would be asked for again
		// and the platform derives meanwhile, so send none.
		return
	}
	ack, err := mp.PutManifest(ctx, &m)
	switch {
	case errors.Is(err, ErrManifestUnsupported):
		st.local, st.platform, st.requested, st.policy, st.omit = "", "", false, nil, false
		return
	case err != nil:
		st.retryAt = now.Add(manifestRetryDelay)
		if a.verbose {
			fmt.Printf("[%s] Manifest not registered (retry in %s): %v\n", a.name, manifestRetryDelay, err)
		}
		return
	}
	st.local, st.platform, st.requested, st.retryAt = local, ack.Digest, false, time.Time{}
	st.policy, st.omit, st.policyVersion = ack.Policy, ack.OmitInventory, st.seenVersion
	status.ManifestDigest = ack.Digest
	if st.omit {
		slimHeartbeat(status)
	}
	if a.verbose || len(ack.Ignored) > 0 {
		fmt.Printf("[%s] Manifest registered: %s (%d tools accepted, %d items ignored)\n",
			a.name, shortDigest(ack.Digest), len(ack.AcceptedTools), len(ack.Ignored))
		for _, i := range ack.Ignored {
			fmt.Printf("[%s]   ignored %s %q: %s\n", a.name, i.Path, i.Value, i.Reason)
		}
	}
}

// refreshPolicyLocked re-reads the policy (GET /manifest) when the
// platform's config_version moved since it was read. A platform that lost
// the manifest gets it again (requested). Errors keep the old policy and
// retry on the next heartbeat.
func (a *BaseSensor) refreshPolicyLocked(ctx context.Context) {
	st := &a.manifest
	if st.seenVersion == "" || st.seenVersion == st.policyVersion {
		return
	}
	r, ok := a.pusher.(ManifestStateReader)
	if !ok {
		st.policyVersion = st.seenVersion
		return
	}
	ack, err := r.GetManifestState(ctx)
	switch {
	case errors.Is(err, ErrManifestNotRegistered):
		st.requested = true
		return
	case errors.Is(err, ErrManifestUnsupported):
		st.policyVersion = st.seenVersion // a platform before Phase 2: keep what PUT said
		return
	case err != nil:
		return
	}
	st.policyVersion = st.seenVersion
	st.policy, st.omit = ack.Policy, ack.OmitInventory
	if ack.Digest != st.platform {
		st.requested = true // the platform holds another manifest: send ours
	}
	if a.verbose && ack.Policy != nil {
		fmt.Printf("[%s] Platform policy: tools %v\n", a.name, ack.Policy.AllowedTools)
	}
}

// slimHeartbeat leaves the tool inventory out of a heartbeat and keeps each
// tool's content freshness (api RFC-033 §6.12).
func slimHeartbeat(status *SensorStatus) {
	var content []ToolContent
	for _, t := range status.Tools {
		for _, c := range t.Content {
			content = append(content, ToolContent{Tool: t.Name, ContentInfo: c})
		}
	}
	status.Content = content
	status.Tools, status.Capabilities, status.MaxConcurrentJobs = nil, nil, 0
	// The manifest carries the policy summary; a slim heartbeat keeps what
	// changes or identifies it.
	if lp := status.LocalPolicy; lp != nil {
		status.LocalPolicy = &LocalPolicyReport{State: lp.State, Required: lp.Required, Source: lp.Source, Digest: lp.Digest,
			KillSwitch: lp.KillSwitch, AllowPrivate: lp.AllowPrivate, AllowPrivateSource: lp.AllowPrivateSource, AllowPrivateFile: lp.AllowPrivateFile, AllowsPublic: lp.AllowsPublic, AllowsPrivate: lp.AllowsPrivate}
	}
}

// manifestAsked notes what a heartbeat answer says about the manifest: a
// request to send it again, and the platform's config_version (a change
// makes the next heartbeat re-read the policy).
func (a *BaseSensor) manifestAsked(hints *HeartbeatHints) {
	if hints == nil {
		return
	}
	a.manifest.mu.Lock()
	defer a.manifest.mu.Unlock()
	if slices.Contains(hints.Actions, HeartbeatActionSendManifest) {
		a.manifest.requested = true
	}
	if hints.ConfigVersion != "" {
		a.manifest.seenVersion = hints.ConfigVersion
		if a.manifest.policyVersion == "" {
			a.manifest.policyVersion = hints.ConfigVersion // read under the first one seen
		}
	}
}

// ManifestPolicy returns the platform's policy for this sensor (api RFC-033
// §6.12), nil until the platform said it.
func (a *BaseSensor) ManifestPolicy() *ManifestPolicy {
	a.manifest.mu.Lock()
	defer a.manifest.mu.Unlock()
	if a.manifest.policy == nil {
		return nil
	}
	p := *a.manifest.policy
	p.AllowedTools = slices.Clone(p.AllowedTools)
	p.AllowedCapabilities = slices.Clone(p.AllowedCapabilities)
	return &p
}

// CommandToolGate returns the check the command poller runs before it
// executes a command (CommandPoller.SetCommandGate): a command that names a
// tool (payload "scanner", else "preferred_tool", as the platform's tool
// gate reads it) outside the platform's policy is refused with
// ErrToolNotAllowed (owner decision O2). Commands that name no tool, and
// any command before the platform said a policy, pass.
func (a *BaseSensor) CommandToolGate() func(*Command) error {
	return func(cmd *Command) error {
		if err := a.admitRuntime(cmd); err != nil {
			return err
		}
		tool := commandTool(cmd)
		if tool == "" {
			return nil
		}
		p := a.ManifestPolicy()
		if p == nil || slices.Contains(p.AllowedTools, tool) {
			return nil
		}
		// The administrator may just have allowed it: the heartbeat that
		// announced the new config_version also rang the doorbell for this
		// command, before the policy was read again. Read it now.
		if a.refreshStalePolicy() {
			if p = a.ManifestPolicy(); p == nil || slices.Contains(p.AllowedTools, tool) {
				return nil
			}
		}
		return fmt.Errorf("%w: %s is not allowed on this sensor by the platform's policy", ErrToolNotAllowed, tool)
	}
}

// Refusal rules of the runtime checks of CommandToolGate.
const (
	// RefusalRuleStrongIsolationMissing: the tool needs strong isolation
	// and this sensor has no proven strong backend.
	RefusalRuleStrongIsolationMissing = "strong_isolation_missing"
	// RefusalRuleFeatureMissing: the job requires a feature the sensor does
	// not advertise.
	RefusalRuleFeatureMissing = "required_feature_missing"
)

// maxRequiredFeatures bounds the features one job may require.
const maxRequiredFeatures = 32

// admitRuntime refuses a command the sensor cannot run as required: a tool
// whose isolation level is "strong" unless the sensor advertises a proven
// strong backend (isolation.strong@1, which only a passed start-up probe
// sets), and a job whose required_features name a capability the sensor does
// not advertise. It needs no platform policy, and nothing in the payload
// can satisfy it.
func (a *BaseSensor) admitRuntime(cmd *Command) error {
	if tool := commandTool(cmd); tool != "" && a.tools.ToolIsolation(tool) == "strong" && !a.tools.StrongIsolation() {
		return &LocalPolicyError{Rule: RefusalRuleStrongIsolationMissing,
			Detail: tool + " needs strong isolation and this sensor has no proven strong isolation backend"}
	}
	feats := parseCommandMeta(cmd).RequiredFeatures
	if len(feats) == 0 {
		return nil
	}
	if len(feats) > maxRequiredFeatures {
		return &LocalPolicyError{Rule: RefusalRuleFeatureMissing, Detail: "the job requires too many features"}
	}
	have := a.tools.CapabilityReport(context.Background()).Capabilities
	for _, f := range feats {
		if !slices.Contains(have, f) {
			return &LocalPolicyError{Rule: RefusalRuleFeatureMissing, Detail: "the job requires " + strconv.Quote(f) + ", which this sensor does not advertise"}
		}
	}
	return nil
}

// policyRefreshTimeout bounds the policy read a refused command waits for.
const policyRefreshTimeout = 10 * time.Second

// refreshStalePolicy reads the policy again when a heartbeat announced a
// config_version it was not read under, and reports whether it did.
func (a *BaseSensor) refreshStalePolicy() bool {
	st := &a.manifest
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.seenVersion == "" || st.seenVersion == st.policyVersion {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), policyRefreshTimeout)
	defer cancel()
	a.refreshPolicyLocked(ctx)
	return st.seenVersion == st.policyVersion
}

// commandTool is the tool a command names, canonical and lower case; "" for
// none.
func commandTool(cmd *Command) string {
	if cmd == nil {
		return ""
	}
	m := parseCommandMeta(cmd)
	name := m.Scanner
	if name == "" {
		name = m.PreferredTool
	}
	return strings.ToLower(strings.TrimSpace(CanonicalScannerName(strings.TrimSpace(name))))
}

func shortDigest(d string) string {
	if len(d) > len("sha256:")+12 {
		return d[:len("sha256:")+12]
	}
	return d
}

// SetLoadReporter makes every heartbeat carry r's load: the commands the
// sensor runs now (active_jobs, sent even when 0), its dynamic slots when r
// is a StatusReporter with a resource manager (capacity), and otherwise,
// when the capability report does not already say it, its fixed
// concurrency (max_concurrent_jobs). Pass the sensor's *CommandPoller. Call
// before Start.
func (a *BaseSensor) SetLoadReporter(r LoadReporter) {
	a.statusMu.Lock()
	a.loadReporter = r
	a.statusMu.Unlock()
}

// SetLocalStoreReporter makes every heartbeat carry f's report of the
// sensor's local data (SensorStatus.LocalStore). f is called on every
// heartbeat and must be quick. nil reports nothing. Call before Start.
func (a *BaseSensor) SetLocalStoreReporter(f func() *LocalStoreReport) {
	a.statusMu.Lock()
	a.localStore = f
	a.statusMu.Unlock()
}

// HeartbeatOutcome is one heartbeat as the sensor saw it.
type HeartbeatOutcome struct {
	// Err is nil when the platform answered it (also with a pause).
	Err error
	// Paused: the platform paused or drained this sensor.
	Paused bool
	// ActiveJobs is how many jobs run now.
	ActiveJobs int
	// Next is the delay before the next heartbeat.
	Next time.Duration
}

// SetHeartbeatObserver calls f after every heartbeat. f must be quick. Call
// before FirstHeartbeat and Start.
func (a *BaseSensor) SetHeartbeatObserver(f func(HeartbeatOutcome)) {
	a.statusMu.Lock()
	a.heartbeatObserver = f
	a.statusMu.Unlock()
}

// SetCapabilityReporter makes every heartbeat carry r's report instead of
// the tool registry's (see Tools): the tools the sensor actually has, the
// capabilities it serves and its concurrency. The platform dispatches by it
// (an administrator can only narrow it). nil goes back to the registry. A
// reporter that returns an empty CapabilityReport reports nothing, and the
// platform keeps using its administrator's settings. Call before Start.
func (a *BaseSensor) SetCapabilityReporter(r CapabilityReporter) {
	a.statusMu.Lock()
	a.capReporter = r
	a.statusMu.Unlock()
}

// Tools returns the sensor's tool registry. Every heartbeat reports it
// (unless SetCapabilityReporter replaced it): the scanners and collectors
// added with AddScanner and AddCollector are in it already; register any
// other tool the sensor runs (an executor's scanners:
// DefaultCommandExecutor.SetToolRegistry), the capabilities it serves
// whatever the tools (AddCapabilities) and its cap (SetMaxConcurrentJobs).
// The platform needs no list of a sensor's tools: it learns them here.
func (a *BaseSensor) Tools() *ToolRegistry {
	return a.tools
}

// withCapabilities applies the reporter's report to a heartbeat status.
func (a *BaseSensor) withCapabilities(ctx context.Context, status *SensorStatus) *SensorStatus {
	a.statusMu.RLock()
	r := a.capReporter
	lr := a.loadReporter
	ls := a.localStore
	a.statusMu.RUnlock()
	if ls != nil && status != nil {
		status.LocalStore = ls()
	}
	if r == nil && a.tools != nil {
		r = a.tools
	}
	if r != nil && status != nil {
		r.CapabilityReport(ctx).Apply(status)
	}
	if lr != nil && status != nil {
		status.ActiveJobs = lr.ActiveJobs()
		status.ActiveJobsReported = true
		if sr, ok := lr.(StatusReporter); ok {
			sr.ReportStatus(status)
		}
		// max_concurrent_jobs is the operator's ceiling. A load reporter
		// that reports dynamic slots (Capacity) sizes them itself; its
		// MaxJobs is then only the resource manager's upper bound (64 when
		// the operator set no cap), not a capacity, and reporting it made
		// the platform hand a 4-core sensor more jobs than it runs. Without
		// slots, MaxJobs is the fixed concurrency and stays the report.
		if status.MaxConcurrentJobs == 0 && status.Capacity == nil {
			status.MaxConcurrentJobs = lr.MaxJobs()
		}
	}
	return status
}

// BaseSensorConfig configures a BaseSensor.
type BaseSensorConfig struct {
	Name    string `yaml:"name" json:"name"`
	Version string `yaml:"version" json:"version"`
	// ProductName, Commit and BuildTime describe the sensor binary on every
	// heartbeat ("sensor"); all optional. ProductName defaults to the name
	// given to useragent.SetProduct, then to the executable's name;
	// BuildTime is RFC 3339.
	ProductName       string        `yaml:"product_name" json:"product_name"`
	Commit            string        `yaml:"commit" json:"commit"`
	BuildTime         string        `yaml:"build_time" json:"build_time"`
	Region            string        `yaml:"region" json:"region"` // Deployment region (e.g., "us-east-1", "ap-southeast-1")
	ScanInterval      time.Duration `yaml:"scan_interval" json:"scan_interval"`
	CollectInterval   time.Duration `yaml:"collect_interval" json:"collect_interval"`
	HeartbeatInterval time.Duration `yaml:"heartbeat_interval" json:"heartbeat_interval"`
	Targets           []string      `yaml:"targets" json:"targets"`
	Verbose           bool          `yaml:"verbose" json:"verbose"`
}

// detectRegion detects the deployment region from config or environment variables.
// Priority: config > REGION > AWS_REGION > GOOGLE_CLOUD_REGION > AZURE_REGION
func detectRegion(configRegion string) string {
	if configRegion != "" {
		return configRegion
	}

	// Check environment variables in priority order
	// REGION is the recommended generic variable
	// Cloud-specific variables are auto-detected for convenience
	envVars := []string{
		"SENSOR_REGION",
		"AWS_REGION",
		"AWS_DEFAULT_REGION",
		"GOOGLE_CLOUD_REGION",
		"AZURE_REGION",
	}

	for _, env := range envVars {
		if val := os.Getenv(env); val != "" {
			return val
		}
	}

	return ""
}

// NewBaseSensor creates a new base sensor.
func NewBaseSensor(cfg *BaseSensorConfig, pusher Pusher) *BaseSensor {
	hostname, _ := os.Hostname()
	region := detectRegion(cfg.Region)

	// Set defaults
	if cfg.ScanInterval == 0 {
		cfg.ScanInterval = 1 * time.Hour
	}
	if cfg.CollectInterval == 0 {
		cfg.CollectInterval = 15 * time.Minute
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = 1 * time.Minute
	}

	return &BaseSensor{
		name:              cfg.Name,
		version:           cfg.Version,
		hostname:          hostname,
		region:            region,
		scanners:          make(map[string]Scanner),
		collectors:        make(map[string]Collector),
		pusher:            pusher,
		parsers:           NewParserRegistry(),
		scanInterval:      cfg.ScanInterval,
		collectInterval:   cfg.CollectInterval,
		heartbeatInterval: cfg.HeartbeatInterval,
		targets:           cfg.Targets,
		status: &SensorStatus{
			Name:       cfg.Name,
			Status:     SensorStateStopped,
			Scanners:   []string{},
			Collectors: []string{},
			Region:     region,
			Version:    cfg.Version,
			Hostname:   hostname,
			OS:         HostOS(),
			Arch:       HostArch(),
			SDK:        sdkInfoPtr(),
			Sensor:     sensorBuildPtr(cfg),
		},
		stopCh:   make(chan struct{}),
		verbose:  cfg.Verbose,
		authGate: NewAuthGate(nil),
		tools:    NewToolRegistry(),
	}
}

// Name returns the sensor name.
func (a *BaseSensor) Name() string {
	return a.name
}

// AddScanner adds a scanner to the sensor.
func (a *BaseSensor) AddScanner(scanner Scanner) error {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()

	name := scanner.Name()
	if _, exists := a.scanners[name]; exists {
		return fmt.Errorf("scanner %s already exists", name)
	}

	a.scanners[name] = scanner
	a.status.Scanners = append(a.status.Scanners, name)
	if err := a.tools.RegisterScanner(scanner); err != nil && a.verbose {
		fmt.Printf("[%s] Scanner %s is not reported to the platform: %v\n", a.name, name, err)
	}

	if a.verbose {
		fmt.Printf("[%s] Added scanner: %s\n", a.name, name)
	}

	return nil
}

// AddCollector adds a collector to the sensor.
func (a *BaseSensor) AddCollector(collector Collector) error {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()

	name := collector.Name()
	if _, exists := a.collectors[name]; exists {
		return fmt.Errorf("collector %s already exists", name)
	}

	a.collectors[name] = collector
	a.status.Collectors = append(a.status.Collectors, name)
	if err := a.tools.RegisterCollector(collector); err != nil && a.verbose {
		fmt.Printf("[%s] Collector %s is not reported to the platform: %v\n", a.name, name, err)
	}

	if a.verbose {
		fmt.Printf("[%s] Added collector: %s\n", a.name, name)
	}

	return nil
}

// RemoveScanner removes a scanner from the sensor.
func (a *BaseSensor) RemoveScanner(name string) error {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()

	if _, exists := a.scanners[name]; !exists {
		return fmt.Errorf("scanner %s not found", name)
	}

	delete(a.scanners, name)
	a.tools.Unregister(name)

	// Update status
	newScanners := make([]string, 0)
	for _, s := range a.status.Scanners {
		if s != name {
			newScanners = append(newScanners, s)
		}
	}
	a.status.Scanners = newScanners

	return nil
}

// RemoveCollector removes a collector from the sensor.
func (a *BaseSensor) RemoveCollector(name string) error {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()

	if _, exists := a.collectors[name]; !exists {
		return fmt.Errorf("collector %s not found", name)
	}

	delete(a.collectors, name)
	a.tools.Unregister(name)

	// Update status
	newCollectors := make([]string, 0)
	for _, c := range a.status.Collectors {
		if c != name {
			newCollectors = append(newCollectors, c)
		}
	}
	a.status.Collectors = newCollectors

	return nil
}

// Status returns the current sensor status.
func (a *BaseSensor) Status() *SensorStatus {
	a.statusMu.RLock()
	defer a.statusMu.RUnlock()

	// Return a copy with calculated uptime
	status := *a.status
	if status.StartedAt > 0 {
		status.Uptime = time.Now().Unix() - status.StartedAt
	}
	return &status
}

// Start starts the sensor.
func (a *BaseSensor) Start(ctx context.Context) error {
	a.statusMu.Lock()
	if a.running {
		a.statusMu.Unlock()
		return fmt.Errorf("sensor already running")
	}
	a.running = true
	// The provided edit contained HTTP-related code that is syntactically incorrect
	// in this context and appears to be a copy-paste error.
	// Reverting to original logic for sensor status and start time.
	a.status.Status = SensorStateRunning
	a.status.StartedAt = time.Now().Unix()
	a.stopCh = make(chan struct{})
	a.statusMu.Unlock()

	if a.verbose {
		fmt.Printf("[%s] Starting sensor (version %s)\n", a.name, a.version)
		fmt.Printf("[%s] Scanners: %v\n", a.name, a.status.Scanners)
		fmt.Printf("[%s] Collectors: %v\n", a.name, a.status.Collectors)
		fmt.Printf("[%s] Targets: %v\n", a.name, a.targets)
	}

	// Start heartbeat loop
	a.wg.Add(1)
	go a.heartbeatLoop(ctx)

	// Start scan loop
	if len(a.scanners) > 0 && len(a.targets) > 0 {
		a.wg.Add(1)
		go a.scanLoop(ctx)
	}

	// Start collect loop
	if len(a.collectors) > 0 {
		a.wg.Add(1)
		go a.collectLoop(ctx)
	}

	return nil
}

// Stop stops the sensor gracefully.
func (a *BaseSensor) Stop(ctx context.Context) error {
	a.statusMu.Lock()
	if !a.running {
		a.statusMu.Unlock()
		return nil
	}
	a.running = false
	a.status.Status = SensorStateStopping
	close(a.stopCh)
	a.statusMu.Unlock()

	if a.verbose {
		fmt.Printf("[%s] Stopping sensor...\n", a.name)
	}

	// Wait for goroutines to finish
	done := make(chan struct{})
	go func() {
		a.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		// Clean shutdown
	case <-ctx.Done():
		return ctx.Err()
	}

	// Send final heartbeat
	a.statusMu.Lock()
	a.status.Status = SensorStateStopped
	a.statusMu.Unlock()

	// A final heartbeat with a rejected key would only be another 401.
	if a.pusher != nil && !a.authGate.Rejected() {
		ctx2, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		if err := a.pusher.SendHeartbeat(ctx2, a.withCapabilities(ctx2, a.Status())); err != nil {
			if a.verbose {
				fmt.Printf("[%s] Final heartbeat error: %v\n", a.name, err)
			}
		}
		cancel()
	}

	if a.verbose {
		fmt.Printf("[%s] Sensor stopped\n", a.name)
	}

	return nil
}

// SetDoorbell makes the sensor act on the heartbeat doorbell: heartbeats
// announce the feature, their hints go to d, the advised interval replaces
// the configured one, and scheduled scans and collections are skipped while
// the platform has paused or drained the sensor. Share d with the
// CommandPoller (CommandPoller.SetDoorbell) so it polls when the doorbell
// rings. The pusher must implement DoorbellPusher (*client.Client does);
// otherwise heartbeats stay plain. Call before Start.
func (a *BaseSensor) SetDoorbell(d *Doorbell) {
	a.doorbell = d
	if d != nil {
		// A poller that shares this doorbell also stops polling while the
		// platform rejects the key (CommandPoller.SetDoorbell).
		d.setAuthGate(a.authGate)
	}
}

// AuthGate returns the gate that tracks whether the platform accepts this
// sensor's heartbeats. Share it with a CommandPoller (SetAuthGate) so the
// poller stops polling while the key is rejected; a poller sharing the
// sensor's doorbell gets it automatically.
func (a *BaseSensor) AuthGate() *AuthGate {
	return a.authGate
}

// SetAuthGate replaces the sensor's AuthGate (nil is ignored). Call before
// Start.
func (a *BaseSensor) SetAuthGate(g *AuthGate) {
	if g == nil {
		return
	}
	a.authGate = g
	if a.doorbell != nil {
		a.doorbell.setAuthGate(g)
	}
}

// keyHint names the pusher's API key for log lines without revealing it.
func (a *BaseSensor) keyHint() string {
	if h, ok := a.pusher.(APIKeyHinter); ok {
		return h.APIKeyHint()
	}
	return "(unknown)"
}

// afterHeartbeat reports a heartbeat outcome to the auth gate and returns the
// delay before the next heartbeat: the gate's backoff while the key is
// rejected, otherwise next.
func (a *BaseSensor) afterHeartbeat(err error, next time.Duration) time.Duration {
	if backoff := a.authGate.Observe(err, a.keyHint()); backoff > 0 {
		return backoff
	}
	return next
}

// sendHeartbeat sends one heartbeat and returns the delay before the next.
func (a *BaseSensor) sendHeartbeat(ctx context.Context) time.Duration {
	next, _ := a.heartbeatOnce(ctx, a.Status())
	return next
}

// FirstHeartbeat sends the sensor's first heartbeat now, before Start, and
// returns the delay before the next one and the heartbeat's error. It is the
// daemon's connection check: it goes through the doorbell and the AuthGate
// exactly like the heartbeat loop, so a rejected key is logged and backed off
// the same way (AuthFailureStatus(err) != 0; wait the returned delay before
// trying again). The next Start does not send another heartbeat at once: its
// first one follows the returned delay. Without this, a daemon that checked
// the connection with Pusher.TestConnection sent two heartbeats back to back.
func (a *BaseSensor) FirstHeartbeat(ctx context.Context) (time.Duration, error) {
	status := a.Status()
	if status.Status == SensorStateStopped {
		// About to start; "stopped" would mislead the platform.
		status.Status = SensorStateRunning
	}
	next, err := a.heartbeatOnce(ctx, status)
	a.statusMu.Lock()
	a.firstHeartbeatNext = next
	a.firstHeartbeatSent = true
	a.statusMu.Unlock()
	return next, err
}

// heartbeatOnce sends one heartbeat, tells the observer its outcome, and
// returns the delay before the next and the heartbeat's error.
func (a *BaseSensor) heartbeatOnce(ctx context.Context, status *SensorStatus) (time.Duration, error) {
	next, err := a.heartbeatSend(ctx, status)
	a.statusMu.RLock()
	observe, lr := a.heartbeatObserver, a.loadReporter
	a.statusMu.RUnlock()
	if observe != nil && ctx.Err() == nil {
		o := HeartbeatOutcome{Err: err, Paused: a.paused(), Next: next}
		if lr != nil {
			o.ActiveJobs = lr.ActiveJobs()
		}
		observe(o)
	}
	return next, err
}

// heartbeatSend sends one heartbeat and returns the delay before the next and
// the heartbeat's error.
//
// The report is built first (load snapshot, tool inventory, manifest; the
// manifest exchange is bounded by manifestSyncTimeout) and carries the
// control channel's own stats (ControlStats). A heartbeat that fails is not
// retried with its stale report: the next one follows after
// HeartbeatRetryDelay instead of the full interval.
func (a *BaseSensor) heartbeatSend(ctx context.Context, status *SensorStatus) (time.Duration, error) {
	next := a.heartbeatInterval
	if a.pusher == nil {
		return next, nil
	}
	start := time.Now()
	status = a.withCapabilities(ctx, status)
	a.withLocalPolicy(status)
	mctx, cancel := context.WithTimeout(ctx, manifestSyncTimeout)
	a.syncManifest(mctx, status)
	a.syncConfigReport(mctx, status)
	cancel()
	sent := time.Now()
	status.Control = a.control.stats(sent, sent.Sub(start), next)

	dp, doorbell := a.pusher.(DoorbellPusher)
	if a.doorbell == nil || !doorbell {
		err := a.sendPlainHeartbeat(ctx, status)
		if err != nil {
			a.control.failed()
			if a.verbose {
				fmt.Printf("[%s] Heartbeat error: %v\n", a.name, err)
			}
			return a.afterHeartbeat(err, a.nextAfterFailure(err, next)), err
		}
		a.control.delivered(sent, time.Since(sent), next)
		a.leasesRenewed(sent, status.RunningCommands)
		if a.verbose {
			fmt.Printf("[%s] Heartbeat sent\n", a.name)
		}
		return a.afterHeartbeat(nil, next), nil
	}

	if state := a.doorbell.State(); state != "running" && status.Message != LocalPolicyPausedMessage {
		status.Message = state
	}
	hints, err := dp.SendHeartbeatWithHints(ctx, status)
	if err != nil {
		a.control.failed()
		if AuthFailureStatus(err) != 0 {
			// The auth gate logs this and stops polling; the doorbell's
			// "fixed-interval polling" fallback does not apply.
			a.doorbell.heartbeatRejected()
		} else {
			a.doorbell.HeartbeatFailed()
		}
		if a.verbose {
			fmt.Printf("[%s] Heartbeat error: %v\n", a.name, err)
		}
		return a.afterHeartbeat(err, a.nextAfterFailure(err, next)), err
	}
	rtt := time.Since(sent)
	a.leasesRenewed(sent, status.RunningCommands)
	a.doorbell.Handle(hints)
	a.manifestAsked(hints)
	a.configReportAsked(hints)
	if hints.NextHeartbeat > 0 {
		next = hints.NextHeartbeat
	}
	a.control.delivered(sent, rtt, next)
	return a.afterHeartbeat(nil, next), nil
}

// leasesRenewed tells the load reporter (the sensor's *CommandPoller) that
// the heartbeat sent at sent was answered: the leases of the commands it
// listed were renewed (lease_watchdog.go).
func (a *BaseSensor) leasesRenewed(sent time.Time, ids []string) {
	a.statusMu.RLock()
	obs, ok := a.loadReporter.(LeaseRenewalObserver)
	a.statusMu.RUnlock()
	if ok {
		obs.LeasesRenewed(sent, ids)
	}
}

// sendPlainHeartbeat sends a heartbeat without the doorbell. It still acts on
// cancel_command_ids when the pusher can read them and the load reporter
// (the sensor's *CommandPoller) can stop commands: a command the platform
// canceled, timed out or handed to another sensor is stopped on this
// heartbeat instead of running to the end (api RFC-046 §8).
func (a *BaseSensor) sendPlainHeartbeat(ctx context.Context, status *SensorStatus) error {
	cp, canRead := a.pusher.(CancelPusher)
	a.statusMu.RLock()
	canceler, canStop := a.loadReporter.(CommandCanceler)
	a.statusMu.RUnlock()
	if !canRead || !canStop {
		return a.pusher.SendHeartbeat(ctx, status)
	}
	ids, err := cp.SendHeartbeatForCancels(ctx, status)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		if a.verbose {
			fmt.Printf("[%s] Platform canceled %d command(s)\n", a.name, len(ids))
		}
		canceler.CancelCommands(ids...)
	}
	return nil
}

// nextAfterFailure is the delay after a heartbeat that failed: about
// HeartbeatRetryDelay, never more than next. A rejected key keeps next (the
// auth gate backs off instead).
func (a *BaseSensor) nextAfterFailure(err error, next time.Duration) time.Duration {
	if AuthFailureStatus(err) != 0 {
		return next
	}
	return retryDelay(next)
}

// paused reports whether the platform paused or drained this sensor.
func (a *BaseSensor) paused() bool {
	return a.doorbell != nil && a.doorbell.Paused()
}

// heartbeatLoop sends heartbeats: every heartbeatInterval, or as often as the
// platform advises when a doorbell is set.
func (a *BaseSensor) heartbeatLoop(ctx context.Context) {
	defer a.wg.Done()

	// Send the initial heartbeat, unless FirstHeartbeat just did.
	a.statusMu.Lock()
	first, sent := a.firstHeartbeatNext, a.firstHeartbeatSent
	a.firstHeartbeatSent = false
	a.statusMu.Unlock()
	if !sent {
		first = a.sendHeartbeat(ctx)
	}
	timer := time.NewTimer(first)
	defer timer.Stop()
	due := time.Now().Add(first)

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopCh:
			return
		case <-timer.C:
			// How late the timer fired: the time the loop waited for a CPU.
			a.control.fired(due, time.Now())
			d := a.sendHeartbeat(ctx)
			timer.Reset(d)
			due = time.Now().Add(d)
		}
	}
}

// scanLoop performs periodic scans.
func (a *BaseSensor) scanLoop(ctx context.Context) {
	defer a.wg.Done()

	// Run initial scan
	a.runAllScans(ctx)

	ticker := time.NewTicker(a.scanInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.runAllScans(ctx)
		}
	}
}

// collectLoop performs periodic collections.
func (a *BaseSensor) collectLoop(ctx context.Context) {
	defer a.wg.Done()

	// Run initial collection
	a.runAllCollections(ctx)

	ticker := time.NewTicker(a.collectInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-a.stopCh:
			return
		case <-ticker.C:
			a.runAllCollections(ctx)
		}
	}
}

// runAllScans runs all scanners on all targets.
func (a *BaseSensor) runAllScans(ctx context.Context) {
	if a.paused() {
		if a.verbose {
			fmt.Printf("[%s] Skipping scheduled scans: %s\n", a.name, a.doorbell.State())
		}
		return
	}
	a.statusMu.RLock()
	scanners := make(map[string]Scanner)
	for k, v := range a.scanners {
		scanners[k] = v
	}
	targets := make([]string, len(a.targets))
	copy(targets, a.targets)
	a.statusMu.RUnlock()

	for _, target := range targets {
		for name, scanner := range scanners {
			if a.paused() {
				return // paused mid-run: start nothing more
			}
			if a.verbose {
				fmt.Printf("[%s] Running scanner %s on %s\n", a.name, name, target)
			}

			// Run scan
			result, err := scanner.Scan(ctx, target, &ScanOptions{
				TargetDir: target,
				Verbose:   a.verbose,
			})

			if err != nil {
				a.incrementErrors()
				if a.verbose {
					fmt.Printf("[%s] Scan error: %v\n", a.name, err)
				}
				continue
			}

			// Parse result
			report, err := a.parseResult(ctx, scanner, target, result)
			if err != nil {
				a.incrementErrors()
				if a.verbose {
					fmt.Printf("[%s] Parse error: %v\n", a.name, err)
				}
				continue
			}

			report.Metadata.CoverageType = scanCoverageType(report, result)

			// Push findings
			if a.pusher != nil && len(report.Findings) > 0 {
				pushResult, err := a.pusher.PushFindings(ctx, report)
				if err != nil {
					a.incrementErrors()
					if a.verbose {
						fmt.Printf("[%s] Push error: %v\n", a.name, err)
					}
				} else {
					a.recordScan(int64(len(report.Findings)))
					if a.verbose {
						if pushResult != nil && pushResult.Queued {
							fmt.Printf("[%s] Queued %d findings in the outbox (report %s); delivered when the platform accepts them\n",
								a.name, len(report.Findings), pushResult.ReportID)
						} else {
							fmt.Printf("[%s] Pushed %d findings (%d created, %d updated)\n",
								a.name, len(report.Findings),
								pushResult.FindingsCreated, pushResult.FindingsUpdated)
						}
					}
				}
			}
		}
	}
}

// runAllCollections runs all collectors.
func (a *BaseSensor) runAllCollections(ctx context.Context) {
	if a.paused() {
		if a.verbose {
			fmt.Printf("[%s] Skipping scheduled collections: %s\n", a.name, a.doorbell.State())
		}
		return
	}
	a.statusMu.RLock()
	collectors := make(map[string]Collector)
	for k, v := range a.collectors {
		collectors[k] = v
	}
	a.statusMu.RUnlock()

	for name, collector := range collectors {
		if a.verbose {
			fmt.Printf("[%s] Running collector %s\n", a.name, name)
		}

		result, err := collector.Collect(ctx, &CollectOptions{})
		if err != nil {
			a.incrementErrors()
			if a.verbose {
				fmt.Printf("[%s] Collect error: %v\n", a.name, err)
			}
			continue
		}

		// Push all collected reports
		for _, report := range result.Reports {
			report.Metadata.CoverageType = collectCoverageType(report)
			if a.pusher != nil && len(report.Findings) > 0 {
				pushResult, err := a.pusher.PushFindings(ctx, report)
				if err != nil {
					a.incrementErrors()
					if a.verbose {
						fmt.Printf("[%s] Push error: %v\n", a.name, err)
					}
				} else {
					a.recordCollect(int64(len(report.Findings)))
					if a.verbose {
						fmt.Printf("[%s] Pushed %d findings from %s\n",
							a.name, len(report.Findings), name)
						_ = pushResult // silence unused
					}
				}
			}
		}
	}
}

// parseResult parses scanner output to CTIS format.
func (a *BaseSensor) parseResult(ctx context.Context, scanner Scanner, target string, result *ScanResult) (*ctis.Report, error) {
	// Try to find a parser that can handle this output
	parser := a.parsers.FindParser(result.RawOutput)
	if parser == nil {
		// Default to SARIF parser
		parser = a.parsers.Get("sarif")
	}

	if parser == nil {
		return nil, fmt.Errorf("no suitable parser found for scanner %s", scanner.Name())
	}

	opts := &ParseOptions{ToolName: scanner.Name()}
	if filepath.IsAbs(target) {
		// Filesystem scan: repo-relative paths, as the command executor does.
		opts.BasePath = target
	}
	a.statusMu.RLock()
	resolve := a.assetResolver
	a.statusMu.RUnlock()
	if resolve != nil && target != "" {
		opts.AssetType, opts.AssetValue = resolve(scanner.Name(), target)
	}
	return parser.Parse(ctx, result.RawOutput, opts)
}

// SetAssetResolver names the asset a scheduled scan's findings are filed on
// (for example the repository a directory belongs to). Without it a parser
// may emit findings without an asset, which protocol v2 rejects (RFC-026).
func (a *BaseSensor) SetAssetResolver(r AssetResolver) {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.assetResolver = r
}

// recordScan updates scan statistics.
func (a *BaseSensor) recordScan(findings int64) {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.status.TotalScans++
	a.status.TotalFindings += findings
	a.status.LastScan = time.Now().Unix()
}

// recordCollect updates collect statistics.
func (a *BaseSensor) recordCollect(findings int64) {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.status.TotalFindings += findings
	a.status.LastCollect = time.Now().Unix()
}

// incrementErrors increments the error counter.
func (a *BaseSensor) incrementErrors() {
	a.statusMu.Lock()
	defer a.statusMu.Unlock()
	a.status.Errors++
}

// SetVerbose sets verbose mode.
func (a *BaseSensor) SetVerbose(v bool) {
	a.verbose = v
}

// AddParser adds a custom parser to the sensor.
func (a *BaseSensor) AddParser(parser Parser) {
	a.parsers.Register(parser)
}

func sdkInfoPtr() *SDKInfo {
	i := CurrentSDKInfo()
	return &i
}

func sensorBuildPtr(cfg *BaseSensorConfig) *SensorBuild {
	b := NewSensorBuild(cfg.ProductName, cfg.Version, cfg.Commit, cfg.BuildTime)
	return &b
}

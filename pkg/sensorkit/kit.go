package sensorkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/openctemio/sdk-go/internal/sensorstate"
	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/ctlog"
	"github.com/openctemio/sdk-go/pkg/dnsposture"
	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/localstore"
	"github.com/openctemio/sdk-go/pkg/netctx"
	"github.com/openctemio/sdk-go/pkg/reqlog"
	"github.com/openctemio/sdk-go/pkg/resource"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/sensorkit/health"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	settingsreg "github.com/openctemio/sdk-go/pkg/sensorkit/settings"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
	"github.com/openctemio/sdk-go/pkg/tool/toolcompat"
)

// Options configure a Kit. The zero value is a server-controlled sensor that
// reads its settings from the environment: every field left zero takes the
// environment variable named in its comment, then the default. A sensor with
// its own flags or configuration file sets the fields it resolved.
type Options struct {
	// Name is the sensor's name on the platform (SENSOR_NAME; default
	// "sensor-<hostname>").
	Name string
	// Version is the sensor binary's version, reported on every heartbeat.
	Version string
	// ProductName, Commit and BuildTime describe the binary on every
	// heartbeat (all optional; see core.BaseSensorConfig). A ProductName is
	// also the product in the User-Agent of every request.
	ProductName, Commit, BuildTime string
	// Region is the deployment region (REGION, AWS_REGION, ...).
	Region string

	// APIURL is the platform's URL (SENSOR_API_URL).
	APIURL string
	// APIKey is the sensor's API key (SENSOR_API_KEY).
	APIKey string
	// SensorID is the sensor's id, when the key is not bound to one
	// (SENSOR_ID).
	SensorID string
	// Protocol is the sensor protocol: auto or v2, which are the same
	// (SENSOR_PROTOCOL). v1 is retired and refused.
	Protocol string
	// Timeout bounds one request to the platform (default 30s).
	Timeout time.Duration
	// CACertFile is a PEM file with the platform's private CA
	// (SENSOR_CA_CERT_FILE), or the CA of a TLS-inspecting egress proxy:
	// trusted besides the system trust store for platform requests and
	// content downloads.
	CACertFile string
	// CAFingerprint pins the platform's TLS chain to the CA certificate
	// with this SHA-256 fingerprint (SENSOR_CA_FINGERPRINT, from the
	// install snippet; api RFC-052): the system trust store and CACertFile
	// no longer apply to platform requests.
	CAFingerprint string
	// PlatformKey pins the platform's pairing key by its thumbprint
	// (SENSOR_PLATFORM_KEY); a pairing with another key is refused.
	PlatformKey string
	// Join is the join value of the console's install command (SENSOR_JOIN):
	// the organization a new sensor is for and the platform's trust anchors.
	Join string
	// NoAutoPair stops a sensor that has neither an API key nor a paired
	// identity instead of pairing on first start (api RFC-052).
	NoAutoPair bool
	// TemplateSigningKeys are the platform's template-signing public keys
	// (SENSOR_TEMPLATE_SIGNING_KEYS; base64 Ed25519, comma-separated), as
	// the platform shows them for the sensor's tenant. Custom templates in
	// a scan command must carry a signature one of them verifies; without
	// any, such commands fail (core.ErrNoTemplateKeys).
	TemplateSigningKeys string
	// JobSigningKeys pins the platform job signer's keys
	// (SENSOR_JOB_SIGNING_KEYS; "SHA256:<hex>" key ids or base64 Ed25519
	// keys, comma-separated), in addition to the keys pinned at pairing.
	// With a pinned key, every signed job is verified before it runs; with
	// SENSOR_REQUIRE_SIGNED_JOBS=true (the default for an identity that
	// pinned keys at pairing) unsigned jobs are refused (api RFC-040 §5.6).
	JobSigningKeys string
	// JobSigningRoot pins the installation's offline job-signing root
	// (SENSOR_JOB_SIGNING_ROOT; its "SHA256:<hex>" key id or base64
	// Ed25519 key): signed jobs are accepted from the keys of the root's
	// current key set, which the platform's hello serves. It overrides the
	// root pinned at pairing.
	JobSigningRoot string
	// ControlProxy, ContentProxy and ScanProxy are the proxy settings of
	// the three outbound paths (SENSOR_CONTROL_PROXY, SENSOR_CONTENT_PROXY,
	// SENSOR_SCAN_PROXY; see ResolveProxies for values and precedence).
	// Unset, the platform and content paths use HTTP(S)_PROXY / NO_PROXY
	// and scanners inherit them (api RFC-034).
	ControlProxy string
	ContentProxy string
	ScanProxy    string
	// Standalone runs without the platform: scheduled scans only, results
	// are not sent.
	Standalone bool
	// CredentialsHelp words the error of a sensor started without the
	// platform URL or key (see CheckCredentials).
	CredentialsHelp CredentialsHelp

	// DisableCommands runs no platform commands (scheduled scans and
	// collections only). By default the sensor runs the scans the platform
	// dispatches.
	DisableCommands bool
	// CommandPollInterval is how often the sensor polls for commands when
	// the platform gives no doorbell hints (default 30s).
	CommandPollInterval time.Duration
	// DisableDoorbell ignores the heartbeat doorbell and polls on the fixed
	// interval.
	DisableDoorbell bool
	// CommandTypes, when set, are the only command types the sensor
	// accepts (SENSOR_COMMAND_TYPES, comma-separated): a worker that serves
	// only its own command types, such as one handled with HandleCommand,
	// sets it so that it never takes scan, collect or health_check commands.
	// Run fails when a listed type has no handler (HandleCommand,
	// UseCommandMiddleware) and is not one the SDK's executor serves. Unset,
	// the sensor accepts scan, collect, health_check and every handled type.
	CommandTypes []string
	// MaxJobs caps the commands run at once, 1-100 (SENSOR_MAX_JOBS; default
	// no cap: the slots follow the CPU, memory and tools' learned cost).
	MaxJobs int
	// ScannerPriority is the priority of scanner processes: "low" (default)
	// or "normal" (SENSOR_SCANNER_PRIORITY; see ResolveScannerPriority).
	ScannerPriority string
	// ProtectFromOOM protects the sensor itself from the OOM killer
	// (SENSOR_PROTECT_FROM_OOM; default off): Run writes SensorOOMScoreAdj
	// to its oom_score_adj. Linux only, and it needs CAP_SYS_RESOURCE
	// (docker run --cap-add SYS_RESOURCE, or root under systemd); without
	// it the sensor warns and runs unprotected. Scanners never inherit the
	// protection. true wins over the environment.
	ProtectFromOOM bool
	// AdapterDirs are directories of tools the operator installed, each a
	// tool.yaml with its program (adapter protocol v1 or the exec profile):
	// <dir>/tool.yaml and <dir>/<name>/tool.yaml. nil reads
	// SENSOR_ADAPTER_DIRS. A manifest is loaded only from files no other
	// user can change and only with a run section; every task runs out of
	// process like a compiled-in tool (see AddTool).
	AdapterDirs []string
	// ToolCredentials returns the credentials the operator stored for a
	// contract tool, by credential name (nil: none). Only those the tool's
	// manifest declares are delivered, inside the task's run message,
	// never in the environment, argv or a file another task can read. In a
	// platform job the organization's values win; these fill a slot only
	// when the job's signed secret list allows a local value for it, and
	// never on a shared sensor.
	ToolCredentials func(tool string) map[string]string
	// Tools is an operator allowlist of tool names (SENSOR_TOOLS, deprecated):
	// scanners whose name (or As name) is not in it are neither run nor
	// reported; built-ins (Builtin) are kept. nil reads SENSOR_TOOLS; an
	// empty non-nil slice sets no allowlist.
	Tools []string

	// Targets are scanned by every scanner each ScanInterval (default 1h);
	// collectors run each CollectInterval (default 15m). A server-controlled
	// sensor usually has no targets of its own.
	Targets         []string
	ScanInterval    time.Duration
	CollectInterval time.Duration
	// HeartbeatInterval is the heartbeat period when the platform advises
	// none (default 1m).
	HeartbeatInterval time.Duration

	// Outbox are the durable outbox's settings (results are on disk before
	// the first send and survive restarts); SENSOR_OUTBOX* override them and
	// OutboxOverrides beat those. On by default.
	Outbox          OutboxSettings
	OutboxOverrides OutboxOverrides
	// StateDir keeps the sensor's local state: the API key it renews and the
	// tool cost history (SENSOR_STATE_DIR; default /var/lib/openctem/state
	// when writable, else ~/.openctem; sensorstate.ResolveStateDir). It is
	// created 0700 when missing. Mount a persistent volume at
	// DefaultDataDir (or on the state directory itself).
	StateDir string

	// Key auto-renewal (api RFC-032 Phase 0): the API key is renewed before
	// it expires and when the platform asks, kept in CredentialsFile
	// (default sensor-credentials.json in StateDir; one an earlier version
	// kept in ~/.openctem is moved there) and preferred over the configured
	// key on the next start, unless the configured key changed since.
	// KeyAutoRenew forces renewal on, NoKeyAutoRenew forces it off; with
	// neither, SENSOR_KEY_AUTORENEW=true|false decides, and unset it is on
	// only when StateDir survives the sensor being recreated (outside a
	// container always; inside, on a mounted, non-tmpfs volume).
	KeyAutoRenew    bool
	NoKeyAutoRenew  bool
	CredentialsFile string

	// Content is the sensor's scanner content, when it manages any (see
	// Content).
	Content Content
	// PacingLevel is the sensor's pacing level, the most one target host
	// gets from a job on this sensor: "gentle", "standard" or "fast" (""
	// reads SENSOR_PACING_LEVEL, then Standard). It is the sensor's own
	// operator's choice, never the platform's: a job's signed budget and
	// the local policy's rate.max_host_rps and rate.max_host_inflight can
	// only lower it (core.DefaultCommandExecutor.HostBudget, the lowest
	// limit wins). An unknown name is reported at start and the sensor
	// then runs at gentle: a mistyped level never runs faster than its
	// operator meant.
	PacingLevel string
	// ScanTargetPolicy restricts the targets of dispatched scans (nil: the
	// SDK default, core.DefaultScanTargetPolicy). Its AllowedRoots are
	// logged as the scan workspace.
	ScanTargetPolicy *core.ScanTargetPolicy
	// LocalPolicy is the sensor-local policy the network owner set at
	// install time (api RFC-040 §5.7): every dispatched job is checked
	// against it before any tool runs, and refused jobs are reported failed
	// with "refused by local policy: <rule>". nil: New loads it from
	// LocalPolicyPath (core.LoadLocalPolicy); a policy that cannot be loaded
	// stops New (fail closed). Nothing the platform sends changes it.
	LocalPolicy *core.LocalPolicy
	// LocalPolicyPath is the policy file (SENSOR_LOCAL_POLICY; default
	// core.DefaultLocalPolicyPath when that file exists). Without a file,
	// SENSOR_ALLOWED_RANGES / SENSOR_ALLOWED_PORTS make a shorthand policy;
	// without those the policy is absent and reported local_policy
	// "absent": the sensor follows the platform's signed scope (built-in
	// deny list and kill switch still apply), unless
	// SENSOR_REQUIRE_LOCAL_POLICY=true, which refuses every job with
	// network targets (ResolveRequireLocalPolicy).
	LocalPolicyPath string
	// WorkDir is where scans write; its free disk is part of the slot
	// sizing (default StateDir).
	WorkDir string
	// Sandbox is how every tool run is confined (pkg/sensorkit/executor): "off",
	// "auto" (the default: every control the host supports, the rest
	// reported) or "required" (New fails unless all are enforced). Empty:
	// SENSOR_SANDBOX, else auto. The sandbox needs the program to call
	// executor.RunLauncherIfRequested first in main; without it, auto runs
	// tools unconfined and says so.
	Sandbox string
	// Shared runs the sensor in shared mode, for jobs of many tenants
	// (see EnvSharedMode; SENSOR_SHARED_MODE=1 does the same): the tool
	// sandbox and network confinement are required, each job's files
	// live and die with its tasks, and private targets need the job's zone.
	Shared bool
	// ProtectedPaths are more paths no tool may read or write (the
	// sensor's own configuration files, connector credentials). The kit
	// protects its credentials file, outbox, outbox key and local policy
	// itself.
	ProtectedPaths []string
	// AssetResolver names the asset a scan's findings belong to when the
	// parser does not; CommandAssetResolver replaces it for dispatched scans.
	AssetResolver        core.AssetResolver
	CommandAssetResolver core.AssetResolver
	// UnavailableReason explains why an added scanner cannot run here: its
	// IsInstalled said no, with checkErr. name is its As name, else its
	// Name. nil: the check's error.
	UnavailableReason func(ctx context.Context, name string, checkErr error) string

	// Settings is the sensor's settings registry: the kit registers the
	// SDK's settings into it; a sensor registers its own first. nil: a
	// registry with the SDK's settings only. The config report carries
	// each declared setting's presence (never its value).
	Settings *settingsreg.Registry
	// ReportUnknownEnv reports SENSOR_* and OPENCTEM_SDK_* environment
	// variables no registered setting declares (config.env_unknown, with a
	// "did you mean"). Set it only when the sensor registered all its
	// settings, or its own names are reported as unknown.
	ReportUnknownEnv bool

	// Verbose logs every heartbeat and poll.
	Verbose bool
	// Stdout and Stderr receive the kit's log lines (default os.Stdout and
	// os.Stderr).
	Stdout, Stderr io.Writer
}

// Content is scanner content the sensor manages (vulnerability databases,
// templates, rules): every heartbeat reports, per tool, the content it scans
// with (api RFC-031). A Content may also implement ContentStarter (refresh in
// the background) and PusherWrapper (stamp results with the content their
// scan used).
type Content interface {
	// Decorate adds each tool's content to the heartbeat's report.
	Decorate(core.CapabilityReport) core.CapabilityReport
}

// ContentStarter is a Content with background work: Run calls Start once,
// before the first heartbeat, with the context Run stops on.
type ContentStarter interface {
	Start(ctx context.Context)
}

// PusherWrapper is a Content that stamps the results of dispatched commands
// (with the content their scan used): the kit sends them through WrapPusher.
type PusherWrapper interface {
	WrapPusher(core.Pusher) core.Pusher
}

// Default command settings.
const (
	DefaultCommandPollInterval = 30 * time.Second
	// costStateFile keeps the tools' learned cost in the state directory.
	costStateFile = "tool-costs.json"
)

// defaultCommandTypes are the command types the SDK's executor serves.
var defaultCommandTypes = []string{"scan", "collect", "health_check"}

// settings are the Options and environment, resolved by New.
type settings struct {
	name, apiURL, apiKey, sensorID, protocol string
	commands                                 bool
	shared                                   bool
	// serveOnly are the only command types accepted (Options.CommandTypes);
	// nil: the served types.
	serveOnly []string
	// scanEgress is the local veto on platform proxy pools (scan_egress.go).
	scanEgress ScanEgress
	// ledger: a shared sensor's held jobs; the client refuses results
	// for any other (core.JobLedger).
	ledger          *core.JobLedger
	verbose         bool
	maxJobs         int
	drainGrace      time.Duration
	pollInterval    time.Duration
	allow           []string // nil: no allowlist
	scannerPriority *core.ScannerPriority
	protectFromOOM  bool
	outbox          OutboxPlan
	stateDir        string
	key             startKey
	// signer and identity: a key-bound sensor (api RFC-052); no API key.
	signer    *sensorsig.Signer
	identity  *identity.Identity
	templates *core.TemplateVerifier
	// jobs checks each command's job signature (resolveJobSigning).
	jobs  *core.JobGuard
	local *core.LocalPolicy
	// requireLocal: a sensor without a local policy fails closed
	// (ResolveRequireLocalPolicy); every policy the kit installs keeps it.
	requireLocal bool
}

// scannerEntry is an added scanner.
type scannerEntry struct {
	s       core.Scanner
	as      string
	caps    []string
	builtin bool
}

// label names the scanner the way the operator configured it.
func (e scannerEntry) label() string {
	if e.as != "" {
		return e.as
	}
	return e.s.Name()
}

type middleware struct {
	wrap  func(core.CommandExecutor) core.CommandExecutor
	types []string
}

// Kit is a sensor's runtime: the platform connection, heartbeat, doorbell,
// command queue, outbox, key renewal and shutdown. A sensor adds its tools
// and calls Run.
type Kit struct {
	opts Options
	join *pairing.Join // SENSOR_JOIN; nil when not set
	// isolation is what ProbeIsolation proved.
	isolation executor.Posture
	// feedRelayOrigins: the feed relay's origin allowlist (ServeFeedRelay);
	// nil: the relay is off.
	feedRelayOrigins []string
	// ctLookup: the CT lookup client (ServeCTLookup); nil: off.
	ctLookup *ctlog.Client
	// dnsPosture: the DNS posture client (ServeDNSPosture); nil: off.
	dnsPosture *dnsposture.Client
	s          settings
	out, errw  io.Writer

	client *client.Client
	sensor *core.BaseSensor
	bcfg   core.BaseSensorConfig

	scanners    []scannerEntry
	collectors  []core.Collector
	parsers     []core.Parser
	handlers    map[string]core.CommandExecutor
	middlewares []middleware
	// retests are the tools a sensor serves retests for itself
	// (HandleRetest).
	retests map[string]RetestFunc
	// retestTemplates are the tools of retests whose handler runs the
	// custom templates a retest command delivers (HandleRetestTemplates).
	retestTemplates map[string]bool
	ran             bool
	// jobID makes Run run that one command and stop (RunJob).
	jobID string

	// health writes the sensor's own state to its state directory.
	health *health.Recorder

	reg *settingsreg.Registry
	doc *doctor

	// localMu guards s.local after New: SetLocalPolicy may replace it while
	// Run runs. executor and poller are where it is enforced (set by Run).
	localMu  sync.Mutex
	executor atomic.Pointer[core.DefaultCommandExecutor]
	poller   atomic.Pointer[core.CommandPoller]
	// logs ships per-command logs to the platform (set by Run); the
	// poller sends a command's last lines before its result.
	logs atomic.Pointer[logShipper]
	// gov is the host pressure governor of the running kit (ToolGovernor).
	gov atomic.Pointer[resource.Governor]

	// ls is the local store and what runs on it (nil with the outbox off);
	// janitorRef is its janitor while Run runs.
	ls         *localStore
	janitorRef atomic.Pointer[localstore.Janitor]

	// network is the host owner's network declaration; controlViaProxy:
	// platform requests go through a proxy. netWatch keeps the network
	// report (set by Run).
	network         netctx.Declared
	controlViaProxy bool
	netWatch        atomic.Pointer[netctx.Watcher]

	kitTools
}

// warnLoopback tells the operator the loopback test switch is on.
func (k *Kit) warnLoopback() {
	if httpsec.AllowLoopback {
		_, _ = fmt.Fprintf(k.errw, "WARNING: OPENCTEM_SDK_HTTPSEC_ALLOW_LOOPBACK is on: the SDK's HTTP clients and scan target checks accept loopback addresses; it is a test switch, never set it on a production sensor\n")
	}
}

// New resolves the settings, checks them, connects the platform client and
// opens the outbox. It prints what an operator needs to know (the outbox,
// a renewed key in use). An error carries the exit code (ExitCode).
// applyCATrust installs the configured CA bundle and CA fingerprint pin.
func applyCATrust(opts Options, join *pairing.Join) error {
	if f := envOr(opts.CACertFile, EnvCACertFile); f != "" {
		pool, err := httpsec.LoadCAFile(f)
		if err != nil {
			return err
		}
		httpsec.SetAPIRootCAs(pool)
		httpsec.SetContentRootCAs(pool)
	}
	if f := envOr(opts.CAFingerprint, EnvCAFingerprint); f != "" {
		fp, err := httpsec.ParseCAFingerprint(f)
		if err != nil {
			return usageError(fmt.Errorf("%s: %w", EnvCAFingerprint, err))
		}
		httpsec.SetAPIPinnedCA(fp)
	}
	if v := envOr("", EnvCASHA256); v != "" {
		pins, err := ParseCAPins(v)
		if err != nil {
			return usageError(fmt.Errorf("%s: %w", EnvCASHA256, err))
		}
		trustPlatformCA(envOr(opts.APIURL, EnvAPIURL), opts.StateDir, pins, orStderr(opts.Stderr))
		return nil
	}
	return TrustJoinCA(envOr(opts.APIURL, EnvAPIURL), opts.StateDir, join, orStderr(opts.Stderr))
}

// resolvePlatformPath resolves how the sensor reaches and recognizes its
// platform: the join value, the proxies and the CA. The private CA is looked
// up through the proxy of platform requests.
func (k *Kit) resolvePlatformPath() (Proxies, ProxyOptions, error) {
	opts := ProxyOptions{Control: k.opts.ControlProxy, Content: k.opts.ContentProxy, Scan: k.opts.ScanProxy}
	if err := k.resolveJoin(); err != nil {
		return Proxies{}, opts, err
	}
	proxies, err := ResolveProxies(opts)
	if err != nil {
		return Proxies{}, opts, err
	}
	httpsec.SetAPIProxy(proxies.Control)
	return proxies, opts, applyCATrust(k.opts, k.join)
}

func New(opts Options) (*Kit, error) {
	if err := MigrateLegacyEnv(); err != nil {
		return nil, err
	}
	k := &Kit{opts: opts, out: orStdout(opts.Stdout), errw: orStderr(opts.Stderr), handlers: map[string]core.CommandExecutor{}}
	k.initSettings()
	s := &k.s
	s.apiURL = envOr(opts.APIURL, EnvAPIURL)
	s.apiKey = envOr(opts.APIKey, EnvAPIKey)
	s.sensorID = envOr(opts.SensorID, EnvSensorID)
	s.commands = !opts.DisableCommands
	s.verbose = opts.Verbose

	if s.commands && !opts.Standalone {
		// No API key: the sensor is key-bound (paired), or pairs below.
		if err := CheckDaemonCredentials(s.apiURL, opts.CredentialsHelp); err != nil {
			return nil, err
		}
	}
	// Scan-target switches the SDK would otherwise misread silently.
	if err := core.CheckEnv(); err != nil {
		return nil, err
	}
	k.warnLoopback()
	// The sensor-local policy: a policy that cannot be loaded stops the
	// sensor (fail closed). Whether a sensor without one refuses network
	// jobs is decided once the identity is known (applyRequireLocalPolicy).
	local, err := k.loadLocalPolicy()
	if err != nil {
		return nil, err
	}
	s.local = local
	if err := k.resolveShared(); err != nil {
		return nil, err
	}
	protocol, err := ResolveProtocol(opts.Protocol, "")
	if err != nil {
		return nil, err
	}
	s.protocol = protocol
	if s.outbox, err = ResolveOutbox(opts.Outbox, opts.OutboxOverrides, true); err != nil {
		return nil, err
	}
	proxies, proxyOpts, err := k.resolvePlatformPath()
	if err != nil {
		return nil, err
	}
	if s.templates, err = resolveTemplateKeys(opts.TemplateSigningKeys); err != nil {
		return nil, err
	}
	if s.scanEgress, err = ResolveScanEgress(); err != nil {
		return nil, err
	}
	if err := k.applyNetwork(proxies, proxyOpts); err != nil {
		return nil, err
	}

	s.stateDir = ResolveStateDir(opts.StateDir)
	k.health = k.newHealth()
	if err := k.applyControlDNS(); err != nil {
		return nil, err
	}
	k.preflightNew(proxies, proxyOpts)
	k.checkStorage()

	// The API key: a key renewed by an earlier run is in the state
	// directory (the renewal retired the configured one), whether or not
	// this run renews.
	if err := k.resolveIdentityAndPolicy(); err != nil {
		return nil, err
	}
	if !opts.Standalone && s.signer == nil {
		renewSetting := os.Getenv(EnvKeyAutoRenew)
		switch {
		case opts.KeyAutoRenew:
			renewSetting = "true"
		case opts.NoKeyAutoRenew:
			renewSetting = "false"
		}
		sk, err := resolveStartKey(opts.CredentialsFile, s.stateDir, s.apiKey, s.sensorID, renewSetting)
		if err != nil {
			return nil, fmt.Errorf("credentials file: %w", err)
		}
		if sk.fromStateFile {
			_, _ = fmt.Fprintf(k.errw, "Using the renewed API key from %s\n", sk.file)
		}
		s.apiKey, s.key = sk.key, sk
		// A bearer-key daemon moves to a key-bound identity when the
		// platform offers it (api RFC-052 §4.8).
		k.autoBindKey(protocol)
	}

	if !opts.Standalone && s.apiURL != "" && (s.apiKey != "" || s.signer != nil) {
		k.client = client.New(&client.Config{
			BaseURL:  s.apiURL,
			APIKey:   s.apiKey,
			Signer:   s.signer,
			SensorID: s.sensorID,
			Timeout:  opts.Timeout,
			Verbose:  s.verbose,
			Protocol: protocol,
		})
		if err := k.enableTransportV3(); err != nil {
			k.closeClient()
			return nil, err
		}
		// The local store seals the outbox per organization; the janitor and
		// the job journal use it too.
		if err := k.openLocalStore(); err != nil {
			k.closeClient()
			return nil, err
		}
		// Durable outbox: results are on disk before the first send.
		if err := EnableOutbox(k.client, s.outbox, s.verbose, k.out, k.errw); err != nil {
			k.closeClient()
			return nil, fmt.Errorf("outbox: %w", err)
		}
		k.recoverJobs()
		if s.verbose {
			_, _ = fmt.Fprintf(k.out, "  Sensor protocol: %s\n", protocol)
		}
	}
	// Signed jobs: the keys pinned here and at pairing, and whether
	// unsigned jobs are refused.
	if err := k.resolveJobSigning(); err != nil {
		k.closeClient()
		return nil, err
	}

	// The tool sandbox and the runtime limits (drain grace, slots, scanner
	// priority, OOM protection).
	if err := k.resolveRuntime(); err != nil {
		k.closeClient()
		return nil, err
	}
	s.pollInterval = opts.CommandPollInterval
	if s.pollInterval <= 0 {
		s.pollInterval = DefaultCommandPollInterval
	}
	k.resolveAllowlist(opts.Tools)
	s.serveOnly = resolveCommandTypes(opts.CommandTypes)

	s.name = firstNonEmpty(opts.Name, os.Getenv(EnvSensorName))
	if s.name == "" {
		hostname, _ := os.Hostname()
		s.name = fmt.Sprintf("sensor-%s", hostname)
	}
	k.bcfg = core.BaseSensorConfig{
		Name:              s.name,
		Version:           opts.Version,
		ProductName:       opts.ProductName,
		Commit:            opts.Commit,
		BuildTime:         opts.BuildTime,
		Region:            opts.Region,
		ScanInterval:      opts.ScanInterval,
		CollectInterval:   opts.CollectInterval,
		HeartbeatInterval: opts.HeartbeatInterval,
		Targets:           opts.Targets,
		Verbose:           s.verbose,
	}
	var pusher core.Pusher
	if k.client != nil {
		pusher = k.client
	}
	// NewBaseSensor fills the config's defaults (the banner prints them).
	k.sensor = core.NewBaseSensor(&k.bcfg, pusher)
	if s.shared {
		// From the runtime: New failed above unless the shared profile
		// is enforced.
		k.Tools().AddCapabilities(CapabilitySharedIsolation)
	}
	// Every heartbeat and manifest reports the local policy, and every
	// manifest the platform TLS pin and the tool sandbox (to a platform
	// that reads them).
	k.sensor.SetLocalPolicy(s.local)
	k.sensor.SetPosture(core.CurrentPosture())
	return k, nil
}

// resolveTemplateKeys parses the template-signing keys (opt, else
// SENSOR_TEMPLATE_SIGNING_KEYS); nil when none are set.
func resolveTemplateKeys(opt string) (*core.TemplateVerifier, error) {
	keys := envOr(opt, EnvTemplateSigningKeys)
	if strings.TrimSpace(keys) == "" {
		return nil, nil
	}
	v, err := core.ParseTemplateSigningKeys(keys)
	if err != nil {
		return nil, usageError(fmt.Errorf("%s: %w", EnvTemplateSigningKeys, err))
	}
	return v, nil
}

// initSettings sets up the settings registry (the SDK's settings, the
// ones the sensor set itself) and the preflight checks.
func (k *Kit) initSettings() {
	opts := k.opts
	k.reg = opts.Settings
	if k.reg == nil {
		k.reg = settingsreg.New()
	}
	if !k.reg.Has(EnvAPIURL) {
		RegisterSDKSettings(k.reg)
	}
	for name, v := range map[string]string{EnvAPIURL: opts.APIURL, EnvAPIKey: opts.APIKey, EnvSensorID: opts.SensorID,
		EnvSensorName: opts.Name, EnvProtocol: opts.Protocol, EnvCACertFile: opts.CACertFile,
		EnvCAFingerprint: opts.CAFingerprint, EnvPlatformKey: opts.PlatformKey, EnvJoin: opts.Join,
		EnvTemplateSigningKeys: opts.TemplateSigningKeys, EnvJobSigningKeys: opts.JobSigningKeys, EnvJobSigningRoot: opts.JobSigningRoot, EnvControlProxy: opts.ControlProxy,
		EnvContentProxy: opts.ContentProxy, EnvScanProxy: opts.ScanProxy, EnvStateDir: opts.StateDir,
		core.EnvLocalPolicy: opts.LocalPolicyPath} {
		if v != "" {
			k.reg.MarkOption(name)
		}
	}
	if opts.MaxJobs != 0 {
		k.reg.MarkOption(EnvMaxJobs)
	}
	if opts.Tools != nil {
		k.reg.MarkOption(EnvTools)
	}
	if len(opts.CommandTypes) > 0 {
		k.reg.MarkOption(EnvCommandTypes)
	}
	k.doc = newDoctor(k.reg, k.secretValues)
}

// LocalPolicy returns the sensor-local policy in force.
func (k *Kit) LocalPolicy() *core.LocalPolicy {
	k.localMu.Lock()
	defer k.localMu.Unlock()
	return k.s.local
}

// SetLocalPolicy replaces the sensor-local policy wherever the kit enforces
// or reports it: the poller's admission and kill switch, the executor's
// checks, and the heartbeat and manifest report. Safe while Run runs; a
// running command keeps the policy it was admitted under, except that a
// kill switch engaged by the new policy stops it. Whatever else the sensor
// handed the policy to (its own executors) it updates itself.
func (k *Kit) SetLocalPolicy(lp *core.LocalPolicy) {
	if lp == nil {
		return
	}
	// A sensor that requires a local policy keeps requiring one, whatever
	// policy it is handed.
	if k.s.requireLocal && !lp.Required() {
		lp = lp.WithRequired(true)
	}
	k.localMu.Lock()
	k.s.local = lp
	k.localMu.Unlock()
	k.rescopeNetwork()
	if k.doc != nil {
		k.reportLocalPolicyChecks(lp)
	}
	if k.sensor != nil {
		k.sensor.SetLocalPolicy(lp)
	}
	if e := k.executor.Load(); e != nil {
		e.SetLocalPolicy(lp)
	}
	if p := k.poller.Load(); p != nil {
		p.SetLocalPolicy(lp)
	}
}

// ReloadLocalPolicy re-reads the local policy with opts
// (core.ReloadLocalPolicy) and applies the result with SetLocalPolicy: the
// new policy, or, when it does not load, the previous one with the kill
// switch engaged. It logs the outcome and returns the policy now in force
// and the load error.
func (k *Kit) ReloadLocalPolicy(opts core.LocalPolicyOptions) (*core.LocalPolicy, error) {
	opts.Required = opts.Required || k.s.requireLocal
	prev := k.LocalPolicy()
	lp, err := core.ReloadLocalPolicy(prev, opts)
	k.SetLocalPolicy(lp)
	if err != nil {
		_, _ = fmt.Fprintf(k.errw, "Error: local policy reload failed, every job is stopped until it is fixed: %v\n", err)
		return lp, err
	}
	if prev.Digest() != lp.Digest() {
		_, _ = fmt.Fprintf(k.out, "Local policy reloaded (%s -> %s): %s\n", orNone(prev.Digest()), orNone(lp.Digest()), lp.Describe())
	} else {
		_, _ = fmt.Fprintf(k.out, "Local policy reloaded, unchanged: %s\n", lp.Describe())
	}
	for _, w := range lp.Warnings() {
		_, _ = fmt.Fprintf(k.errw, "Warning: %s\n", w)
	}
	return lp, nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// resolveRuntime installs the tool sandbox (every tool run is confined and
// cannot read the key, the outbox or the policy; pkg/sensorkit/executor) and
// resolves the runtime limits.
func (k *Kit) resolveRuntime() error {
	s, opts := &k.s, k.opts
	if err := k.setupSandbox(); err != nil {
		return err
	}
	var err error
	if s.drainGrace, err = ResolveDrainGrace(); err != nil {
		return err
	}
	if opts.MaxJobs != 0 {
		s.maxJobs, err = checkMaxJobs("MaxJobs", opts.MaxJobs)
	} else {
		s.maxJobs, err = ResolveMaxJobs(MaxJobsSetting{}, MaxJobsSetting{})
	}
	if err != nil {
		return err
	}
	if s.scannerPriority, err = ResolveScannerPriority(opts.ScannerPriority); err != nil {
		return err
	}
	s.protectFromOOM, err = ResolveProtectFromOOM(opts.ProtectFromOOM)
	return err
}

// loadLocalPolicy is Options.LocalPolicy, else the policy loaded from
// Options.LocalPolicyPath. applyRequireLocalPolicy logs it.
func (k *Kit) loadLocalPolicy() (*core.LocalPolicy, error) {
	lp := k.opts.LocalPolicy
	if lp == nil {
		var err error
		if lp, err = core.LoadLocalPolicy(core.LocalPolicyOptions{Path: k.opts.LocalPolicyPath}); err != nil {
			return nil, usageError(err)
		}
	}
	return lp, nil
}

// Where the local policy requirement came from, for the startup log.
const (
	requireFromIdentity = "identity"
	requireFromEnv      = "env"
	// requireFromDangerous: unsigned jobs allowed by the development flag.
	requireFromDangerous = "env-dangerous"
)

// ResolveRequireLocalPolicy decides whether a sensor without a local policy
// fails closed: SENSOR_REQUIRE_LOCAL_POLICY when set, else false (the sensor
// follows the platform's signed scope). The identity's stored
// require_local_policy flag, written by earlier releases, is ignored.
// from is "env" or "" (the default). id is kept for callers.
func ResolveRequireLocalPolicy(id *identity.Identity) (required bool, from string, err error) {
	v, set, err := core.RequireLocalPolicyFromEnv(nil)
	if err != nil {
		return false, "", usageError(err)
	}
	if set {
		return v, requireFromEnv, nil
	}
	return false, "", nil
}

// resolveIdentityAndPolicy loads (or pairs) a key-bound identity when the
// sensor has no API key, then decides whether it requires a local policy
// (applyRequireLocalPolicy), which depends on that identity.
func (k *Kit) resolveIdentityAndPolicy() error {
	s := &k.s
	if err := checkSharedModeRuns(s.shared, s.commands, k.opts.Standalone); err != nil {
		return err
	}
	// A required tool network confinement this host cannot give fails
	// here, before a sensor without an identity pairs (resolveIdentity):
	// otherwise the platform admits a sensor that then refuses to start.
	if err := validateSandboxNetwork(k.opts.Sandbox, s.shared); err != nil {
		return err
	}
	if _, err := keyBindEnabled(); err != nil {
		return err
	}
	if !k.opts.Standalone && s.apiURL != "" && s.apiKey != "" {
		// An identity (from a self-bind or a re-pair) wins over SENSOR_API_KEY.
		if _, err := k.preferIdentity(); err != nil {
			return err
		}
		k.notePairingCodeIgnored("the sensor has an API key")
	}
	if !k.opts.Standalone && s.apiURL != "" && s.apiKey == "" && s.signer == nil {
		if err := k.resolveIdentity(); err != nil {
			return err
		}
	}
	if err := checkSharedIdentity(s.shared, s.identity); err != nil {
		return err
	}
	return k.applyRequireLocalPolicy()
}

// checkSharedModeRuns refuses shared mode on a sensor that takes no platform
// jobs: shared mode exists to isolate the jobs of many organizations, so with
// commands off or in standalone mode it would only claim an isolation profile
// nothing uses, and hide that the sensor is not a shared sensor at all.
func checkSharedModeRuns(shared, commands, standalone bool) error {
	switch {
	case !shared:
		return nil
	case standalone:
		return usageError(fmt.Errorf("%s=1 (shared mode) cannot run standalone: shared mode isolates platform jobs, and a standalone sensor takes none", EnvSharedMode))
	case !commands:
		return usageError(fmt.Errorf("%s=1 (shared mode) needs platform commands on: shared mode isolates platform jobs, and this sensor takes none", EnvSharedMode))
	}
	return nil
}

// checkSharedIdentity refuses a mode and an identity that do not belong
// together, before the sensor takes any job: an identity enrolled as a shared
// sensor of the instance (scope "instance") runs only with shared mode on,
// whose isolation is what makes jobs of many organizations safe on one host;
// and shared mode never runs on an organization's own sensor identity (it
// has a tenant), which would put other tenants' jobs on a sensor the
// organization trusts with its own network.
func checkSharedIdentity(shared bool, id *identity.Identity) error {
	if id == nil {
		return nil
	}
	switch {
	case id.Scope == pairing.ScopeInstance && !shared:
		return usageError(fmt.Errorf("this sensor is enrolled as a shared sensor of the instance; set %s=1 (or Options.Shared) so its jobs run under the shared isolation profile, or enroll an organization sensor", EnvSharedMode))
	case shared && id.TenantID != "":
		return usageError(fmt.Errorf("%s=1 needs a shared sensor of the instance, but this identity belongs to an organization; unset it, or enroll with an instance enrollment token", EnvSharedMode))
	}
	return nil
}

// applyRequireLocalPolicy applies ResolveRequireLocalPolicy to the loaded
// local policy and logs the policy and the mode.
func (k *Kit) applyRequireLocalPolicy() error {
	required, from, err := ResolveRequireLocalPolicy(k.s.identity)
	if err != nil {
		return err
	}
	k.s.requireLocal = required
	lp := k.s.local.WithRequired(required)
	k.s.local = lp
	_, _ = fmt.Fprintf(k.out, "  Local policy: %s\n", lp.Describe())
	switch {
	case required && from == requireFromEnv:
		_, _ = fmt.Fprintf(k.out, "  Local policy mode: fail closed (%s=true): without a policy, jobs with network targets are refused\n", core.EnvRequireLocalPolicy)
	case from == requireFromEnv:
		_, _ = fmt.Fprintf(k.out, "  Local policy mode: follows platform scope (%s=false): without a policy any target the platform signed runs; install a local policy only to narrow it\n", core.EnvRequireLocalPolicy)
	default:
		_, _ = fmt.Fprintf(k.out, "  Local policy mode: follows platform scope: without a policy any target the platform signed runs; install a local policy only to narrow it, or set %s=true to fail closed\n", core.EnvRequireLocalPolicy)
	}
	for _, w := range lp.Warnings() {
		_, _ = fmt.Fprintf(k.errw, "Warning: %s\n", w)
	}
	if k.doc != nil {
		k.reportLocalPolicyChecks(lp)
	}
	return nil
}

func (k *Kit) closeClient() {
	if k.client != nil {
		_ = k.client.Close()
	}
	k.closeLocalStore()
}

// ScannerOption configures an added scanner.
type ScannerOption func(*scannerEntry)

// As is the name the operator configured the scanner under when it differs
// from its Name ("trivy-fs" runs the "trivy" scanner): a command dispatched
// under that name finds it, the allowlist matches it and log lines use it.
func As(name string) ScannerOption {
	return func(e *scannerEntry) { e.as = strings.TrimSpace(name) }
}

// WithCapabilities adds capabilities the scanner serves besides the ones its
// Capabilities words map to ("container" for an image scanner).
func WithCapabilities(caps ...string) ScannerOption {
	return func(e *scannerEntry) { e.caps = append(e.caps, caps...) }
}

// Builtin marks a sensor-wide built-in (the reachability probe, a passive
// lookup compiled into the sensor) rather than an installed tool: a tools
// allowlist (Options.Tools, SENSOR_TOOLS) does not drop it. The local
// policy's tools.allow still does, since narrowing is the host owner's call.
func Builtin() ScannerOption {
	return func(e *scannerEntry) { e.builtin = true }
}

// AddScanner adds a tool. Every heartbeat reports it (installed or not, with
// its version: the platform dispatches by that report), dispatched scans for
// it run it, and, when it is installed at start, it scans the Targets on
// schedule. Call before Run.
func (k *Kit) AddScanner(s core.Scanner, opts ...ScannerOption) {
	if s == nil {
		return
	}
	e := scannerEntry{s: s}
	for _, o := range opts {
		o(&e)
	}
	k.scanners = append(k.scanners, e)
}

// AddCollector adds a collector: it runs on schedule and for dispatched
// collect commands. Call before Run.
func (k *Kit) AddCollector(c core.Collector) {
	if c != nil {
		k.collectors = append(k.collectors, c)
	}
}

// AddParser adds a parser for a tool's own output format (the SDK reads
// SARIF and CTIS by itself); scheduled and dispatched scans use it. Call
// before Run.
func (k *Kit) AddParser(p core.Parser) {
	if p != nil {
		k.parsers = append(k.parsers, p)
	}
}

// HandleCommand runs the platform's commands of type typ with e instead of
// the SDK's executor (which serves scan, collect and health_check), and
// makes the sensor accept that type. Call before Run.
func (k *Kit) HandleCommand(typ string, e core.CommandExecutor) {
	if typ != "" && e != nil {
		k.handlers[typ] = e
	}
}

// UseCommandMiddleware wraps the command executor: every command passes
// through mw before the handlers and the SDK's executor (the first
// middleware added is the outermost). types are command types mw serves by
// itself; the sensor accepts them. Call before Run.
func (k *Kit) UseCommandMiddleware(mw func(next core.CommandExecutor) core.CommandExecutor, types ...string) {
	if mw != nil {
		k.middlewares = append(k.middlewares, middleware{wrap: mw, types: types})
	}
}

// Tools is the tool registry every heartbeat reports: register tools the
// sensor runs some other way, or capabilities it serves whatever its tools
// (AddCapabilities("validate")). The scanners added with AddScanner are
// registered by Run, after anything registered here.
func (k *Kit) Tools() *core.ToolRegistry { return k.sensor.Tools() }

// Client is the platform client (nil when standalone or not configured).
func (k *Kit) Client() *client.Client { return k.client }

// Sensor is the underlying core.BaseSensor, for settings the kit does not
// cover. Change it only before Run.
func (k *Kit) Sensor() *core.BaseSensor { return k.sensor }

// Name is the sensor's name.
func (k *Kit) Name() string { return k.s.name }

// resolveAllowlist sets the tools allowlist: Options.Tools, else the
// deprecated SENSOR_TOOLS (with a warning). An empty non-nil Tools sets none.
func (k *Kit) resolveAllowlist(tools []string) {
	if tools != nil {
		if len(tools) > 0 {
			k.s.allow = tools
		}
		return
	}
	k.s.allow = ParseToolList(os.Getenv(EnvTools))
	if k.s.allow != nil {
		_, _ = fmt.Fprintf(k.errw, "Warning: %s is deprecated: it only narrows the installed tools and will be removed; "+
			"narrow with the local policy's tools.allow instead\n", EnvTools)
	}
}

// allowed reports whether the allowlist lets e through. Built-ins are not
// subject to it.
func (k *Kit) allowed(e scannerEntry) bool {
	if k.s.allow == nil || e.builtin {
		return true
	}
	for _, a := range k.s.allow {
		if strings.EqualFold(a, e.s.Name()) || (e.as != "" && strings.EqualFold(a, e.as)) {
			return true
		}
	}
	return false
}

// applyScannerPriority sets the scanners' scheduling priority and, when
// asked, protects the sensor itself from the OOM killer.
func (k *Kit) applyScannerPriority() {
	out, errw := k.out, k.errw
	// Scanner processes yield the CPU and the disk to the sensor and are
	// OOM-killed before it (api RFC-035 §5.3).
	core.SetScannerPriority(k.s.scannerPriority)
	if p := k.s.scannerPriority; p != nil {
		_, _ = fmt.Fprintf(out, "  Scanner priority: low (nice +%d, I/O best-effort %d, oom_score_adj %d; %s=normal turns it off)\n",
			p.Nice, p.IOLevel, p.OOMScoreAdj, EnvScannerPriority)
	} else {
		_, _ = fmt.Fprintf(out, "  Scanner priority: normal (the sensor's own)\n")
	}
	// Opt-in: the sensor itself is the OOM killer's last choice. Before any
	// scanner starts; ApplyScannerPriority keeps scanners from inheriting it.
	if k.s.protectFromOOM {
		code, summary := protectFromOOM(out, errw, writeSelfOOMScoreAdj)
		k.oomCheck(true, code, summary)
	} else {
		k.oomCheck(false, "", "")
	}
}

// Run runs the sensor until ctx is canceled (or SIGINT/SIGTERM, unless ctx
// comes from SignalContext): it reports the tools, checks the platform
// accepts the key (waiting while it does not), then heartbeats, runs the
// dispatched commands and the scheduled scans. On shutdown it drains: no
// new command is claimed, running ones get the drain grace
// (SENSOR_DRAIN_GRACE) and are then stopped and handed back to the platform;
// undelivered results stay in the outbox. It returns nil after a clean
// shutdown.
func (k *Kit) Run(ctx context.Context) error {
	if k.ran {
		return errors.New("sensorkit: Run called twice")
	}
	k.ran = true
	if ctx.Value(signalKey{}) == nil {
		var stop context.CancelFunc
		ctx, stop = SignalContext(ctx, k.out)
		defer stop()
	}
	defer k.closeClient()
	stopJanitor := k.startJanitor(ctx)
	defer stopJanitor()
	go k.watchHostPrivate(ctx, hostPrivateInterval)

	s, out, errw := k.sensor, k.out, k.errw
	k.reportHealth()
	for _, p := range k.parsers {
		s.AddParser(p)
	}
	if k.opts.AssetResolver != nil {
		s.SetAssetResolver(k.opts.AssetResolver)
	}

	// Tools the operator installed (adapter directories), after the
	// sensor's own: a name the sensor provides is never replaced.
	k.loadAdapterTools()
	// The tool inventory: every allowed scanner, installed or not, in the
	// order added; the heartbeat probes them.
	reg := s.Tools()
	scanners := k.inventory(reg)
	if err := k.checkServeOnly(scanners); err != nil {
		return err
	}
	reg.SetMaxConcurrentJobs(k.s.maxJobs)
	// A tool's version check runs in the background after the first one: on
	// a saturated sensor it takes seconds, and the heartbeat must not wait
	// for it (api RFC-035 §5.1).
	reg.SetBackgroundRefresh(true)
	k.applyScannerPriority()

	k.addScheduledScanners(ctx, scanners)
	for _, c := range k.collectors {
		if err := s.AddCollector(c); err != nil {
			_, _ = fmt.Fprintf(errw, "Error adding collector %s: %v\n", c.Name(), err)
			continue
		}
		_, _ = fmt.Fprintf(out, "  Added collector: %s\n", c.Name())
	}

	// API-key auto-renewal: on schedule, and at once when the platform's
	// heartbeat says rotate_key.
	var renewal *sensorstate.KeyRenewManager
	if k.s.key.autoRenew && k.client != nil {
		m, err := startKeyRenewal(ctx, &k.s, k.client, out)
		k.keyRenewalCheck(err)
		if err != nil {
			_, _ = fmt.Fprintf(errw, "Warning: key auto-renew failed to start: %v\n", err)
		} else {
			renewal = m
			_, _ = fmt.Fprintf(out, "  Key auto-renew: enabled, %s (credentials: %s)\n", k.s.key.why, k.s.key.file)
		}
	} else if k.client != nil && k.s.key.why != "" {
		_, _ = fmt.Fprintf(out, "  Key auto-renew: %s\n", k.s.key.why)
		k.keyRenewalCheck(nil)
	}
	defer func() {
		if renewal != nil {
			renewal.Stop()
		}
	}()

	// Heartbeat doorbell: the heartbeat answer says when work is waiting
	// (poll now), pauses or drains the sensor, and asks for key rotation.
	doorbell := k.newDoorbell(s, renewal)
	stopContentSync := k.startContentSync(ctx)
	defer stopContentSync()
	k.startTransport(ctx, doorbell)

	if cs, ok := k.opts.Content.(ContentStarter); ok {
		cs.Start(ctx)
	}
	// Every heartbeat (the first one included) reports the tools really
	// installed, with versions and content, the capabilities served and the
	// concurrency cap (api RFC-029 §4.3.1).
	if k.client != nil {
		s.SetCapabilityReporter(&capabilityReporter{tools: reg, content: k.opts.Content})
		// The config report goes to a platform that takes it, with its
		// digest on every heartbeat.
		s.SetConfigReporter(core.ConfigReporterFunc(k.ConfigReport))
		if k.ls != nil {
			s.SetLocalStoreReporter(k.localStoreReport)
		}
	}

	var poller *core.CommandPoller
	if k.s.commands && k.client != nil {
		k.startLogShipper(ctx)
		poller = k.newPoller(scanners, doorbell)
		k.ReportCheck(core.ConfigCheck{ID: CheckCommandPoller, Status: core.CheckPass, Code: "running"})
	}
	// The network self-description, detected before the first heartbeat
	// so the first manifest can carry it.
	k.startNetwork(ctx)
	k.printPreflight()

	// Connection check: the first heartbeat, sent after the poller is set
	// up (it carries the load report) and before the poller starts, so the
	// platform knows the capacity before the first poll (api RFC-030). While
	// the platform rejects the key the sensor stays up and retries with a
	// capped backoff instead of exiting into a restart loop.
	if k.client != nil && !waitForAcceptedKey(ctx, s.FirstHeartbeat, sleepCtx, out) {
		_, _ = fmt.Fprintln(out, "Sensor stopped.")
		if k.jobID != "" {
			return errors.New("stopped before the job ran")
		}
		return nil
	}
	if k.jobID != "" {
		return k.runOneJob(ctx, poller)
	}

	// pollerDone closes when the poller has drained.
	pollerDone := make(chan struct{})
	if poller != nil {
		go func() {
			defer close(pollerDone)
			if err := poller.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
				_, _ = fmt.Fprintf(errw, "Command poller error: %v\n", err)
				k.ReportCheck(core.ConfigCheck{ID: CheckCommandPoller, Status: core.CheckFail, Code: "stopped",
					Blocks: []string{core.BlockAll}, Summary: "the command poller stopped: " + err.Error()})
			}
		}()
	} else {
		close(pollerDone)
	}
	k.startFeedRelay(ctx)
	k.startLookups(ctx)

	if err := s.Start(ctx); err != nil {
		return fmt.Errorf("failed to start sensor: %w", err)
	}
	k.printBanner(doorbell != nil)

	<-ctx.Done()

	if renewal != nil {
		renewal.Stop()
		renewal = nil
	}
	// Drain: claim nothing more, let running commands finish for the drain
	// grace, then stop them and release them to the platform so another
	// sensor takes them at once (api RFC-030). Commands do not run under
	// ctx, so the signal does not kill them.
	if poller != nil {
		poller.Stop()
		if st := poller.QueueStats(); st.Claimed > 0 {
			_, _ = fmt.Fprintf(out, "Draining: %d command(s) running; up to %s before they are stopped and handed back to the platform (%s)\n",
				st.Claimed, k.s.drainGrace, EnvDrainGrace)
		}
	}
	<-pollerDone

	// The janitor stops before the outbox closes.
	stopJanitor()

	// Undelivered results stay in the outbox for the next start.
	if k.client != nil {
		if st, ok := k.client.OutboxStats(); ok && (st.PendingCount > 0 || st.DeadLetterCount > 0) {
			_, _ = fmt.Fprintf(out, "Outbox: %d result(s) wait for delivery, %d dead letter(s) (%s)\n",
				st.PendingCount, st.DeadLetterCount, k.client.Outbox().Dir())
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.Stop(shutdownCtx); err != nil {
		_, _ = fmt.Fprintf(errw, "Shutdown error: %v\n", err)
	}
	if k.client != nil {
		if err := k.client.Close(); err != nil && k.s.verbose {
			_, _ = fmt.Fprintf(out, "Warning: Error closing client: %v\n", err)
		}
		k.client = nil
	}
	_, _ = fmt.Fprintln(out, "Sensor stopped.")
	return nil
}

// addScheduledScanners adds the scanners installed now to the scheduled
// scans and records each one's binary check and whether any is available.
func (k *Kit) addScheduledScanners(ctx context.Context, scanners []scannerEntry) {
	s, out, errw := k.sensor, k.out, k.errw
	available := 0
	for _, e := range scanners {
		installed, _, err := e.s.IsInstalled(ctx)
		if err != nil || !installed {
			reason := k.unavailableReason(ctx, e.label(), err)
			_, _ = fmt.Fprintf(errw, "Warning: Scanner %s skipped: %s\n", e.label(), reason)
			k.toolBinaryCheck(e, false, err, reason)
			continue
		}
		available++
		k.toolBinaryCheck(e, true, nil, "")
		if err := s.AddScanner(e.s); err != nil {
			_, _ = fmt.Fprintf(errw, "Error adding scanner %s: %v\n", e.label(), err)
			continue
		}
		_, _ = fmt.Fprintf(out, "  Added scanner: %s\n", e.s.Name())
	}
	// Whether any scanner is available matters only to a sensor meant to
	// scan: one that added scanners, or one that takes platform commands
	// without collectors. A collector (collectors only, or no commands and
	// no scanners: its collectors run on their own schedule) is not
	// flagged for having no scanner.
	if len(k.scanners) > 0 || (len(k.collectors) == 0 && k.s.commands) {
		if available > 0 {
			k.ReportCheck(core.ConfigCheck{ID: CheckToolsAvailable, Status: core.CheckPass, Code: "ok",
				Params: map[string]core.ConfigParam{"count": core.ParamInt(int64(available))}})
		} else {
			k.ReportCheck(core.ConfigCheck{ID: CheckToolsAvailable, Status: core.CheckFail, Code: "none",
				Params: map[string]core.ConfigParam{"count": core.ParamInt(0)}, Keys: []string{EnvTools},
				Blocks: []string{core.BlockScan}, Summary: "no scanner is installed and allowed on this sensor"})
		}
	}
}

// inventory registers the scanners the sensor runs: those SENSOR_TOOLS and
// the local policy's tools.allow let through, in the order added. The rest
// are neither run nor reported, so the platform routes no job for them here.
func (k *Kit) inventory(reg *core.ToolRegistry) []scannerEntry {
	var scanners []scannerEntry
	for _, e := range k.scanners {
		params := map[string]core.ConfigParam{"tool": core.ParamName(e.label())}
		if !k.allowed(e) {
			_, _ = fmt.Fprintf(k.errw, "Note: scanner %s is not in %s; it is not run\n", e.label(), EnvTools)
			k.ReportCheck(core.ConfigCheck{ID: ToolCheckID(e.label(), "selection"), Status: core.CheckSkip,
				Code: "not_selected", Params: params, Keys: []string{EnvTools}})
			continue
		}
		if !k.s.local.AllowsTool(e.label()) && !k.s.local.AllowsTool(e.s.Name()) {
			_, _ = fmt.Fprintf(k.errw, "Note: scanner %s is not in the local policy's tools.allow; it is not run\n", e.label())
			k.ReportCheck(core.ConfigCheck{ID: ToolCheckID(e.label(), "selection"), Status: core.CheckSkip,
				Code: "policy_excluded", Params: params, Keys: []string{core.EnvLocalPolicy}})
			continue
		}
		scanners = append(scanners, e)
		caps := e.caps
		if r, ok := e.s.(toolcompat.Retester); ok && r.Retests() {
			// The platform routes retest commands by this capability.
			caps = append(slices.Clone(caps), toolcompat.RetestCapability(e.s.Name()))
		}
		if err := reg.RegisterScanner(e.s, caps...); err != nil {
			if k.s.verbose {
				_, _ = fmt.Fprintf(k.errw, "Warning: scanner %s is not reported to the platform: %v\n", e.label(), err)
			}
			k.ReportCheck(core.ConfigCheck{ID: ToolCheckID(e.label(), "registration"), Status: core.CheckError,
				Code: "register_failed", Params: params, Summary: err.Error()})
		}
	}
	return scanners
}

// newPoller sets up the command executor and poller.
func (k *Kit) newPoller(scanners []scannerEntry, doorbell *core.Doorbell) *core.CommandPoller {
	out := k.out
	var pusher core.Pusher = k.client
	if pw, ok := k.opts.Content.(PusherWrapper); ok {
		pusher = pw.WrapPusher(pusher)
	}
	executor := core.NewDefaultCommandExecutor(pusher)
	// Each tool's output goes to the parser of its format; output no parser
	// reads fails its command rather than reporting 0 findings.
	parsers := core.NewParserRegistry()
	for _, p := range k.parsers {
		parsers.Register(p)
	}
	executor.SetParserRegistry(parsers)
	executor.SetSecretFingerprintKey(k.secretFingerprintKey())
	executor.SetTemplateVerifier(k.s.templates)
	executor.SetVerifiedTemplatesOnly(k.VerifiesJobs())
	// Packs a signed job pins come from the content cache.
	if cache := k.contentCache(); cache != nil {
		executor.SetContentResolver(cache)
	}
	if k.s.sensorID != "" {
		// Configured locally (SENSOR_ID), so a template manifest signed
		// for another sensor is refused.
		executor.SetSensorID(k.s.sensorID)
	}
	switch {
	case k.s.shared:
		executor.SetScanTargetPolicy(sharedScanTargetPolicy(k.opts.ScanTargetPolicy))
	case k.opts.ScanTargetPolicy != nil:
		executor.SetScanTargetPolicy(k.opts.ScanTargetPolicy)
	}
	// The local policy, behind the poller's admission check: targets
	// (through the scan target policy), templates, callbacks, rate and
	// run time.
	executor.SetLocalPolicy(k.LocalPolicy())
	k.applyPacingLevel(executor)
	// Code-scan jobs ask the platform for their source's credential.
	if sc, ok := any(k.client).(core.SourceCredentials); ok {
		executor.SetSourceCredentials(sc)
	}
	// Pooled jobs: the local veto. The pool's credentials come from the
	// job's signed secret list (the poller's secrets fetch).
	executor.SetEgressPolicy(k.s.scanEgress.policy(k.s.shared))
	k.executor.Store(executor)
	if r := k.opts.CommandAssetResolver; r != nil {
		executor.SetAssetResolver(r)
	} else if r := k.opts.AssetResolver; r != nil {
		executor.SetAssetResolver(r)
	}
	tools := make([]string, 0, len(scanners))
	for _, e := range scanners {
		executor.AddScanner(e.s)
		// Also answer to the configured name when it differs.
		if e.as != "" && e.as != e.s.Name() {
			executor.AddScanner(aliasScanner{Scanner: e.s, name: e.as})
		}
		tools = append(tools, strings.ToLower(e.s.Name()))
	}
	for _, c := range k.collectors {
		executor.AddCollector(c)
	}

	types := slices.Clone(defaultCommandTypes)
	handlers := maps.Clone(k.handlers)
	if _, custom := handlers[RetestCommandType]; !custom {
		if rx := newRetestExecutor(scanners, k.retests, k.retestTemplates, executor, k.LocalPolicy, executor); rx != nil {
			handlers[RetestCommandType] = rx
		}
	}
	var exec core.CommandExecutor = executor
	if len(handlers) > 0 {
		exec = &commandRouter{handlers: handlers, fallback: executor}
		for t := range handlers {
			types = appendType(types, t)
		}
	}
	for i := len(k.middlewares) - 1; i >= 0; i-- {
		exec = k.middlewares[i].wrap(exec)
		for _, t := range k.middlewares[i].types {
			types = appendType(types, t)
		}
	}
	// A worker that serves only its own types accepts exactly those
	// (checkServeOnly made sure each is served).
	if k.s.serveOnly != nil {
		types = slices.Clone(k.s.serveOnly)
	}

	// Slots follow what this sensor may use (cgroup-aware CPU and memory)
	// and its tools' learned cost, at most the operator's cap.
	workDir := firstNonEmpty(k.opts.WorkDir, k.s.stateDir)
	var stateFile string
	if k.s.stateDir != "" {
		stateFile = filepath.Join(k.s.stateDir, costStateFile)
	}
	rcfg := resource.ManagerConfig{
		Cap:       k.s.maxJobs,
		Tools:     tools,
		StateFile: stateFile,
		Prober:    &resource.Prober{WorkDir: workDir},
		OnError:   func(err error) { _, _ = fmt.Fprintf(k.errw, "Warning: %v\n", err) },
	}
	if hints := k.sensor.Tools().CostHints(); len(hints) > 0 {
		rcfg.CostHints = hints
	}
	// A launch held for the host's pressure says so in its command's log.
	rcfg.Governor.OnHold = k.logLaunchHeld
	resources := resource.NewManager(rcfg)
	k.gov.Store(resources.Governor())

	poller := core.NewCommandPoller(k.client, exec, &core.CommandPollerConfig{
		DrainGrace:    k.s.drainGrace,
		PollInterval:  k.s.pollInterval,
		MaxConcurrent: resources.MaxSlots(),
		AllowedTypes:  types,
		Verbose:       k.s.verbose,
		Ledger:        k.s.ledger,
	})
	poller.SetResourceManager(resources)
	// A job's secret values (tool slots, the proxy pool's credentials) are
	// fetched per task, sealed, from the refs its signed job lists.
	if sf, ok := any(k.client).(core.SecretsFetcher); ok {
		poller.SetSecretsFetcher(sf)
	}
	// A pooled job reports its proxy endpoints' signals before its result.
	if er, ok := any(k.client).(core.EgressReporter); ok {
		poller.SetEgressReporter(er)
	}
	if doorbell != nil {
		poller.SetDoorbell(doorbell)
	}
	// No polling while the platform rejects the key (also without the
	// doorbell); polling resumes with the first accepted heartbeat.
	poller.SetAuthGate(k.sensor.AuthGate())
	// Results beat new work: claim nothing while the storage is full.
	if k.ls != nil && k.ls.store != nil {
		poller.SetClaimGate(k.acceptsWork)
		// Every job is journaled, so a crash is reported at the next start.
		poller.SetJobJournal(jobJournal{st: k.ls.store})
		if rl := k.ls.requests; rl != nil {
			poller.SetRequestLog(func(tenant, commandID string) (*reqlog.Writer, error) {
				return rl.Writer(journalTenant(tenant), commandID)
			})
		}
	}
	// Heartbeats report the commands running now and the slot count.
	k.sensor.SetLoadReporter(poller)
	// Commands for tools outside the platform's policy fail instead of
	// running (api RFC-033 §6.12, a second line behind the platform's gates).
	poller.SetCommandGate(k.sensor.CommandToolGate())
	// The sensor-local policy decides first: admission before any executor
	// or tool, and the local kill switch (api RFC-040 §5.7).
	poller.SetLocalPolicy(k.LocalPolicy())
	// Before both: the job signature, checked right after the claim
	// (api RFC-040 §5.6).
	poller.SetJobGuard(k.s.jobs)
	if doorbell != nil {
		// A new key set changes config_version: fetch it before the next
		// check, so a rotated or revoked signer key takes effect.
		k.s.jobs.SetConfigVersion(doorbell.ConfigVersion)
	}
	if ship := k.logs.Load(); ship != nil {
		// The poller's own lines (received, the policy check and its
		// refused targets, the outcome, a hand-back) go to the command's
		// log; the poller sends a command's last lines after every
		// executor layer ran and before its result is reported.
		poller.SetCommandLogSink(ship)
	}
	k.poller.Store(poller)

	if p := k.opts.ScanTargetPolicy; p != nil && len(p.AllowedRoots) > 0 {
		_, _ = fmt.Fprintf(out, "  Scan workspace: %s\n", strings.Join(p.AllowedRoots, string(filepath.ListSeparator)))
	}
	if doorbell != nil {
		_, _ = fmt.Fprintf(out, "  Command polling: on the heartbeat doorbell (fixed %s interval with a server that sends no hints)\n", k.s.pollInterval)
	} else {
		_, _ = fmt.Fprintf(out, "  Command polling: enabled (interval: %s)\n", k.s.pollInterval)
	}
	if k.s.maxJobs > 0 {
		_, _ = fmt.Fprintf(out, "  Concurrent jobs: up to %d (now %d, from CPU, memory and tool costs)\n", k.s.maxJobs, resources.Slots(0))
	} else {
		_, _ = fmt.Fprintf(out, "  Concurrent jobs: %d now (from CPU, memory and tool costs; cap with %s)\n", resources.Slots(0), EnvMaxJobs)
	}
	return poller
}

func appendType(types []string, t string) []string {
	if t != "" && !slices.Contains(types, t) {
		types = append(types, t)
	}
	return types
}

func (k *Kit) unavailableReason(ctx context.Context, name string, err error) string {
	if k.opts.UnavailableReason != nil {
		return k.opts.UnavailableReason(ctx, name, err)
	}
	if err != nil {
		return fmt.Sprintf("its check failed: %v", err)
	}
	return "not installed"
}

// mode names how the sensor gets its work.
func (k *Kit) mode() string {
	switch {
	case k.s.commands && len(k.bcfg.Targets) > 0:
		return "Hybrid (scheduled + server-controlled)"
	case k.s.commands:
		return "Server-Controlled"
	default:
		return "Standalone"
	}
}

func (k *Kit) printBanner(doorbell bool) {
	out := k.out
	_, _ = fmt.Fprintf(out, "\n%s started\n", k.s.name)
	_, _ = fmt.Fprintln(out, "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	_, _ = fmt.Fprintf(out, "  Mode: %s\n", k.mode())
	_, _ = fmt.Fprintf(out, "  Targets: %v\n", k.bcfg.Targets)
	if k.bcfg.ScanInterval > 0 && len(k.bcfg.Targets) > 0 {
		_, _ = fmt.Fprintf(out, "  Scan interval: %s\n", k.bcfg.ScanInterval)
	}
	if doorbell {
		_, _ = fmt.Fprintf(out, "  Heartbeat: %s, or as the platform advises (doorbell on)\n", k.bcfg.HeartbeatInterval)
	} else {
		_, _ = fmt.Fprintf(out, "  Heartbeat: %s\n", k.bcfg.HeartbeatInterval)
	}
	if k.s.sensorID != "" {
		_, _ = fmt.Fprintf(out, "  Sensor ID: %s\n", k.s.sensorID)
	}
	if k.opts.Region != "" {
		_, _ = fmt.Fprintf(out, "  Region: %s\n", k.opts.Region)
	}
	_, _ = fmt.Fprintln(out, "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━")
	_, _ = fmt.Fprintln(out, "\nPress Ctrl+C to stop.")
}

// aliasScanner exposes a scanner under the name it was configured with.
type aliasScanner struct {
	core.Scanner
	name string
}

func (a aliasScanner) Name() string { return a.name }

// RoutesEgress forwards the wrapped scanner's answer (core.EgressScanner).
func (a aliasScanner) RoutesEgress() bool {
	es, ok := a.Scanner.(core.EgressScanner)
	return ok && es.RoutesEgress()
}

// SettingsSchema forwards the wrapped scanner's settings schema, so a scan
// dispatched under the configured name gets the same typed settings.
func (a aliasScanner) SettingsSchema() *core.SettingsSchema {
	if p, ok := a.Scanner.(core.SettingsSchemaProvider); ok {
		return p.SettingsSchema()
	}
	return nil
}

// commandRouter runs the handled command types with their executor and the
// rest with the SDK's.
type commandRouter struct {
	handlers map[string]core.CommandExecutor
	fallback core.CommandExecutor
}

// HostBudget is the per-host budget of cmd as the SDK's executor resolves
// it (core.DefaultCommandExecutor.HostBudget), for a command middleware
// that runs a tool itself: it sees the router, not the executor behind it.
func (r *commandRouter) HostBudget(cmd *core.Command) adapt.HostBudget {
	if b, ok := r.fallback.(interface {
		HostBudget(*core.Command) adapt.HostBudget
	}); ok {
		return b.HostBudget(cmd)
	}
	return adapt.ResolveBudget(adapt.PacingGentle, nil, adapt.BudgetCeiling{})
}

func (r *commandRouter) Execute(ctx context.Context, cmd *core.Command) (*core.CommandExecutionResult, error) {
	if cmd != nil {
		if h, ok := r.handlers[cmd.Type]; ok {
			return h.Execute(ctx, cmd)
		}
	}
	return r.fallback.Execute(ctx, cmd)
}

// reasonSuffix is " (reason)" or "".
func reasonSuffix(r string) string {
	if r == "" {
		return ""
	}
	return " (" + r + ")"
}

// enableTransportV3 installs sensor protocol v3 for a paired sensor (api
// RFC-059); the certificate and the pinned CA live next to the key.
//
// A shared sensor of the instance stays on v2: the platform serves v3 only
// to an organization's sensors. The sensor's own enrollment says so
// (identity.Scope), never an answer of the platform: a refusal on v3 is not
// a reason to use a weaker transport.
func (k *Kit) enableTransportV3() error {
	s := &k.s
	if s.signer == nil || k.client == nil {
		return nil
	}
	mode, err := client.ParseTransportMode(os.Getenv(EnvTransport))
	if err != nil {
		return usageError(err)
	}
	shared := s.identity != nil && s.identity.Scope == pairing.ScopeInstance
	if shared && (mode == client.TransportGRPC || mode == client.TransportHTTPS) {
		return usageError(fmt.Errorf("%s=%s: this is a shared sensor of the instance, and the platform serves that transport only to an organization's sensors. Unset %s", EnvTransport, mode, EnvTransport))
	}
	certDir := ""
	if s.stateDir != "" {
		certDir = identity.NewStore(s.stateDir).Dir()
	}
	errw := k.errw
	k.client.EnableTransportV3(client.TransportOptions{Mode: mode, Shared: shared, CertDir: certDir,
		Logf: func(format string, args ...any) { _, _ = fmt.Fprintf(errw, format+"\n", args...) }})
	return nil
}

// startTransport negotiates the transport before the first heartbeat; the
// control stream pushes the doorbell (api RFC-059). An identity refusal is
// reported, never answered with a weaker transport.
func (k *Kit) startTransport(ctx context.Context, doorbell *core.Doorbell) {
	if k.client == nil {
		return
	}
	if doorbell != nil {
		k.client.SetControlEventHandler(doorbell.Handle)
	}
	if err := k.client.StartTransport(ctx); err != nil {
		_, _ = fmt.Fprintf(k.errw, "Transport: %v\n", err)
	}
	if k.s.signer != nil {
		st := k.client.TransportStatus()
		_, _ = fmt.Fprintf(k.out, "  Transport: %s%s\n", st.Binding, reasonSuffix(st.FallbackReason))
	}
}

// applyPacingLevel sets the operator's pacing level on the executor
// (Options.PacingLevel, else SENSOR_PACING_LEVEL, else Standard). A name
// that is not a level is reported and the sensor runs at gentle, the lowest
// level: a mistyped level never runs faster than its operator meant.
func (k *Kit) applyPacingLevel(executor *core.DefaultCommandExecutor) {
	level := strings.ToLower(strings.TrimSpace(envOr(k.opts.PacingLevel, EnvPacingLevel)))
	if err := executor.SetPacingLevel(level); err != nil {
		_, _ = fmt.Fprintf(k.errw, "Warning: %s=%q: %v; running at %s\n", EnvPacingLevel, level, err, adapt.PacingGentle.Name)
		_ = executor.SetPacingLevel(adapt.PacingGentle.Name)
	}
}

package sensorkit

// Preflight checks and the config report (OpenCTEM research/26, documented
// in api docs/rfcs/RFC-033-sensor-manifest.md, "Config report"). What the
// kit used to print to stderr only (a skipped tool and why, a state
// directory that does not persist, scanners inheriting a proxy, a failed OOM
// protection, legacy names, an unreadable CA file, ...) is also a check
// result with a stable id, and the kit delivers them, with the presence of
// every declared setting, to a platform that takes config reports. New
// checks never stop the sensor; the existing fail-closed exits stay.
//
// Security: setting values never leave the host (presence only); every free
// text is scrubbed of the secret settings' values and URL credentials and
// bounded (core.ConfigReport.Finalize). The checks only read the sensor's
// own settings and files; they open no connection.

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/openctemio/sdk-go/internal/sensorstate"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/netctx"
	"github.com/openctemio/sdk-go/pkg/sensorkit/egress"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	settingsreg "github.com/openctemio/sdk-go/pkg/sensorkit/settings"
	"github.com/openctemio/sdk-go/pkg/sensorproto/legacyv1"
)

// Check ids the kit reports (stable API: the platform explains them).
const (
	CheckToolsAvailable   = "tools.available"
	CheckStatePersistent  = "identity.state_persistent"
	CheckOutboxPersistent = "storage.outbox_persistent"
	CheckKeyRenewal       = "identity.key_renewal"
	CheckScanProxyInherit = "network.scan_proxy_inherit"
	CheckCAPinHost        = "platform.ca_pin_host"
	CheckOOMProtect       = "runtime.oom_protect"
	CheckSandboxNetwork   = "runtime.sandbox_network"
	// CheckSandboxUnconfined: whether tools run without the sandbox, and
	// whether the ones that contact their targets are refused for it.
	CheckSandboxUnconfined    = "runtime.sandbox_unconfined"
	CheckAliasDeprecated      = "config.alias_deprecated"
	CheckEnvUnknown           = "config.env_unknown"
	CheckPlatformTLS          = "platform.tls"
	CheckLocalPolicy          = "policy.local"
	CheckTemplateKeys         = "policy.template_keys"
	CheckCommandPoller        = "runtime.command_poller"
	CheckDNSSearch            = "network.dns_search"
	CheckTaskRootMemory       = "runtime.task_root_memory"
	EnvSSLCertFile            = "SSL_CERT_FILE"
	EnvSSLCertDir             = "SSL_CERT_DIR"
	unknownEnvPrefixSensor    = "SENSOR_"
	unknownEnvPrefixSDK       = "OPENCTEM_SDK_"
	maxToolCheckSegment       = 40
	maxUnavailableExcerptSize = core.MaxConfigExcerptLen
)

// ToolCheckID is the id of a per-tool check ("binary", "selection",
// "registration") for tool name.
func ToolCheckID(name, kind string) string {
	return "tool." + toolSegment(name) + "." + kind
}

// toolSegment is a tool name as a check id segment: lower case, [a-z0-9_-].
func toolSegment(name string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
		if b.Len() == maxToolCheckSegment {
			break
		}
	}
	if b.Len() == 0 {
		return "unknown"
	}
	return b.String()
}

// doctor holds the check results and builds the report.
type doctor struct {
	mu      sync.Mutex
	checks  map[string]core.ConfigCheck
	version int
	cached  *core.ConfigReport
	builtAt int
	reg     *settingsreg.Registry
	secrets func() []string
	runtime string
}

func newDoctor(reg *settingsreg.Registry, secrets func() []string) *doctor {
	return &doctor{checks: map[string]core.ConfigCheck{}, reg: reg, secrets: secrets, runtime: core.DetectRuntime()}
}

// checkKey identifies a result: its id and its parameters (one id may
// report several results, one per legacy name for instance).
func checkKey(c core.ConfigCheck) string {
	raw, _ := json.Marshal(c.Params) // map keys are sorted
	return c.ID + "\x00" + string(raw)
}

func (d *doctor) put(c core.ConfigCheck) {
	if c.Severity == "" {
		switch c.Status {
		case core.CheckFail, core.CheckError:
			c.Severity = core.SeverityCritical
		case core.CheckWarn:
			c.Severity = core.SeverityWarning
		default:
			c.Severity = core.SeverityInfo
		}
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	k := checkKey(c)
	if old, ok := d.checks[k]; ok && sameCheck(old, c) {
		return
	}
	d.checks[k] = c
	d.version++
}

func sameCheck(a, b core.ConfigCheck) bool {
	ra, _ := json.Marshal(a)
	rb, _ := json.Marshal(b)
	return string(ra) == string(rb)
}

// report builds (or returns the cached) finalized report.
func (d *doctor) report() *core.ConfigReport {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.cached != nil && d.builtAt == d.version {
		cp := *d.cached
		return &cp
	}
	r := &core.ConfigReport{
		ObservedAt: core.NowRFC3339(),
		Trigger:    core.ConfigTriggerStart,
		Runtime:    core.ConfigRuntime{Kind: d.runtime},
		Checks:     make([]core.ConfigCheck, 0, len(d.checks)),
	}
	keys := make([]string, 0, len(d.checks))
	for k := range d.checks {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		r.Checks = append(r.Checks, d.checks[k])
	}
	for _, st := range d.reg.States(nil) {
		r.Settings = append(r.Settings, core.ConfigSetting{Name: st.Name, Set: st.Set, Source: string(st.Source),
			Secret: st.Secret, Valid: st.Valid})
	}
	var secrets []string
	if d.secrets != nil {
		secrets = d.secrets()
	}
	r.Finalize(secrets, core.MaxConfigReportBytes)
	d.cached, d.builtAt = r, d.version
	cp := *r
	return &cp
}

// counts returns the passed, warning and failed results.
func (d *doctor) counts() (pass, warn, fail int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, c := range d.checks {
		switch c.Status {
		case core.CheckPass:
			pass++
		case core.CheckWarn:
			warn++
		case core.CheckFail, core.CheckError:
			fail++
		}
	}
	return pass, warn, fail
}

// ReportCheck records a check result for the config report: a sensor adds
// its own checks (its configuration file, its tools) before or during Run.
// A result with the same id and parameters replaces the earlier one. The
// id, code and parameters must follow the report's schema
// (core.ConfigCheck); results that do not are dropped when the report is
// built. Never put a setting's value in a parameter or the summary.
func (k *Kit) ReportCheck(c core.ConfigCheck) {
	k.doc.put(c)
}

// ConfigReport is the current config report, finalized: what the platform
// receives (and what a local doctor command may print).
func (k *Kit) ConfigReport() *core.ConfigReport { return k.doc.report() }

// Settings is the settings registry: the SDK's settings are registered; a
// sensor registers its own (and MarkOption for those it set from a flag or
// its configuration file) before Run.
func (k *Kit) Settings() *settingsreg.Registry { return k.reg }

// secretValues are the values the report must never contain: every secret
// setting that is set, the configured and the in-use API key.
func (k *Kit) secretValues() []string {
	out := k.reg.SecretValues(nil)
	for _, v := range []string{k.opts.APIKey, k.s.apiKey, k.s.key.configuredKey, k.s.key.key,
		k.opts.ControlProxy, k.opts.ContentProxy, k.opts.ScanProxy} {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

// RegisterSDKSettings registers the settings the SDK and the kit read.
func RegisterSDKSettings(r *settingsreg.Registry) {
	r.Register(
		settingsreg.Setting{Name: EnvAPIURL, Type: settingsreg.URL, Required: true, Group: "platform",
			Description: "The platform's API URL (not the web UI origin)."},
		settingsreg.Setting{Name: EnvAPIKey, Type: settingsreg.String, Secret: true, Group: "platform",
			Description: "The sensor's bearer API key (legacy). Unset: the sensor pairs on first start and signs its requests with its own key."},
		settingsreg.Setting{Name: EnvSensorID, Type: settingsreg.String, Group: "platform",
			Description: "The sensor's id, when the key is not bound to one."},
		settingsreg.Setting{Name: EnvSensorName, Type: settingsreg.String, Default: "sensor-<hostname>", Group: "platform",
			Description: "The sensor's name on the platform."},
		settingsreg.Setting{Name: EnvProtocol, Type: settingsreg.Enum, Enum: []string{"auto", "v2"}, Default: "auto",
			Group: "platform", Description: "Sensor protocol (v2; v1 is retired and refused)."},
		settingsreg.Setting{Name: EnvTransport, Type: settingsreg.Enum, Enum: []string{"auto", "grpc", "https", "v2"}, Default: "auto",
			Group: "platform", Description: "Transport of sensor protocol v3 for a paired (key-bound) sensor: auto tries gRPC over mutual TLS, " +
				"then HTTPS on a network that blocks it, then protocol v2; grpc, https and v2 force one."},
		settingsreg.Setting{Name: EnvKeyBind, Type: settingsreg.Enum, Enum: []string{"auto", "off"}, Default: "auto",
			Group: "platform", Description: "A sensor started with an API key replaces it with a signing key it makes itself when the " +
				"platform offers it (one way: the API key is retired); off keeps the API key."},
		settingsreg.Setting{Name: EnvCACertFile, Type: settingsreg.Path, Group: "platform", Validate: readableFile,
			Description: "PEM file with the platform's private CA (or a TLS-inspecting proxy's CA)."},
		settingsreg.Setting{Name: EnvCASHA256, Type: settingsreg.String, Group: "platform", Validate: validCASHA256,
			Description: "SHA-256 fingerprint(s) of the platform's private root CA, comma separated (the console's install command sets it). The sensor then fetches the platform's CA itself and trusts only a certificate that matches and signs the platform's chain."},
		settingsreg.Setting{Name: EnvCAFingerprint, Type: settingsreg.String, Group: "platform", Validate: validCAFingerprint,
			Description: "SHA-256 fingerprint of the platform's CA certificate (from the install snippet); pins platform TLS to it. SENSOR_API_URL must then use a host name, not an IP address."},
		settingsreg.Setting{Name: EnvPairingCode, Type: settingsreg.String, Secret: true, Group: "identity", Validate: validPairingCode,
			Description: "Pairing code an administrator created under Sensors > Add sensor > Create a pairing code first (XXXX-XXXX); the sensor attaches to it on its first start. Ignored once the sensor has an identity."},
		settingsreg.Setting{Name: EnvInstanceEnrollmentToken, Type: settingsreg.String, Secret: true, Group: "identity",
			Description: "Single-use instance enrollment token (octe_..., issued by a super administrator): a sensor with no identity enrolls with it as a shared sensor of the instance, without an administrator's approval. Cannot be combined with SENSOR_PAIRING_CODE. Ignored once the sensor has an identity."},
		settingsreg.Setting{Name: EnvInstanceEnrollmentTokenFile, Type: settingsreg.Path, Group: "identity",
			Description: "File holding the instance enrollment token (read once at start; not group- or world-writable). Use instead of SENSOR_INSTANCE_ENROLLMENT_TOKEN to keep the token out of the environment; setting both stops the sensor."},
		settingsreg.Setting{Name: EnvEnrollmentToken, Type: settingsreg.String, Secret: true, Group: "identity",
			Description: "Organization enrollment token (octe_..., created under Sensors > Enrollment tokens): a sensor with no identity joins that organization with it, at trust level New. Cannot be combined with SENSOR_PAIRING_CODE or SENSOR_INSTANCE_ENROLLMENT_TOKEN. Ignored once the sensor has an identity."},
		settingsreg.Setting{Name: EnvEnrollmentTokenFile, Type: settingsreg.Path, Group: "identity",
			Description: "File holding the organization enrollment token (read once at start; not group- or world-writable). Use instead of SENSOR_ENROLLMENT_TOKEN to keep the token out of the environment; setting both stops the sensor."},
		settingsreg.Setting{Name: EnvJoin, Type: settingsreg.String, Group: "identity", Validate: validJoin,
			Description: "The join value of the console's install command: the organization the sensor is for, and the platform's pairing key, job-signing root and private CA fingerprints, checked on the first contact. Not a secret. A setting that names something else than the value stops the sensor. The organization is used only while the sensor has no identity."},
		settingsreg.Setting{Name: EnvPlatformKey, Type: settingsreg.String, Group: "identity",
			Description: "Thumbprint of the platform's pairing key (from the install snippet); pairing refuses another key."},
		settingsreg.Setting{Name: EnvSSLCertFile, Type: settingsreg.Path, Group: "platform", Validate: readableFile,
			Description: "System trust store file override (read by the Go runtime and the scanners)."},
		settingsreg.Setting{Name: EnvSSLCertDir, Type: settingsreg.Path, Group: "platform", Validate: readableDir,
			Description: "System trust store directory override."},
		settingsreg.Setting{Name: EnvStateDir, Type: settingsreg.Path, Default: sensorstate.DefaultStateDir, Group: "identity",
			Description: "Local state: the paired identity and signing key (identity/), the renewed API key and the tool cost history. Mount a persistent volume."},
		settingsreg.Setting{Name: EnvKeyAutoRenew, Type: settingsreg.Bool, Default: "auto", Group: "identity",
			Description: "API key auto-renewal: true, false, or unset (on when the state directory persists)."},
		settingsreg.Setting{Name: EnvPacingLevel, Type: settingsreg.Enum, Enum: []string{"gentle", "standard", "fast"}, Default: "standard", Group: "runtime",
			Description: "The sensor's pacing level, the most one target host gets from a job here: gentle (5 requests per second, 2 in flight), standard (20, 8) or fast (100, 25). A job's signed budget and the local policy rate.max_host_rps and rate.max_host_inflight can only lower it; no job raises it."},
		settingsreg.Setting{Name: EnvMaxJobs, Type: settingsreg.Int, Group: "runtime",
			Description: "Cap on concurrent jobs, 1-100. Unset: the slots follow CPU, memory and tool costs."},
		settingsreg.Setting{Name: EnvDrainGrace, Type: settingsreg.Duration, Default: "30s", Group: "runtime",
			Description: "How long running jobs may finish on shutdown."},
		settingsreg.Setting{Name: EnvCommandTypes, Type: settingsreg.List, Group: "runtime",
			Description: "The only command types the sensor accepts (comma-separated), for a worker that serves only its own command types. Every listed type needs a handler. Unset: scan, collect, health_check and every handled type.",
			// The reference page has no row for it yet: link the page.
			Docs: settingsreg.DocsBase},
		settingsreg.Setting{Name: EnvJobID, Type: settingsreg.String, Group: "runtime",
			Description: "Run the one platform command with this id and exit (RunJob; a Kubernetes Job) instead of polling for work. The -job flag wins over it."},
		settingsreg.Setting{Name: EnvScannerPriority, Type: settingsreg.Enum, Enum: []string{"low", "normal"}, Default: "low",
			Group: "runtime", Description: "Priority of scanner processes."},
		settingsreg.Setting{Name: EnvToolCgroups, Type: settingsreg.Enum, Enum: []string{"auto", "off"}, Default: "auto",
			Group: "runtime", Description: "Per-task cgroup limits for tools where the sensor's cgroup is delegated (auto), or rlimits only (off).",
			// The reference page has no row for it yet (openctemio/docs #180):
			// link the page until it does, then drop this for the default anchor.
			Docs: settingsreg.DocsBase},
		settingsreg.Setting{Name: EnvProtectFromOOM, Type: settingsreg.Bool, Default: "false", Group: "runtime",
			Description: "Protect the sensor itself from the OOM killer (needs CAP_SYS_RESOURCE)."},
		settingsreg.Setting{Name: EnvTools, Type: settingsreg.List, Group: "tools",
			Description: "Deprecated: narrows the installed tools to this comma-separated list (built-ins such as the reachability probe are kept). Unset: every installed tool. Narrow with the local policy's tools.allow instead."},
		settingsreg.Setting{Name: EnvAdapterDirs, Type: settingsreg.String, Group: "tools",
			Description: "Directories of operator-installed tools (tool.yaml with its program), separated by the OS path list separator."},
		settingsreg.Setting{Name: EnvTemplateSigningKeys, Type: settingsreg.List, Group: "policy",
			Description: "The platform's template-signing public keys (base64 Ed25519); needed for custom templates."},
		settingsreg.Setting{Name: EnvJobSigningKeys, Type: settingsreg.List, Group: "policy",
			Description: "The platform job signer's keys (SHA256:<hex> key ids or base64 Ed25519 keys), in addition to those pinned at pairing; every signed job is verified with them before it runs."},
		settingsreg.Setting{Name: EnvJobSigningRoot, Type: settingsreg.String, Group: "policy",
			Description: "The installation's offline job-signing root (SHA256:<hex> key id or base64 Ed25519 key); signed jobs are accepted from the keys of its current key set. Overrides the root pinned at pairing. Set at pairing (from the console install snippet), it is pinned only when the key set the platform serves is signed by it; otherwise pairing fails."},
		settingsreg.Setting{Name: EnvJobSigningKeysFile, Type: settingsreg.Path, Group: "policy",
			Description: "File holding the job signer's keys (same form as SENSOR_JOB_SIGNING_KEYS; not group- or world-writable). A pin read from a file is exclusive: the keys and root pinned from the platform at pairing are not trusted next to it. Setting both the variable and the file stops the sensor."},
		settingsreg.Setting{Name: EnvJobSigningRootFile, Type: settingsreg.Path, Group: "policy",
			Description: "File holding the offline job-signing root (same form as SENSOR_JOB_SIGNING_ROOT; not group- or world-writable). A pin read from a file is exclusive, as for SENSOR_JOB_SIGNING_KEYS_FILE. Setting both the variable and the file stops the sensor."},
		settingsreg.Setting{Name: core.EnvRequireSignedJobs, Type: settingsreg.Bool, Default: "false", Group: "policy",
			Description: "true: refuse every job without a valid signature from a pinned job signer; false: run unsigned jobs (signed ones are still verified), refused on a sensor that pins the signer's keys or root, at pairing or in its configuration (it may only raise the requirement). Unset: true for a sensor that pins the signer's keys or root (pairing, SENSOR_JOB_SIGNING_KEYS, SENSOR_JOB_SIGNING_ROOT or their _FILE forms), false otherwise."},
		settingsreg.Setting{Name: core.EnvDangerousAllowUnsignedJobs, Type: settingsreg.Bool, Group: "policy",
			Description: "Development only: accept unsigned jobs although job-signing keys or a root are pinned; logs a warning at start and for every unsigned job."},
		settingsreg.Setting{Name: core.EnvLocalPolicy, Type: settingsreg.Path, Default: core.DefaultLocalPolicyPath, Group: "policy",
			Description: "The sensor-local policy file the network owner installs."},
		settingsreg.Setting{Name: core.EnvAllowedRanges, Type: settingsreg.List, Group: "policy",
			Description: "Shorthand local policy: allowed target ranges."},
		settingsreg.Setting{Name: core.EnvAllowedPorts, Type: settingsreg.List, Group: "policy",
			Description: "Shorthand local policy: allowed ports."},
		settingsreg.Setting{Name: core.EnvKillSwitchFile, Type: settingsreg.Path, Group: "policy",
			Description: "A file whose presence stops every job."},
		settingsreg.Setting{Name: core.EnvRequireLocalPolicy, Type: settingsreg.Bool, Default: "auto", Group: "policy",
			Description: "true: without a local policy, refuse every job with network targets, custom templates and callbacks. false or unset: without a local policy the sensor follows the platform's signed scope; a local policy only narrows it."},
		settingsreg.Setting{Name: core.EnvSensorAllowPrivateTargets, Type: settingsreg.Enum, Enum: []string{"", "0", "1"}, Group: "policy",
			Description: "1 allows private (RFC 1918 / ULA) targets; the local policy must allow them too. Unset, the host's owner allows them with the file " + core.HostPrivateFile + " (made by root, followed without a restart). 0 refuses them whatever the file says."},
		settingsreg.Setting{Name: core.EnvScanRoots, Type: settingsreg.List, Group: "policy",
			Description: "Directories code scans may read."},
		settingsreg.Setting{Name: EnvControlProxy, Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "Proxy for platform requests (may carry credentials: presence only)."},
		settingsreg.Setting{Name: EnvContentProxy, Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "Proxy for content downloads (may carry credentials: presence only)."},
		settingsreg.Setting{Name: EnvScanProxy, Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "Scanner proxy: direct, inherit, or a proxy URL (may carry credentials: presence only)."},
		settingsreg.Setting{Name: core.EnvScannerProxy, Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "SDK name of the scanner proxy setting."},
		settingsreg.Setting{Name: EnvScanEgress, Type: settingsreg.Enum, Enum: []string{"", ScanEgressPlatform, ScanEgressDirectOnly}, Default: ScanEgressPlatform, Group: "network",
			Description: "Organization proxy pools for scan traffic: platform accepts the pool a job carries (its tools' connections go through it, never direct); direct-only refuses every pooled job (egress_refused_by_host), does not report egress.upstream@1 and reports egress.host-direct@1, so the platform runs this sensor's scans direct."},
		settingsreg.Setting{Name: EnvScanEgressAllow, Type: settingsreg.List, Group: "network",
			Description: "Comma list of host:port (or host, any port) proxy endpoints this sensor accepts in a job's pool; a job naming another endpoint is refused (egress_refused_by_host). Empty: any endpoint that passes validation."},
		settingsreg.Setting{Name: "HTTPS_PROXY", Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "Environment proxy (may carry credentials: presence only)."},
		settingsreg.Setting{Name: "HTTP_PROXY", Type: settingsreg.URL, Secret: true, Group: "network",
			Description: "Environment proxy (may carry credentials: presence only)."},
		settingsreg.Setting{Name: "NO_PROXY", Type: settingsreg.List, Group: "network",
			Description: "Hosts the environment proxy is not used for."},
		settingsreg.Setting{Name: "OPENCTEM_SDK_SCANNER_ENV_ALLOW", Type: settingsreg.List, Group: "network",
			Description: "Extra environment variables scanners inherit."},
		settingsreg.Setting{Name: "OPENCTEM_SDK_SCANNER_INHERIT_ENV", Type: settingsreg.Bool, Group: "network",
			Description: "1 lets scanners inherit the whole environment (not recommended)."},
		settingsreg.Setting{Name: "OPENCTEM_SDK_HTTPSEC_ALLOW_PRIVATE", Type: settingsreg.Bool, Group: "network",
			Description: "Lets SDK HTTP clients reach private addresses (not scan targets: SENSOR_ALLOW_PRIVATE_TARGETS)."},
		settingsreg.Setting{Name: "OPENCTEM_SDK_HTTPSEC_ALLOW_LOOPBACK", Type: settingsreg.Bool, Group: "network",
			Description: "Test switch: lets SDK HTTP clients and target checks reach loopback addresses. The sensor warns at start when it is on; never set it in production."},
		settingsreg.Setting{Name: httpsec.EnvAllowInsecureHTTP, Type: settingsreg.Bool, Group: "network",
			Description: "Development only: allow a plain-http platform URL to a host that is not loopback (refused otherwise: the API key and jobs would cross the network in clear text)."},
		settingsreg.Setting{Name: EnvControlDNSMaxStale, Type: settingsreg.Duration, Default: "24h", Group: "network",
			Description: "How old the platform's last-known-good address may be and still be dialed when the platform host name does not resolve (TLS still verifies the name). 0 turns the fallback off."},
		settingsreg.Setting{Name: netctx.EnvSite, Type: settingsreg.String, Group: "network",
			Description: "Site label of this host (1 to 64 of A-Z a-z 0-9 . _ -), sent in the network report; the platform only suggests a network from it."},
		settingsreg.Setting{Name: netctx.EnvReach, Type: settingsreg.List, Group: "network",
			Description: "CIDRs this host routes to beyond its own links (VPN, peering), sent in the network report as a hint; never wider than the local policy."},
		settingsreg.Setting{Name: netctx.EnvDNSSuffixes, Type: settingsreg.List, Group: "network",
			Description: "DNS suffixes this host resolves with its internal view (split-horizon names)."},
		settingsreg.Setting{Name: netctx.EnvInternet, Type: settingsreg.Enum, Enum: []string{"auto", "direct", "proxy", "none"}, Default: "auto", Group: "network",
			Description: "How this host reaches the internet: auto (detected), direct, proxy, or none (internet targets go to other sensors)."},
		settingsreg.Setting{Name: netctx.EnvReport, Type: settingsreg.Enum, Enum: []string{"summary", "full", "off"}, Default: "summary", Group: "network",
			Description: "How much the network report says: summary (private prefixes listed, public ones counted), full, or off (only a fingerprint and the internet mode)."},
		settingsreg.Setting{Name: EnvSandbox, Type: settingsreg.Enum, Enum: []string{"off", "auto", "required"}, Default: "auto", Group: "runtime",
			Description: "How every tool run is confined: auto (what the host supports), required (never run a tool that contacts its targets without every control: on a host without them the sensor stays online, refuses such tools and reports the cause; SENSOR_SANDBOX_REQUIRED_EXIT=1 exits instead), off."},
		settingsreg.Setting{Name: EnvSandboxNetwork, Type: settingsreg.Enum, Enum: []string{"off", "auto", "required"}, Default: "auto", Group: "runtime",
			Description: "Network confinement of tool runs: each task in its own network namespace whose only way out is its forwarder (needs user namespaces: a container seccomp profile that allows them). auto (where available), required (never run a tool that contacts its targets without it: on a host without it the sensor stays online, refuses such tools and reports the cause; SENSOR_SANDBOX_REQUIRED_EXIT=1 exits instead; a shared sensor always refuses to start), off."},
		settingsreg.Setting{Name: EnvSandboxRequiredExit, Type: settingsreg.Bool, Default: "0", Group: "runtime",
			Description: "1 makes a host that cannot give what SENSOR_SANDBOX=required or SENSOR_SANDBOX_NETWORK=required asks for a start failure (checked before pairing). 0 (the default): the sensor starts, reports the cause and refuses every tool that contacts its targets; passive lookups still run."},
		settingsreg.Setting{Name: EnvSharedMode, Type: settingsreg.Enum, Enum: []string{"0", "1"}, Default: "0", Group: "runtime",
			Description: "1 for a sensor that runs jobs of many tenants: the tool sandbox, network confinement and a local policy are required (refuse to start without them), no writable state is shared between jobs, and a private target needs the private-range switch and the job's zone."},
		settingsreg.Setting{Name: EnvFeedRelay, Type: settingsreg.Enum, Enum: []string{"auto", "0", "1"}, Default: "auto", Group: "runtime",
			Description: "Relay the platform's signed feeds (vulnerability feed, release feed) so the platform needs no outbound access. auto: on for a shared (platform) sensor with a pinned job-signing key, off for any other sensor; 0: off; 1: required (refuse to start when this sensor cannot relay). The platform offers rounds only to the relay sensors its super administrator designated and verifies every file against the feed's own root."},
		settingsreg.Setting{Name: EnvFeedRelayOrigins, Type: settingsreg.String, Group: "runtime",
			Description: "Extra feed origins the relay may download from (comma-separated https URLs, a mirror for example), on top of the official ones. The platform's job signer must allow them too (SIGNER_FEED_ORIGINS)."},
		settingsreg.Setting{Name: EnvEdgeMailboxes, Type: settingsreg.String, Group: "runtime",
			Description: "Path of the JSON file (mode 0600) that names the mailboxes this relay sensor carries edge sync objects through: an S3-compatible bucket with key files, an HTTPS outbox with this host's outbox key and the pinned outbox certificate, or a folder. The platform names a mailbox only by name; URLs and credentials stay on this host. Unset: the sensor carries no edge sync."},
		settingsreg.Setting{Name: EnvDNSPosture, Type: settingsreg.Enum, Enum: []string{"auto", "0", "1"}, Default: "auto", Group: "runtime",
			Description: "Answer the platform's DNS posture lookups (check.dns_posture@1: where an organization's names point, its mail, DNSSEC, CAA and DKIM records) so the platform needs no DNS access of its own for them. auto: on for a shared (platform) sensor with a pinned job-signing key, off for any other sensor; 0: off; 1: required (refuse to start when this sensor cannot)."},
		settingsreg.Setting{Name: EnvDNSResolver, Type: settingsreg.String, Group: "runtime",
			Description: "Recursive resolvers the DNS posture lookups ask: addresses with an optional port, comma separated, the first one first. A resolver that validates DNSSEC is needed to tell a broken chain. Default: the name servers of /etc/resolv.conf."},
		settingsreg.Setting{Name: EnvCTLookup, Type: settingsreg.Enum, Enum: []string{"auto", "0", "1"}, Default: "auto", Group: "runtime",
			Description: "Answer the platform's Certificate Transparency lookups (lookup.ct@1: which certificates crt.sh, then Cert Spotter, list for an organization's root domain) so the platform needs no outbound access for CT monitoring. auto: on for a shared (platform) sensor with a pinned job-signing key, off for any other sensor; 0: off; 1: required (refuse to start when this sensor cannot)."},
		settingsreg.Setting{Name: EnvCTCRTSHURL, Type: settingsreg.String, Group: "runtime",
			Description: "Base URL of the crt.sh service the CT lookups ask (https; a mirror for example). Default: https://crt.sh."},
		settingsreg.Setting{Name: EnvCTCertSpotterURL, Type: settingsreg.String, Group: "runtime",
			Description: "Base URL of the Cert Spotter API the CT lookups fall back to (https), or off for no fallback. Default: https://api.certspotter.com."},
		settingsreg.Setting{Name: EnvCTCertSpotterKey, Type: settingsreg.String, Secret: true, Group: "runtime",
			Description: "Cert Spotter API key for the CT lookups' fallback, sent only to the Cert Spotter URL. Unset: the free unauthenticated quota."},
		settingsreg.Setting{Name: EnvCTCertSpotterKeyFile, Type: settingsreg.Path, Group: "runtime",
			Description: "File holding the Cert Spotter API key (instead of SENSOR_CT_CERTSPOTTER_KEY)."},
		settingsreg.Setting{Name: EnvOutbox, Type: settingsreg.Enum, Enum: []string{"on", "off", "true", "false"}, Group: "storage",
			Description: "The durable results outbox (on for a daemon)."},
		settingsreg.Setting{Name: EnvOutboxDir, Type: settingsreg.Path, Group: "storage",
			Description: "Outbox directory. Mount a persistent volume."},
		settingsreg.Setting{Name: EnvOutboxMaxBytes, Type: settingsreg.Bytes, Default: "1GiB", Group: "storage",
			Description: "Outbox size limit. Dead letters and log batches are evicted to stay within it; unacknowledged results never are: a full outbox refuses new results and the sensor stops claiming jobs."},
		settingsreg.Setting{Name: EnvOutboxMaxAge, Type: settingsreg.Duration, Default: "168h", Group: "storage",
			Description: "Age after which dead letters are deleted; unacknowledged results are kept until the platform acknowledges them."},
		settingsreg.Setting{Name: EnvOutboxKeyFile, Type: settingsreg.Path, Group: "storage",
			Description: "Outbox encryption key file (default <outbox dir>/outbox.key)."},
		settingsreg.Setting{Name: EnvStoreDir, Type: settingsreg.Path, Group: "storage",
			Description: "Directory of the encrypted local store (sealed outbox items, job journal, policy cache). Default: store/ next to the outbox directory; mount a persistent volume."},
		settingsreg.Setting{Name: EnvStoreKeyFile, Type: settingsreg.Path, Group: "storage",
			Description: "The local store's master key file (mode 0600), for example a mounted secret kept off the data volume. Default: master.key in the store directory, created on first start."},
		settingsreg.Setting{Name: EnvRequestLog, Type: settingsreg.Enum, Enum: []string{"on", "off", "true", "false"}, Default: "on", Group: "storage",
			Description: "The request log: one line per request a job sent to a target (time, host, address, and for plain HTTP the method, path and status; never a body, header or query string), kept encrypted on this host for 30 days so \"was this you?\" can be answered. off keeps none."},
		settingsreg.Setting{Name: EnvRequestLogMaxMB, Type: settingsreg.Int, Default: "1024", Group: "storage",
			Description: "Disk the request log may use, in MiB (16 to 65536). The oldest jobs go first, and half of it goes when the disk is needed for results."},
		settingsreg.Setting{Name: EnvContentBudgetMB, Type: settingsreg.Int, Group: "storage",
			Description: "Lowers the disk the content packs (wordlists, templates, rules) may use, in MiB (64 to 8192). The platform's pack budget (default 2 GiB, one budget shared with the rest of the local store) applies; this setting can only make it smaller. Packs sit in content/ next to the store directory and are fetched again when needed."},
		settingsreg.Setting{Name: EnvWorkspaceDir, Type: settingsreg.Path, Group: "storage",
			Description: "Directory of the per-job workspaces (0700, one directory per job, removed when the job ends and swept at start). Default: workspaces/ next to the outbox directory."},
	)
}

func readableFile(v string) error {
	f, err := os.Open(v) // #nosec G304 -- the operator's own setting, read to validate it
	if err != nil {
		return fmt.Errorf("unreadable")
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || st.IsDir() {
		return fmt.Errorf("not a file")
	}
	return nil
}

func readableDir(v string) error {
	entries, err := os.ReadDir(v)
	if err != nil {
		return fmt.Errorf("unreadable")
	}
	_ = entries
	return nil
}

// preflightNew records the checks New can decide: the trust store files,
// legacy names, unknown names, the scanner proxy, the state directory and
// the local policy.
func (k *Kit) preflightNew(proxies Proxies, proxyOpts ProxyOptions) {
	k.checkTrustFiles()
	k.checkCAPinHost()
	k.checkDNSSearch()
	for _, rv := range legacyv1.SensorRenamedEnv {
		r := [2]string{rv.Old, rv.New}
		if _, ok := os.LookupEnv(r[0]); ok {
			k.ReportCheck(core.ConfigCheck{ID: CheckAliasDeprecated, Status: core.CheckWarn, Code: "legacy_name",
				Params:  map[string]core.ConfigParam{"name": core.ParamName(r[0]), "replacement": core.ParamName(r[1])},
				Summary: fmt.Sprintf("%s is a deprecated name; use %s", r[0], r[1])})
		}
	}
	if k.opts.ReportUnknownEnv {
		for _, u := range k.reg.Unknown(nil, unknownEnvPrefixSensor, unknownEnvPrefixSDK) {
			params := map[string]core.ConfigParam{"name": core.ParamName(u.Name)}
			summary := u.Name + " is not a setting this sensor reads"
			if u.DidYouMean != "" {
				params["suggestion"] = core.ParamName(u.DidYouMean)
				summary += "; did you mean " + u.DidYouMean + "?"
			}
			k.ReportCheck(core.ConfigCheck{ID: CheckEnvUnknown, Status: core.CheckWarn, Code: "unknown",
				Params: params, Summary: summary})
			_, _ = fmt.Fprintf(k.errw, "Warning: %s\n", summary)
		}
	}
	// Scanners and the environment proxy (api RFC-034 G1).
	explicit := firstNonEmpty(proxyOpts.Scan, os.Getenv(EnvScanProxy), os.Getenv(core.EnvScannerProxy))
	switch {
	case proxies.Scan == core.ScannerProxyDirect:
		k.ReportCheck(core.ConfigCheck{ID: CheckScanProxyInherit, Status: core.CheckPass, Code: "direct"})
	case proxies.ScanWarning() == "":
		k.ReportCheck(core.ConfigCheck{ID: CheckScanProxyInherit, Status: core.CheckPass, Code: "direct"})
	case explicit != "":
		k.ReportCheck(core.ConfigCheck{ID: CheckScanProxyInherit, Status: core.CheckPass, Code: "inherit_explicit"})
	default:
		k.ReportCheck(core.ConfigCheck{ID: CheckScanProxyInherit, Status: core.CheckWarn, Code: "inherits_proxy",
			Params:  map[string]core.ConfigParam{"vars": core.ParamNames(environmentProxyVars()...)},
			Keys:    []string{EnvScanProxy},
			Summary: "scanner processes inherit this sensor's proxy variables"})
	}
	k.reportLocalPolicyChecks(k.s.local)
}

// reportLocalPolicyChecks records the local policy checks for lp (at start
// and after each reload).
func (k *Kit) reportLocalPolicyChecks(lp *core.LocalPolicy) {
	if lp != nil {
		rep := lp.Report()
		switch {
		case rep.State == core.LocalPolicyStateEnforced:
			k.ReportCheck(core.ConfigCheck{ID: CheckLocalPolicy, Status: core.CheckPass, Code: "enforced"})
		case rep.Required:
			// Fail closed: network jobs are refused until a policy exists.
			k.ReportCheck(core.ConfigCheck{ID: CheckLocalPolicy, Status: core.CheckFail, Code: "required_absent",
				Keys:    []string{core.EnvLocalPolicy, core.EnvAllowedRanges, core.EnvRequireLocalPolicy},
				Summary: "no local policy: network scans are refused until one is added"})
		default:
			k.ReportCheck(core.ConfigCheck{ID: CheckLocalPolicy, Status: core.CheckPass, Code: "absent",
				Keys: []string{core.EnvLocalPolicy, core.EnvRequireLocalPolicy}, Summary: "no sensor-local policy: the sensor follows the platform's signed scope; install a local policy only to narrow it"})
		}
		switch {
		case rep.Summary == nil || !rep.Summary.AllowCustomTemplates,
			// The sensor verifies signed jobs: custom templates are trusted
			// through the verified job statement (api RFC-040 P2), never the
			// template keys.
			k.s.jobs.Posture() != core.JobsSignedOff:
			k.ReportCheck(core.ConfigCheck{ID: CheckTemplateKeys, Status: core.CheckSkip, Code: "not_needed"})
		case k.s.templates == nil:
			k.ReportCheck(core.ConfigCheck{ID: CheckTemplateKeys, Status: core.CheckWarn, Code: "missing",
				Keys: []string{EnvTemplateSigningKeys}, Blocks: []string{core.BlockCustomTemplates},
				Summary: "the local policy allows custom templates but no template-signing key is set"})
		default:
			k.ReportCheck(core.ConfigCheck{ID: CheckTemplateKeys, Status: core.CheckPass, Code: "ok"})
		}
	}
}

// checkTrustFiles reports an unreadable SSL_CERT_FILE / SSL_CERT_DIR: the Go
// runtime ignores them silently and the operator only sees "x509: unknown
// authority". SENSOR_CA_CERT_FILE is loaded by New (an unreadable one stops
// the sensor), so it passes here.
func (k *Kit) checkTrustFiles() {
	bad := false
	if f := os.Getenv(EnvSSLCertFile); f != "" && readableFile(f) != nil {
		bad = true
		k.ReportCheck(core.ConfigCheck{ID: CheckPlatformTLS, Status: core.CheckFail, Code: "ca_file_unreadable",
			Params: map[string]core.ConfigParam{"name": core.ParamName(EnvSSLCertFile), "path": core.ParamPath(f)},
			Keys:   []string{EnvSSLCertFile}, Blocks: []string{core.BlockAll},
			Summary: EnvSSLCertFile + " is set but the file cannot be read; TLS to the platform will fail with " +
				"\"unknown authority\" if it uses a private CA"})
		_, _ = fmt.Fprintf(k.errw, "Warning: %s=%s cannot be read: the system trust store is used instead, so a private CA is not trusted\n", EnvSSLCertFile, f)
	}
	if d := os.Getenv(EnvSSLCertDir); d != "" {
		for _, dir := range strings.Split(d, string(os.PathListSeparator)) {
			if dir == "" || readableDir(dir) == nil {
				continue
			}
			bad = true
			k.ReportCheck(core.ConfigCheck{ID: CheckPlatformTLS, Status: core.CheckFail, Code: "ca_dir_unreadable",
				Params: map[string]core.ConfigParam{"name": core.ParamName(EnvSSLCertDir), "path": core.ParamPath(dir)},
				Keys:   []string{EnvSSLCertDir}, Blocks: []string{core.BlockAll},
				Summary: EnvSSLCertDir + " names a directory that cannot be read"})
			_, _ = fmt.Fprintf(k.errw, "Warning: %s entry %s cannot be read: certificates in it are not trusted\n", EnvSSLCertDir, dir)
		}
	}
	if !bad {
		k.ReportCheck(core.ConfigCheck{ID: CheckPlatformTLS, Status: core.CheckPass, Code: "ok"})
	}
}

// checkStorage prepares the state directory (created 0700, kept private)
// and reports whether it and the outbox survive a recreate.
func (k *Kit) checkStorage() {
	if w := securePrivateDir(k.s.stateDir); w != "" {
		_, _ = fmt.Fprintf(k.errw, "Warning: state directory: %s\n", w)
	}
	k.checkState()
	k.checkOutbox()
	k.checkTaskRoot()
}

// checkTaskRoot removes the task directories a sensor that stopped left
// behind (with what its tools wrote in them) and reports whether the task
// root is in memory: a file a tool writes for its run (a provider
// configuration with the keys it received) then never reaches a disk.
func (k *Kit) checkTaskRoot() {
	if n, err := executor.SweepStaleTaskDirs(); err != nil {
		_, _ = fmt.Fprintf(k.errw, "Warning: task directories left by an earlier run could not be removed: %v\n", err)
	} else if n > 0 {
		_, _ = fmt.Fprintf(k.errw, "Removed %d task director(ies) left by an earlier run\n", n)
	}
	inMem, known := executor.TaskRootInMemory()
	params := map[string]core.ConfigParam{"path": core.ParamPath(executor.TaskRoot())}
	switch {
	case !known:
		return
	case inMem:
		k.ReportCheck(core.ConfigCheck{ID: CheckTaskRootMemory, Status: core.CheckPass, Code: "in_memory", Params: params})
	default:
		k.ReportCheck(core.ConfigCheck{ID: CheckTaskRootMemory, Status: core.CheckWarn, Code: "on_disk", Params: params,
			Summary: "the task directory root is on disk: files a tool writes for its run (with the keys it received) reach the disk until the task ends"})
		_, _ = fmt.Fprintf(k.errw, "Warning: the task directory root %s is on disk; mount a tmpfs there (or set TMPDIR to one) so what tools write for a run never reaches a disk\n", executor.TaskRoot())
	}
}

// checkState reports whether the state directory survives a recreate.
func (k *Kit) checkState() {
	if k.opts.Standalone || k.s.stateDir == "" {
		return
	}
	k.persistenceCheck(CheckStatePersistent, EnvStateDir, k.s.stateDir,
		"The sensor's identity and renewed key will be lost when the container is recreated")
}

// checkOutbox reports whether the outbox survives a recreate.
func (k *Kit) checkOutbox() {
	if k.opts.Standalone || !k.s.outbox.Enabled || k.s.outbox.Config.Dir == "" {
		return
	}
	k.persistenceCheck(CheckOutboxPersistent, EnvOutboxDir, k.s.outbox.Config.Dir,
		"Results not yet delivered will be lost when the container is recreated")
}

// persistenceCheck reports check id for dir (persistent, not_persistent or
// unknown) and says a lossy directory on the sensor's log too.
func (k *Kit) persistenceCheck(id, env, dir, loss string) {
	p := statePersistence(dir)
	params := map[string]core.ConfigParam{"path": core.ParamPath(dir)}
	switch {
	case p.Persistent:
		k.ReportCheck(core.ConfigCheck{ID: id, Status: core.CheckPass, Code: "persistent", Params: params})
		return
	case strings.Contains(p.Reason, "unreadable"):
		k.ReportCheck(core.ConfigCheck{ID: id, Status: core.CheckWarn, Code: "unknown", Params: params,
			Keys: []string{env}, Summary: p.Reason})
	default:
		k.ReportCheck(core.ConfigCheck{ID: id, Status: core.CheckWarn, Code: "not_persistent", Params: params,
			Keys: []string{env}, Summary: p.Reason})
	}
	_, _ = fmt.Fprintf(k.errw, "Warning: %s (%s). Mount a volume at %s (or set %s to a directory on one).\n",
		loss, p.Reason, DefaultDataDir, env)
}

// keyRenewalCheck reports the key renewal decision (after it started or
// failed to).
func (k *Kit) keyRenewalCheck(startErr error) {
	if k.client == nil {
		return
	}
	switch {
	case startErr != nil:
		k.ReportCheck(core.ConfigCheck{ID: CheckKeyRenewal, Status: core.CheckFail, Code: "start_failed",
			Severity: core.SeverityWarning, Summary: "key auto-renew failed to start: " + startErr.Error()})
	case k.s.key.autoRenew:
		k.ReportCheck(core.ConfigCheck{ID: CheckKeyRenewal, Status: core.CheckPass, Code: "enabled"})
	case strings.HasPrefix(k.s.key.why, "disabled"):
		k.ReportCheck(core.ConfigCheck{ID: CheckKeyRenewal, Status: core.CheckSkip, Code: "disabled", Keys: []string{EnvKeyAutoRenew}})
	default:
		k.ReportCheck(core.ConfigCheck{ID: CheckKeyRenewal, Status: core.CheckWarn, Code: "off_not_persistent",
			Keys: []string{EnvStateDir, EnvKeyAutoRenew}, Summary: k.s.key.why})
	}
}

// oomCheck reports the OOM protection outcome (err from the write; nil and
// requested false when not asked for).
func (k *Kit) oomCheck(requested bool, code, summary string) {
	if !requested {
		k.ReportCheck(core.ConfigCheck{ID: CheckOOMProtect, Status: core.CheckSkip, Code: "not_requested"})
		return
	}
	if code == "protected" {
		k.ReportCheck(core.ConfigCheck{ID: CheckOOMProtect, Status: core.CheckPass, Code: code})
		return
	}
	k.ReportCheck(core.ConfigCheck{ID: CheckOOMProtect, Status: core.CheckWarn, Code: code,
		Keys: []string{EnvProtectFromOOM}, Summary: summary})
}

// toolBinaryCheck records whether an allowed scanner can run here.
func (k *Kit) toolBinaryCheck(e scannerEntry, installed bool, checkErr error, reason string) {
	name := e.label()
	params := map[string]core.ConfigParam{"tool": core.ParamName(name)}
	id := ToolCheckID(name, "binary")
	if installed && checkErr == nil {
		k.ReportCheck(core.ConfigCheck{ID: id, Status: core.CheckPass, Code: "ok", Params: params})
		return
	}
	code := unavailableCode(reason, checkErr)
	k.ReportCheck(core.ConfigCheck{ID: id, Status: core.CheckFail, Code: code, Params: params,
		Keys: []string{EnvTools}, Blocks: []string{core.BlockTool(toolSegment(name))},
		Summary: name + " cannot run here", Excerpt: truncateBytes(reason, maxUnavailableExcerptSize)})
}

// unavailableCode classifies why a tool cannot run from its reason
// (Options.UnavailableReason): a reason starting "not installed" is
// not_installed, one saying the tool "fails to run" (or is "broken") is
// broken, any other with a check error is check_error.
func unavailableCode(reason string, checkErr error) string {
	r := strings.ToLower(strings.TrimSpace(reason))
	switch {
	case strings.HasPrefix(r, "not installed"):
		return "not_installed"
	case strings.Contains(r, "fails to run"), strings.Contains(r, "broken"):
		return "broken"
	case checkErr != nil:
		return "check_error"
	default:
		return "not_installed"
	}
}

func truncateBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// environmentProxyVars names the proxy variables set in the environment.
func environmentProxyVars() []string {
	var out []string
	for _, n := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		if os.Getenv(n) != "" {
			out = append(out, n)
		}
	}
	return out
}

// printPreflight prints one line with the counts.
func (k *Kit) printPreflight() {
	pass, warn, fail := k.doc.counts()
	where := ""
	if k.client != nil {
		where = " (the platform shows them under the sensor's Setup & health)"
	}
	_, _ = fmt.Fprintf(k.out, "  Preflight: %d passed, %d warning(s), %d failed%s\n", pass, warn, fail, where)
}

// checkDNSSearch notes (information only) that the host resolver has search
// domains (resolv.conf "search", often from DHCP): the SDK looks target
// names up as written, and a confined task's resolver has none, so they are
// never appended to a target; a tool run without confinement may still
// append them.
func (k *Kit) checkDNSSearch() {
	domains := egress.SearchDomains("")
	if len(domains) == 0 {
		return
	}
	k.ReportCheck(core.ConfigCheck{ID: CheckDNSSearch, Status: core.CheckPass, Severity: core.SeverityInfo, Code: "search_domains",
		Params:  map[string]core.ConfigParam{"count": core.ParamInt(int64(len(domains)))},
		Summary: "the host resolver has search domains; target names are looked up as written, never with a search domain"})
}

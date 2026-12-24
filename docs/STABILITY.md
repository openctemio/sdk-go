# SDK stability

Goal: the SDK is good enough that it rarely has to change. A new tool, a new flag, a new output format or a new platform
feature must not need an SDK release. This page says what the SDK
promises, how it grows without breaking anyone, and what moves out.

## 1. Stability tiers

The SDK is the shared contract between the platform and every sensor or
collector. It holds only what every one of them needs and nothing
tool-specific. The direction of the public surface (one tool contract,
one runtime, a small public API, everything else internal) is set by
[docs/rfcs/sensor-sdk-v2.md](rfcs/sensor-sdk-v2.md); this page states what
holds today.

| Tier | Promise |
|---|---|
| **Stable** | No incompatible change within the major version (before v1.0.0: removal only after a released `Deprecated:` period, section 4). |
| **Beta** | May change in a minor release, after one minor with a `Deprecated:` notice and an upgrade note. |
| **Frozen** | No additions; removed when the protocol it serves is sunset. |
| **Internal-bound** | Public today because other public packages use it; it moves under `internal/` before v1.0.0 (deprecated aliases for one minor). Do not import it from a sensor. |
| **Deprecated** | Marked `Deprecated:` in its package documentation; removed in a later minor release with an upgrade note. |

Every public package states its tier in its package comment
(`Stability: <Tier> (docs/STABILITY.md).`, or a `Deprecated:` paragraph).
The `api-compat` CI job (`scripts/check-api-compat.sh`) weighs each
incompatible change against the PR's base by that tier: Stable and Frozen
fail unless the PR is labelled `breaking-change` with a `### Upgrade notes`
fragment in `changelog.d/`; Beta is a warning (write the upgrade note
anyway); Internal-bound and Deprecated are listed only. A public package
without a tier fails the job.

| Package | Role | Tier |
|---|---|---|
| `pkg/sensorkit` | The runtime in one call: settings, connection, heartbeat, commands, outbox, key renewal, drain, preflight checks and the config report; runner mode (`CIRun`, `Kit.RunOnce`: CI OIDC exchange, uploads, gate verdict, api RFC-051) | Stable; runner mode Beta |
| `pkg/sensorkit/settings` | The settings registry: every setting declared once (name, type, required, default, secret, description, docs link, validation); `docs/SETTINGS.md` is generated from it | Stable |
| `pkg/tool` | The tool contract: `tool.yaml` manifest, `Run(ctx, task)`, emitter, categorized errors, the `Define` builder for simple tools (docs/rfcs/sensor-sdk-v2.md) | Stable |
| `pkg/tool/adapter` | Adapter protocol v1, the tool side (`Serve`, `Dispatch`) | Stable |
| `pkg/tool/toolcompat` | Transitional bridges: a `core.Scanner` or `core.Collector` run as a tool of the contract (`FromScanner`, `FromCollector`), out of process; a contract tool served to the command executor (`AsScanner`) | Beta; removed once every in-tree scanner is ported |
| `pkg/blobsig` | Offline check of a cosign keyless signature bundle for a downloaded file: Fulcio chain, Rekor inclusion proof and an exact signer identity, against the embedded Sigstore public good trust root | Beta |
| `pkg/feedrelay` | The feed relay (api RFC-142): a shared sensor downloads the signed feed files the platform asks for from allowed origins and streams them back (`feed.relay@1`) | Beta |
| `pkg/ctlog` | Certificate Transparency lookups (`lookup.ct@1`): crt.sh, then Cert Spotter, with per-source pacing and a cool-down (at most 15 minutes), Retry-After, a time share kept for the fallback when crt.sh is slow, a body cap and a record cap enforced while the answer is read (never held whole), a per-(tenant, domain) answer cache, and source failures reported as source status | Beta |
| `pkg/dnsposture` | DNS posture lookups (`check.dns_posture@1`): the DNS client (UDP, then TCP; DNSSEC flags; one pace for all jobs; public name server addresses only) and job handler for the contract's collector | Beta |
| `pkg/lookupjob` | Lookup jobs: a shared sensor answers the platform's signed, tenant-bound passive questions (first `lookup.ct@1`) | Beta |
| `pkg/webscope` | The web scope of a job: hosts, path prefixes, deny paths, methods and the per-host request cap of a web tool; `Allows` checks a request as the server sees its path (contract `webpath`) | Beta |
| `pkg/testkit` | Run a tool in-process with the runtime's rules; golden CTIS | Stable |
| `pkg/importtool` | The file importer as a parser-class tool: Nessus, Qualys with KnowledgeBase, DefectDojo Generic JSON, CycloneDX, SPDX, osv-scanner, CSAF and OpenVEX files, and a reconFTW results directory, to CTIS (the `ctis/importer` package), sandboxed with no network | Beta |
| `pkg/sensorkit/toolhost` | The runtime side of the tool contract: runs one task out of process and checks, assembles and stamps its output | Beta |
| `pkg/sensorkit/identity` | A key-bound sensor's identity on disk (permission-checked) and the interactive pairing client (api RFC-052) | Beta |
| `pkg/sensorkit/egress` | A task's forwarder (HTTP CONNECT, absolute-form HTTP, SOCKS5, DNS): every destination checked against the task's scope, pinned, rate-limited (adaptive per host, under the job per-host budget: rate and connections in flight, [host-budget.md](host-budget.md)) and recorded (api RFC-060) | Experimental |
| `pkg/sensorkit/egress/upstream` | A job's organization proxy pool as the task forwarder's Dial hook: HTTP CONNECT, HTTPS (verified) and SOCKS5 tunnels to the scope-checked address (by name through socks5h for name-scoped targets), sticky slots (weighted first pick from a job-local score) or priority ranking, a per-endpoint connection bound, failover only when a proxy is down, a job-local breaker per endpoint, per-endpoint signals for the platform; credentials never leave its memory | Experimental |
| `pkg/adapt` | Adaptive controllers and the one table of their bounds: the per-host target rate (AIMD with a breaker per host, coverage gaps) and its sensor-wide shared state (host rate with per-tenant fair share, Retry-After, edge-block cooldown), the per-host budget of a job (levels, the signed budget, the operator ceiling) with the canary request that reads push-back on HTTPS ([host-budget.md](host-budget.md)), and the pacer of a system of record a collector reads (AIMD on latency, busy answers and failures, Retry-After) (api RFC-074) | Experimental |
| `pkg/netctx` | The sensor's network self-description: declared and detected facts (interfaces, routes, resolvers, egress echo), fingerprint, a bounded report never wider than the local policy, sent in the manifest (api RFC-089) | Experimental |
| `pkg/sealedmsg` | End-to-end envelope for traffic through a relay or store-and-forward hop: HPKE (ML-KEM-768+X25519, HKDF-SHA256, ChaCha20-Poly1305) to the recipient key, route bound in the HPKE info, responses signed by the platform response key and bound to the request digest | Experimental |
| `pkg/relayclient`, `pkg/sensorproto/relay` | Relay transport: an `http.RoundTripper` that seals each signed request to the platform ingest key, posts it to a sensor relay (TLS 1.3, relay pinned by SPKI, identity key as client certificate, platform-signed ticket) and returns the signed, sealed answer from the sensor's mailbox; the relay's wire contract | Experimental |
| `pkg/mailbox`, `pkg/mailbox/s3box`, `pkg/mailbox/outbox`, `pkg/mailbox/outboxserver` | The mailbox of sync-feed/v1 (contract `syncfeed`), through which an edge outside a network and a relay sensor inside it exchange sealed objects without either listening: a directory (`os.Root`, create-once), an S3-compatible bucket (SigV4, conditional create), and the HTTPS outbox (`outbox`: the relay client and the pinning rules; `outboxserver`: a separate server, in its own package so a sensor never links a listener) that holds no link key, serves the edge's sealed objects read-only and takes the platform's into a create-only inbox, with TLS 1.3, pinned client and server keys, RFC 9421 signatures with a nonce store, a source allow-list, per-key rate limits, connection bounds and a block after failed handshakes | Experimental |
| `pkg/edgesync`, `pkg/edgesync/conformance`, `pkg/edgesync/example` | The sensor side of sync-feed/v1: the `Source` adapter interface (manifest with id, emitted types, capabilities, config schema, rate limit, provenance label; `Pull` with a cursor), the `Edge` (one-code pairing, scope documents read in order and refused unless signed, chained and valid, revoke wipes keys, every report filtered to the signed scope with internal addresses and names dropped and counted, pages sealed and chained with a write-ahead copy so a crash replays the same object, the page index, pruning of applied pages), `RunFerry` for the relay sensor, run by `sensorkit.EdgeRelay` in signed `connector_sync` commands with host-configured mailboxes (`SENSOR_EDGE_MAILBOXES`) (no link key; writes only the platform's names of its link, reads pages in order under bounds), mapping helpers (canonical assets and references, severity, CVE, CWE), the adapter conformance kit and an example adapter | Experimental |
| `pkg/localstore` | The sensor's encrypted, crash-safe local store: master key off the data volume, per-tenant data keys with crypto-erase, sealed records bound to tenant/namespace/name, records that fail authentication quarantined and reported, expiry that fails closed, disk-space levels, boot generation | Experimental |
| `pkg/sensorkit/workspace` | Per-job private working directories (`<root>/<tenant>/<job>-<random>`, 0700, owner-checked, no symbolic links), byte quota watch, crash sweep, tenant erasure, noexec report | Experimental |
| `pkg/sensorkit/health` | A sensor's own view of its state in one local file, and the check that reads it for `health` and a container's health check; nothing is sent | Experimental |
| `pkg/sensorkit/contentcache` | The sensor cache of content packs: digest, pinned-key statement and canonical archive verified before storing; read-only packs per task; desired-set sync, revocation and budget (api RFC-061) | Experimental |
| `pkg/harness` | The AI harness for one `openctem.analyze/v1` job: provider interface, tool registry bound to the signed grant, grant policy and hooks before every tool call, budgets, fenced untrusted text, closed output schema with evidence checks, run record and replay (api RFC-133) | Experimental |
| `pkg/harness/contract` | Digest-pinned copies of the platform's `openctem.analyze/v1` JSON Schemas and their validation | Experimental |
| `pkg/harness/playbook` | The AI playbook format `openctem.io/playbook/v1`: strict loading, digest, rendering, required-evidence verifier | Experimental |
| `pkg/harness/eval` | Runs a playbook over a golden set offline (replayed model turns, recorded tool outputs) and scores agreement, risk-lowering precision and injection cases; the gate behind `openctem playbook test` | Experimental |
| `pkg/sensorkit/executor` | Per-task tool sandbox behind a small backend interface (`Backend`, `TaskSpec`, `Status`) | Beta |
| `pkg/core` | Interfaces (`Scanner`, `Collector`, `Parser`, `CommandExecutor`, `Pusher`, …), registries, the command runtime (`BaseSensor`, `CommandPoller`), the safe-exec helpers (section 5), `ScanTargetPolicy` | Stable; its runtime internals are Internal-bound and its overlapping tool interfaces are replaced by the tool contract (RFC) |
| `pkg/client` | Platform protocol client (protocol v2; v1 is retired) | Stable; its protocol internals are Internal-bound |
| `pkg/sensorproto/v2` | Protocol v2 wire types | Frozen once protocol v3 ships; Stable until then |
| `pkg/sensorproto/legacyv1` | Pre-sensor names still read from existing installations (AGENT_* settings, credentials file) | Frozen |
| `pkg/sensorproto/pairing` | Interactive pairing protocol (api RFC-052): wire types, commitment, SAS, codes, shared test vectors | Beta |
| `pkg/jobsig` | Signed jobs (api RFC-040 §5.6): the DSSE envelope and statement of the platform's job signer, pinned keys, and the verifier (binding, validity, nonce and persisted sequence number) | Beta |
| `pkg/sensorsig` | RFC 9421 request signatures of a key-bound sensor (api RFC-052 §4.3): signer, verifier, signing transport | Beta |
| `pkg/ctis` | CTIS 2.0 types: re-exports `github.com/openctemio/ctis/v2` (generated aliases; the `ctis-parity` CI job fails when they are stale) | Stable, follows CTIS |
| `pkg/httpsec` | SSRF-safe HTTP clients and URL validation | Stable |
| `pkg/reach` | Per-target reach outcomes (`Classify`, `ClassifyDNS`, `Recorder`, the job result's reach summary), the polite reach probe (`Probe`) and the network-path self-check (`Control`) | Beta |
| `pkg/runlog` | A job's run log: requests, connections, first and last request and response classes per host, the checks it ran and how its traffic left (`Recorder`, the job result's `run_log` member) | Experimental |
| `pkg/webdiff` | The calibrated differ of path discovery: per (directory, shape) baselines of random names, noise bands, confirmation (repeat, random child), hit classification, bounded fetches (`Prober`, `Hit`, `Endpoint`, the gap reasons) | Experimental |
| `pkg/tlsprobe` | What a host shows in a TLS handshake whether or not it answers HTTP (`Probe`: the leaf as `core.TLSLeaf`, `CertProblem`, and whether one HTTP request was answered, reset or refused), and the dialer through a task's egress proxy (`Dialer`) | Beta |
| `pkg/conformance` | Fake platform, the sensor conformance suite and the tool (adapter protocol) suite | Stable |
| `pkg/useragent`, `pkg/sdk` | Build identity on the wire | Stable |
| `pkg/outbox`, `pkg/resource`, `pkg/chunk`, `pkg/compress`, `pkg/retry`, `pkg/shared/*` | Runtime internals used by `client`, `core` and `sensorkit` | Internal-bound |
| `pkg/gitenv` | CI environment detection | Moves to the sensor (runner mode) |
| `pkg/mocks` | Test doubles | Stable until `pkg/testkit` replaces it |

**Deprecated** (no importer in the sensor, the platform or the asset
collector; removal is planned for a later minor release, with an upgrade
note in CHANGELOG.md): none at present.

**Moved to the sensor** (removed in v0.17.0, deprecated in v0.16.0): the
tool wrappers `pkg/scanners` (the registry),
`pkg/scanners/{nuclei,trivy,semgrep,betterleaks,codeql}`,
`pkg/scanners/recon` and `pkg/scanners/recon/{subfinder,dnsx,httpx,naabu,katana}`,
and the CI-mode `pkg/handler` and `pkg/strategy`. Their code lives in
`github.com/openctemio/sensor/internal/{scanners,recon,handler,strategy}`.
Tool wrappers change whenever a tool does; they belong to the program that
ships the tool binaries.

**Removed:** `pkg/scanners/tenable` (a Nessus REST client and `.nessus`
converter with no importer). Convert `.nessus` exports with
`github.com/openctemio/ctis/v2/importer` (format `nessus`).

`pkg/internal/*` is private.

**Config report ids are API.** The check ids (`identity.state_persistent`,
`tool.<name>.binary`, ...), their codes and parameter names, and the setting
names in the config report are what the platform explains and links docs
to: a rename is a breaking change. New ids and codes are additive (the
platform shows an unknown id as plain text without a fix).

## 2. Extending without an SDK release

Tools plug in through interfaces and registries the sensor fills; the SDK
never lists tools.

- **A new tool**: implement `core.Scanner` (or `core.Collector`) in the
  sensor and register it with `sensorkit.Kit.AddScanner` / `AddCollector`.
  The kit reports it on the heartbeat and in the manifest
  (`core.ToolRegistry`); the platform dispatches by that report.
- **A new output format**: implement `core.Parser` and register it with
  `Kit.AddParser` (`core.ParserRegistry`).
- **A new command type**: `Kit.HandleCommand(type, executor)`; wrap
  existing ones with `Kit.UseCommandMiddleware`. A type a sensor does not
  handle stays pending for a sensor that does (the poller's allowed types).
  A worker that serves only its own command types sets
  `sensorkit.Options.CommandTypes` (`SENSOR_COMMAND_TYPES`); its executor
  returns typed output in `core.CommandExecutionResult.Output`
  (`core.CommandResult.Output` on the wire, at most
  `core.MaxCommandOutputBytes`; error codes `core.ErrorCodeOutputTooLarge`,
  `core.ErrorCodeOutputInvalid`) and reads `core.JobVerifiedFromContext`.
- **A new tool option or flag**: it travels in the command payload
  (`core.Command.Payload` is raw JSON) and in the tool wrapper's own
  configuration, both in the sensor. `core.ScanOptions` holds only
  cross-tool concepts (target, include/exclude, extra args, env, asset).
  User-supplied flags still pass `core.ValidateExtraArgs`.

**Rules for the SDK's own types**

1. Never change or remove an exported signature, field or constant within a
   major version. Add instead.
2. An added struct field's zero value means the old behavior.
3. Configuration grows by fields on option structs (`sensorkit.Options`,
   `client.Config`, `core.ExecConfig`, …), never by new constructor
   parameters.
4. A new behavior that changes what goes on the wire is off until the
   platform announces it (section 3) or the operator turns it on.
5. Interfaces stay small. A new capability is a new, optional interface
   the runtime detects with a type assertion (as `core.MultiTargetScanner`,
   `core.LimitedCommandClient`, `core.ManifestStateReader` are today), never
   a method added to an existing interface.

## 3. Protocol compatibility

**Unknown JSON members are ignored on the control plane, both ways.** The
SDK decodes every platform answer with plain `encoding/json`, which ignores
members it does not know; the conformance fake can add one to every answer
(`FakePlatform.FutureFields`) and the suite checks a sensor keeps working.
The platform's heartbeat, command and manifest handlers decode leniently
too, so a newer SDK's extra members reach an older platform harmlessly.

**CTIS results are the exception, on purpose.** The platform decodes
reports strictly (`DisallowUnknownFields` after an I-JSON pre-pass, api
`internal/app/ingest/strictjson.go`) to rule out parser-differential
attacks. So a CTIS addition is receiver-first: the platform takes the new
`ctis` version before any sensor sends the new member (the CTIS CHANGELOG
states this for every addition). The SDK's CTIS types use `omitempty`, so a
sensor that does not set a new member sends nothing new.

**Feature negotiation.** The platform's hello (`GET /api/v2/sensor/hello`,
`protov2.Hello`) carries `protocol`, `features`, media types, encodings,
digests, limits and `deprecations`. Protocol v2 is the only sensor
protocol: the platform retired v1 in 2026-10, and a platform that does not
serve a v2 route answers `client.ErrV2Unsupported` (no fall-back). A sensor
gates optional behavior with `Client.PlatformSupports(ctx, feature)`, which
also answers for feature names newer than the SDK. Per-sensor policy (allowed tools,
slim heartbeats) comes back on the manifest answer (`core.ManifestAck`).

**Versions.** `protov2.ProtocolVersion` is the protocol level; a hello
below it means no protocol v2. A protocol is retired with a `deprecations`
entry on hello before the platform drops it. `SENSOR_PROTOCOL` takes `auto`
(default) or `v2`, which are the same; `v1` is refused.

## 4. Versioning

- Semantic versioning. Before v1.0.0 a minor release may remove only what
  a previous minor deprecated; patch releases fix bugs only.
- `scripts/check-api-compat.sh` runs on every PR (`api-compat` job) and
  fails any incompatible change to the exported API. A deliberate break
  needs the `breaking-change` label and an "Upgrade notes" section in
  CHANGELOG.md. The `sensor-compat` job builds the sensor against the PR.
- Removal: mark `Deprecated:` (with the replacement) → keep it for at least
  one minor release → remove it in a later minor, with an upgrade note.
- **v1.0.0** when (a) the deprecated tool packages are gone (done in v0.17.0),
  (b) every package has a tier (section 1) and the Deprecated and
  Internal-bound ones are removed or moved under `internal/`, and
  (c) one further minor release has shipped with no breaking change and no
  `breaking-change` label. From v1.0.0 on, removals wait for v2.

## 5. Safety every sensor gets for free

A tool wrapper only builds arguments and parses output; the SDK applies
these to every scanner it runs:

| Control | API |
|---|---|
| Child env allow-list (no API key or proxy credentials leak into scanners) | `core.ScannerEnviron`, `SetScannerEnvAllowlist`, used by `ExecuteScanner` / `StreamScanner` / `BaseScanner` |
| Dangerous scanner flags refused in user-supplied args | `core.ValidateExtraArgs`, `core.DangerousToolFlags`, `core.RateLimitToolFlags` |
| Custom templates run only with a signed manifest a pinned key verifies | `core.TemplateVerifier`, `core.TemplateManifest`, `core.SignedEnvelope`, `core.DSSEPreAuthEncoding`, `DefaultCommandExecutor.SetTemplateVerifier` / `SetSensorID` |
| A scan can lower rate limits, never raise them past the sensor's ceiling | `ScanOptions.RateLimit` / `BulkSize` / `Concurrency`, `core.CapScanLimit` |
| Output caps | `ExecConfig.MaxOutputBytes`, `ErrScannerOutputTooLarge` |
| Process-group kill on cancel/timeout, reaping, die-with-parent | `core.ConfigureScannerProcess`, `core.ReapScannerProcess` |
| Scanner priority (nice, I/O class, OOM score) | `core.ScannerPriority`, `SetScannerPriority`, `ApplyScannerPriority`; sensorkit `SENSOR_SCANNER_PRIORITY`, `SENSOR_PROTECT_FROM_OOM` |
| Scan-target policy (roots, private ranges, metadata endpoints) | `core.ScanTargetPolicy` |
| SSRF-safe HTTP, proxy-aware, checked per redirect and at dial | `httpsec.SafeHTTPClient`, `httpsec.ValidateURL` |
| Durable results; no silent key replacement | `pkg/outbox` (`ErrKeyMissing`), `client.OutboxConfig` |
| API key renewal that survives restarts | `platform.KeyRenewManager`, sensorkit `SENSOR_KEY_AUTORENEW`, state dir |

A wrapper that starts processes without these helpers must call
`ConfigureScannerProcess`, `ScannerEnviron` and `ValidateExtraArgs` itself.

## 6. Conformance

`pkg/conformance` has these parts:

- `FakePlatform`, an in-process platform that implements protocol v2
  strictly, records every request and injects faults.
  The SDK's own tests run against it.
- `RunSensorSuite(t, start, opts)`, the contract every sensor must keep:
  heartbeat with SDK identity, manifest registration, unknown command types
  left for another sensor, forward-compatible decoding, and a command run to
  completion with its reports committed first. A third-party sensor runs it
  from its own tests; the kit runs it in `pkg/sensorkit`.
- `RunToolSuite(t, "tool.yaml", opts)`, the contract every tool that is its
  own program (any language) must keep with adapter protocol v1: handshake,
  self-description equal to its tool.yaml, configuration validation,
  protocol-only stdout, exit on end of input, cancel, and its self-test
  fixtures through the runtime's own host. `cmd/openctem-conformance tool
  <tool.yaml>` runs it without Go code (docs/adapter-protocol.md).
- `RunReachSuite(t, prober)`, the contract of a sensor's reach probe
  (`reach.Probe`, or a sensor's own): with a recording dialer it never dials
  an address its guard did not admit (literals, ranges, names, IPv6), keeps
  to 10 connects per second, 256 addresses and one connect per address at a
  time, and reports an unroutable target as unreached.

The live suite (`live_test.go`, `OPENCTEM_CONFORMANCE_URL` /
`OPENCTEM_CONFORMANCE_KEY`) runs the results contract against a real
platform.

## Setup check ids

A check id and its codes (`ConfigCheck.ID`, `ConfigCheck.Code`) are wire
contract: the platform explains each (id, code) from its own catalog and shows
"the platform does not know this check yet" for one it lacks.

- Register every new check in `sensorkit.CheckRegistry()` in the same change.
  `TestCheckRegistryCoversTheSource` fails for a `Check*` id constant or a
  literal check code that is not listed.
- Refresh `pkg/sensorkit/testdata/check-registry.json` with
  `go test ./pkg/sensorkit -run TestCheckRegistryGolden -update`. The platform
  (openctemio/openctem, `server/scripts/sync-sensor-checks.sh`) copies that
  file and its contract test fails until the platform catalog explains every
  id and code in it.
- Never rename an id or a code; add a new one and keep the old one registered.

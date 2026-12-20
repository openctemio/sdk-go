package sensorkit

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/jobsig"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
)

// JobSigningStateFile keeps, in the state directory, the last job sequence
// number accepted from each signer key (replay protection across
// restarts).
const JobSigningStateFile = "job-signing-seq.json"

// JobSigningKeySetFile keeps, in the state directory, the job-signing key
// set accepted last from the pinned root (so its version never goes down,
// across restarts too).
const JobSigningKeySetFile = "job-signing-keyset.json"

// KeySetWarnBefore is how long before a key set expires the sensor warns
// that the platform must deploy a new one.
const KeySetWarnBefore = 7 * 24 * time.Hour

// keySetStartTimeout bounds the key set fetch at start.
const keySetStartTimeout = 10 * time.Second

// ResolveRequireSignedJobs decides whether the sensor refuses commands
// without a valid job signature: true when any job-signing key or root is
// pinned, at pairing or in the configuration (SENSOR_JOB_SIGNING_KEYS,
// SENSOR_JOB_SIGNING_ROOT, their _FILE forms, the options);
// SENSOR_REQUIRE_SIGNED_JOBS may then only confirm it,
// never turn it off (a usage error), so one env var cannot undo the pin. The
// only escape is SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS (from
// "env-dangerous"). Without a pin the variable decides; unset, false.
func ResolveRequireSignedJobs(pinnedAtPairing int) (required bool, from string, err error) {
	v, set, err := core.RequireSignedJobsFromEnv(nil)
	if err != nil {
		return false, "", usageError(err)
	}
	if set && !v && pinnedAtPairing > 0 {
		danger, err := core.DangerousAllowUnsignedJobsFromEnv(nil)
		if err != nil {
			return false, "", usageError(err)
		}
		if danger {
			return false, requireFromDangerous, nil
		}
		return false, "", usageError(fmt.Errorf("%s=false is refused: this sensor pinned job-signing keys or a root, and an environment variable must not turn signature checks off (it may only raise the requirement); unset it, or for development only set %s=1",
			core.EnvRequireSignedJobs, core.EnvDangerousAllowUnsignedJobs))
	}
	if set {
		return v, requireFromEnv, nil
	}
	if pinnedAtPairing > 0 {
		return true, requireFromIdentity, nil
	}
	return false, "", nil
}

// resolveJobSigning builds the poller's JobGuard from the root and keys of
// SENSOR_JOB_SIGNING_ROOT, SENSOR_JOB_SIGNING_KEYS and identity.json and
// the requirement, and sets the posture it reports. With a root, the keys
// pinned at pairing are not used: the root's current key set says which
// signer keys are valid. A sensor that runs no platform commands has none.
func (k *Kit) resolveJobSigning() error {
	s := &k.s
	if k.opts.Standalone || !s.commands || k.client == nil {
		return nil
	}
	keysText, keysFromFile, err := settingValue(k.opts.JobSigningKeys, EnvJobSigningKeys)
	if err != nil {
		return err
	}
	envKeys, err := jobsig.ParseKeys(keysText)
	if err != nil {
		return usageError(fmt.Errorf("%s: %w", EnvJobSigningKeys, err))
	}
	rootText, rootFromFile, err := settingValue(k.opts.JobSigningRoot, EnvJobSigningRoot)
	if err != nil {
		return err
	}
	root, err := jobsig.ParseRoot(rootText)
	if err != nil {
		return usageError(fmt.Errorf("%s: %w", EnvJobSigningRoot, err))
	}
	// A pin the installer put in a file is exclusive: what pairing took from
	// the platform on first use (a root or keys a compromised platform could
	// have served) is not trusted next to it.
	exclusive := keysFromFile || rootFromFile
	k.pinSelfBoundSigner(envKeys, root)
	pinned := 0
	if s.identity != nil && s.identity.JobSigningRoot != "" && !exclusive {
		idRoot, err := jobsig.ParseRoot(s.identity.JobSigningRoot)
		if err != nil || !strings.HasPrefix(s.identity.JobSigningRoot, "SHA256:") {
			return usageError(errors.New("identity: job_signing_root is not a SHA256:<hex> key id; pair again"))
		}
		if root == "" {
			root = idRoot
		}
		pinned++
	}
	var idKeys *jobsig.Keys
	if s.identity != nil && len(s.identity.JobSigningKeys) > 0 && !exclusive {
		if idKeys, err = jobsig.FromPublicKeys(s.identity.JobSigningKeys); err != nil {
			return usageError(fmt.Errorf("identity: job_signing_keys: %w; pair again", err))
		}
		pinned += idKeys.Len()
		if root != "" {
			idKeys = nil // the root's key set replaces the keys pinned at pairing
		}
	}
	keys := envKeys.Merge(idKeys)
	// A key or root the operator pinned (environment, file or option) is a
	// pin like the ones taken at pairing: it makes signed jobs required, so a
	// platform that drops a command's signed job cannot get it run. Only the
	// development escape turns it off.
	requirement := pinned + envKeys.Len()
	if rootText != "" {
		requirement++
	}
	if s.identity != nil && s.identity.RequireSignedJobs {
		// Paired to require signed jobs whatever it pinned: the same
		// requirement as a pin (an environment variable cannot lower it).
		requirement = max(requirement, 1)
	}
	required, from, err := ResolveRequireSignedJobs(requirement)
	if err != nil {
		return err
	}
	if required && keys.Len() == 0 && root == "" {
		return usageError(fmt.Errorf("this sensor requires signed jobs (it was paired to require them), but no job-signing key or root is pinned: the platform served none at pairing. "+
			"Set %s to the job-signing root shown in the console (Sensors > Install), or run the platform's job signer and pair again; for development only, %s=false with %s=1",
			EnvJobSigningRoot, core.EnvRequireSignedJobs, core.EnvDangerousAllowUnsignedJobs))
	}

	var tenantID, sensorID string
	if s.identity != nil {
		tenantID, sensorID = s.identity.TenantID, s.identity.SensorID
	}
	cl := k.client
	var trust *jobsig.KeySetTrust
	if root != "" {
		if trust, err = jobsig.NewKeySetTrust(jobsig.KeySetConfig{
			Root:      root,
			StateFile: filepath.Join(s.stateDir, JobSigningKeySetFile),
			Source: func(ctx context.Context) ([]byte, error) {
				h, err := cl.Hello(ctx)
				if err != nil {
					return nil, err
				}
				if h.SignedJobs == nil {
					return nil, nil
				}
				return h.SignedJobs.KeySet, nil
			},
			OnChange: func(ks *jobsig.KeySet) { reportKeySet(k.out, k.errw, ks, time.Now()) },
		}); err != nil {
			return usageError(err)
		}
	}
	var v *jobsig.Verifier
	if keys.Len() > 0 || trust != nil {
		// A shared sensor belongs to no organization: it is verified against
		// its own id only (the job statement names the organization).
		if sensorID == "" || (tenantID == "" && !s.shared) {
			return usageError(fmt.Errorf("%s / %s / %s: signed jobs are verified against the sensor's own organization and id, which only a paired (key-bound) sensor knows; pair the sensor or unset them",
				EnvJobSigningRoot, EnvJobSigningKeys, core.EnvRequireSignedJobs))
		}
		v, err = jobsig.NewVerifier(jobsig.Config{
			Keys:      keys,
			KeySet:    trust,
			StateFile: filepath.Join(s.stateDir, JobSigningStateFile),
			// A key pinned by id gets its public key from the hello; only
			// a listed key whose recomputed id is pinned is used.
			KeySource: func(ctx context.Context) ([]jobsig.PublicKey, error) {
				h, err := cl.Hello(ctx)
				if err != nil {
					return nil, err
				}
				if h.SignedJobs == nil {
					return nil, errors.New("the platform lists no job-signing keys")
				}
				out := make([]jobsig.PublicKey, 0, len(h.SignedJobs.Keys))
				for _, pk := range h.SignedJobs.Keys {
					out = append(out, jobsig.PublicKey{KeyID: pk.KeyID, Algorithm: pk.Algorithm, PublicKey: pk.PublicKey})
				}
				return out, nil
			},
		})
		if err != nil {
			return usageError(err)
		}
	}
	var g *core.JobGuard
	if s.shared {
		// A shared sensor runs only instance-scope signed jobs, of any
		// organization, and binds each job's results to it: the poller
		// holds each job in the ledger, and the client refuses results
		// for any job the ledger does not hold.
		g, err = core.NewSharedJobGuard(v, sensorID)
		s.ledger = core.NewJobLedger()
		cl.SetJobLedger(s.ledger)
	} else {
		g, err = core.NewJobGuard(v, required, tenantID, sensorID)
	}
	if err != nil {
		return usageError(err)
	}
	if from == requireFromDangerous {
		g.AllowUnsignedJobs(func(cmd *core.Command) {
			_, _ = fmt.Fprintf(k.errw, "WARNING: %s is set: accepted UNSIGNED command %s (%s) although job-signing keys are pinned\n",
				core.EnvDangerousAllowUnsignedJobs, cmd.ID, cmd.Type)
		})
		_, _ = fmt.Fprintf(k.errw, "WARNING: %s is set: unsigned jobs are accepted although job-signing keys are pinned; use it for development only\n",
			core.EnvDangerousAllowUnsignedJobs)
	}
	s.jobs = g
	core.SetJobsPosture(g.Posture())
	core.SetJobsKeySet(trust)
	if k.doc != nil {
		// The template-keys check depends on the guard (reported before it).
		k.reportLocalPolicyChecks(s.local)
	}

	signers := strings.Join(keys.IDs(), ", ")
	if trust != nil {
		signers = "the key set of root " + root
		if ids := keys.IDs(); len(ids) > 0 {
			signers += " and " + strings.Join(ids, ", ")
		}
	}
	k.reportJobsPosture(g.Posture(), signers, from, pinned > 0 || (envKeys.Len() == 0 && rootText == ""))
	if trust != nil {
		k.startKeySet(trust)
	}
	return nil
}

// VerifiesJobs reports whether the sensor verifies the signature of its
// jobs: a job-signing key or root is pinned (the posture is not
// core.JobsSignedOff). What a job's signed statement carries beyond the
// command (its per-host budget, jobsig.Statement.Pacing) is read only from
// a verified statement, so a sensor reports a capability that promises to
// honor such a member (core.CapabilityHostBudget) only when this is true.
// It is decided by New and does not change while the sensor runs.
func (k *Kit) VerifiesJobs() bool {
	return k.s.jobs != nil && k.s.jobs.Posture() != core.JobsSignedOff
}

// selfBoundSignerTimeout bounds the hello read of pinSelfBoundSigner: the
// most an unpinned self-bound sensor's start waits for it.
const selfBoundSignerTimeout = 30 * time.Second

// pinSelfBoundSigner pins the platform's job signer on first use for an
// identity that has none because it never went through pairing: a sensor
// that bound its own key from an API key (keybind.go; such an identity has
// no platform pairing key). Pairing pins the signer from its signed grant;
// a self-bound sensor had nothing, so it ran with signed jobs off, verified
// no job and could use no job's secrets. Its first start against a platform
// that signs jobs now pins the root of the platform's key set (or its signer
// keys), with the same trust as the API key it bound with: the platform's
// TLS identity. That trust exists only over https: the API client verifies
// the platform's certificate (the platform TLS pin or SENSOR_CA_FINGERPRINT
// when set, the trust store otherwise) and follows no redirect, so the hello
// came from the platform the sensor's URL names. Over plain http a network
// attacker could serve its own signer and have it pinned for good, so
// nothing is pinned and every start says how to fix it. From then on signed
// jobs are required, and a later platform compromise cannot swap the
// signer; a pin is never replaced (it is only taken while none exists). A
// paired identity that pinned nothing (paired to accept unsigned jobs) and
// a configured key or root are left alone (envKeys, root: configured out of
// band); a failed read leaves the sensor as it was, with a warning, until
// its next start.
func (k *Kit) pinSelfBoundSigner(envKeys *jobsig.Keys, root string) {
	s := &k.s
	id := s.identity
	if envKeys.Len() > 0 || root != "" || id == nil || s.shared || id.PlatformKey != "" || id.JobSigningRoot != "" || len(id.JobSigningKeys) > 0 || k.client == nil {
		return
	}
	if required, set, err := core.RequireSignedJobsFromEnv(nil); err == nil && set && !required {
		// The operator turned signed jobs off for this sensor: a pin would
		// stop it at start (a pin may only raise the requirement).
		_, _ = fmt.Fprintf(k.errw, "Warning: %s=false: the platform's job signer is not pinned and jobs are not verified\n",
			core.EnvRequireSignedJobs)
		return
	}
	if u, err := url.Parse(s.apiURL); err != nil || !strings.EqualFold(u.Scheme, "https") {
		_, _ = fmt.Fprintf(k.errw, "Warning: the platform URL is not https, so the platform's job signer is not pinned on first use "+
			"(over plain http anyone on the network path could serve their own); jobs are not verified and use no platform secrets. "+
			"Use an https %s, or set %s to the job-signing root shown in the console\n", EnvAPIURL, EnvJobSigningRoot)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), selfBoundSignerTimeout)
	defer cancel()
	h, err := k.client.Hello(ctx)
	if err != nil {
		_, _ = fmt.Fprintf(k.errw, "Warning: the platform's job signer could not be read (%v); no job signer is pinned, so signed jobs stay off "+
			"(jobs are not verified and use no platform secrets) until a start that reads it, or set %s\n", err, EnvJobSigningRoot)
		return
	}
	if h.SignedJobs == nil || !h.Supports(protov2.FeatureSignedJobs) {
		return
	}
	keys, root, err := identity.JobSignerOnFirstUse(k.errw, &pairing.JobSigning{
		PayloadType: h.SignedJobs.PayloadType, Keys: pairingKeys(h.SignedJobs.Keys), KeySet: h.SignedJobs.KeySet})
	if err != nil || (len(keys) == 0 && root == "") {
		return
	}
	if root != "" {
		// The root's key set says which signer keys are valid, and follows
		// a rotation; keys pinned next to it would only go stale.
		keys = nil
	}
	next := *id
	next.JobSigningKeys, next.JobSigningRoot = keys, root
	if err := identity.NewStore(s.stateDir).Save(&next); err != nil {
		// Used for this run anyway; the next start pins it again.
		_, _ = fmt.Fprintf(k.errw, "Warning: the job signer is pinned for this run but the identity could not be saved: %v\n", err)
	}
	s.identity = &next
	what := "keys " + strings.Join(jobKeyIDs(keys), ", ")
	if root != "" {
		what = "root " + root
	}
	_, _ = fmt.Fprintf(k.errw, "Job signer pinned on first use: %s (this sensor bound its own key, so no pairing pinned one); "+
		"signed jobs are now required. To pin another signer, set %s, or pair the sensor again\n", what, EnvJobSigningRoot)
}

func pairingKeys(in []protov2.SignedJobKey) []pairing.JobKey {
	out := make([]pairing.JobKey, 0, len(in))
	for _, k := range in {
		out = append(out, pairing.JobKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey})
	}
	return out
}

func jobKeyIDs(keys []jobsig.PublicKey) []string {
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.KeyID)
	}
	return ids
}

// startKeySet fetches the root's key set once at start. Without a valid
// one, signed jobs are refused (rule job_keyset) until one is accepted;
// each check fetches it again.
func (k *Kit) startKeySet(trust *jobsig.KeySetTrust) {
	ctx, cancel := context.WithTimeout(context.Background(), keySetStartTimeout)
	defer cancel()
	err := trust.Refresh(ctx, true)
	ks := trust.Current()
	switch {
	case ks == nil && err != nil:
		_, _ = fmt.Fprintf(k.errw, "Warning: no job-signing key set from root %s yet (%v); signed jobs are refused until the platform serves a valid one\n", trust.Root(), err)
	case ks == nil:
		_, _ = fmt.Fprintf(k.errw, "Warning: the platform serves no job-signing key set for root %s; signed jobs are refused until it does\n", trust.Root())
	default:
		if err != nil {
			_, _ = fmt.Fprintf(k.errw, "Warning: the platform's job-signing key set was refused (%v); keeping version %d\n", err, ks.Version)
		}
		reportKeySet(k.out, k.errw, ks, time.Now())
	}
}

// reportKeySet logs the accepted key set, with a warning when it expires
// within KeySetWarnBefore (or has expired).
func reportKeySet(out, errw io.Writer, ks *jobsig.KeySet, now time.Time) {
	exp := ks.NotAfter.UTC().Format(time.RFC3339)
	switch left := ks.NotAfter.Sub(now); {
	case left <= 0:
		_, _ = fmt.Fprintf(errw, "Warning: job-signing key set version %d expired at %s; signed jobs are refused until the platform deploys a new one\n", ks.Version, exp)
	case left <= KeySetWarnBefore:
		_, _ = fmt.Fprintf(errw, "Warning: job-signing key set version %d expires at %s; the platform must deploy a new one before then\n", ks.Version, exp)
	default:
		_, _ = fmt.Fprintf(out, "  Job-signing key set: version %d, %d key(s), expires %s\n", ks.Version, len(ks.Keys), exp)
	}
}

// reportJobsPosture prints the start line for the job-signing posture.
// pairedPin is false when the only pin is one set in the configuration.
func (k *Kit) reportJobsPosture(posture string, signers string, from string, pairedPin bool) {
	switch posture {
	case core.JobsSignedRequired:
		how := "paired by this SDK"
		if !pairedPin {
			how = "a job-signing key or root is pinned in the configuration"
		}
		if from == requireFromEnv {
			how = core.EnvRequireSignedJobs + "=true"
		}
		_, _ = fmt.Fprintf(k.out, "  Signed jobs: required (%s); signer keys from %s\n", how, signers)
	case core.JobsSignedVerifiedWhenPresent:
		_, _ = fmt.Fprintf(k.errw, "Warning: signed jobs: verified when present, unsigned jobs still run (signer keys from %s); set %s=true to refuse them\n",
			signers, core.EnvRequireSignedJobs)
	default:
		_, _ = fmt.Fprintf(k.errw, "Warning: signed jobs: off, no job-signing key or root is pinned so jobs are not verified (posture %q is reported to the platform); "+
			"jobs that require platform secrets (proxy pools, credentials) are refused (rule %s); set %s or pair again\n",
			core.JobsSignedOff, core.RefusalRuleSecretsUnverified, EnvJobSigningRoot)
	}
}

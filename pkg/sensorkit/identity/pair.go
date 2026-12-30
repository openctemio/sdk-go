package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/jobsig"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
	"github.com/openctemio/sdk-go/pkg/useragent"
)

var (
	// ErrDenied: an administrator refused the pairing.
	ErrDenied = errors.New("pairing: the request was refused: an administrator rejected it, or picked a fingerprint this host did not show")
	// ErrExpired: the pairing request expired before it was approved and
	// confirmed (and PairOptions.Retry was off).
	ErrExpired = errors.New("pairing: the request expired before it was approved")
	// ErrEnrollmentRefused: the platform refused the enrollment token
	// (malformed, unknown, expired, used up or revoked; it does not say
	// which). Ask whoever issued it for a new one.
	ErrEnrollmentRefused = errors.New("pairing: the platform refused the enrollment token (unknown, expired, used up or revoked)")
)

// ErrOrganizationRequired: the platform has several organizations and the
// install command named none.
//
//nolint:staticcheck // ST1005: the sentence is shown to the operator as is
var ErrOrganizationRequired = errors.New("This platform has several organizations and this command names none. " +
	"Copy the install command from the console of yours.")

// ErrPlatformTooOldForJoin: the platform does not know the organization a
// start names.
//
//nolint:staticcheck // ST1005: the sentence is shown to the operator as is
var ErrPlatformTooOldForJoin = errors.New("This platform is too old for this install command. " +
	"Update the platform, or use the command its own console shows.")

// startRefusal is a refused start in the words of the person who installs
// the sensor; the platform's answer stays reachable (classifyPairError).
type startRefusal struct {
	says error
	http *httpError
}

func (e *startRefusal) Error() string   { return e.says.Error() }
func (e *startRefusal) Unwrap() []error { return []error{e.says, e.http} }

// ErrKeyRegistered: this key was registered to a sensor by an approval, so
// it can never start another pairing (only an administrator's Re-pair, with
// a new key, can replace it).
//
//nolint:staticcheck // ST1005: the sentence is shown to the operator as is
var ErrKeyRegistered = errors.New("This key is already registered. Restore this sensor's identity, " +
	"or ask an administrator to Re-pair it (Sensors > sensor > Re-pair).")

// spentCodeError: the request that carried a pairing code ended (expired or
// refused). The code is single use and spent; it is never sent again.
type spentCodeError struct {
	cause  error
	prefix string
}

func (e *spentCodeError) Error() string { return e.cause.Error() }
func (e *spentCodeError) Unwrap() error { return e.cause }

// ClockSkewError is the platform refusing a request because its signature
// time and the platform's clock differ by more than the tolerance (2
// minutes): this machine's clock or the platform's is wrong.
type ClockSkewError struct {
	// Offset is this machine's clock minus the platform's (positive: this
	// machine is ahead).
	Offset time.Duration
}

func (e *ClockSkewError) Error() string {
	d, dir := e.Offset, "ahead of"
	if d < 0 {
		d, dir = -d, "behind"
	}
	return fmt.Sprintf("pairing: the platform refused the request signature: this machine's clock is %s %s the platform's clock "+
		"(signatures allow %s). One of the two clocks is wrong: fix NTP on it (`timedatectl` shows the state, "+
		"`sudo chronyc makestep` steps the clock now)", d.Round(time.Second), dir, sensorsig.MaxClockSkew)
}

// Backoff of RetryTransient, and the wait after an answer retrying cannot
// change (a 4xx the operator has to fix).
const (
	pairBackoffMin = 5 * time.Second
	pairBackoffMax = 5 * time.Minute
	pairFatalWait  = 5 * time.Minute
	// pairConfirmWindow: the platform extends a request's expiry when it is
	// approved, so a stored request is still tried this long after the
	// expiry the sensor saw.
	pairConfirmWindow = 10 * time.Minute
)

// fullJitter is a delay in [base/2, base]; rnd(n) returns [0, n).
func fullJitter(base time.Duration, rnd func(int64) int64) time.Duration {
	half := base / 2
	return half + time.Duration(rnd(int64(base-half)+1))
}

// afterJitter is the platform's advised delay plus up to half of it again:
// never earlier than the platform asked.
func afterJitter(advised time.Duration, rnd func(int64) int64) time.Duration {
	return advised + time.Duration(rnd(int64(advised/2)+1))
}

func codePrefix(code string) string {
	if len(code) > 4 {
		return code[:4]
	}
	return code
}

// PairWait is what a pairing waits for.
type PairWait int

// The waits.
const (
	// PairBusy: the platform asked to try again later.
	PairBusy PairWait = iota
	// PairApproval: an administrator has to approve the request.
	PairApproval
	// PairNotReached: the platform did not answer.
	PairNotReached
	// PairRefused: the platform answered no, or its answer was refused here;
	// trying again soon does not change it.
	PairRefused
)

// PairOptions configures Pair.
type PairOptions struct {
	// BaseURL is the platform API URL (SENSOR_API_URL).
	BaseURL string
	// Store keeps the key and receives the identity.
	Store *Store
	// Code attaches to a pairing code an administrator created first
	// (reverse mode). Empty: the platform gives a code for the
	// administrator to enter.
	Code string
	// CodeLabel, when set, names where Code came from (an environment
	// variable); the instructions print it instead of the code, so a code
	// from the configuration never reaches the logs.
	CodeLabel string
	// EnrollmentToken is a single-use instance enrollment token (api
	// RFC-100 §7): the sensor is enrolled as a shared sensor (no
	// organization) without an administrator's approval, and the identity
	// must say so. Never with Code or RepairSensorID; Retry does not apply
	// (the token is spent by the first request).
	EnrollmentToken string
	// OrganizationEnrollment marks EnrollmentToken as an organization
	// enrollment token: the sensor joins the token's organization (the
	// identity must name one), and asking again with the same key spends
	// no use, so Retry applies.
	OrganizationEnrollment bool
	// RepairSensorID asks to re-pair this existing registration (lost or
	// stolen key); NewKey makes a fresh key first.
	RepairSensorID string
	// Organization names the organization the install command is for (its
	// slug, from the join value): only that organization can approve the
	// request. Not sent with EnrollmentToken, which names one itself.
	Organization string
	NewKey       bool
	// Host describes this host to the administrator (DefaultHostFacts).
	Host pairing.HostFacts
	// PlatformKeyPin is the platform pairing key's thumbprint from the
	// install snippet (SENSOR_PLATFORM_KEY); a platform with another key is
	// refused. Empty: not pinned (the TLS pin and the SAS still apply).
	PlatformKeyPin string
	// JobSigningRoot is the job-signing root the console's install snippet
	// gives out of band (SENSOR_JOB_SIGNING_ROOT: "SHA256:<hex>" or the
	// base64 key). Set, the key set the platform serves must be signed by
	// it, or pairing fails before the identity is saved. This protects
	// against whatever sits between the sensor and the platform (a proxy,
	// a forged TLS chain the pin did not catch) and against a platform
	// compromised after the operator copied the snippet. It is not
	// independent of the platform itself: the console reads the root from
	// the platform's API, so a platform already compromised when the
	// snippet was copied can show its own root. For that case take the
	// root fingerprint from whoever holds the offline root key. Empty: the
	// root the platform's key set names is pinned on first use (TOFU).
	JobSigningRoot string
	// AllowUnsignedJobs is SENSOR_DANGEROUS_ALLOW_UNSIGNED_JOBS at pairing
	// (development only): the identity does not require signed jobs.
	// Without it, a new identity always requires them (RequireSignedJobs).
	AllowUnsignedJobs bool
	// Retry starts a new request when one expires (the daemon waits for an
	// administrator indefinitely); off, Pair returns ErrExpired.
	Retry bool
	// RetryTransient retries, in process, a pairing the platform refused for
	// a reason that can clear on its own or once an operator fixes it (a
	// clock skew, a rate limit, the platform unavailable, a network error),
	// with capped exponential backoff and a message each time, instead of
	// returning (a daemon that exits is restarted by its supervisor and
	// spends the platform's pairing budget in a loop). A refused enrollment
	// token, a denial or a platform key mismatch still returns.
	RetryTransient bool
	// HoldOnStop keeps a daemon alive on a stop that retrying soon cannot
	// change: a refused enrollment token, an answer without a valid platform
	// signature (nothing is saved), or a platform that does not sign pairing
	// answers. Pair records a hold in the state directory (HoldFile: 15
	// minutes, doubling with each stop in a row up to 6 hours; a refused
	// instance token is first tried twice more within 5 minutes), waits it out
	// and tries again; a restart within the hold waits the rest of it
	// without calling the platform. New settings (another token or code)
	// end the hold. Off, Pair returns the error.
	HoldOnStop bool
	// OnWait is called before every wait of the pairing with what it waits
	// for and how long; nil: not reported. It must be quick.
	OnWait func(PairWait, time.Duration)
	// Out receives the lines a person reads (the code, the fingerprint).
	Out io.Writer
	// HTTPClient sends the requests; it is wrapped to sign them. Default:
	// httpsec.NewAPIClientRecordingPin (SSRF guard, CA pin, no redirects),
	// which also learns the platform TLS pin the identity stores; with
	// another client only a SENSOR_CA_FINGERPRINT pin is stored.
	HTTPClient *http.Client
	// UserAgent is the product token ("openctemio-sensor/0.8.0").
	UserAgent string

	sleep func(context.Context, time.Duration) error
	// wait is what the next sleep waits for.
	wait PairWait
	// rnd returns a random number in [0, n) (tests inject a fixed one).
	rnd func(n int64) int64
	// spentPrefix is the first 4 characters of a code whose request ended;
	// that code is never sent again.
	spentPrefix string
	// capsChecked: the platform's pairing capabilities were read once.
	capsChecked bool
	// startLost is when the first start with the enrollment token was sent
	// whose answer was lost (zero: none since the last answered start).
	startLost time.Time
}

// DefaultHostFacts describes this host.
func DefaultHostFacts(product, version, name string) pairing.HostFacts {
	host, _ := os.Hostname()
	return pairing.HostFacts{Hostname: host, OS: runtime.GOOS, Arch: runtime.GOARCH, SensorVersion: version,
		SDKVersion: useragent.SDKVersion(), Product: product, Name: name}
}

// Pair runs interactive pairing (api RFC-052 §4.2) and saves the identity:
// start (signed with the sensor's key, committing to its nonce), check the
// platform's signature and pinned key, reveal the nonce, show the code and
// the fingerprint, wait for an administrator's approval, then confirm the
// identity with a signature. The private key never leaves the host.
func Pair(ctx context.Context, o PairOptions) (*Identity, error) {
	if o.Store == nil || o.BaseURL == "" {
		return nil, errors.New("pairing: BaseURL and Store are required")
	}
	o.setDefaults()
	if o.EnrollmentToken != "" && (o.Code != "" || o.RepairSensorID != "") {
		return nil, errors.New("pairing: an instance enrollment token cannot be combined with a pairing code or a re-pair")
	}
	if o.Code != "" {
		c, err := pairing.NormalizeCode(o.Code)
		if err != nil {
			return nil, err
		}
		o.Code = c
	}
	if w, err := httpsec.CheckAPIBaseURL(o.BaseURL); err != nil {
		return nil, fmt.Errorf("pairing: %w", err)
	} else if w != "" {
		_, _ = fmt.Fprintf(o.Out, "WARNING: %s\n", w)
	}
	var signer *sensorsig.Signer
	var err error
	if o.NewKey {
		// A re-pair stages its key: signing.key and identity.json stay
		// untouched until the platform confirmed (Store.RotateKey).
		signer, err = o.Store.RotateKey()
	} else {
		signer, err = o.Store.EnsureKey()
	}
	if err != nil {
		return nil, err
	}
	var rec *httpsec.PinRecorder
	base := o.HTTPClient
	if base == nil {
		// Every request of the pairing must lead to the CA the first one
		// verified; that CA's key becomes the stored pin.
		rec = &httpsec.PinRecorder{}
		base = httpsec.NewAPIClientRecordingPin(30*time.Second, rec)
	}
	newClient := func(sg *sensorsig.Signer) *pairClient {
		hc := *base
		hc.Transport = &sensorsig.Transport{Signer: sg, Base: base.Transport, MaxBody: 64 << 10}
		return &pairClient{base: strings.TrimRight(o.BaseURL, "/") + protov2.PathPrefix, hc: &hc, ua: o.UserAgent, rec: rec}
	}
	pc := newClient(signer)
	if _, err := jobsig.ParseRoot(o.JobSigningRoot); err != nil {
		return nil, fmt.Errorf("pairing: SENSOR_JOB_SIGNING_ROOT: %w", err)
	}

	backoff := pairBackoffMin
	rotated := false
	lastWait := ""
	lastLost := ""
	tokenOnce := o.EnrollmentToken != "" && !o.OrganizationEnrollment
	if o.HoldOnStop {
		if err := waitHold(ctx, &o); err != nil {
			return nil, err
		}
	}
	for {
		id, err := pairOnce(ctx, pc, signer, &o)
		if err == nil {
			if o.HoldOnStop {
				o.Store.ClearHold()
			}
			return id, nil
		}
		err = explainUntrustedTLS(err)
		var spent *spentCodeError
		switch {
		case errors.As(err, &spent):
			// The code is single use and went with the request: never
			// send it again.
			why := fmt.Sprintf("The pairing code %s… expired (or was refused); it is single use.", spent.prefix)
			if !o.Retry {
				//nolint:staticcheck // ST1005: the sentence is shown to the operator as is
				return nil, fmt.Errorf("%w: %s Run pair without a code and open the link it prints, "+
					"or run it again with a new code.", spent.cause, why)
			}
			_, _ = fmt.Fprintf(o.Out, "%s Starting a request without a code: open the new link below "+
				"(or enter its code on the console's /activate page).\n", why)
			o.spentPrefix = spent.prefix
			o.Code, o.CodeLabel = "", ""
			continue
		case errors.Is(err, ErrExpired) && o.Retry && (o.EnrollmentToken == "" || o.OrganizationEnrollment):
			_, _ = fmt.Fprintln(o.Out, "The pairing request expired; starting a new one.")
			backoff = pairBackoffMin
			continue
		case ctx.Err() != nil:
			return nil, err
		case isKeyRegistered(err):
			if !rotated && !o.Store.hasIdentity() {
				// No identity was ever confirmed for this key: it was
				// never active, so replacing it loses nothing.
				rotated = true
				if signer, err = o.Store.RegenerateUnconfirmedKey(o.NewKey); err != nil {
					return nil, err
				}
				o.Store.ClearPending()
				pc = newClient(signer)
				_, _ = fmt.Fprintln(o.Out, "This sensor's key was already registered by an approval that was never confirmed; generated a new key.")
				continue
			}
			err = ErrKeyRegistered
		}
		if o.HoldOnStop && holdable(err) {
			if herr := holdStop(ctx, &o, err); herr != nil {
				return nil, herr
			}
			continue
		}
		if !o.RetryTransient {
			return nil, err
		}
		var d time.Duration
		switch classifyPairError(err, tokenOnce) {
		case pairRetry:
			var lost *lostStepError
			if errors.As(err, &lost) && time.Now().Before(lost.until) {
				if msg := lost.line(); msg != lastLost {
					lastLost = msg
					_, _ = fmt.Fprintln(o.Out, msg)
				}
			}
			if ra := retryAfterOf(err); ra > 0 {
				d = afterJitter(ra, o.rnd)
			} else {
				d = fullJitter(backoff, o.rnd)
			}
			_, _ = fmt.Fprintf(o.Out, "Pairing failed: %v\nRetrying in %s.\n", err, d.Round(time.Second))
			backoff = min(backoff*2, pairBackoffMax)
			o.wait = waitFor(err)
		case pairWait:
			o.wait = PairRefused
			d = pairFatalWait + time.Duration(o.rnd(int64(pairFatalWait/2)+1))
			if msg := err.Error(); msg != lastWait {
				lastWait = msg
				_, _ = fmt.Fprintf(o.Out, "Pairing refused: %v\nRetrying cannot change this; fix it, or restart the sensor to try now. "+
					"Trying again in %s.\n", err, d.Round(time.Second))
			}
		default:
			return nil, err
		}
		if err := o.sleep(ctx, d); err != nil {
			return nil, err
		}
	}
}

func (o *PairOptions) setDefaults() {
	if o.Out == nil {
		o.Out = os.Stderr
	}
	if o.sleep == nil {
		o.sleep = sleepCtx
	}
	if o.OnWait != nil {
		sleep := o.sleep
		o.sleep = func(ctx context.Context, d time.Duration) error {
			o.OnWait(o.wait, d)
			return sleep(ctx, d)
		}
	}
	if o.rnd == nil {
		o.rnd = rand.Int64N //nolint:gosec // retry jitter, not a secret
	}
}

// waitFor is what a pairing that tries again after err waits for.
func waitFor(err error) PairWait {
	var ce *ClockSkewError
	if errors.As(err, &ce) {
		return PairRefused
	}
	var he *httpError
	if errors.As(err, &he) && he.status < 500 {
		return PairBusy
	}
	return PairNotReached
}

// holdStop records a hold for err (a holdable stop), says so once and
// waits it out. The error is returned only when the wait was canceled.
func holdStop(ctx context.Context, o *PairOptions, err error) error {
	prev, lerr := o.Store.LoadHold()
	if lerr != nil {
		return lerr
	}
	var h *Hold
	if retrySoon(o, err) {
		h = nextEarlyHold(prev, holdInputs(o), time.Now(), err.Error(), o.rnd)
	}
	soon := h != nil
	if !soon {
		h = nextHold(prev, holdInputs(o), time.Now(), err.Error())
	}
	serr := o.Store.SaveHold(h)
	if serr != nil && soon {
		// Uncounted, the early waits would never end.
		soon = false
		h = nextHold(prev, holdInputs(o), time.Now(), err.Error())
	}
	if serr != nil {
		_, _ = fmt.Fprintf(o.Out, "WARNING: the pairing hold could not be saved, so a restart does not honor it: %v\n", serr)
	}
	if soon {
		_, _ = fmt.Fprintf(o.Out, "%v\nThe installation may still be registering the token. Trying again at %s (a restart waits too).\n",
			err, h.Until.UTC().Format(time.RFC3339))
	} else {
		_, _ = fmt.Fprintf(o.Out, "Pairing stopped: %v\nThe sensor stays up and tries again at %s (a restart waits too). Fix the cause, "+
			"then change the setting (a new enrollment token or pairing code) to try at once.\n", err, h.Until.UTC().Format(time.RFC3339))
	}
	o.wait = PairRefused
	if werr := o.sleep(ctx, time.Until(h.Until)); werr != nil {
		return err
	}
	// A refused single-use token stays refused: the platform says so again
	// at the next try, which is cheap at this pace.
	o.capsChecked = false
	return nil
}

func isKeyRegistered(err error) bool {
	var he *httpError
	return errors.As(err, &he) && he.problem.Name() == protov2.ProblemPairingKeyRegistered
}

func retryAfterOf(err error) time.Duration {
	var he *httpError
	if errors.As(err, &he) {
		return he.retryAfter
	}
	return 0
}

type pairClass int

const (
	pairStop  pairClass = iota // return the error
	pairRetry                  // backoff and try again
	pairWait                   // an operator has to act: wait long, try again
)

// classifyPairError sorts a pairing failure. Retry: network errors, HTTP
// 408, 425, 429, 500, 502, 503, 504, an answer that broke off, a clock skew,
// and a key another request still holds (pairing-key-busy). Every other HTTP
// answer waits. With a single-use instance enrollment token nothing waits:
// any other answer is final for the token.
func classifyPairError(err error, token bool) pairClass {
	var ce *ClockSkewError
	if errors.As(err, &ce) {
		return pairRetry
	}
	// A certificate this host does not trust: retrying in a loop cannot
	// change it, so say why once and wait.
	var te *UntrustedTLSError
	if errors.As(err, &te) {
		if token {
			return pairStop
		}
		return pairWait
	}
	if errors.Is(err, ErrKeyRegistered) {
		return pairWait
	}
	var he *httpError
	if errors.As(err, &he) {
		if he.problem.Name() == protov2.ProblemPairingKeyBusy {
			return pairRetry
		}
		switch he.status {
		case http.StatusRequestTimeout, http.StatusTooEarly, http.StatusTooManyRequests, http.StatusServiceUnavailable,
			http.StatusBadGateway, http.StatusGatewayTimeout, http.StatusInternalServerError:
			return pairRetry
		}
		if token {
			return pairStop
		}
		return pairWait
	}
	if errors.Is(err, context.Canceled) {
		return pairStop
	}
	var ue *url.Error
	var lost *answerLostError
	if errors.As(err, &ue) || errors.As(err, &lost) {
		return pairRetry
	}
	return pairStop
}

// answerLostError: the request was sent but no usable answer came back (a
// timeout, a closed connection, a 5xx), so the platform may have acted on it.
type answerLostError struct {
	cause error
	sent  time.Time
}

func (e *answerLostError) Error() string { return e.cause.Error() }
func (e *answerLostError) Unwrap() error { return e.cause }

// lostStepError is a pairing step (start or reveal) whose answer was lost and
// that can be repeated until the request ends.
type lostStepError struct {
	cause error
	until time.Time
	token bool
}

func (e *lostStepError) Error() string { return e.cause.Error() }
func (e *lostStepError) Unwrap() error { return e.cause }

func (e *lostStepError) line() string {
	how := ""
	if e.token {
		how = " with the same token"
	}
	return fmt.Sprintf("The platform's answer was lost. Trying again%s until %s UTC.", how, e.until.UTC().Format("15:04"))
}

// errGone: a request resumed from pairing.json no longer exists on the
// platform (expired, purged, refused, unknown to it).
var errGone = errors.New("pairing: the earlier request is gone")

func pairOnce(ctx context.Context, pc *pairClient, signer *sensorsig.Signer, o *PairOptions) (*Identity, error) {
	if id, err, done := resumePending(ctx, pc, signer, o); done {
		return id, err
	}
	o.Store.ClearPending()
	if err := checkPairingCapabilities(ctx, pc, o); err != nil {
		return nil, err
	}
	nonce, err := pairing.NewNonce()
	if err != nil {
		return nil, err
	}
	commitment := pairing.Commit(nonce)
	req := pairing.StartRequest{Protocol: pairing.Version, PublicKey: pairing.Encode(signer.PublicKey()),
		Commitment: pairing.Encode(commitment), Code: o.Code, Host: o.Host, SensorID: o.RepairSensorID,
		EnrollmentToken: o.EnrollmentToken}
	if o.EnrollmentToken != "" && o.OrganizationEnrollment {
		req.EnrollmentScope = pairing.EnrollmentScopeOrganization
	}
	if o.EnrollmentToken == "" {
		req.Organization = o.Organization
	}
	var start pairing.StartResponse
	if err := pc.do(ctx, *o, http.MethodPost, pairing.StartPath, req, http.StatusCreated, &start); err != nil {
		var he *httpError
		if o.EnrollmentToken != "" && errors.As(err, &he) && he.status == http.StatusUnauthorized {
			return nil, ErrEnrollmentRefused
		}
		if errors.As(err, &he) {
			switch {
			case he.problem.Name() == protov2.ProblemPairingOrganizationRequired:
				return nil, &startRefusal{ErrOrganizationRequired, he}
			case req.Organization != "" && he.status == http.StatusBadRequest:
				// The platform reads a start strictly: one that does not know
				// the organization field refuses the request. It is never
				// sent again without it.
				return nil, &startRefusal{ErrPlatformTooOldForJoin, he}
			}
		}
		err = fmt.Errorf("pairing: start: %w", err)
		var lost *answerLostError
		if o.EnrollmentToken != "" && errors.As(err, &lost) {
			// The platform counts the request's time from its first start.
			if o.startLost.IsZero() {
				o.startLost = lost.sent
			}
			return nil, &lostStepError{cause: err, until: o.startLost.Add(pairing.TTL), token: true}
		}
		return nil, err
	}
	o.startLost = time.Time{}
	platformPub, platformNonce, err := pairing.VerifyStart(&start, signer.PublicKey(), commitment, o.PlatformKeyPin, sensorsig.Thumbprint)
	if errors.Is(err, pairing.ErrPlatformKeyPin) {
		return nil, fmt.Errorf("this is not the platform the install command was made for, or something answers in its place; nothing was saved (%w)", err)
	}
	if err != nil {
		return nil, err
	}
	if !validID(start.PairingID) {
		return nil, errors.New("pairing: the platform answered an invalid pairing id")
	}
	sas := pairing.ComputeSAS(signer.PublicKey(), platformPub, nonce, platformNonce)
	p := &Pending{PairingID: start.PairingID, ExpiresAt: start.ExpiresAt, SAS: sas.String(), KeyID: signer.KeyID(),
		CodeUsed: o.Code != "", CodePrefix: codePrefix(o.Code), Repair: o.RepairSensorID != "", UserCode: start.UserCode, Link: safeLink(start.VerificationURIComplete),
		PlatformURL: o.BaseURL, PlatformKey: pairing.Encode(platformPub), SensorNonce: pairing.Encode(nonce), PollSeconds: start.PollSeconds,
		SpentCodePrefix: o.spentPrefix, Organization: req.Organization, RevealUnanswered: true}
	// Saved before the nonce is sent: with the nonce the platform may create
	// the sensor, and if its answer is lost only this request can still end
	// in the identity. The platform's own nonce is signed and checked by
	// now, so the saved one no longer helps anybody choose a fingerprint.
	if err := o.Store.SavePending(p); err != nil {
		_, _ = fmt.Fprintf(o.Out, "WARNING: the pairing request could not be saved, so a restart cannot resume it: %v\n", err)
	}
	if err := reveal(ctx, pc, o, p); err != nil {
		var he *httpError
		if errors.As(err, &he) && refused(he.status) {
			o.Store.ClearPending()
		}
		return nil, err
	}
	printInstructions(*o, start.ExpiresAt, start.UserCode, safeLink(start.VerificationURIComplete), sas.String(), signer.KeyID())
	id, err := waitAndConfirm(ctx, pc, signer, o, p, platformPub, false)
	if errors.Is(err, errGone) {
		return nil, ErrExpired
	}
	return id, err
}

// reveal sends the nonce the start committed to and records that the platform
// answered. The platform accepts the same nonce again, so a lost answer is
// repeated.
func reveal(ctx context.Context, pc *pairClient, o *PairOptions, p *Pending) error {
	path := strings.ReplaceAll(pairing.RevealPath, "{pairing_id}", p.PairingID)
	if err := pc.do(ctx, *o, http.MethodPut, path, pairing.RevealRequest{SensorNonce: p.SensorNonce}, http.StatusNoContent, nil); err != nil {
		err = fmt.Errorf("pairing: reveal: %w", err)
		var lost *answerLostError
		if errors.As(err, &lost) {
			return &lostStepError{cause: err, until: p.ExpiresAt, token: o.EnrollmentToken != ""}
		}
		return err
	}
	p.RevealUnanswered = false
	// Not saved: the next run repeats the reveal once more, which is harmless.
	_ = o.Store.SavePending(p)
	return nil
}

// refused reports a 4xx answer that repeating the request cannot change.
func refused(status int) bool { return status >= 400 && status < 500 && !retryableStatus(status) }

// resumePending continues the request saved in pairing.json when it belongs
// to this key, platform and purpose; done reports that pairOnce is finished
// (an identity, or an error to return). Not done: there was nothing to
// resume (or it is gone), and a new request starts.
func resumePending(ctx context.Context, pc *pairClient, signer *sensorsig.Signer, o *PairOptions) (id *Identity, err error, done bool) {
	p, err := o.Store.LoadPending()
	if err != nil {
		return nil, err, true
	}
	if p == nil {
		return nil, nil, false
	}
	// A code whose request ended is never sent again, also across a restart
	// of a sensor whose environment still holds it.
	if o.Code != "" && p.SpentCodePrefix != "" && codePrefix(o.Code) == p.SpentCodePrefix {
		o.spentPrefix = p.SpentCodePrefix
		o.Code, o.CodeLabel = "", ""
	}
	if o.spentPrefix == "" {
		o.spentPrefix = p.SpentCodePrefix
	}
	platformPub, kerr := pairing.DecodeKey(p.PlatformKey)
	pinned := o.PlatformKeyPin == "" || (kerr == nil && sensorsig.Thumbprint(platformPub) == strings.TrimPrefix(o.PlatformKeyPin, "SHA256:"))
	// A new code the operator configured since is not on this request: it
	// is superseded by a request that carries the new code.
	carriesCode := o.Code == "" || (p.CodeUsed && p.CodePrefix == codePrefix(o.Code))
	// A request saved without its nonce (an older SDK) cannot check the
	// platform's signed grant: it is not resumed.
	_, nerr := pairing.DecodeFixed(p.SensorNonce, pairing.NonceSize)
	if kerr != nil || nerr != nil || !pinned || !validID(p.PairingID) || p.KeyID != signer.KeyID() || p.PlatformURL != o.BaseURL ||
		p.Repair != (o.RepairSensorID != "") || (o.EnrollmentToken == "" && p.Organization != o.Organization) || !carriesCode || time.Now().After(p.ExpiresAt.Add(pairConfirmWindow)) {
		spent := p.CodeUsed && o.Code != "" && p.CodePrefix == codePrefix(o.Code)
		o.Store.ClearPending()
		if spent {
			return nil, &spentCodeError{cause: ErrExpired, prefix: p.CodePrefix}, true
		}
		return nil, nil, false
	}
	if p.RevealUnanswered {
		err = reveal(ctx, pc, o, p)
		var he *httpError
		if errors.As(err, &he) && refused(he.status) {
			// Not found: the request is no longer waiting for the nonce,
			// approved or over; its status says which. Anything else: gone.
			if err = errGone; he.status == http.StatusNotFound {
				err = nil
			}
		}
		if err != nil && !errors.Is(err, errGone) {
			return nil, err, true
		}
	}
	if err == nil {
		_, _ = fmt.Fprintln(o.Out, "Resuming the pairing request this sensor started earlier.")
		printInstructions(*o, p.ExpiresAt, p.UserCode, safeLink(p.Link), p.SAS, signer.KeyID())
		id, err = waitAndConfirm(ctx, pc, signer, o, p, platformPub, true)
	}
	if errors.Is(err, errGone) {
		o.Store.ClearPending()
		if p.CodeUsed && o.Code != "" && p.CodePrefix == codePrefix(o.Code) {
			return nil, &spentCodeError{cause: ErrExpired, prefix: p.CodePrefix}, true
		}
		return nil, nil, false
	}
	return id, err, true
}

// waitAndConfirm polls the request until an administrator decides, then
// confirms the identity. resumed: a request that is gone or refused is
// errGone (the caller starts a new one) rather than an error to report.
func waitAndConfirm(ctx context.Context, pc *pairClient, signer *sensorsig.Signer, o *PairOptions, p *Pending, platformPub ed25519.PublicKey, resumed bool) (*Identity, error) {
	path := strings.ReplaceAll(pairing.StatusPath, "{pairing_id}", p.PairingID)
	// ended: the request is over for good; its pairing.json goes, and a code
	// it carried is spent.
	ended := func(cause error) (*Identity, error) {
		o.Store.ClearPending()
		if resumed {
			return nil, errGone
		}
		if p.CodeUsed {
			return nil, &spentCodeError{cause: cause, prefix: p.CodePrefix}
		}
		return nil, cause
	}
	for {
		var st pairing.StatusResponse
		err := pc.do(ctx, *o, http.MethodGet, path, nil, http.StatusOK, &st)
		var he *httpError
		switch {
		case errors.As(err, &he) && he.status == http.StatusNotFound:
			return ended(ErrExpired) // purged or expired
		case errors.As(err, &he) && resumed && refused(he.status):
			return nil, errGone
		case err != nil:
			return nil, fmt.Errorf("pairing: status: %w", err)
		}
		switch st.Status {
		case pairing.StatusDenied:
			return ended(ErrDenied)
		case pairing.StatusExpired:
			return ended(ErrExpired)
		case pairing.StatusApproved, pairing.StatusCompleted:
			if st.Identity == nil {
				return nil, errors.New("pairing: approved without an identity")
			}
			id, err := confirm(ctx, pc, signer, *o, p, path, &st, platformPub)
			if err != nil && errors.Is(err, errGrant) {
				// A refused grant ends this request: nothing was saved, and
				// resuming it would meet the same answer.
				o.Store.ClearPending()
			}
			return id, err
		}
		wait := time.Duration(max(st.PollSeconds, p.PollSeconds, 2)) * time.Second
		o.wait = PairApproval
		if err := o.sleep(ctx, min(wait, 30*time.Second)); err != nil {
			return nil, err
		}
	}
}

func retryableStatus(code int) bool {
	return code == http.StatusRequestTimeout || code == http.StatusTooEarly || code == http.StatusTooManyRequests
}

// errGrant marks a pairing refused because the platform's signed grant was
// missing, did not verify or did not match: nothing is saved.
var errGrant = errors.New("signed grant refused")

// grantError names the pairing step whose answer was refused.
func grantError(step string, err error) error {
	return fmt.Errorf("pairing: %s: %w; nothing was saved (%w)", step, err, errGrant)
}

// ErrTLSAnchorMismatch: the platform's signed grant names the root CAs of
// its TLS certificate, and the pairing connections verified another one.
var ErrTLSAnchorMismatch = errors.New("pairing: the platform's TLS certificate leads to a root CA the platform did not name in its signed answer " +
	"(" + pairing.ProblemAnswerUnsigned + "): something between this sensor and the platform presents its own certificate")

// confirm verifies the platform's signed grant on the approval answer,
// confirms the identity it states, verifies the grant on the confirm answer
// again and saves only what that grant states (identity, content keys,
// job signer, TLS anchor). An answer without a valid grant, or one made for
// another request, sensor key or nonce, saves nothing.
func confirm(ctx context.Context, pc *pairClient, signer *sensorsig.Signer, o PairOptions, p *Pending, path string, st *pairing.StatusResponse, platformPub ed25519.PublicKey) (*Identity, error) {
	nonce, err := pairing.DecodeFixed(p.SensorNonce, pairing.NonceSize)
	if err != nil {
		return nil, grantError("approval answer", pairing.ErrGrantBinding)
	}
	approved, err := pairing.VerifyGrant(st.Grant, platformPub, signer.PublicKey(), p.PairingID, nonce)
	if err != nil {
		return nil, grantError("approval answer", err)
	}
	granted := &approved.Identity
	if granted.KeyID != signer.KeyID() || !validID(granted.SensorID) {
		return nil, errors.New("pairing: the platform granted an identity for another key")
	}
	// An instance enrollment yields a shared sensor (no tenant) and nothing
	// else; any other pairing yields a sensor of one organization.
	if o.EnrollmentToken != "" && !o.OrganizationEnrollment {
		if granted.Scope != pairing.ScopeInstance || granted.TenantID != "" {
			return nil, errors.New("pairing: the platform answered an instance enrollment with an organization identity")
		}
	} else if granted.Scope != "" || !validID(granted.TenantID) {
		return nil, errors.New("pairing: the platform granted an identity without an organization")
	}
	if o.RepairSensorID != "" && granted.SensorID != o.RepairSensorID {
		return nil, errors.New("pairing: the platform re-paired another sensor than the one asked for")
	}
	sig := signer.SignBytes(pairing.ConfirmTranscript(p.PairingID, granted.SensorID, granted.TenantID, granted.KeyID))
	var done pairing.StatusResponse
	creq := pairing.ConfirmRequest{SensorID: granted.SensorID, KeyID: granted.KeyID, Signature: pairing.Encode(sig)}
	if err := pc.do(ctx, o, http.MethodPost, path+"/complete", creq, http.StatusOK, &done); err != nil {
		return nil, fmt.Errorf("pairing: confirm: %w", err)
	}
	if done.Status != pairing.StatusCompleted {
		return nil, fmt.Errorf("pairing: confirm answered %q", done.Status)
	}
	g, err := pairing.VerifyGrant(done.Grant, platformPub, signer.PublicKey(), p.PairingID, nonce)
	if err != nil {
		return nil, grantError("confirm answer", err)
	}
	if c := g.Identity; c.SensorID != granted.SensorID || c.TenantID != granted.TenantID || c.KeyID != granted.KeyID || c.Scope != granted.Scope {
		return nil, grantError("confirm answer", errors.New("the signed identity differs from the one this sensor confirmed"))
	}
	granted = &g.Identity
	id := &Identity{PlatformURL: o.BaseURL, SensorID: granted.SensorID, TenantID: granted.TenantID,
		TenantName: granted.TenantName, Name: granted.Name, KeyID: granted.KeyID, Scope: granted.Scope,
		PlatformKey: pairing.Encode(platformPub), PairedAt: time.Now().UTC(),
		// A sensor never starts out accepting unsigned jobs. The local
		// policy is optional: without one the sensor follows the platform's
		// signed scope (RequireLocalPolicy is no longer written).
		RequireSignedJobs: !o.AllowUnsignedJobs}
	id.PlatformTLSPinElement, id.PlatformTLSPin = pc.tlsPin()
	if err := checkTLSAnchors(id.PlatformTLSPinElement, id.PlatformTLSPin, g.TLSAnchors); err != nil {
		return nil, grantError("confirm answer", err)
	}
	if id.JobSigningKeys, id.JobSigningRoot, err = jobSigning(o, g.SignedJobs); err != nil {
		return nil, err
	}
	id.ContentPlatformKeys, id.ContentTenantKeys = contentKeys(o, granted)
	if o.NewKey {
		// The re-pair is confirmed: the staged key replaces the old one.
		err = o.Store.SaveAndPromote(id)
	} else {
		err = o.Store.Save(id)
	}
	if err != nil {
		return nil, err
	}
	o.Store.ClearPending()
	if id.Scope == pairing.ScopeInstance {
		_, _ = fmt.Fprintf(o.Out, "Enrolled: shared sensor %q (%s) of the instance. Identity saved in %s.\n", id.Name, id.SensorID, o.Store.Dir())
	} else {
		org := id.TenantName
		if org == "" {
			org = id.TenantID
		}
		_, _ = fmt.Fprintf(o.Out, "Paired: sensor %q (%s) in organization %s. Identity saved in %s.\n", id.Name, id.SensorID, org, o.Store.Dir())
	}
	if id.PlatformTLSPin != "" {
		_, _ = fmt.Fprintf(o.Out, "Platform TLS pinned: %s (%s); a platform certificate from another CA is refused until the sensor is paired again.\n",
			id.PlatformTLSPin, id.PlatformTLSPinElement)
	}
	if len(id.JobSigningKeys) > 0 {
		ids := make([]string, 0, len(id.JobSigningKeys))
		for _, k := range id.JobSigningKeys {
			ids = append(ids, k.KeyID)
		}
		_, _ = fmt.Fprintf(o.Out, "Job signer pinned: %s; this sensor runs only jobs the platform's signer signed.\n", strings.Join(ids, ", "))
	}
	if n := len(id.ContentPlatformKeys) + len(id.ContentTenantKeys); n > 0 {
		_, _ = fmt.Fprintf(o.Out, "Content keys pinned: %d platform, %d organization; content packs are accepted only when signed by them.\n", len(id.ContentPlatformKeys), len(id.ContentTenantKeys))
	}
	if id.JobSigningRoot != "" {
		how := "named by the platform's key set"
		if o.JobSigningRoot != "" {
			how = "SENSOR_JOB_SIGNING_ROOT, out of band; the platform's key set is signed by it"
		}
		_, _ = fmt.Fprintf(o.Out, "Job-signing root pinned: %s (%s); signer keys are accepted from the key sets it signs.\n", id.JobSigningRoot, how)
	}
	if id.RequireSignedJobs && id.JobSigningRoot == "" && len(id.JobSigningKeys) == 0 {
		_, _ = fmt.Fprintf(o.Out, "WARNING: the platform served no job signer: this sensor requires signed jobs and will not start until SENSOR_JOB_SIGNING_ROOT (shown in the console) is set or the platform runs its job signer and the sensor is paired again.\n")
	}
	return id, nil
}

// contentKeys are the content-signing keys the pairing granted, each one's
// id recomputed; a key that is not valid is left out with a warning. A shared
// sensor takes no tenant key.
func contentKeys(o PairOptions, granted *pairing.Identity) (platform, tenant []jobsig.PublicKey) {
	cs := granted.ContentSigning
	if cs == nil {
		return nil, nil
	}
	conv := func(in []pairing.ContentKey, what string) []jobsig.PublicKey {
		var out []jobsig.PublicKey
		for _, k := range in {
			pk := jobsig.PublicKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
			if _, err := pk.Decode(); err != nil {
				_, _ = fmt.Fprintf(o.Out, "WARNING: the platform granted a %s content-signing key that is not valid; not pinned: %v\n", what, err)
				continue
			}
			out = append(out, pk)
		}
		return out
	}
	platform = conv(cs.Platform, "platform")
	if granted.Scope != pairing.ScopeInstance {
		tenant = conv(cs.Tenant, "organization")
	}
	return platform, tenant
}

// ErrJobSigningRootMismatch: the key set the platform serves is not signed
// by the root given out of band (SENSOR_JOB_SIGNING_ROOT).
var ErrJobSigningRootMismatch = errors.New("pairing: the platform's job-signing key set is not signed by SENSOR_JOB_SIGNING_ROOT")

// JobSignerOnFirstUse returns the job signer's keys and key-set root to pin
// from a platform's hello (sj), for an identity that has none: a sensor
// that bound its own key from an API key (no signed pairing grant). The
// rules are pairing's without an out-of-band root: each key's id is
// recomputed, the root a valid key set names is pinned, and anything not
// valid is left out with a warning on out. Nothing is returned when the
// platform does not sign jobs.
func JobSignerOnFirstUse(out io.Writer, sj *pairing.JobSigning) ([]jobsig.PublicKey, string, error) {
	if out == nil {
		out = io.Discard
	}
	return jobSigning(PairOptions{Out: out}, sj)
}

// jobSigning returns the job signer's keys and the root of the key set the
// platform's signed grant states (the hello's signed_jobs block as it was
// when the platform signed the grant). Each key's id is recomputed; one that
// does not match is left out.
//
// With o.JobSigningRoot (out of band) the key set must be signed by that
// root and current; otherwise pairing fails (ErrJobSigningRootMismatch) and
// nothing is saved: the platform may be lying about its signer. Without it
// the root the key set names is pinned: the grant is signed by the pairing
// key the administrator's fingerprint check covered, so nothing between the
// sensor and the platform can swap it. A platform that does not sign jobs
// pins nothing; a new identity still requires signed jobs
// (RequireSignedJobs).
func jobSigning(o PairOptions, sj *pairing.JobSigning) ([]jobsig.PublicKey, string, error) {
	pinnedRoot, _ := jobsig.ParseRoot(o.JobSigningRoot) // validated by Pair
	if sj == nil || sj.PayloadType != jobsig.PayloadType {
		if pinnedRoot != "" {
			return nil, "", fmt.Errorf("%w: the platform does not sign jobs", ErrJobSigningRootMismatch)
		}
		return nil, "", nil
	}
	root := ""
	switch {
	case pinnedRoot != "":
		if len(sj.KeySet) == 0 {
			return nil, "", fmt.Errorf("%w: the platform serves no key set", ErrJobSigningRootMismatch)
		}
		if _, err := jobsig.VerifyKeySet(sj.KeySet, pinnedRoot, time.Now()); err != nil {
			return nil, "", fmt.Errorf("%w (%s): %w", ErrJobSigningRootMismatch, pinnedRoot, err)
		}
		root = pinnedRoot
	case len(sj.KeySet) > 0:
		ks, err := jobsig.TrustOnFirstUse(sj.KeySet, time.Now())
		if err != nil {
			_, _ = fmt.Fprintf(o.Out, "WARNING: the platform serves a job-signing key set that is not valid; its root is not pinned: %v\n", err)
		} else {
			root = ks.RootKeyID
		}
	}
	var keys []jobsig.PublicKey
	for _, k := range sj.Keys {
		pk := jobsig.PublicKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey}
		if _, err := pk.Decode(); err != nil {
			_, _ = fmt.Fprintf(o.Out, "WARNING: the platform lists a job-signing key that is not valid; not pinned: %v\n", err)
			continue
		}
		keys = append(keys, pk)
	}
	if len(keys) == 0 && root == "" {
		_, _ = fmt.Fprintf(o.Out, "WARNING: the platform signs jobs but serves no valid signer key or key set; nothing is pinned.\n")
	}
	return keys, root, nil
}

// checkTLSAnchors holds the anchor the pairing connections verified against
// the root CAs the platform's signed grant names. A pin given out of band
// (SENSOR_CA_FINGERPRINT, element ca-cert) wins; no anchor (plain http, an
// injected client) and no claim check nothing.
func checkTLSAnchors(element, pin string, anchors []string) error {
	if len(anchors) == 0 || pin == "" || element != httpsec.PinElementAnchorSPKI {
		return nil
	}
	for _, a := range anchors {
		if strings.EqualFold(strings.TrimSpace(a), pin) {
			return nil
		}
	}
	return fmt.Errorf("%w (verified %s, named %s)", ErrTLSAnchorMismatch, pin, strings.Join(anchors, ", "))
}

// tlsPin is the platform TLS pin the identity stores: SENSOR_CA_FINGERPRINT
// (httpsec.SetAPIPinnedCA) when set, else the anchor key the pairing
// connections verified; none over plain http.
func (c *pairClient) tlsPin() (element, pin string) {
	if fp := httpsec.APIPinnedCA(); len(fp) > 0 {
		return httpsec.PinElementCACert, httpsec.FormatFingerprint(fp)
	}
	if c.rec != nil {
		if fp := c.rec.Pin(); len(fp) > 0 {
			return httpsec.PinElementAnchorSPKI, httpsec.FormatFingerprint(fp)
		}
	}
	return "", ""
}

func printInstructions(o PairOptions, expiresAt time.Time, userCode, link, sas, keyID string) {
	exp := expiresAt.Local().Format("15:04")
	w := o.Out
	if o.EnrollmentToken != "" && o.OrganizationEnrollment {
		_, _ = fmt.Fprintf(w, "\nEnrolling in the organization with its enrollment token (request expires %s).\n", exp)
		_, _ = fmt.Fprintf(w, "  Fingerprint: %s\n", sas)
		_, _ = fmt.Fprintf(w, "  Key:         %s\n", pairing.KeyFingerprint(keyID))
		_, _ = fmt.Fprintf(w, "If the token requires approval, an administrator compares this fingerprint under Sensors > Enrollment tokens.\n\n")
		return
	}
	if o.EnrollmentToken != "" {
		_, _ = fmt.Fprintf(w, "\nEnrolling as a shared sensor with the instance enrollment token (expires %s).\n", exp)
		_, _ = fmt.Fprintf(w, "  Key:         %s\n\n", pairing.KeyFingerprint(keyID))
		return
	}
	switch {
	case link != "":
		// One path: the code and the link to approve it on, whether the
		// sensor started with a code (the Add sensor dialog finds it by
		// itself) or without one.
		_, _ = fmt.Fprintf(w, "\nPair this sensor: open %s\n", link)
		_, _ = fmt.Fprintf(w, "  Code:        %s\n", userCode)
	case userCode != "" && o.Code == "":
		_, _ = fmt.Fprintf(w, "\nPair this sensor in OpenCTEM: Sensors > Add sensor, or the console's /activate page\n")
		_, _ = fmt.Fprintf(w, "  Code:        %s\n", userCode)
	default:
		shown := pairing.FormatCode(o.Code)
		if o.CodeLabel != "" {
			shown = "from " + o.CodeLabel
		}
		_, _ = fmt.Fprintf(w, "\nAttached to pairing code %s: the console's Add sensor dialog shows this sensor.\n", shown)
	}
	if o.Organization != "" {
		_, _ = fmt.Fprintf(w, "  Organization: %s\n", o.Organization)
	}
	_, _ = fmt.Fprintf(w, "  Fingerprint: %s    (expires %s)\n", sas, exp)
	_, _ = fmt.Fprintf(w, "  Key:         %s\n", pairing.KeyFingerprint(keyID))
	_, _ = fmt.Fprintf(w, "In the console, pick this fingerprint and approve. Waiting for approval...\n\n")
}

// validID accepts what the platform uses as ids (UUIDs): short, no path or
// query characters, so an id from the answer can be put in a path.
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') && r != '-' {
			return false
		}
	}
	return true
}

type pairClient struct {
	base string
	hc   *http.Client
	ua   string
	rec  *httpsec.PinRecorder
}

type httpError struct {
	status int
	body   string
	// problem is the answer read as a problem document (nil: it is not one).
	problem *protov2.Problem
	// retryAfter is the Retry-After the platform sent (integer seconds,
	// clamped to 1..300), or 0.
	retryAfter time.Duration
}

// Error names the problem's title and detail when the platform sent a
// problem document, else the first 300 characters of the answer.
func (e *httpError) Error() string {
	if p := e.problem; p != nil && (p.Title != "" || p.Detail != "") {
		return fmt.Sprintf("HTTP %d: %s", e.status, strings.Join(nonEmpty(p.Title, p.Detail), ": "))
	}
	return fmt.Sprintf("HTTP %d: %s", e.status, e.body)
}

func nonEmpty(in ...string) []string {
	var out []string
	for _, s := range in {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func retryAfterSeconds(h http.Header) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(min(n, 300)) * time.Second
}

// do sends one request, waiting out a 429 (Retry-After) a few times.
func (c *pairClient) do(ctx context.Context, o PairOptions, method, path string, in any, want int, out any) error {
	var body []byte
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = b
	}
	for attempt := 0; ; attempt++ {
		var rd io.Reader
		if body != nil {
			rd = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
		if err != nil {
			return err
		}
		if body != nil {
			req.Header.Set("Content-Type", protov2.MediaTypeJSON)
		}
		req.Header.Set("Accept", protov2.MediaTypeJSON+", "+protov2.MediaTypeProblem)
		if c.ua != "" {
			req.Header.Set("User-Agent", useragent.WithProduct(c.ua))
		} else {
			req.Header.Set("User-Agent", useragent.String())
		}
		// sent: the request left this host, so without an answer the
		// platform may still have acted on it.
		var sent atomic.Bool
		sentAt := time.Now()
		req = req.WithContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteHeaders: func() { sent.Store(true) }}))
		lost := func(err error) error {
			if ctx.Err() != nil || !sent.Load() {
				return err
			}
			return &answerLostError{cause: err, sent: sentAt}
		}
		resp, err := c.hc.Do(req)
		if err != nil {
			return lost(err)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		if err != nil && resp.StatusCode == want {
			return lost(fmt.Errorf("read answer: %w", err))
		}
		if resp.StatusCode == http.StatusTooManyRequests && attempt < 5 {
			d := max(retryAfterSeconds(resp.Header), time.Second)
			d = afterJitter(d, o.rnd)
			_, _ = fmt.Fprintf(o.Out, "Rate limited by the platform (HTTP 429); retrying in %s.\n", d)
			if err := o.sleep(ctx, d); err != nil {
				return err
			}
			continue
		}
		if resp.StatusCode == http.StatusUnauthorized {
			if ce := clockSkewOf(resp, data, time.Now()); ce != nil {
				return ce
			}
		}
		if resp.StatusCode != want {
			he := &httpError{status: resp.StatusCode, body: strings.TrimSpace(string(data[:min(len(data), 300)])),
				problem: protov2.ParseProblem(data), retryAfter: retryAfterSeconds(resp.Header)}
			if resp.StatusCode >= 500 {
				return lost(he)
			}
			return he
		}
		if out != nil {
			if err := json.Unmarshal(data, out); err != nil {
				return fmt.Errorf("decode answer: %w", err)
			}
		}
		return nil
	}
}

// clockSkewOf reads a 401 as a clock skew: the platform's clock-skew
// problem, or (a platform that answers only the generic 401) a Date header
// further from this machine's clock than the signature tolerance.
func clockSkewOf(resp *http.Response, body []byte, now time.Time) *ClockSkewError {
	if p := protov2.ParseProblem(body); p.Name() == protov2.ProblemClockSkew && p.ClockOffsetSeconds != nil {
		return &ClockSkewError{Offset: time.Duration(*p.ClockOffsetSeconds) * time.Second}
	}
	date, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return nil
	}
	if d := now.Sub(date); d > sensorsig.MaxClockSkew || d < -sensorsig.MaxClockSkew {
		return &ClockSkewError{Offset: d.Truncate(time.Second)}
	}
	return nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

package identity

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
)

var errStopTest = errors.New("test: stop waiting")

// research/468 D8: a refused enrollment token keeps the daemon up with a
// hold kept in the state directory; a restart within the hold waits the
// rest of it and makes no platform call.
func TestPairHoldSurvivesARestart(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.refuseToken = true
	var out bytes.Buffer
	o := opts(t, srv, &out)
	// An organization token: an instance token is first retried soon
	// (TestPairRetriesAnUnknownInstanceTokenSoon).
	o.RetryTransient, o.HoldOnStop, o.EnrollmentToken, o.OrganizationEnrollment = true, true, "octe_example_token", true
	var waits []time.Duration
	o.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return errStopTest }
	if _, err := Pair(context.Background(), o); !errors.Is(err, ErrEnrollmentRefused) {
		t.Fatalf("err %v, want the refusal once the wait is canceled", err)
	}
	if f.starts != 1 || len(waits) != 1 || waits[0] < holdMin-time.Minute || waits[0] > holdMin {
		t.Fatalf("starts %d, waits %v: want one start and a %s hold", f.starts, waits, holdMin)
	}
	h, err := o.Store.LoadHold()
	if err != nil || h == nil || h.Stops != 1 || !strings.Contains(h.Reason, "enrollment token") {
		t.Fatalf("hold %+v %v", h, err)
	}
	b, _ := os.ReadFile(filepath.Join(o.Store.Dir(), HoldFile))
	if strings.Contains(string(b), o.EnrollmentToken) {
		t.Fatalf("the hold file carries the token: %s", b)
	}
	if fi, err := os.Stat(filepath.Join(o.Store.Dir(), HoldFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hold file mode %v %v", fi, err)
	}

	// The restart: same state directory and token.
	requests := f.starts + f.preHellos
	waits = nil
	if _, err := Pair(context.Background(), o); !errors.Is(err, errStopTest) {
		t.Fatalf("restart: %v, want the hold wait", err)
	}
	if f.starts+f.preHellos != requests {
		t.Fatalf("a restart within the hold called the platform (%d requests, had %d)", f.starts+f.preHellos, requests)
	}
	if len(waits) != 1 || waits[0] > holdMin || waits[0] < holdMin-time.Minute || !strings.Contains(out.String(), "on hold until") {
		t.Fatalf("waits %v, output:\n%s", waits, out.String())
	}

	// A new token ends the hold at once.
	f.refuseToken, f.instance = false, true
	o.EnrollmentToken, o.OrganizationEnrollment = "octe_example_token_2", false
	o.sleep = func(context.Context, time.Duration) error { return nil }
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatalf("new token: %v", err)
	}
	if h, _ := o.Store.LoadHold(); h != nil {
		t.Fatalf("a paired sensor keeps a hold: %+v", h)
	}
}

// An install can start the bundled sensor before it registered the sensor's
// instance token. The first two refusals are waited out in minutes, not with
// the 15 minute hold, and the sensor pairs as soon as the token is known.
func TestPairRetriesAnUnknownInstanceTokenSoon(t *testing.T) {
	for _, knownAfter := range []int{1, 2} {
		f, srv := newFakePlatform(t)
		f.refuseToken, f.instance = true, true
		o := opts(t, srv, &bytes.Buffer{})
		o.RetryTransient, o.HoldOnStop, o.EnrollmentToken = true, true, "octe_example_token"
		var total time.Duration
		o.sleep = func(_ context.Context, d time.Duration) error {
			if f.starts == knownAfter {
				f.refuseToken = false
			}
			total += d
			return nil
		}
		if _, err := Pair(context.Background(), o); err != nil || f.starts != knownAfter+1 {
			t.Fatalf("known after %d refusals: %v, starts %d", knownAfter, err, f.starts)
		}
		if total > 6*time.Minute {
			t.Fatalf("known after %d refusals: waited %s", knownAfter, total)
		}
		if h, _ := o.Store.LoadHold(); h != nil {
			t.Fatalf("a paired sensor keeps a hold: %+v", h)
		}
	}
}

// The platform allows three starts at once per token, then one in 12
// minutes (60/h and 10 at once per address). A token that stays refused may
// not cost more than that, also when a supervisor restarts the sensor at
// every wait, or the sensor would be rate limited when the token is fixed.
func TestPairRefusedInstanceTokenStaysInThePlatformBudget(t *testing.T) {
	const burst, refill = 3.0, 12 * time.Minute
	for _, restarts := range []bool{false, true} {
		for name, rnd := range map[string]func(int64) int64{
			"shortest": func(int64) int64 { return 0 }, "longest": func(n int64) int64 { return n - 1 },
		} {
			f, srv := newFakePlatform(t)
			f.refuseToken = true
			var waits []time.Duration
			// clock is the simulated time: every wait is added to it.
			clock, last, left, seen := time.Duration(0), time.Duration(0), burst, 0
			charge := func() {
				for ; seen < f.starts; seen++ {
					left = min(burst, left+float64(clock-last)/float64(refill)) - 1
					last = clock
					if left < 0 {
						t.Fatalf("%s, restarts %v: start %d after %s is over the platform's budget (waits %v)", name, restarts, seen+1, clock, waits)
					}
				}
			}
			o := opts(t, srv, &bytes.Buffer{})
			o.RetryTransient, o.HoldOnStop, o.EnrollmentToken, o.rnd = true, true, "octe_example_token", rnd
			midWait := false
			o.sleep = func(_ context.Context, d time.Duration) error {
				if midWait {
					return errStopTest
				}
				charge()
				waits, clock = append(waits, d), clock+d
				if restarts || len(waits) == 6 {
					return errStopTest
				}
				return nil
			}
			for len(waits) < 6 {
				if _, err := Pair(context.Background(), o); err == nil {
					t.Fatal("a refused token paired")
				}
				if restarts {
					// Restarts in the middle of the wait start nothing, the
					// ones in the first minutes included.
					starts := f.starts
					midWait = true
					for range 3 {
						if _, err := Pair(context.Background(), o); !errors.Is(err, errStopTest) || f.starts != starts {
							t.Fatalf("%s: a restart within wait %d (%s): %v, %d more starts", name, len(waits), waits[len(waits)-1], err, f.starts-starts)
						}
					}
					midWait = false
					// The wait is over when the next process starts.
					h, err := o.Store.LoadHold()
					if err != nil || h == nil {
						t.Fatalf("no hold kept: %v", err)
					}
					h.Until = time.Now()
					if err := o.Store.SaveHold(h); err != nil {
						t.Fatal(err)
					}
				}
			}
			if waits[0] < 10*time.Second || waits[0] > 30*time.Second || waits[1] > 5*time.Minute {
				t.Fatalf("%s: early waits %v", name, waits)
			}
			for i, want := range []time.Duration{holdMin, 2 * holdMin, 4 * holdMin} {
				if got := waits[2+i]; got < want-time.Minute || got > want {
					t.Fatalf("%s: hold %d is %s, want %s (waits %v)", name, i+1, got, want, waits)
				}
			}
		}
	}
}

// A hold that cannot be saved counts no early waits, so there are none: they
// would never end.
func TestNoEarlyWaitWhenTheHoldCannotBeSaved(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	f, srv := newFakePlatform(t)
	f.refuseToken = true
	o := opts(t, srv, &bytes.Buffer{})
	o.RetryTransient, o.HoldOnStop, o.EnrollmentToken = true, true, "octe_example_token"
	if _, err := o.Store.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(o.Store.Dir(), 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(o.Store.Dir(), 0o700) })
	var waits []time.Duration
	o.sleep = func(_ context.Context, d time.Duration) error { waits = append(waits, d); return errStopTest }
	if _, err := Pair(context.Background(), o); !errors.Is(err, ErrEnrollmentRefused) {
		t.Fatalf("err %v, want the refusal", err)
	}
	if len(waits) != 1 || waits[0] < holdMin-time.Minute {
		t.Fatalf("waits %v, want the %s hold", waits, holdMin)
	}
}

// Everything else that stops pairing keeps the long hold from the start.
func TestOnlyARefusedInstanceTokenRetriesSoon(t *testing.T) {
	token := PairOptions{EnrollmentToken: "octe_example_token"}
	org := PairOptions{EnrollmentToken: "octe_example_token", OrganizationEnrollment: true}
	for name, c := range map[string]struct {
		o           PairOptions
		err         error
		hasIdentity bool
		want        bool
	}{
		"instance token":                  {o: token, err: ErrEnrollmentRefused, want: true},
		"instance token, has an identity": {o: token, err: ErrEnrollmentRefused, hasIdentity: true},
		"organization token":              {o: org, err: ErrEnrollmentRefused},
		"no token":                        {err: ErrEnrollmentRefused},
		"unsigned answer":                 {o: token, err: pairing.ErrGrantMissing},
		"wrong platform key":              {o: token, err: pairing.ErrPlatformKeyPin},
		"platform does not sign":          {o: token, err: ErrPlatformUnsignedPairing},
	} {
		c.o.Store = NewStore(t.TempDir())
		if c.hasIdentity {
			if err := os.MkdirAll(c.o.Store.Dir(), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(c.o.Store.Dir(), "identity.json"), []byte("{}"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := retrySoon(&c.o, c.err); got != c.want {
			t.Errorf("%s: retry soon %v, want %v", name, got, c.want)
		}
	}
}

// Stops in a row double the hold, up to the cap.
func TestNextHoldDoubles(t *testing.T) {
	now := time.Now()
	var h *Hold
	for _, want := range []time.Duration{15 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		h = nextHold(h, "x", now, "r")
		if got := h.Until.Sub(now); got != want {
			t.Fatalf("stop %d: hold %s, want %s", h.Stops, got, want)
		}
	}
	if h = nextHold(h, "other", now, "r"); h.Stops != 1 {
		t.Fatalf("new settings restart the count: %+v", h)
	}
}

// SECURITY: an answer without the platform's signed grant is still refused
// with the hold on, and nothing is saved: the daemon stays up and holds.
func TestPairHoldUnsignedAnswerSavesNothing(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.noGrant = true
	o := opts(t, srv, &bytes.Buffer{})
	o.RetryTransient, o.HoldOnStop = true, true
	o.sleep = func(_ context.Context, d time.Duration) error {
		if d >= holdMin-time.Minute {
			return errStopTest
		}
		return nil
	}
	_, err := Pair(context.Background(), o)
	if !errors.Is(err, pairing.ErrGrantMissing) {
		t.Fatalf("err %v, want the unsigned answer refused", err)
	}
	if _, _, lerr := o.Store.Load(); !errors.Is(lerr, ErrNoIdentity) {
		t.Fatalf("an unsigned answer saved an identity: %v", lerr)
	}
	if f.confirmed {
		t.Fatal("the sensor confirmed an unsigned approval")
	}
	if h, _ := o.Store.LoadHold(); h == nil || !strings.Contains(h.Reason, pairing.ProblemAnswerUnsigned) {
		t.Fatalf("hold %+v", h)
	}
}

// research/468 D9: a platform whose hello says it does not sign pairing
// answers is refused before any pairing request starts, with the versions
// named; one that lists the feature, or serves hello only to paired
// sensors, pairs.
func TestPairChecksPlatformCapabilities(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.publicHello = []string{protov2.FeatureHeartbeat}
	_, err := Pair(context.Background(), opts(t, srv, &bytes.Buffer{}))
	if !errors.Is(err, ErrPlatformUnsignedPairing) || f.starts != 0 {
		t.Fatalf("err %v starts %d: want the refusal before any start", err, f.starts)
	}
	for _, want := range []string{pairing.MinPlatformSignedGrant, protov2.FeaturePairingAnswerSigned} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("message lacks %q: %v", want, err)
		}
	}

	for name, features := range map[string][]string{
		"advertised":        {protov2.FeatureHeartbeat, protov2.FeaturePairingAnswerSigned},
		"hello needs a key": nil,
	} {
		f, srv := newFakePlatform(t)
		f.publicHello = features
		if _, err := Pair(context.Background(), opts(t, srv, &bytes.Buffer{})); err != nil || f.preHellos != 1 {
			t.Fatalf("%s: %v, hellos %d", name, err, f.preHellos)
		}
	}

	// The daemon holds instead of exiting.
	f, srv = newFakePlatform(t)
	f.publicHello = []string{protov2.FeatureHeartbeat}
	o := opts(t, srv, &bytes.Buffer{})
	o.RetryTransient, o.HoldOnStop = true, true
	o.sleep = func(context.Context, time.Duration) error { return errStopTest }
	if _, err := Pair(context.Background(), o); !errors.Is(err, ErrPlatformUnsignedPairing) || f.starts != 0 {
		t.Fatalf("daemon: %v, starts %d", err, f.starts)
	}
	if h, _ := o.Store.LoadHold(); h == nil {
		t.Fatal("no hold kept")
	}
}

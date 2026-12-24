package identity

// A pairing step whose answer is lost on the way: the platform acted, the
// sensor does not know. Each case ends with one paired sensor.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

// losing is a platform behind a network that loses answers. It holds a
// single-use token to the platform's rule: the same key may start again until
// a sensor was created, which the reveal does.
type losing struct {
	f *fakePlatform
	// mu: the sensor gave up on a request that is still served here.
	mu sync.Mutex
	// what happens to the n-th answer (0 is the first) of a step; a step
	// that is not listed is answered.
	start, reveal, complete []string
	key                     string
	created                 int
	starts                  int
	reveals                 int
	completes               int
	last                    chan struct{}
}

func (l *losing) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	how, rec := l.act(r)
	l.answer(w, how, rec)
}

// act does what the platform does with the request and says what becomes of
// its answer.
func (l *losing) act(r *http.Request) (how string, rec *httptest.ResponseRecorder) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec = httptest.NewRecorder()
	take := func(list []string, n *int) {
		if *n < len(list) {
			how = list[*n]
		}
		*n++
	}
	before := false
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pairings"):
		take(l.start, &l.starts)
		raw, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		var req pairing.StartRequest
		_ = json.Unmarshal(raw, &req)
		if before = how == "429" || how == "refused"; !before && req.EnrollmentToken != "" {
			if l.created > 0 || (l.key != "" && l.key != req.PublicKey) {
				http.Error(rec, "unauthenticated", http.StatusUnauthorized)
				return "", rec
			}
			l.key = req.PublicKey
		}
	case r.Method == http.MethodPut:
		take(l.reveal, &l.reveals)
		before = how == "400" || how == "404"
		if !before && l.reveals == 1 {
			l.created++
		}
	case strings.HasSuffix(r.URL.Path, "/complete"):
		take(l.complete, &l.completes)
	}
	if !before {
		l.f.ServeHTTP(rec, r)
	}
	return how, rec
}

func (l *losing) answer(w http.ResponseWriter, how string, rec *httptest.ResponseRecorder) {
	switch how {
	case "":
		maps.Copy(w.Header(), rec.Header())
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes())
	case "closed":
		panic(http.ErrAbortHandler)
	case "cut": // half of the body, then the connection closes
		w.Header().Set("Content-Length", itoa(rec.Body.Len()))
		w.WriteHeader(rec.Code)
		_, _ = w.Write(rec.Body.Bytes()[:rec.Body.Len()/2])
		panic(http.ErrAbortHandler)
	case "timeout":
		<-l.last
	case "429":
		statusReply(http.StatusTooManyRequests, "Retry-After", "240")(w)
	case "refused", "400":
		statusReply(http.StatusBadRequest)(w)
	case "404":
		statusReply(http.StatusNotFound)(w)
	case "500":
		statusReply(http.StatusInternalServerError)(w)
	case "502":
		statusReply(http.StatusBadGateway)(w)
	default:
		l.f.t.Errorf("unknown answer %q", how)
	}
}

// sharedOpts is a daemon that enrolls a shared sensor with a single-use token.
func sharedOpts(t *testing.T, l *losing, out io.Writer) PairOptions {
	t.Helper()
	l.f, _ = newFakePlatform(t)
	l.f.instance = true
	l.last = make(chan struct{})
	srv := httptest.NewServer(l)
	t.Cleanup(func() { close(l.last); srv.Close() })
	o := opts(t, srv, out)
	o.HTTPClient = &http.Client{Transport: srv.Client().Transport, Timeout: 500 * time.Millisecond}
	o.EnrollmentToken = testToken
	o.Retry, o.RetryTransient, o.HoldOnStop = true, true, true
	waits := 0
	o.sleep = func(context.Context, time.Duration) error {
		if waits++; waits > 20 {
			return errors.New("still not paired after 20 waits")
		}
		return nil
	}
	return o
}

func wantPaired(t *testing.T, l *losing, o *PairOptions, out *bytes.Buffer) {
	t.Helper()
	id, _, err := o.Store.Load()
	if err != nil || id.Scope != pairing.ScopeInstance || l.created != 1 || !l.f.confirmed || l.f.unsigned != 0 {
		t.Fatalf("identity %+v (%v), created=%d confirmed=%v unsigned=%d\n%s", id, err, l.created, l.f.confirmed, l.f.unsigned, out)
	}
	for _, name := range []string{HoldFile, PairingFile} {
		if exists(filepath.Join(o.Store.Dir(), name)) {
			t.Fatalf("%s left after pairing\n%s", name, out)
		}
	}
	if strings.Contains(out.String(), "octe_") {
		t.Fatalf("the token was printed:\n%s", out)
	}
}

var lostWithToken = regexp.MustCompile(`(?m)^The platform's answer was lost\. Trying again with the same token until (\d\d:\d\d) UTC\.$`)

func TestPairLostStartAnswerIsRepeatedWithTheSameToken(t *testing.T) {
	for _, how := range []string{"closed", "cut", "timeout", "500", "502"} {
		t.Run(how, func(t *testing.T) {
			var out bytes.Buffer
			l := &losing{start: []string{how, how}}
			o := sharedOpts(t, l, &out)
			t0 := time.Now()
			if _, err := Pair(context.Background(), o); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			wantPaired(t, l, &o, &out)
			if l.starts != 3 {
				t.Fatalf("starts=%d", l.starts)
			}
			// Said once, with the end of the first request.
			m := lostWithToken.FindAllStringSubmatch(out.String(), -1)
			lo, hi := t0.Add(10*time.Minute).UTC().Format("15:04"), time.Now().Add(10*time.Minute).UTC().Format("15:04")
			if len(m) != 1 || (m[0][1] != lo && m[0][1] != hi) {
				t.Fatalf("lines %v, want one with %s\n%s", m, lo, out.String())
			}
		})
	}
}

// With the nonce the platform creates the sensor: a new start is refused, so
// only repeating the reveal ends in the identity.
func TestPairLostRevealAnswerIsRepeated(t *testing.T) {
	for _, how := range []string{"closed", "timeout", "500", "502"} {
		t.Run(how, func(t *testing.T) {
			var out bytes.Buffer
			l := &losing{reveal: []string{how, how}}
			o := sharedOpts(t, l, &out)
			if _, err := Pair(context.Background(), o); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			wantPaired(t, l, &o, &out)
			if l.starts != 1 || l.reveals != 3 {
				t.Fatalf("starts=%d reveals=%d", l.starts, l.reveals)
			}
			if n := len(lostWithToken.FindAllString(out.String(), -1)); n != 1 {
				t.Fatalf("said %d times:\n%s", n, out.String())
			}
		})
	}
}

// The sensor stops after the answer was lost and starts again on the same
// state directory.
func TestPairLostAnswerAndARestart(t *testing.T) {
	for _, tc := range []struct {
		name            string
		l               *losing
		starts, reveals int
	}{
		{"start", &losing{start: []string{"closed"}}, 2, 1},
		{"reveal", &losing{reveal: []string{"closed"}}, 1, 2},
		{"both", &losing{start: []string{"closed"}, reveal: []string{"closed"}}, 2, 2},
		{"confirm", &losing{complete: []string{"closed"}}, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			o := sharedOpts(t, tc.l, &out)
			for range 5 {
				run := o
				ctx, cancel := context.WithCancel(context.Background())
				run.sleep = func(_ context.Context, d time.Duration) error {
					if d > 2*time.Second { // longer than the wait between two polls
						cancel()
						return ctx.Err()
					}
					return nil
				}
				_, err := Pair(ctx, run)
				cancel()
				if err == nil {
					break
				}
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("%v\n%s", err, out.String())
				}
			}
			wantPaired(t, tc.l, &o, &out)
			if tc.l.starts != tc.starts || tc.l.reveals != tc.reveals {
				t.Fatalf("starts=%d reveals=%d\n%s", tc.l.starts, tc.l.reveals, out.String())
			}
		})
	}
}

// A 429 on a repeated start is waited out as told: no hold, no long wait.
func TestPairRateLimitedRepeatIsWaitedOut(t *testing.T) {
	var out bytes.Buffer
	l := &losing{start: []string{"closed", "429"}}
	o := sharedOpts(t, l, &out)
	var sleeps []time.Duration
	o.sleep = func(_ context.Context, d time.Duration) error {
		sleeps = append(sleeps, d)
		if exists(filepath.Join(o.Store.Dir(), HoldFile)) {
			t.Error("a hold was recorded")
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	wantPaired(t, l, &o, &out)
	if l.starts != 3 || len(sleeps) < 2 || sleeps[1] < 4*time.Minute || sleeps[1] > 6*time.Minute {
		t.Fatalf("starts=%d sleeps=%v", l.starts, sleeps)
	}
}

// A refusal, and a platform that was never reached, lose no answer.
func TestPairSaysLostOnlyWhenTheAnswerWasLost(t *testing.T) {
	var out bytes.Buffer
	o := sharedOpts(t, &losing{key: "another sensor's key"}, &out)
	o.HoldOnStop = false
	if _, err := Pair(context.Background(), o); !errors.Is(err, ErrEnrollmentRefused) || strings.Contains(out.String(), "was lost") {
		t.Fatalf("a 401: %v\n%s", err, out.String())
	}

	srv := httptest.NewServer(http.NotFoundHandler())
	o = opts(t, srv, &out)
	srv.Close()
	o.EnrollmentToken, o.RetryTransient = testToken, true
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	o.sleep = func(context.Context, time.Duration) error { cancel(); return ctx.Err() }
	if _, err := Pair(ctx, o); !errors.Is(err, context.Canceled) || strings.Contains(out.String(), "was lost") ||
		!strings.Contains(out.String(), "Retrying in ") {
		t.Fatalf("not reached: %v\n%s", err, out.String())
	}
}

// Without a token the request waits for a person: a lost reveal answer keeps
// that request, and the line names no token.
func TestPairLostRevealAnswerWithoutAToken(t *testing.T) {
	var out bytes.Buffer
	l := &losing{reveal: []string{"closed"}}
	o := sharedOpts(t, l, &out)
	l.f.instance, o.EnrollmentToken = false, ""
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if l.starts != 1 || l.reveals != 2 || !strings.Contains(out.String(), "The platform's answer was lost. Trying again until ") ||
		strings.Count(out.String(), "Fingerprint: ") != 1 {
		t.Fatalf("starts=%d reveals=%d\n%s", l.starts, l.reveals, out.String())
	}
}

// The repeat of a reveal answered "not found": the request no longer waits
// for the nonce, and its status decides (here: it was approved). Any other
// refusal, or one on the first try, ends the request and a new one starts.
func TestPairRefusedReveal(t *testing.T) {
	for _, tc := range []struct {
		name            string
		reveal          []string
		starts, reveals int
	}{
		{"repeat not found, approved", []string{"closed", "404"}, 1, 2},
		{"repeat refused", []string{"closed", "400"}, 2, 3},
		{"first refused", []string{"400"}, 2, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			l := &losing{reveal: tc.reveal}
			o := sharedOpts(t, l, &out)
			l.f.instance, o.EnrollmentToken = false, ""
			if _, err := Pair(context.Background(), o); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if l.starts != tc.starts || l.reveals != tc.reveals || !l.f.confirmed {
				t.Fatalf("starts=%d reveals=%d confirmed=%v\n%s", l.starts, l.reveals, l.f.confirmed, out.String())
			}
		})
	}
}

// The nonce reaches the disk only after the platform's signed answer to the
// start was checked, and without the token.
func TestPairSavesTheRequestBeforeTheReveal(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.tamperSignature = true
	o := opts(t, srv, io.Discard)
	if _, err := Pair(context.Background(), o); err == nil || exists(filepath.Join(o.Store.Dir(), PairingFile)) {
		t.Fatalf("saved for an answer that does not verify (%v)", err)
	}

	l := &losing{reveal: []string{"closed"}}
	o = sharedOpts(t, l, io.Discard)
	o.RetryTransient, o.HoldOnStop = false, false
	if _, err := Pair(context.Background(), o); err == nil {
		t.Fatal("the lost answer was not reported")
	}
	saved := string(readFile(t, filepath.Join(o.Store.Dir(), PairingFile)))
	if !strings.Contains(saved, `"reveal_unanswered": true`) || !strings.Contains(saved, `"sensor_nonce": "`) || strings.Contains(saved, "octe_") {
		t.Fatalf("saved:\n%s", saved)
	}
	// Running the command again finishes the same request.
	if _, err := Pair(context.Background(), o); err != nil || l.starts != 1 {
		t.Fatalf("%v starts=%d", err, l.starts)
	}
}

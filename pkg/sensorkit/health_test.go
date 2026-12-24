package sensorkit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/conformance"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/health"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
)

func healthOf(t *testing.T, dir string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := HealthCommand(append(args, "-state-dir", dir), &out, io.Discard, "sensor")
	return code, strings.TrimSpace(out.String())
}

// A running sensor reports what its heartbeats say.
func TestRun_ReportsItsHealth(t *testing.T) {
	for _, tc := range []struct {
		name   string
		before func(*conformance.FakePlatform)
		code   int
		line   string
	}{
		{"accepted", func(*conformance.FakePlatform) {}, 0, "working"},
		{"paused", func(f *conformance.FakePlatform) { f.SetPaused(true) }, 0, "working"},
		{"key refused", func(f *conformance.FakePlatform) { f.SetAPIKey("rda_another") }, 1, "refused by the platform (http_401)"},
		{"not reached", func(f *conformance.FakePlatform) { f.Close() }, 0, "platform not reached since"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := conformance.NewFakePlatform(true)
			f.SetControl(true)
			t.Cleanup(f.Close)
			opts, _, errw := baseOptions(t, f)
			k, err := New(opts)
			if err != nil {
				t.Fatal(err)
			}
			tc.before(f)
			stop := runKit(t, k)
			code, line := -1, ""
			waitFor(t, "the report", func() bool {
				code, line = healthOf(t, opts.StateDir)
				return strings.HasPrefix(line, tc.line)
			})
			if code != tc.code {
				t.Errorf("exit %d, want %d: %s", code, tc.code, line)
			}
			if live, line := healthOf(t, opts.StateDir, "--live"); live != 0 {
				t.Errorf("--live: exit %d: %s", live, line)
			}
			if err := stop(); err != nil {
				t.Error(err)
			}
			if strings.Contains(errw.String(), "health file") {
				t.Errorf("warned:\n%s", errw.String())
			}
		})
	}
}

func TestHeartbeatHealth(t *testing.T) {
	for _, tc := range []struct {
		name      string
		o         core.HeartbeatOutcome
		transport string
		state     health.State
		reason    string
	}{
		{"answered", core.HeartbeatOutcome{}, "", health.Working, ""},
		{"401", core.HeartbeatOutcome{Err: &statusErr{401}}, "", health.Refused, "http_401"},
		{"403", core.HeartbeatOutcome{Err: &statusErr{403}}, "", health.Refused, "http_403"},
		{"503", core.HeartbeatOutcome{Err: &statusErr{503}}, "", health.NotReached, ""},
		{"no answer", core.HeartbeatOutcome{Err: errors.New("dial")}, "", health.NotReached, ""},
		// Only the heartbeat passes: the sensor looks online and gets no job.
		{"identity refused", core.HeartbeatOutcome{}, client.ReasonIdentityRefused, health.Refused, "identity_refused"},
		{"paused", core.HeartbeatOutcome{Paused: true}, client.ReasonIdentityRefused, health.Working, ""},
		{"shared sensor", core.HeartbeatOutcome{}, client.ReasonSharedSensor, health.Working, ""},
		{"an older platform", core.HeartbeatOutcome{}, client.ReasonPlatformWithoutV3, health.Working, ""},
	} {
		if state, reason := heartbeatHealth(tc.o, tc.transport); state != tc.state || reason != tc.reason {
			t.Errorf("%s: %s %q, want %s %q", tc.name, state, reason, tc.state, tc.reason)
		}
	}
}

// A sensor whose token is refused while it pairs stays up on hold: refused,
// and not a reason to restart it.
func TestNew_ReportsARefusedPairing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	k := &Kit{errw: io.Discard}
	k.s.stateDir = t.TempDir()
	k.health = k.newHealth()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err := identity.Pair(ctx, identity.PairOptions{BaseURL: srv.URL, Store: identity.NewStore(k.s.stateDir), HTTPClient: srv.Client(),
		EnrollmentToken: "octe_" + strings.Repeat("a", 49), RetryTransient: true, HoldOnStop: true, Out: io.Discard, OnWait: k.pairingHealth})
	if err == nil {
		t.Fatal("paired")
	}
	if code, line := healthOf(t, k.s.stateDir); code != 1 || !strings.HasPrefix(line, "refused by the platform (pairing)") {
		t.Fatalf("exit %d: %s", code, line)
	}
	if code, line := healthOf(t, k.s.stateDir, "--live"); code != 0 {
		t.Fatalf("--live: exit %d: %s", code, line)
	}
}

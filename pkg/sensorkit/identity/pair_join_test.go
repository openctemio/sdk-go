package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

func refuseWith(status int, name protov2.ProblemType) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", protov2.MediaTypeProblem)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"type":"https://openctem.io/problems/sensor/` + string(name) + `","title":"t"}`))
	}
}

// The start names the organization of the install command, and the host's
// screen shows it.
func TestPair_NamesItsOrganization(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	o.Organization = "acme"
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.lastOrg != "acme" || !strings.Contains(out.String(), "Organization: acme") {
		t.Fatalf("start named %q; output %q", f.lastOrg, out.String())
	}
}

// An enrollment token already names the organization: the platform refuses
// a start that carries both, so the sensor sends the token alone.
func TestPair_TokenGoesWithoutOrganization(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	o.Organization, o.EnrollmentToken, o.OrganizationEnrollment = "acme", "octe_x", true
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.lastToken != "octe_x" || f.lastOrg != "" {
		t.Fatalf("token %q organization %q", f.lastToken, f.lastOrg)
	}
}

// A platform with another key than the command's is refused before the
// nonce is revealed, nothing is saved, and the sentence says what happened.
func TestPair_AnotherPlatformThanTheCommandNames(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	o.Organization = "acme"
	o.PlatformKeyPin = sensorsig.Thumbprint(ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32)).Public().(ed25519.PublicKey))
	_, err := Pair(context.Background(), o)
	if !errors.Is(err, pairing.ErrPlatformKeyPin) || !strings.Contains(err.Error(), "not the platform the install command was made for") {
		t.Fatalf("err = %v", err)
	}
	if f.revealed != nil || o.Store.hasIdentity() {
		t.Fatal("the sensor went on with another platform")
	}
	if !holdable(err) {
		t.Fatal("a restart loop would ask the wrong platform again and again")
	}
}

func TestPair_RefusalsSayWhatToDo(t *testing.T) {
	for _, c := range []struct {
		name, org, says string
		reply           func(http.ResponseWriter)
		is              error
	}{
		{"several organizations, none named", "", "Copy the install command from the console of yours",
			refuseWith(http.StatusForbidden, "pairing-organization-required"), ErrOrganizationRequired},
		{"a platform from before join values", "acme", "too old for this install command",
			refuseWith(http.StatusBadRequest, protov2.ProblemInvalidRequest), ErrPlatformTooOldForJoin},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, srv := newFakePlatform(t)
			f.startReplies = []func(http.ResponseWriter){c.reply}
			var out bytes.Buffer
			o := opts(t, srv, &out)
			o.Organization = c.org
			_, err := Pair(context.Background(), o)
			if !errors.Is(err, c.is) || !strings.Contains(err.Error(), c.says) {
				t.Fatalf("err = %v", err)
			}
			if f.starts != 1 {
				t.Fatalf("%d starts: retried without the organization?", f.starts)
			}
			if classifyPairError(err, false) != pairWait {
				t.Fatal("a daemon must wait, not exit into a restart loop")
			}
		})
	}
}

// A request saved for one organization is not resumed by a command of
// another.
func TestPair_ResumesOnlyItsOrganization(t *testing.T) {
	for _, c := range []struct {
		now    string
		starts int
	}{{"acme", 1}, {"other", 2}} {
		f, srv := newFakePlatform(t)
		f.finalStatus = pairing.StatusPending
		var out bytes.Buffer
		o := opts(t, srv, &out)
		o.Organization = "acme"
		ctx, cancel := context.WithCancel(context.Background())
		polls := 0
		o.sleep = func(context.Context, time.Duration) error {
			if polls++; polls > 2 {
				cancel()
				return context.Canceled
			}
			return nil
		}
		// The host stops while the sensor waits for its approval.
		if _, err := Pair(ctx, o); err == nil {
			t.Fatal("paired without an approval")
		}
		f.mu.Lock()
		f.finalStatus, f.status = pairing.StatusApproved, pairing.StatusPending
		f.mu.Unlock()
		o.Organization = c.now
		o.sleep = func(context.Context, time.Duration) error { return nil }
		if _, err := Pair(context.Background(), o); err != nil {
			t.Fatal(err)
		}
		if f.starts != c.starts {
			t.Errorf("command of %s: %d starts, want %d", c.now, f.starts, c.starts)
		}
	}
}

package sensorkit

import (
	"crypto/ed25519"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

const fakeV3 = "/api/v3/sensor"

// v3RefusingPlatform offers protocol v3 to everybody on its hello and
// refuses the sensor on it, as a platform does with a shared sensor.
func v3RefusingPlatform(t *testing.T) (url string, calls func() []string) {
	t.Helper()
	var mu sync.Mutex
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, fakeV3):
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"code":"permission_denied","message":"scope denied"}`)
		case strings.HasSuffix(r.URL.Path, "/hello"):
			_, _ = io.WriteString(w, `{"protocol":2,"features":["manifest"],"transport_v3":{"https_path":"`+fakeV3+`"}}`)
		default:
			_, _ = io.WriteString(w, `{}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), seen...) }
}

func pairedKit(t *testing.T, url string, id *identity.Identity) *Kit {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sensorsig.NewSigner(priv)
	if err != nil {
		t.Fatal(err)
	}
	k := &Kit{out: io.Discard, errw: io.Discard, client: client.New(&client.Config{BaseURL: url, Signer: signer, SensorID: id.SensorID, Timeout: 5 * time.Second})}
	k.s.signer, k.s.identity = signer, id
	return k
}

// A shared sensor of the instance works over protocol v2 whatever the
// platform offers: v3 is for sensors of an organization. An organization's
// sensor that v3 refuses still sends nothing over a weaker transport.
func TestSharedSensorStaysOnV2(t *testing.T) {
	for _, tc := range []struct {
		name      string
		id        *identity.Identity
		transport string
		works     bool
		reason    string
	}{
		{"shared", &identity.Identity{SensorID: "s1", Scope: pairing.ScopeInstance}, "", true, client.ReasonSharedSensor},
		{"shared, auto", &identity.Identity{SensorID: "s1", Scope: pairing.ScopeInstance}, "auto", true, client.ReasonSharedSensor},
		{"shared, v2 set by hand", &identity.Identity{SensorID: "s1", Scope: pairing.ScopeInstance}, "v2", true, client.ReasonSharedSensor},
		{"organization", &identity.Identity{SensorID: "s1", TenantID: "t1"}, "", false, client.ReasonIdentityRefused},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvTransport, tc.transport)
			url, calls := v3RefusingPlatform(t)
			k := pairedKit(t, url, tc.id)
			if err := k.enableTransportV3(); err != nil {
				t.Fatal(err)
			}
			k.startTransport(t.Context(), nil)
			if st := k.client.TransportStatus(); st.Binding != client.BindingV2 || st.FallbackReason != tc.reason {
				t.Errorf("transport %s (%s), want v2 (%s)", st.Binding, st.FallbackReason, tc.reason)
			}
			_, err := k.client.PutManifest(t.Context(), &core.Manifest{})
			if (err == nil) != tc.works {
				t.Errorf("manifest: %v, want accepted %t", err, tc.works)
			}
			asked := false
			for _, p := range calls() {
				asked = asked || strings.HasPrefix(p, fakeV3)
			}
			if asked == tc.works {
				t.Errorf("asked protocol v3: %t (%v)", asked, calls())
			}
		})
	}
}

// A v3 transport set by hand on a shared sensor can never work: it stops at
// start and says what to do.
func TestSharedSensorRefusesAV3Transport(t *testing.T) {
	for _, mode := range []string{"grpc", "https"} {
		t.Setenv(EnvTransport, mode)
		k := pairedKit(t, "http://127.0.0.1:1", &identity.Identity{SensorID: "s1", Scope: pairing.ScopeInstance})
		err := k.enableTransportV3()
		if err == nil || ExitCode(err) != ExitUsage || !strings.Contains(err.Error(), EnvTransport+"="+mode) || !strings.Contains(err.Error(), "shared sensor") {
			t.Errorf("%s: err = %v, want a usage error that names the setting", mode, err)
		}
	}
	t.Setenv(EnvTransport, "https")
	if err := pairedKit(t, "http://127.0.0.1:1", &identity.Identity{SensorID: "s1", TenantID: "t1"}).enableTransportV3(); err != nil {
		t.Errorf("an organization's sensor: %v", err)
	}
}

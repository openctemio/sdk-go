package sensorkit

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/contract/ctlookup"
	"github.com/openctemio/contract/dnsposture"
)

// Like CT lookups: on by default on a shared sensor with a pinned
// job-signing key, never on an organization's sensor.
func TestServeDNSPosture(t *testing.T) {
	t.Setenv(EnvDNSResolver, "192.0.2.53")
	for _, tc := range []struct {
		name, env      string
		shared, pinned bool
		on, usage      bool
	}{
		{"default", "", true, true, true, false},
		{"off", "0", true, true, false, false},
		{"required", "1", true, true, true, false},
		{"organization's sensor", "", false, true, false, false},
		{"no pinned key", "auto", true, false, false, false},
		{"required on an organization's sensor", "1", false, true, false, true},
		{"unknown value", "yes", true, true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(EnvDNSPosture, tc.env)
			k := relayKit(t, tc.shared, tc.pinned)
			on, err := k.ServeDNSPosture()
			if on != tc.on || (err != nil) != tc.usage || slices.Contains(reported(k), dnsposture.Capability) != tc.on {
				t.Fatalf("on %v, %v, reports %v", on, err, reported(k))
			}
		})
	}
	t.Setenv(EnvDNSPosture, "")
	t.Setenv(EnvDNSResolver, "dns.example.com")
	if _, err := relayKit(t, true, true).ServeDNSPosture(); err == nil {
		t.Fatal("a resolver by name accepted")
	}
}

// A host without a usable resolver keeps its sensor: only what the operator
// asked for is a usage error.
func TestServeDNSPostureWithoutAResolver(t *testing.T) {
	dir := t.TempDir()
	empty := filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(empty, []byte("search example.com\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := hostResolvConf
	t.Cleanup(func() { hostResolvConf = old })
	for _, conf := range []string{empty, filepath.Join(dir, "missing")} {
		hostResolvConf = conf
		for _, tc := range []struct {
			name, env, resolver string
			usage               bool
		}{
			{"unset", "", "", false},
			{"auto", "auto", "", false},
			{"required", "1", "", true},
			{"a wrong resolver", "", "dns.example.com", true},
		} {
			t.Run(filepath.Base(conf)+"/"+tc.name, func(t *testing.T) {
				t.Setenv(EnvDNSPosture, tc.env)
				t.Setenv(EnvDNSResolver, tc.resolver)
				k := relayKit(t, true, true)
				var errw bytes.Buffer
				k.errw = &errw
				on, err := k.ServeDNSPosture()
				if on || (err != nil) != tc.usage || slices.Contains(reported(k), dnsposture.Capability) || len(k.lookupServices()) != 0 {
					t.Fatalf("on %v, %v, reports %v", on, err, reported(k))
				}
				if said := strings.Count(errw.String(), "DNS posture lookups: off"); (said == 1) == tc.usage || said > 1 {
					t.Fatalf("said %q", errw.String())
				}
			})
		}
	}
}

// The platform hands a sensor the next job of any capability it reports, so
// one runner knows every service, and one poller runs per service: a slow
// DNS job does not make a CT job wait.
func TestLookupServicesShareTheRunner(t *testing.T) {
	t.Setenv(EnvDNSResolver, "192.0.2.53")
	k := relayKit(t, true, true)
	if got := k.lookupServices(); len(got) != 0 {
		t.Fatalf("services before any is served: %v", got)
	}
	if on, err := k.ServeCTLookup(); !on || err != nil {
		t.Fatal(err)
	}
	if on, err := k.ServeDNSPosture(); !on || err != nil {
		t.Fatal(err)
	}
	got := k.lookupServices()
	if len(got) != 2 || got[ctlookup.Capability].Tool != ctlookup.Tool || got[dnsposture.Capability].Tool != dnsposture.Tool {
		t.Fatalf("services %v", got)
	}
}

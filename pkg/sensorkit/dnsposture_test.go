package sensorkit

import (
	"slices"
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

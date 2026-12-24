package sensorkit

// DNS posture lookups (capability check.dns_posture@1): the platform asks a
// platform-owned shared sensor for the DNS facts of one registrable domain
// per signed lookup job, on behalf of one organization. A shared sensor with
// a pinned job-signing key serves them by default; the host operator turns
// it off with SENSOR_DNS_POSTURE=0 and picks the resolver.

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/openctemio/contract/ctlookup"
	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/sdk-go/pkg/dnsposture"
	"github.com/openctemio/sdk-go/pkg/lookupjob"
)

// Environment of the DNS posture lookups.
const (
	// EnvDNSPosture: unset or "auto" serves them on a shared sensor with a
	// pinned job-signing key (off on any other sensor); "0" turns them off;
	// "1" requires them (a usage error on a sensor that cannot).
	EnvDNSPosture = "SENSOR_DNS_POSTURE"
	// EnvDNSResolver lists the recursive resolvers to ask (addresses,
	// comma separated, the first one first). Unset: the host's own.
	EnvDNSResolver = "SENSOR_DNS_RESOLVER"
)

// hostResolvConf is where the host's resolvers are read (tests).
var hostResolvConf = "/etc/resolv.conf"

// ServeDNSPosture makes the kit answer DNS posture lookup jobs and report
// check.dns_posture@1 when it can (the same rule as CT lookups). A host whose
// resolver cannot be read is a usage error only when the operator asked for
// the lookups or named a resolver. It reports whether they are on. Call
// before Run.
func (k *Kit) ServeDNSPosture() (bool, error) {
	required, off, err := lookupSwitch(EnvDNSPosture, "DNS posture lookups")
	if err != nil || off {
		return false, err
	}
	if why := k.lookupBlocker("DNS posture lookups"); why != "" {
		if required {
			return false, usageError(fmt.Errorf("%s=1: %s", EnvDNSPosture, why))
		}
		return false, nil
	}
	cfg := dnsposture.Config{ResolvConf: hostResolvConf}
	if v := strings.TrimSpace(os.Getenv(EnvDNSResolver)); v != "" {
		cfg.Resolvers = strings.Split(v, ",")
	}
	c, err := dnsposture.New(cfg)
	switch {
	case err == nil:
	case len(cfg.Resolvers) > 0:
		return false, usageError(fmt.Errorf("%s: %w", EnvDNSResolver, err))
	case required:
		return false, usageError(fmt.Errorf("%s=1: %w", EnvDNSPosture, err))
	default:
		// Nobody asked for the lookups: a host without a resolver the sensor
		// can read keeps its sensor.
		_, _ = fmt.Fprintf(k.errw, "  DNS posture lookups: off (%v; set %s to turn them on)\n", err, EnvDNSResolver)
		return false, nil
	}
	k.dnsPosture = c
	k.Tools().AddCapabilities(contract.Capability)
	return true, nil
}

// lookupSwitch reads the on, off, auto setting of a lookup capability.
func lookupSwitch(env, what string) (required, off bool, err error) {
	switch v := strings.TrimSpace(os.Getenv(env)); v {
	case "0":
		return false, true, nil
	case "", "auto":
		return false, false, nil
	case "1":
		return true, false, nil
	default:
		return false, false, usageError(fmt.Errorf("%s=%q is not recognized: leave it unset (a shared sensor answers the platform's %s), 0 to turn them off, or 1 to require them", env, v, what))
	}
}

// lookupBlocker says why this sensor cannot answer lookup jobs ("" when it
// can).
func (k *Kit) lookupBlocker(what string) string {
	switch why := k.feedRelayBlocker(); {
	case why == "":
		return ""
	case !k.s.shared:
		return "only a shared (platform) sensor answers " + what + "; an organization's sensor never does"
	default:
		return strings.Replace(why, "the feed relay", what, 1)
	}
}

// lookupServices are the lookup capabilities this sensor serves.
func (k *Kit) lookupServices() map[string]lookupjob.Service {
	out := map[string]lookupjob.Service{}
	if k.ctLookup != nil {
		out[ctlookup.Capability] = lookupjob.Service{Tool: ctlookup.Tool, Run: k.ctLookup.Job}
	}
	if k.dnsPosture != nil {
		out[contract.Capability] = lookupjob.Service{Tool: contract.Tool, Run: k.dnsPosture.Job}
	}
	return out
}

// startLookups answers lookup jobs until ctx ends (no-op when none is
// served). The platform hands out the next job of any capability the sensor
// reports, so every poller knows all of them; there is one poller per
// capability, so a slow job of one does not make the other wait.
func (k *Kit) startLookups(ctx context.Context) {
	services := k.lookupServices()
	if len(services) == 0 {
		return
	}
	r, err := lookupjob.New(lookupjob.Config{
		Platform: k.client, Verifier: k.s.jobs, Services: services,
		Gate: k.sensor.AuthGate(), KeyHint: k.client.APIKeyHint(),
		Logf: func(format string, args ...any) { _, _ = fmt.Fprintf(k.errw, format+"\n", args...) },
	})
	if err != nil {
		_, _ = fmt.Fprintf(k.errw, "Lookup jobs off: %v\n", err)
		return
	}
	if k.ctLookup != nil {
		_, _ = fmt.Fprintf(k.out, "  CT lookups: on (%s)\n", ctlookup.Capability)
	}
	if k.dnsPosture != nil {
		_, _ = fmt.Fprintf(k.out, "  DNS posture lookups: on (%s, resolver %s)\n", contract.Capability, strings.Join(k.dnsPosture.Resolvers(), ", "))
	}
	for range services {
		go r.Run(ctx)
	}
}

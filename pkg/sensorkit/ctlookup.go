package sensorkit

// CT lookups (capability lookup.ct@1): the platform makes no request to a
// Certificate Transparency source itself; it asks a platform-owned shared
// sensor with internet access, one root domain per signed lookup job, on
// behalf of one organization. A shared sensor with a pinned job-signing key
// serves them by default; the host operator turns it off with
// SENSOR_CT_LOOKUP=0. The sources are crt.sh, then Cert Spotter; a host
// operator may point either at a mirror (an https URL of the host's own
// setting, never the platform's) and give a Cert Spotter key.

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/openctemio/contract/ctlookup"
	"github.com/openctemio/sdk-go/pkg/ctlog"
	"github.com/openctemio/sdk-go/pkg/httpsec"
)

// Environment of the CT lookups.
const (
	// EnvCTLookup: unset or "auto" serves CT lookups on a shared sensor
	// with a pinned job-signing key (off on any other sensor); "0" turns
	// them off; "1" requires them (a usage error on a sensor that cannot).
	EnvCTLookup = "SENSOR_CT_LOOKUP"
	// EnvCTCRTSHURL and EnvCTCertSpotterURL replace the public sources
	// (https base URLs, a mirror for example). EnvCTCertSpotterURL "off"
	// turns the Cert Spotter fallback off.
	EnvCTCRTSHURL       = "SENSOR_CT_CRTSH_URL"
	EnvCTCertSpotterURL = "SENSOR_CT_CERTSPOTTER_URL"
	// EnvCTCertSpotterKey is the operator's Cert Spotter key (optional; the
	// free unauthenticated quota without it). EnvCTCertSpotterKeyFile
	// names a file holding it instead.
	EnvCTCertSpotterKey     = "SENSOR_CT_CERTSPOTTER_KEY"
	EnvCTCertSpotterKeyFile = "SENSOR_CT_CERTSPOTTER_KEY_FILE"
)

// ServeCTLookup makes the kit answer CT lookup jobs and report
// ctlookup.Capability when it can: a shared sensor connected to a platform
// whose job-signing key or root is pinned (the same rule as the feed
// relay). It reports whether CT lookups are on. Call before Run.
func (k *Kit) ServeCTLookup() (bool, error) {
	required, off, err := lookupSwitch(EnvCTLookup, "CT lookups")
	if err != nil || off {
		return false, err
	}
	if why := k.lookupBlocker("CT lookups"); why != "" {
		if required {
			return false, usageError(fmt.Errorf("%s=1: %s", EnvCTLookup, why))
		}
		return false, nil
	}
	cfg, err := ctLookupConfigFromEnv()
	if err != nil {
		return false, usageError(err)
	}
	c, err := ctlog.New(cfg)
	if err != nil {
		return false, usageError(err)
	}
	k.ctLookup = c
	k.Tools().AddCapabilities(ctlookup.Capability)
	return true, nil
}

// ctLookupConfigFromEnv reads the host's CT source settings.
func ctLookupConfigFromEnv() (ctlog.Config, error) {
	cfg := ctlog.Config{HTTP: httpsec.SafeHTTPClientWith(ctlog.DefaultTimeout, ctlog.DefaultHeaderTimeout), UserAgent: "openctem-sensor-ctlog"}
	if v := strings.TrimSpace(os.Getenv(EnvCTCRTSHURL)); v != "" {
		if err := httpsURL(v); err != nil {
			return cfg, fmt.Errorf("%s: %w", EnvCTCRTSHURL, err)
		}
		cfg.CRTSHURL = v
	}
	switch v := strings.TrimSpace(os.Getenv(EnvCTCertSpotterURL)); v {
	case "":
	case "off":
		cfg.CertSpotterOff = true
	default:
		if err := httpsURL(v); err != nil {
			return cfg, fmt.Errorf("%s: %w", EnvCTCertSpotterURL, err)
		}
		cfg.CertSpotterURL = v
	}
	key := strings.TrimSpace(os.Getenv(EnvCTCertSpotterKey))
	if f := strings.TrimSpace(os.Getenv(EnvCTCertSpotterKeyFile)); f != "" {
		b, err := os.ReadFile(f) // #nosec G304 -- the host operator's own file setting
		if err != nil {
			return cfg, fmt.Errorf("%s: %w", EnvCTCertSpotterKeyFile, err)
		}
		key = strings.TrimSpace(string(b))
	}
	if strings.ContainsAny(key, " \t\r\n") || len(key) > 256 {
		return cfg, fmt.Errorf("%s: not a Cert Spotter key", EnvCTCertSpotterKey)
	}
	if key != "" {
		cfg.CertSpotterKey = func() string { return key }
	}
	return cfg, nil
}

func httpsURL(v string) error {
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q is not an https base URL without credentials, query or fragment", v)
	}
	return nil
}

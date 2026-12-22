package sensorkit

import (
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/jobsig"
	"github.com/openctemio/sdk-go/pkg/sensorkit/identity"
	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

// JoinAnchors are the trust anchors a sensor's own settings name, as given
// ("" when not set).
type JoinAnchors struct {
	PlatformKey    string // SENSOR_PLATFORM_KEY
	JobSigningRoot string // SENSOR_JOB_SIGNING_ROOT
	CASHA256       string // SENSOR_CA_SHA256
	CAFingerprint  string // SENSOR_CA_FINGERPRINT
}

// ResolveJoin reads a join value (SENSOR_JOIN; "" is nil) and holds it
// against the anchors set beside it: a setting that names something else
// than the value is an error naming it, so a sensor never picks one of two
// answers by itself.
func ResolveJoin(value string, set JoinAnchors) (*pairing.Join, error) {
	if strings.TrimSpace(value) == "" {
		return nil, nil
	}
	j, err := pairing.ParseJoin(value)
	if err != nil {
		return nil, usageError(err)
	}
	if k := strings.TrimPrefix(strings.TrimSpace(set.PlatformKey), "SHA256:"); k != "" && k != j.PlatformKey {
		return nil, joinConflict(EnvPlatformKey)
	}
	if set.JobSigningRoot != "" {
		root, err := jobsig.ParseRoot(set.JobSigningRoot)
		if err != nil {
			return nil, usageError(fmt.Errorf("%s: %w", EnvJobSigningRoot, err))
		}
		if j.JobSigningRoot != "" && root != j.JobSigningRoot {
			return nil, joinConflict(EnvJobSigningRoot)
		}
	}
	if len(j.CASHA256) == 0 {
		return j, nil
	}
	for name, v := range map[string]string{EnvCASHA256: set.CASHA256, EnvCAFingerprint: set.CAFingerprint} {
		if v == "" {
			continue
		}
		pins, err := ParseCAPins(v)
		if err != nil {
			return nil, usageError(fmt.Errorf("%s: %w", name, err))
		}
		for _, p := range pins {
			if !slices.Contains(j.CASHA256, fmt.Sprintf("%x", p)) {
				return nil, joinConflict(name)
			}
		}
	}
	return j, nil
}

func joinConflict(name string) error {
	return usageError(fmt.Errorf("%s and the join value (--join or SENSOR_JOIN) name different platforms. Unset %s, or copy the whole command again", name, name))
}

// validJoin validates SENSOR_JOIN for the settings report.
func validJoin(v string) error {
	_, err := pairing.ParseJoin(v)
	return err
}

// resolveJoin reads the kit's join value next to its other settings.
func (k *Kit) resolveJoin() error {
	root, _, err := settingValue(k.opts.JobSigningRoot, EnvJobSigningRoot)
	if err != nil {
		return err
	}
	j, err := ResolveJoin(envOr(k.opts.Join, EnvJoin), JoinAnchors{PlatformKey: envOr(k.opts.PlatformKey, EnvPlatformKey),
		JobSigningRoot: root, CASHA256: envOr("", EnvCASHA256), CAFingerprint: envOr(k.opts.CAFingerprint, EnvCAFingerprint)})
	if err != nil {
		return err
	}
	k.join = j
	noteJoinIgnored(k.errw, j)
	return nil
}

func noteJoinIgnored(w io.Writer, j *pairing.Join) {
	if j != nil && j.Ignored > 0 {
		_, _ = fmt.Fprintln(w, "Note: the join value (--join or SENSOR_JOIN) says something this sensor release does not know; it is left out.")
	}
}

// TrustJoinCA makes the platform's private CA that the join value names
// usable for platform requests: fetched from the platform, trusted only
// when it matches a fingerprint and signs the chain the platform presents.
// It is what a sensor does at start; a command that contacts the platform
// before that (pair) calls it itself.
func TrustJoinCA(apiURL, stateDir string, j *pairing.Join, out io.Writer) error {
	if j == nil || len(j.CASHA256) == 0 || len(httpsec.APIPinnedCA()) > 0 {
		return nil
	}
	pins, err := ParseCAPins(strings.Join(j.CASHA256, ","))
	if err != nil {
		return errors.Join(pairing.ErrJoinDamaged, err)
	}
	trustPlatformCA(apiURL, stateDir, pins, out)
	return nil
}

// withJoin adds what the join value says to a first pairing. ResolveJoin
// made sure it does not contradict what is already there.
func (k *Kit) withJoin(o identity.PairOptions) identity.PairOptions {
	if k.join == nil {
		return o
	}
	o.Organization = k.join.Organization
	o.PlatformKeyPin = firstNonEmpty(o.PlatformKeyPin, k.join.PlatformKey)
	o.JobSigningRoot = firstNonEmpty(o.JobSigningRoot, k.join.JobSigningRoot)
	return o
}

package identity

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
)

// HoldFile keeps a pairing stop in the state directory (research/468 D8):
// a refused enrollment token, an answer without a valid platform signature,
// or a platform that does not sign pairing answers. A restart honors it, so
// a sensor in a restart loop does not call the platform again before it
// ends.
const HoldFile = "pairing-hold.json"

// The hold after the first stop, doubling with each stop in a row up to
// holdMax.
const (
	holdMin = 15 * time.Minute
	holdMax = 6 * time.Hour
)

// earlyWaits are the waits after the first refusals of an instance token,
// before the hold. The installer that generates the token registers it with
// the platform and starts the sensor side by side, so the sensor can come
// first. The platform gives one answer for an unknown, expired, used and
// revoked token on purpose, so a dead token costs these tries too.
//
// Two, not more: the platform allows three starts at once per token and then
// one in 12 minutes (10 at once and 60 an hour per address). With the first
// start this is the whole allowance, and holdMin earns the next one. More
// tries would only be rate limited, and would delay the sensor when the token
// is there at last.
var earlyWaits = [...]struct{ least, spread time.Duration }{
	{15 * time.Second, 15 * time.Second},
	{150 * time.Second, 90 * time.Second},
}

// Hold is a pairing stop kept across restarts.
type Hold struct {
	// Until is when pairing may be tried again.
	Until time.Time `json:"until"`
	// Reason is the stop, as printed to the operator (no secret: the
	// errors name no token or key).
	Reason string `json:"reason"`
	// Inputs identifies the settings the stop happened with (a digest of
	// the platform URL, the enrollment token, the pairing code and the
	// join value's parts, never the values): new settings start pairing at once.
	Inputs string `json:"inputs"`
	// Stops is the number of stops in a row (the next hold doubles).
	Stops int `json:"stops"`
	// Early is the number of earlyWaits used up with these settings, kept so
	// that restarts do not start them again.
	Early int `json:"early,omitempty"`
}

func (s *Store) holdPath() string { return filepath.Join(s.dir, HoldFile) }

// LoadHold returns the pairing hold, or nil when there is none (a
// malformed file is treated as absent).
func (s *Store) LoadHold() (*Hold, error) {
	if err := s.Check(); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(s.holdPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("identity: read %s: %w", s.holdPath(), err)
	}
	var h Hold
	if json.Unmarshal(b, &h) != nil || h.Until.IsZero() {
		return nil, nil
	}
	return &h, nil
}

// SaveHold records the hold (0600, atomically).
func (s *Store) SaveHold(h *Hold) error {
	if err := s.ensureDir(); err != nil {
		return err
	}
	b, err := json.MarshalIndent(h, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(s.holdPath(), append(b, '\n'))
}

// ClearHold removes the hold.
func (s *Store) ClearHold() {
	_ = os.Remove(s.holdPath())
}

// holdInputs is the digest of the settings a stop happened with.
func holdInputs(o *PairOptions) string {
	h := sha256.New()
	for _, v := range []string{"openctem/pairing-hold/v1", strings.TrimRight(o.BaseURL, "/"), o.EnrollmentToken, o.Code, o.RepairSensorID} {
		h.Write([]byte(v))
		h.Write([]byte{0})
	}
	// Added later: left out when empty, so a hold of an older release still
	// counts.
	for _, v := range []string{o.Organization, o.PlatformKeyPin, o.JobSigningRoot} {
		if v != "" {
			h.Write([]byte(v))
			h.Write([]byte{1})
		}
	}
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// holdable reports whether err is a stop that holds pairing: retrying
// soon cannot change it, and a restart loop would only hammer the
// platform.
func holdable(err error) bool {
	return errors.Is(err, ErrEnrollmentRefused) || errors.Is(err, errGrant) || errors.Is(err, ErrTLSAnchorMismatch) ||
		errors.Is(err, ErrPlatformUnsignedPairing) || errors.Is(err, pairing.ErrPlatformKeyPin) ||
		errors.Is(err, ErrJobSigningRootMismatch)
}

// retrySoon reports whether err may be a token the platform does not know
// yet: a refused instance token of a sensor that has no identity. An
// organization token exists before a person can copy it, and a fleet can share
// one, so it holds at once.
func retrySoon(o *PairOptions, err error) bool {
	return errors.Is(err, ErrEnrollmentRefused) && o.EnrollmentToken != "" && !o.OrganizationEnrollment && !o.Store.hasIdentity()
}

// nextEarlyHold is the next of the earlyWaits, or nil when they are used up
// or a hold with the same settings followed them.
func nextEarlyHold(prev *Hold, inputs string, now time.Time, reason string, rnd func(int64) int64) *Hold {
	used := 0
	if prev != nil && prev.Inputs == inputs {
		if prev.Stops > 0 || prev.Early < 0 || prev.Early >= len(earlyWaits) {
			return nil
		}
		used = prev.Early
	}
	w := earlyWaits[used]
	return &Hold{Until: now.Add(w.least + time.Duration(rnd(int64(w.spread)+1))), Reason: reason, Inputs: inputs, Early: used + 1}
}

// nextHold is the hold after a stop: holdMin, doubled for each earlier stop
// with the same settings, up to holdMax.
func nextHold(prev *Hold, inputs string, now time.Time, reason string) *Hold {
	stops, early := 1, 0
	if prev != nil && prev.Inputs == inputs {
		stops, early = prev.Stops+1, prev.Early
	}
	d := holdMin
	for i := 1; i < stops && d < holdMax; i++ {
		d *= 2
	}
	return &Hold{Until: now.Add(min(d, holdMax)), Reason: reason, Inputs: inputs, Stops: stops, Early: early}
}

// waitHold waits out a hold kept by an earlier run with the same settings,
// without calling the platform. A hold for other settings is removed.
func waitHold(ctx context.Context, o *PairOptions) error {
	h, err := o.Store.LoadHold()
	if err != nil || h == nil {
		return err
	}
	if h.Inputs != holdInputs(o) {
		o.Store.ClearHold()
		return nil
	}
	left := time.Until(h.Until)
	if left <= 0 {
		return nil
	}
	_, _ = fmt.Fprintf(o.Out, "Pairing is on hold until %s: %s\nA restart does not try sooner. Fix the cause, then change the setting "+
		"(a new enrollment token or pairing code) to try at once, or remove %s.\n",
		h.Until.UTC().Format(time.RFC3339), h.Reason, filepath.Join(o.Store.Dir(), HoldFile))
	o.wait = PairRefused
	return o.sleep(ctx, left)
}

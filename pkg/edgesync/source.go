// Package edgesync is the sensor-side core of sync-feed/v1 (contract module
// syncfeed): an edge outside a customer network observes the public attack
// surface inside the scope the platform signed, and hands sealed pages of
// CTIS reports to the platform through a mailbox (pkg/mailbox), with no port
// open on either side.
//
// Three roles, one package:
//
//   - a Source adapter produces observations. The sensor's own tools are one
//     adapter; an adapter for another attack-surface product calls that
//     product's API (its credentials stay on the host that runs the
//     adapter) and maps its objects to CTIS. The platform never knows which.
//   - the Edge turns a Source's batches into signed, sealed, chained pages,
//     after dropping everything outside the signed scope and every internal
//     address or name; it reads scope documents and pairs with one code.
//   - Ferry is the relay sensor's part inside the network: it moves sealed
//     objects between the mailbox and the platform and holds no link key.
//
// Stability: Experimental (docs/STABILITY.md).
package edgesync

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"

	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
)

// Manifest describes a source adapter. The console renders ConfigSchema as
// a form, so a new adapter needs no console code.
type Manifest struct {
	// ID is the adapter id: lower-case letters, digits, '.', '_', '-'
	// ("openctem.sensor", "acme.asm").
	ID string `json:"id"`
	// Name is the display name.
	Name string `json:"name"`
	// Version is the adapter version.
	Version string `json:"version"`
	// Emits lists what the adapter reports: CTIS asset types and "finding".
	Emits []string `json:"emits"`
	// Capabilities lists the contract capabilities the adapter performs
	// (capability ids at major 1, one kind of act each).
	Capabilities []string `json:"capabilities"`
	// ConfigSchema is a JSON Schema of the adapter's settings (secrets are
	// marked "writeOnly" and read from the host, never from the platform).
	ConfigSchema json.RawMessage `json:"config_schema,omitempty"`
	// RateLimit is the adapter's own pace toward the systems it calls.
	RateLimit RateLimit `json:"rate_limit"`
	// Label is the provenance label the console shows on every record.
	Label string `json:"label"`
}

// RateLimit is a pace.
type RateLimit struct {
	PerSecond float64 `json:"per_second"`
	Burst     int     `json:"burst"`
}

// Run is what a pull may do.
type Run struct {
	// Scope is the signed scope document in force.
	Scope *syncfeed.Scope
	// Active is false when active checks are not allowed now (no active
	// plan, or the scope document expired): the adapter only reads.
	Active bool
	// Snapshot asks for the full picture instead of changes since the
	// cursor (the platform asked to resync).
	Snapshot bool
}

// Batch is one pull's observations.
type Batch struct {
	Reports []*ctis.Report
	// Gone lists items the source stopped seeing ("not seen", never
	// "fixed").
	Gone []syncfeed.Gone
	// Complete marks the last batch of a snapshot.
	Complete bool
}

// Source is a source adapter.
type Source interface {
	// Describe returns the manifest.
	Describe() Manifest
	// Pull returns observations after cursor (nil: from the start) and the
	// cursor to continue from. A source works only inside run.Scope; the
	// Edge drops anything else anyway and counts it.
	Pull(ctx context.Context, run Run, cursor []byte) (Batch, []byte, error)
}

var (
	idRe      = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	versionRe = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,64}$`)
	capRe     = regexp.MustCompile(`^[a-z][a-z0-9_.]*@1$`)
)

// MaxCursor bounds a source cursor.
const MaxCursor = 64 << 10

// ErrManifest is wrapped by every manifest refusal.
var ErrManifest = errors.New("edgesync: manifest refused")

// Validate checks a manifest.
func (m Manifest) Validate() error {
	switch {
	case !idRe.MatchString(m.ID):
		return fmt.Errorf("%w: id", ErrManifest)
	case m.Name == "" || len(m.Name) > 100:
		return fmt.Errorf("%w: name", ErrManifest)
	case !versionRe.MatchString(m.Version):
		return fmt.Errorf("%w: version", ErrManifest)
	case len(m.Emits) == 0:
		return fmt.Errorf("%w: emits nothing", ErrManifest)
	case m.Label == "" || len(m.Label) > 80:
		return fmt.Errorf("%w: label", ErrManifest)
	case m.RateLimit.PerSecond <= 0 || m.RateLimit.Burst < 1:
		return fmt.Errorf("%w: rate limit", ErrManifest)
	}
	for _, e := range m.Emits {
		if e != "finding" && !reportable[ctis.AssetType(e)] {
			return fmt.Errorf("%w: emits %q, not an external asset type", ErrManifest, e)
		}
	}
	for _, c := range m.Capabilities {
		if !capRe.MatchString(c) {
			return fmt.Errorf("%w: capability %q (one kind of act, major 1)", ErrManifest, c)
		}
	}
	if len(m.ConfigSchema) > 0 {
		var v map[string]any
		if len(m.ConfigSchema) > 64<<10 || json.Unmarshal(m.ConfigSchema, &v) != nil {
			return fmt.Errorf("%w: config schema", ErrManifest)
		}
	}
	return nil
}

// Package conformance is the test kit every edgesync source adapter must
// pass (go test). It checks what the platform relies on, whatever product
// the adapter maps: a valid manifest, valid CTIS, stable identities, a
// cursor that resumes, bounded output, nothing outside the scope and
// nothing internal.
//
//	func TestConformance(t *testing.T) {
//		conformance.Run(t, myadapter.New(cfg), conformance.Options{})
//	}
//
// Stability: Experimental (docs/STABILITY.md).
package conformance

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/edgesync"
)

// Options tune a run.
type Options struct {
	// Scope is the scope the adapter is pulled with (DefaultScope when nil).
	Scope *syncfeed.Scope
	// Now is the clock.
	Now func() time.Time
}

// DefaultScope is a scope over the documentation names and ranges
// (example.com, example.net, 192.0.2.0/24, 198.51.100.0/24,
// 203.0.113.0/24, 2001:db8::/32), with active checks on example.com.
func DefaultScope(now time.Time) *syncfeed.Scope {
	s, _, err := syncfeed.BuildScope(syncfeed.ScopeInput{
		Roots:     []string{"example.com", "example.net"},
		Ranges:    []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"},
		Active:    []string{"example.com"},
		Plan:      syncfeed.Plan{PassiveEveryS: 86400, ActiveEveryS: 7 * 86400, MaxRate: 10},
		ExpiresAt: now.Add(24 * time.Hour),
	}, now)
	if err != nil {
		panic(err)
	}
	return &s
}

// Run runs every check as a subtest.
func Run(t *testing.T, src edgesync.Source, opt Options) {
	t.Helper()
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Scope == nil {
		opt.Scope = DefaultScope(opt.Now())
	}
	m := src.Describe()
	t.Run("manifest", func(t *testing.T) {
		if err := m.Validate(); err != nil {
			t.Fatal(err)
		}
	})
	ctx := context.Background()
	run := edgesync.Run{Scope: opt.Scope, Active: true}
	b1, next, err := src.Pull(ctx, run, nil)
	if err != nil {
		t.Fatalf("first pull: %v", err)
	}
	t.Run("ctis valid", func(t *testing.T) {
		for i, r := range b1.Reports {
			if err := r.Validate(); err != nil {
				t.Errorf("report %d: %v", i, err)
			}
			raw, _ := json.Marshal(r)
			if len(raw) > syncfeed.MaxDecoded/2 {
				t.Errorf("report %d is %d bytes; split it", i, len(raw))
			}
		}
	})
	t.Run("emits only declared types", func(t *testing.T) {
		for _, r := range b1.Reports {
			for _, a := range r.Assets {
				if !slices.Contains(m.Emits, string(a.Type)) {
					t.Errorf("asset type %s not in manifest emits", a.Type)
				}
			}
			if len(r.Findings) > 0 && !slices.Contains(m.Emits, "finding") {
				t.Error("findings emitted but not declared")
			}
		}
	})
	t.Run("nothing internal, nothing outside the scope", func(t *testing.T) {
		for i, r := range b1.Reports {
			_, d := edgesync.FilterReport(opt.Scope, r)
			if d.Internal > 0 || d.OutOfScope > 0 || d.Type > 0 || d.Orphan > 0 {
				t.Errorf("report %d: the scope filter dropped %+v", i, d)
			}
		}
	})
	t.Run("identity keys", func(t *testing.T) {
		for _, r := range b1.Reports {
			for _, a := range r.Assets {
				if a.ID != edgesync.AssetRef(a.Type, a.Value) {
					t.Errorf("asset %s %s: id is not the reference of its canonical value (use the edgesync mapping helpers)", a.Type, a.Value)
				}
			}
		}
	})
	t.Run("identity stable across pulls", func(t *testing.T) {
		b2, _, err := src.Pull(ctx, run, nil)
		if err != nil {
			t.Fatal(err)
		}
		if a, b := ids(b1), ids(b2); !slices.Equal(a, b) {
			t.Errorf("two pulls from the start gave different assets:\n%v\n%v", a, b)
		}
	})
	t.Run("gone entries", func(t *testing.T) {
		p := &syncfeed.Page{Rev: 1, Mode: "delta", Reports: []json.RawMessage{}, Gone: b1.Gone, Source: syncfeed.SourceInfo{ID: m.ID, Version: m.Version}}
		if err := p.Validate(); err != nil {
			t.Error(err)
		}
	})
	t.Run("cursor resumes", func(t *testing.T) {
		if len(next) > edgesync.MaxCursor {
			t.Fatalf("cursor is %d bytes", len(next))
		}
		if _, _, err := src.Pull(ctx, run, next); err != nil {
			t.Fatalf("pull from the returned cursor: %v", err)
		}
	})
	t.Run("idle scope reports nothing", func(t *testing.T) {
		// The edge never pulls under an idle scope (edgesync.Idle). An
		// adapter that is pulled anyway must still report nothing the
		// scope filter would keep.
		idle := *opt.Scope
		idle.Exclusions = append(append([]string{}, opt.Scope.Roots...), opt.Scope.Ranges...)
		idle.Active = nil
		if !edgesync.Idle(&idle) {
			t.Fatal("test scope is not idle")
		}
		b, _, err := src.Pull(ctx, edgesync.Run{Scope: &idle}, nil)
		if err != nil {
			return
		}
		for i, r := range b.Reports {
			if f, _ := edgesync.FilterReport(&idle, r); f != nil && len(f.Assets) > 0 {
				t.Errorf("report %d: %d assets survive an idle scope", i, len(f.Assets))
			}
		}
	})
	t.Run("passive run", func(t *testing.T) {
		if _, _, err := src.Pull(ctx, edgesync.Run{Scope: opt.Scope}, nil); err != nil {
			t.Fatalf("a passive run must work: %v", err)
		}
	})
}

func ids(b edgesync.Batch) []string {
	var out []string
	for _, r := range b.Reports {
		for _, a := range r.Assets {
			out = append(out, a.ID)
		}
	}
	sort.Strings(out)
	return slices.Compact(out)
}

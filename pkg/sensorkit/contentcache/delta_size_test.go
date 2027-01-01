package contentcache

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A version that changed much is fetched as one pack, a small change file by
// file, and a version that is refused as a delta still installs.
func TestDeltaOnlyWhenLittleIsMissing(t *testing.T) {
	change := func(n int, body string) map[int]string {
		out := map[int]string{}
		for i := range n {
			out[i] = body
		}
		return out
	}
	for _, tc := range []struct {
		name  string
		next  map[string]string
		delta bool
	}{
		{"as many files as allowed", corpus(600, change(maxDeltaFiles, "# changed\n")), true},
		{"one file more", corpus(600, change(maxDeltaFiles+1, "# changed\n")), false},
		{"few files, most of the bytes", corpus(600, change(2, strings.Repeat("# a long list\n", 40000))), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, p := newFixture(t), newPlatform(t)
			c, err := Open(filepath.Join(t.TempDir(), "c"), Options{TenantID: "tenant-a", TenantKeys: f.cache.opts.TenantKeys, Fetch: p.fetcher()})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = removeTree(c.Root()) })
			if _, err := c.Install(context.Background(), p.publish(t, f, corpus(600, nil))); err != nil {
				t.Fatal(err)
			}
			full := p.bytes("pack")
			dir, err := c.Install(context.Background(), p.publish(t, f, tc.next))
			if err != nil {
				t.Fatal(err)
			}
			if got := p.bytes("file") > 0 && p.bytes("pack") == full && c.Stats().DeltaInstalls == 1; got != tc.delta {
				t.Fatalf("delta %v, want %v (single files %d bytes, packs %d after %d)", got, tc.delta, p.bytes("file"), p.bytes("pack"), full)
			}
			if !tc.delta && p.bytes("file") != 0 {
				t.Fatalf("%d bytes of single files fetched before the whole pack", p.bytes("file"))
			}
			for name, want := range tc.next {
				if b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name))); err != nil || string(b) != want {
					t.Fatalf("%s: %v", name, err)
				}
			}
		})
	}
}

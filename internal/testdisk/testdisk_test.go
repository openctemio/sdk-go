package testdisk

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The 15 % rule is the product's: no code but a test may describe a volume.
func TestTestdiskIsSetOnlyByTests(t *testing.T) {
	seen := false
	err := filepath.WalkDir("../..", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") {
			return err
		}
		b, err := os.ReadFile(path) //nolint:gosec // G304: a file of this repository
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), "testdisk.Set(") {
			return nil
		}
		if !strings.HasSuffix(path, "_test.go") {
			t.Errorf("%s sets a test volume", path)
		}
		seen = true
		return nil
	})
	if err != nil || !seen {
		t.Fatalf("walk: %v, a user seen: %t", err, seen)
	}
}

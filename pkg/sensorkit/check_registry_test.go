package sensorkit

import (
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var updateRegistry = flag.Bool("update", false, "rewrite testdata/check-registry.json")

func registryIDs() map[string]CheckSpec {
	m := map[string]CheckSpec{}
	for _, c := range CheckRegistry() {
		m[c.ID] = c
	}
	return m
}

func TestCheckRegistryNoDuplicates(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range CheckRegistry() {
		if seen[c.ID] {
			t.Errorf("duplicate id %q", c.ID)
		}
		seen[c.ID] = true
		codes := map[string]bool{}
		for _, code := range c.Codes {
			if codes[code] {
				t.Errorf("%s: duplicate code %q", c.ID, code)
			}
			codes[code] = true
		}
	}
}

// TestCheckRegistryCoversTheSource fails when a Check* id constant or a
// literal check code in this package is missing from CheckRegistry.
func TestCheckRegistryCoversTheSource(t *testing.T) {
	reg := registryIDs()
	known := map[string]bool{}
	for _, c := range reg {
		for _, code := range c.Codes {
			known[code] = true
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	lit := func(e ast.Expr) (string, bool) {
		b, ok := e.(*ast.BasicLit)
		if !ok || b.Kind != token.STRING {
			return "", false
		}
		s, err := strconv.Unquote(b.Value)
		return s, err == nil
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.ValueSpec:
				for i, name := range x.Names {
					if !strings.HasPrefix(name.Name, "Check") || i >= len(x.Values) {
						continue
					}
					if id, ok := lit(x.Values[i]); ok && strings.Contains(id, ".") {
						if _, in := reg[id]; !in {
							t.Errorf("%s: check id %q (%s) is not in CheckRegistry", f, id, name.Name)
						}
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "Code" {
					if code, ok := lit(x.Value); ok && !known[code] {
						t.Errorf("%s: check code %q is not in CheckRegistry", f, code)
					}
				}
			case *ast.AssignStmt:
				for i, l := range x.Lhs {
					sel, ok := l.(*ast.SelectorExpr)
					if !ok || sel.Sel.Name != "Code" || len(x.Lhs) != len(x.Rhs) {
						continue
					}
					if code, ok := lit(x.Rhs[i]); ok && code != "" && !known[code] {
						t.Errorf("%s: check code %q is not in CheckRegistry", f, code)
					}
				}
			}
			return true
		})
	}
}

// TestCheckRegistryGolden keeps testdata/check-registry.json equal to the
// registry. The platform's contract test reads that file (copied into
// openctemio/openctem with its sync script), so a changed registry is a
// visible diff in review.
func TestCheckRegistryGolden(t *testing.T) {
	want, err := CheckRegistryJSON()
	if err != nil {
		t.Fatal(err)
	}
	want = append(want, '\n')
	path := filepath.Join("testdata", "check-registry.json")
	if *updateRegistry {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, want, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(path)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%s is out of date: run `go test ./pkg/sensorkit -run TestCheckRegistryGolden -update`", path)
	}
}

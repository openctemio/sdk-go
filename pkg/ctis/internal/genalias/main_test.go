package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// A wrapped signature may name a type of any standard library package, also
// one with a slash in its path, and of no other package.
func TestQualifiers(t *testing.T) {
	for _, tc := range []struct {
		path, expr string
		ok         bool
	}{
		{"io", "io.Reader", true},
		{"net/netip", "netip.Prefix", true},
		{"net/url", "url.URL", true},
		{"github.com/openctemio/ctis/v2/severity", "severity.Level", false},
		{"golang.org/x/net/idna", "idna.Profile", false},
	} {
		src := "package ctis\nimport \"" + tc.path + "\"\nfunc F(a " + tc.expr + ") {}\n"
		af, err := parser.ParseFile(token.NewFileSet(), "f.go", src, 0)
		if err != nil {
			t.Fatal(err)
		}
		fn, ok := af.Decls[len(af.Decls)-1].(*ast.FuncDecl)
		if !ok {
			t.Fatalf("%s: no function", tc.path)
		}
		got := map[string]string{}
		err = qualifiers(af, fn.Type, got)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted = %v", tc.path, err, tc.ok)
		}
		if tc.ok && len(got) != 1 {
			t.Errorf("%s: imports = %v", tc.path, got)
		}
	}
}

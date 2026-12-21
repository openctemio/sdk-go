package sensorkit

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/localstore"
)

func TestOpenRequestLog(t *testing.T) {
	for name, c := range map[string]struct {
		mode, max string
		writes    bool
		warning   string
	}{
		"default":       {writes: true},
		"off":           {mode: "off"},
		"cap":           {max: "64", writes: true},
		"cap not valid": {max: "2", writes: true, warning: EnvRequestLogMaxMB},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(EnvRequestLog, c.mode)
			t.Setenv(EnvRequestLogMaxMB, c.max)
			dir := filepath.Join(t.TempDir(), "store")
			st, err := localstore.Open(localstore.Options{Dir: dir, CreateKey: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = st.Close() }()
			var errw bytes.Buffer
			k := &Kit{errw: &errw, ls: &localStore{store: st, dir: dir}}
			k.openRequestLog()
			if k.ls.requests == nil {
				t.Fatal("old logs must stay reachable, so they expire")
			}
			w, err := k.ls.requests.Writer(localstore.SensorTenant, "job-1")
			if err != nil || (w != nil) != c.writes {
				t.Errorf("writer %v, %v", w != nil, err)
			}
			w.Close()
			if !strings.Contains(errw.String(), c.warning) || (c.warning == "") != (errw.Len() == 0) {
				t.Errorf("warnings: %q", errw.String())
			}
		})
	}
}

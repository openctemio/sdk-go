package sensorkit

import (
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	settingsreg "github.com/openctemio/sdk-go/pkg/sensorkit/settings"
)

const contentNotHidden = "the content directory is not hidden from tools"

// The tool backend is told to hide the content directory; a sensor without a
// local store has none, and an empty path (it would mean the working
// directory) is never passed on.
func TestSandboxHidesTheContentDirectory(t *testing.T) {
	for name, withStore := range map[string]bool{"with a store": true, "without a store": false} {
		t.Run(name, func(t *testing.T) {
			k := contentKit(t, newContentPlatform(t), false)
			k.doc = newDoctor(settingsreg.New(), nil)
			var want []string
			if withStore {
				want = []string{k.contentRoot()}
			} else {
				k.ls = nil
			}
			var got executor.Config
			old := newProcessBackend
			newProcessBackend = func(cfg executor.Config) (*executor.ProcessBackend, error) {
				got = cfg
				return old(cfg)
			}
			t.Cleanup(func() { newProcessBackend = old; executor.SetCurrent(nil) })
			if err := k.setupSandbox(); err != nil {
				t.Fatal(err)
			}
			if strings.Join(got.Private, "|") != strings.Join(want, "|") || len(got.Private) != len(want) {
				t.Fatalf("hidden directories %q, want %q", got.Private, want)
			}
		})
	}
}

// Where the sandbox cannot hide the directory the sensor says so once and
// starts as before; it says nothing when it has no content directory.
func TestContentDirectoryThatCannotBeHiddenIsLoggedOnce(t *testing.T) {
	for _, tc := range []struct {
		name, sandbox string
		store         bool
		want          int
	}{
		{"no working launcher", "auto", true, 1},
		{"sandbox off", "off", true, 1},
		{"required and not met", "required", true, 1},
		{"no content directory", "auto", false, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			withBrokenHost(t)
			k := contentKit(t, newContentPlatform(t), false)
			k.doc = newDoctor(settingsreg.New(), nil)
			k.opts.Sandbox = tc.sandbox
			if tc.sandbox == "off" {
				t.Setenv(EnvSandboxNetwork, "off")
			}
			if !tc.store {
				k.ls = nil
			}
			if err := k.setupSandbox(); err != nil {
				t.Fatalf("setupSandbox = %v: the sensor must start as before", err)
			}
			log := k.out.(*syncBuffer).String() + k.errw.(*syncBuffer).String()
			if n := strings.Count(log, contentNotHidden); n != tc.want {
				t.Fatalf("said %d times, want %d:\n%s", n, tc.want, log)
			}
		})
	}
}

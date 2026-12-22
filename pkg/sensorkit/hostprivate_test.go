package sensorkit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
)

// The operator sees in the sensor's log that the host's switch changed.
func TestWatchHostPrivate_SaysWhenItChanges(t *testing.T) {
	t.Setenv(core.EnvSensorAllowPrivateTargets, "0")
	out := &syncBuffer{}
	k := &Kit{out: out, errw: out}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	started := make(chan struct{})
	go func() {
		defer close(done)
		close(started)
		k.watchHostPrivate(ctx, time.Millisecond)
	}()
	defer func() { cancel(); <-done }()
	<-started
	time.Sleep(20 * time.Millisecond)
	if out.String() != "" {
		t.Fatalf("said something without a change: %q", out)
	}
	for _, step := range []struct{ env, says string }{
		{"1", "the host now allows them (env)"},
		{"0", "the host no longer allows them"},
	} {
		t.Setenv(core.EnvSensorAllowPrivateTargets, step.env)
		for deadline := time.Now().Add(5 * time.Second); !strings.Contains(out.String(), step.says); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("switch %s: %q not said in %q", step.env, step.says, out)
			}
		}
	}
}

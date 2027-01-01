package toolhost

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	"github.com/openctemio/sdk-go/pkg/tool"
)

// burn uses enough CPU and memory to be measured.
func burn() {
	block := make([]byte, 32<<20)
	for start, i := time.Now(), 0; time.Since(start) < 300*time.Millisecond; i++ {
		block[(i*4096)%len(block)]++
	}
}

// selfKill ends the process the way the kernel's out-of-memory killer does.
func selfKill() {
	if p, err := os.FindProcess(os.Getpid()); err == nil {
		_ = p.Kill()
	}
	time.Sleep(time.Minute)
}

// usageHostile runs the modes that use enough to be measured, as a command
// line tool (the -cli ones) or speaking the protocol.
func usageHostile(mode string) (code int, ok bool) {
	switch mode {
	case "burn-cli":
		burn()
		fmt.Println(`{"version":"2.0","metadata":{"generated_at":"2026-01-01T00:00:00Z"},"findings":[]}`)
	case "selfkill-cli":
		burn()
		selfKill()
	case "sleep-cli":
		burn()
		time.Sleep(time.Minute)
	case "burn", "selfkill":
		in := bufio.NewReader(os.Stdin)
		read := func() {
			if _, err := in.ReadBytes('\n'); err != nil {
				os.Exit(0)
			}
		}
		manifest, _ := json.Marshal(hostileManifest.Normalized())
		read() // hello
		fmt.Println(`{"v":1,"type":"hello","protocol":1,"sdk":{"name":"hostile"}}`)
		read() // describe
		fmt.Println(`{"v":1,"type":"manifest","manifest":` + string(manifest) + `}`)
		read() // run
		burn()
		if mode == "selfkill" {
			selfKill()
		}
		fmt.Println(`{"v":1,"type":"target_status","target":"t1","status":"done"}`)
		fmt.Println(`{"v":1,"type":"result","status":"ok"}`)
	default:
		return 0, false
	}
	return 0, true
}

// meteredRun runs the test binary as a tool in the given mode, as an
// exec-profile command line tool or as one that speaks the protocol, and
// returns what was recorded for the job.
func meteredRun(t *testing.T, h *Host, exec bool, mode string, timeout time.Duration) (core.ProcessUsage, *Outcome) {
	t.Helper()
	exe, _ := os.Executable()
	m := hostileManifest
	m.Run = &tool.RunSpec{Argv: []string{exe}}
	if exec {
		// A command line tool describes nothing, so its manifest is free.
		m.Resources.Timeout = tool.Duration(timeout)
		m.Resources.IdleTimeout = tool.Duration(timeout)
		m.Permissions = tool.Permissions{Network: tool.NetNone}
		m.Run = &tool.RunSpec{Profile: tool.ProfileExec, Argv: []string{exe}, Output: &tool.OutputSpec{Format: tool.OutputCTIS, From: "stdout"}}
	}
	opts := RunOptions{HostBudget: testBudget(), Trusted: true, Env: map[string]string{"TOOLHOST_HOSTILE": mode}}
	if !exec {
		opts.Credentials = map[string]string{"api_key": "k"}
	}
	ctx, usage := core.MeterProcessUsage(context.Background())
	out, err := h.RunManifest(ctx, m, tool.Task{Targets: oneTarget}, opts)
	if err != nil {
		t.Fatal(err)
	}
	return usage(), out
}

var profiles = []struct {
	name   string
	exec   bool
	suffix string
}{{"command line", true, "-cli"}, {"protocol", false, ""}}

// A tool run through the tool host reports what it used to the job, for
// the sensor's cost history.
func TestToolRunIsMetered(t *testing.T) {
	for _, p := range profiles {
		t.Run(p.name, func(t *testing.T) {
			u, out := meteredRun(t, testHost(t), p.exec, "burn"+p.suffix, 30*time.Second)
			if out.Status != tool.StatusOK {
				t.Fatalf("status %s err %v stderr %s", out.Status, out.Err, out.Stderr)
			}
			if u.CPUSeconds <= 0 || u.PeakRSSBytes < 32<<20 || u.OutOfMemory {
				t.Fatalf("usage %+v", u)
			}
		})
	}
}

// The same under the launcher's supervisor (a confined network): the
// figures include the tool, the launcher's child.
func TestSupervisedToolRunIsMetered(t *testing.T) {
	be, err := executor.NewProcessBackend(executor.Config{Mode: executor.ModeRequired, ConfineNetwork: true, RequireNetwork: true,
		Limits: executor.Limits{Processes: 256}})
	if err != nil {
		if os.Getenv("OPENCTEM_TEST_REQUIRE_NETNS") == "1" {
			t.Fatalf("network confinement required by the environment, not available: %v", err)
		}
		t.Skipf("network confinement not available here: %v", err)
	}
	h := testHost(t)
	h.Backend = be
	u, out := meteredRun(t, h, true, "burn-cli", 30*time.Second)
	if out.Status != tool.StatusOK || !out.Sandbox.NetworkEnforced {
		t.Fatalf("status %s err %v sandbox %+v stderr %s", out.Status, out.Err, out.Sandbox, out.Stderr)
	}
	// The burn takes 0.3s of wall time; the launcher alone uses far less CPU.
	if u.CPUSeconds < 0.15 || u.PeakRSSBytes < 32<<20 {
		t.Fatalf("usage %+v", u)
	}
}

// A tool the kernel killed for memory is recorded as that; a tool the host
// itself killed (the task timeout) is not, or every timeout would raise the
// memory estimate.
func TestMeteredOutOfMemoryIsNotATimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no kill signal to tell apart")
	}
	for _, p := range profiles {
		t.Run(p.name+" killed for memory", func(t *testing.T) {
			u, out := meteredRun(t, testHost(t), p.exec, "selfkill"+p.suffix, 30*time.Second)
			if out.Status != tool.StatusFailed || !u.OutOfMemory || u.PeakRSSBytes < 32<<20 {
				t.Fatalf("status %s err %v usage %+v", out.Status, out.Err, u)
			}
		})
	}
	t.Run("killed at the task timeout", func(t *testing.T) {
		u, out := meteredRun(t, testHost(t), true, "sleep-cli", 2*time.Second)
		if out.Status != tool.StatusFailed || out.Err.Class != tool.Timeout {
			t.Fatalf("status %s err %v", out.Status, out.Err)
		}
		if u.OutOfMemory || u.CPUSeconds <= 0 {
			t.Fatalf("usage %+v", u)
		}
	})
}

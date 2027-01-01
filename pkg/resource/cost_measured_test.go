package resource

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// measured is a finished job that used cores for a minute and peaked at mem.
func measured(tool string, cores float64, mem int64) JobSample {
	return JobSample{Tool: tool, Targets: 1, Wall: time.Minute, CPUSeconds: 60 * cores, PeakRSSBytes: mem, Outcome: OutcomeSuccess}
}

// smallHost is 2 cores and 4 GB.
var smallHost = ProbeResult{Resources: HostResources{CPUCores: 2, MemTotalBytes: 4 * gib, MemAvailableBytes: 4 * gib}}

// A small host runs as many of the measured tools as the limit allows, and
// no more. The two lookups that start no process are never measured: their
// built-in values must not size the host for a whole core each.
func TestMeasuredToolsFillASmallHost(t *testing.T) {
	processes := []string{"nuclei", "naabu", "subfinder", "httpx", "dnsx", "dnsx-enum", "katana", "reach-probe", "refresh_content"}
	tools := append([]string{"asn", "rdap"}, processes...)
	m := NewManager(ManagerConfig{Cap: 5, Tools: tools})
	for range 5 {
		for _, tl := range processes {
			m.Observe(measured(tl, 0.2, 300*mib))
		}
	}
	if got := m.slots(smallHost, 0); got != 5 {
		t.Fatalf("slots %d, want the limit 5", got)
	}
	// A tool nobody knows and nobody measured still counts as a whole core.
	m.SetTools(append(tools, "unknown-tool"))
	if got := m.slots(smallHost, 0); got != 2 {
		t.Fatalf("with an unmeasured unknown tool: %d, want 2", got)
	}
}

func TestMeasuredHeavyToolTakesTheHost(t *testing.T) {
	m := NewManager(ManagerConfig{Cap: 5, Tools: []string{"nuclei"}})
	for range 5 {
		m.Observe(measured("nuclei", 2, 300*mib))
	}
	if got := m.slots(smallHost, 0); got != 1 {
		t.Fatalf("slots %d, want 1", got)
	}
}

// A history written before tool processes were measured holds the built-in
// figures with many samples. The first real figure is a first sample, and
// until five jobs are measured the demand stays the higher of the two.
func TestOldHistoryNeedsFiveMeasuredJobs(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tool-costs.json")
	old := `{"version":1,"tools":{"nuclei":{"cores":1,"cpu_seconds":20,"mem_bytes":536870912,"seconds_per_target":20,"samples":100}}}`
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := NewCostBook(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 4; i++ {
		b.Observe(measured("nuclei", 0.2, 300*mib))
		if c, m := b.jobDemand("nuclei"); c != 1 || m != 512*mib {
			t.Fatalf("after %d measured jobs: %v cores %d MiB, want the built-in 1 and 512", i, c, m/mib)
		}
	}
	// The count survives a restart.
	if err := b.Save(); err != nil {
		t.Fatal(err)
	}
	if b, err = NewCostBook(path); err != nil {
		t.Fatal(err)
	}
	b.Observe(measured("nuclei", 0.2, 300*mib))
	c, m := b.jobDemand("nuclei")
	if c < 0.19 || c > 0.21 || m < 299*mib || m > 301*mib {
		t.Fatalf("after 5 measured jobs: %v cores %d MiB, want 0.2 and 300", c, m/mib)
	}
}

// Above the built-in figure the measurement counts at once, and a learned
// demand has a floor.
func TestMeasuredDemandBounds(t *testing.T) {
	b, _ := NewCostBook("")
	b.Observe(measured("dnsx", 1.5, gib))
	if c, m := b.jobDemand("dnsx"); c != 1.5 || m != gib {
		t.Fatalf("one heavy job: %v cores %d MiB", c, m/mib)
	}
	for range 5 {
		b.Observe(measured("tiny", 0.001, mib))
	}
	if c, m := b.jobDemand("tiny"); c != minJobCores || m != minJobMem {
		t.Fatalf("floor: %v cores %d MiB", c, m/mib)
	}
}

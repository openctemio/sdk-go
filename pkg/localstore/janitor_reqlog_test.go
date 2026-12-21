package localstore

import (
	"context"
	"testing"
)

type fakeRequestLogs struct {
	sweeps, evictions int
	erased            []string
	onEvict           func()
}

func (f *fakeRequestLogs) Sweep(_ context.Context, evict bool) (int, int64, error) {
	f.sweeps++
	if evict {
		f.evictions++
		f.onEvict()
	}
	return 1, 10, nil
}
func (f *fakeRequestLogs) Bytes() int64 { return 7 << 30 }
func (f *fakeRequestLogs) EraseTenant(t string) error {
	f.erased = append(f.erased, t)
	return nil
}

// The request log expires with every sweep, gives way when the disk is
// short before the sensor stops taking work, never counts against the store
// quota, and goes with its organization.
func TestJanitor_RequestLogs(t *testing.T) {
	free := uint64(50 << 30)
	s, err := Open(Options{Dir: t.TempDir(), CreateKey: true, space: func(string) (space, bool) {
		return space{freeBytes: free, totalBytes: 100 << 30, freeFiles: 1e6, totalFiles: 2e6}, true
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	logs := &fakeRequestLogs{onEvict: func() { free = 50 << 30 }}
	j := janitorT(t, s, func(c *JanitorConfig) { c.RequestLogs = logs })
	sweep := func() Status {
		t.Helper()
		if _, err := j.Sweep(context.Background()); err != nil {
			t.Fatal(err)
		}
		return j.Status()
	}
	if st := sweep(); logs.sweeps != 1 || logs.evictions != 0 || st.StopClaiming || st.Bytes[ClassRequestLog] != 7<<30 || st.Total >= 7<<30 {
		t.Fatalf("enough space: %+v, %+v", logs, st)
	}
	free = 1 << 30
	if st := sweep(); logs.evictions != 1 || st.StopClaiming {
		t.Fatalf("short disk: %+v, %+v", logs, st)
	}
	if err := j.Unassign("org-a"); err != nil {
		t.Fatal(err)
	}
	sweep()
	if len(logs.erased) != 1 || logs.erased[0] != "org-a" {
		t.Errorf("erased %v", logs.erased)
	}
}

package core

import (
	"net/netip"
	"testing"

	"github.com/openctemio/sdk-go/pkg/runlog"
)

// A job's result carries its run log, with how the traffic left; a job
// that recorded nothing carries none, and an executor's own run log wins.
func TestAddRunLogMetadata(t *testing.T) {
	res := &CommandResult{}
	addRunLogMetadata(res, runlog.NewRecorder(), false)
	if _, ok := res.Metadata[runlog.MetaRunLog]; ok {
		t.Fatal("empty run log reported")
	}

	for pooled, via := range map[bool]string{false: runlog.ViaDirect, true: runlog.ViaProxy} {
		rec := runlog.NewRecorder()
		rec.Request("app.example.com", netip.Addr{})
		res := &CommandResult{}
		addRunLogMetadata(res, rec, pooled)
		s, ok := res.Metadata[runlog.MetaRunLog].(runlog.Summary)
		if !ok || s.Egress == nil || s.Egress.Via != via || len(s.Hosts) != 1 {
			t.Fatalf("pooled=%v: %+v", pooled, res.Metadata)
		}
	}

	rec := runlog.NewRecorder()
	rec.Request("app.example.com", netip.Addr{})
	res = &CommandResult{Metadata: map[string]any{runlog.MetaRunLog: "own"}}
	addRunLogMetadata(res, rec, false)
	if res.Metadata[runlog.MetaRunLog] != "own" {
		t.Fatal("executor's own run log replaced")
	}
}

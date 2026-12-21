package runlog

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestRecorder_Summary(t *testing.T) {
	r := NewRecorder()
	clock := time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return clock }
	r.SetTool("nuclei", "1.2.0")
	r.SetTool("helper", "9") // the first name stays
	r.AddChecks("tech-detect", "cve-2024-0001", "cve-2024-0001", "<bad>", "a b")
	r.Connection("App.Example.com.", netip.MustParseAddr("203.0.113.5"), "")
	r.Request("app.example.com", netip.Addr{})
	clock = clock.Add(9 * time.Minute)
	r.Request("app.example.com", netip.Addr{})
	for _, st := range []int{200, 204, 301, 404, 503, 0, 101} {
		r.Response("app.example.com", st)
	}
	r.Response("unknown.example.com", 200) // a host never contacted: ignored
	r.Request("bad host", netip.Addr{})    // not a host name: ignored

	s := r.Summary()
	if s.V != Version || s.Tool != "nuclei" || s.ToolVersion != "1.2.0" || s.ChecksTotal != 2 || len(s.Checks) != 2 || s.Checks[0] != "cve-2024-0001" {
		t.Fatalf("header: %+v", s)
	}
	if len(s.Hosts) != 1 || s.HostsTotal != 1 {
		t.Fatalf("hosts: %+v", s.Hosts)
	}
	h := s.Hosts[0]
	want := Status{S2xx: 2, S3xx: 1, S4xx: 1, S5xx: 1, Error: 1}
	if h.Host != "app.example.com" || h.Connections != 1 || h.Requests != 2 || h.Status != want || h.Addrs[0] != "203.0.113.5" {
		t.Fatalf("host: %+v", h)
	}
	if !h.FirstAt.Equal(time.Date(2026, 12, 20, 8, 0, 0, 0, time.UTC)) || !h.LastAt.Equal(time.Date(2026, 12, 20, 8, 9, 0, 0, time.UTC)) {
		t.Fatalf("times: %v %v", h.FirstAt, h.LastAt)
	}
	if s.Egress != nil {
		t.Fatalf("egress without a via: %+v", s.Egress)
	}
	// The wire form the platform reads.
	raw, _ := json.Marshal(r.Metadata()[MetaRunLog])
	var back map[string]any
	_ = json.Unmarshal(raw, &back)
	if back["v"] != float64(1) || back["hosts_total"] != float64(1) {
		t.Fatalf("wire: %s", raw)
	}
}

func TestRecorder_ProxyAndBounds(t *testing.T) {
	r := NewRecorder()
	r.Connection("198.51.100.9", netip.Addr{}, "0b7c3a1e-8f7d-4c1e-9d1a-2f3e4b5c6d7e")
	if s := r.Summary(); s.Egress == nil || s.Egress.Via != ViaProxy || len(s.Egress.Endpoints) != 1 || s.Hosts[0].Addrs[0] != "198.51.100.9" {
		t.Fatalf("proxy: %+v", s)
	}
	for i := range MaxHosts + 5 {
		r.Request(fmt.Sprintf("h%d.example.com", i), netip.Addr{})
	}
	if s := r.Summary(); len(s.Hosts) != MaxHosts || s.HostsTotal != MaxHosts+6 {
		t.Fatalf("bounds: kept %d total %d", len(s.Hosts), s.HostsTotal)
	}
}

func TestRecorder_NilAndEmpty(t *testing.T) {
	var r *Recorder
	r.Request("a.example.com", netip.Addr{})
	r.AddChecks("x")
	if !r.Empty() || r.Metadata() != nil {
		t.Fatal("nil recorder recorded")
	}
	if NewRecorder().Metadata() != nil {
		t.Fatal("empty recorder has metadata")
	}
	ctx := WithRecorder(context.Background(), NewRecorder())
	if FromContext(ctx) == nil || FromContext(context.Background()) != nil {
		t.Fatal("context")
	}
}

func TestRecorder_Concurrent(t *testing.T) {
	r := NewRecorder()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				r.Request("app.example.com", netip.Addr{})
				r.Response("app.example.com", 200+i)
			}
		}()
	}
	wg.Wait()
	if h := r.Summary().Hosts[0]; h.Requests != 800 || h.Status.S2xx != 800 {
		t.Fatalf("concurrent: %+v", h)
	}
}

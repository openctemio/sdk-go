package egress

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/openctemio/sdk-go/pkg/runlog"
)

// The forwarder counts the connections and requests toward each target
// host for the job's run log, with the address it dialed, and nothing for
// a vendor host or a refused destination.
func TestForwarderRecordsRunLog(t *testing.T) {
	fw := New(Scope{
		Prefixes: []netip.Prefix{pfx("192.0.2.0/24")},
		Names:    map[string][]netip.Addr{"app.example.com": {addr("192.0.2.7")}},
		Vendor:   []string{"vendor.example.net"},
	}, Limits{})
	fw.RunLog = runlog.NewRecorder()
	fw.LookupVendor = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{addr("203.0.113.5")}, nil }
	fw.Dial = func(context.Context, string, string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	ctx := context.Background()
	for _, host := range []string{"app.example.com", "app.example.com", "192.0.2.3", "vendor.example.net", "198.51.100.1"} {
		if c, _, err := fw.dial(ctx, "connect", host, 443); err == nil {
			_ = c.Close()
		}
	}
	// One more request on an open connection (a tunnel's meter, a kept
	// alive connection) and the answers the forwarder read.
	if err := fw.acquire(ctx, peerOf("app.example.com", "192.0.2.7")); err != nil {
		t.Fatal(err)
	}
	fw.observeErr(peerOf("192.0.2.3", ""), context.DeadlineExceeded)

	s := fw.RunLog.Summary()
	if s.HostsTotal != 2 || len(s.Hosts) != 2 {
		t.Fatalf("hosts: %+v", s.Hosts)
	}
	app, ip := s.Hosts[1], s.Hosts[0]
	if app.Host != "app.example.com" || app.Connections != 2 || app.Requests != 3 || len(app.Addrs) != 1 || app.Addrs[0] != "192.0.2.7" {
		t.Fatalf("app host: %+v", app)
	}
	if ip.Host != "192.0.2.3" || ip.Connections != 1 || ip.Requests != 1 || ip.Status.Error != 1 {
		t.Fatalf("address host: %+v", ip)
	}
	if s.Egress != nil {
		t.Fatalf("no endpoint carried the traffic, egress set: %+v", s.Egress)
	}
}

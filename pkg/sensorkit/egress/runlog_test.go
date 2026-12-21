package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/localstore"
	"github.com/openctemio/sdk-go/pkg/reqlog"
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

// The request log gets a line for every request toward a target: method,
// path and status where the forwarder reads the request, the connection
// alone where it does not, and nothing for a vendor host.
func TestForwarderWritesRequestLog(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	defer srv.Close()
	ls, err := localstore.Open(localstore.Options{Dir: t.TempDir(), CreateKey: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ls.Close() }()
	st, err := reqlog.Open(reqlog.Options{Dir: t.TempDir(), Sealer: func(tenant string) (reqlog.Sealer, error) { return ls.Sealer(tenant, "x") }})
	if err != nil {
		t.Fatal(err)
	}
	w, err := st.Writer("org", "job")
	if err != nil {
		t.Fatal(err)
	}
	fw := New(Scope{
		Names:  map[string][]netip.Addr{"app.example.com": {addr("192.0.2.7")}},
		Vendor: []string{"vendor.example.net"},
	}, Limits{})
	fw.Requests, fw.Tool = w, "nuclei"
	fw.LookupVendor = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{addr("203.0.113.5")}, nil }
	fw.Dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = fw.Serve(ctx, l) }()
	for _, req := range []string{
		"GET http://app.example.com/login?token=hunter2 HTTP/1.1\r\nHost: app.example.com\r\nCookie: hunter2\r\n\r\n",
		"GET http://vendor.example.net/v1 HTTP/1.1\r\nHost: vendor.example.net\r\n\r\n",
		"CONNECT app.example.com:443 HTTP/1.1\r\nHost: app.example.com:443\r\n\r\nGET /hidden HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n",
	} {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(c, req)
		_, _ = io.ReadAll(c)
		_ = c.Close()
	}
	// The handler writes its line when it returns, after the client's last byte.
	deadline := time.Now().Add(5 * time.Second)
	for w.Lines() < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	w.Close()
	var b bytes.Buffer
	if err := st.Export(ctx, "org", "job", &b); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	dec, got := json.NewDecoder(zr), []reqlog.Entry{}
	for {
		var e reqlog.Entry
		if err := dec.Decode(&e); err != nil {
			break
		}
		if e.Host != "" {
			got = append(got, e)
		}
	}
	if len(got) != 2 {
		t.Fatalf("lines: %+v", got)
	}
	for _, e := range got {
		if e.Host != "app.example.com" || e.Addr != "192.0.2.7" || e.Tool != "nuclei" || e.At.IsZero() {
			t.Errorf("line: %+v", e)
		}
	}
	if e := got[0]; e.Kind != reqlog.KindRequest || e.Method != "GET" || e.Path != "/login" || e.Status != 404 || e.Port != 80 {
		t.Errorf("plain HTTP: %+v", e)
	}
	if e := got[1]; e.Kind != reqlog.KindConnect || e.Path != "" || e.Status != 0 || e.Port != 443 {
		t.Errorf("unread connection: %+v", e)
	}
}

package egress

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"

	"github.com/openctemio/sdk-go/pkg/adapt"
)

// Every page the forwarder answers an http:// request with is marked, so a
// tool does not take it for the target's. What the target sends is not.
func TestTheForwardersOwnPagesAreMarked(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) }))
	defer site.Close()
	port := site.Listener.Addr().(*net.TCPAddr).Port
	var dialErr error
	f := New(Scope{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, Limits{})
	f.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dialErr != nil {
			return nil, dialErr
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.Serve(t.Context(), ln) }()
	proxy, _ := url.Parse("http://" + ln.Addr().String())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	for name, c := range map[string]struct {
		host   string
		err    error
		status int
		mark   string
	}{
		"the target's own 502": {host: "127.0.0.1", status: 502},
		"no connection":        {host: "127.0.0.1", err: io.ErrUnexpectedEOF, status: 502, mark: "failed"},
		"the host is paused":   {host: "127.0.0.1", err: adapt.ErrHostUnavailable, status: 503, mark: "failed"},
		"not a target":         {host: "127.0.0.2", status: 403, mark: "refused"},
	} {
		dialErr = c.err
		resp, err := client.Get(fmt.Sprintf("http://%s:%d/", c.host, port))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("X-Openctem-Egress"); got != c.mark || resp.StatusCode != c.status {
			t.Errorf("%s: status %d, mark %q; want %d, %q", name, resp.StatusCode, got, c.status, c.mark)
		}
	}
}

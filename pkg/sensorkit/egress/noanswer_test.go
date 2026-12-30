package egress

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/openctemio/sdk-go/pkg/webscope"
)

// noAnswerRig is a site behind a forwarder and a client that goes through it.
// Port 9 of the site's address never connects.
type noAnswerRig struct {
	f      *Forwarder
	relay  string
	base   string
	client *http.Client
	asked  []string
}

func newNoAnswerRig(t *testing.T, ws *webscope.Scope) *noAnswerRig {
	t.Helper()
	r := &noAnswerRig{}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		r.asked = append(r.asked, req.URL.Path)
		if to := req.URL.Query().Get("to"); to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
		}
	}))
	t.Cleanup(site.Close)
	port := site.Listener.Addr().(*net.TCPAddr).Port
	r.base = fmt.Sprintf("http://app.test:%d", port)
	r.f = New(Scope{Names: map[string][]netip.Addr{"app.test": {netip.MustParseAddr("127.0.0.1")}}, Web: ws, WebTargets: []string{"app.test"}}, Limits{})
	r.f.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":9") {
			return nil, io.ErrUnexpectedEOF
		}
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = r.f.Serve(t.Context(), ln) }()
	r.relay = "http://" + ln.Addr().String()
	proxy, _ := url.Parse(r.relay)
	r.client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	return r
}

func (r *noAnswerRig) get(t *testing.T, u string) {
	t.Helper()
	resp, err := r.client.Get(u)
	if err != nil {
		t.Fatalf("%s: %v", u, err)
	}
	_ = resp.Body.Close()
}

// list is the forwarder's answer as address to count and origins.
func (r *noAnswerRig) list(t *testing.T) map[Address]Undelivered {
	t.Helper()
	got, err := AskNoAnswer(t.Context(), r.relay)
	if err != nil || got.Short || len(got.Hosts) != 0 {
		t.Fatalf("%+v, %v", got, err)
	}
	out := map[Address]Undelivered{}
	for _, u := range got.Requests {
		out[u.Address] = u
	}
	return out
}

func (r *noAnswerRig) address(t *testing.T, u string) Address {
	t.Helper()
	a, ok := r.f.hashKey.AddressOf(u)
	if !ok {
		t.Fatalf("no address: %s", u)
	}
	return a
}

// The forwarder lists each request it answered itself, by address: a port
// nothing connects to, a destination that is not a target, a path the web
// scope refuses. What the target answered is not listed.
func TestTheForwarderListsWhatWasNotDelivered(t *testing.T) {
	r := newNoAnswerRig(t, &webscope.Scope{DenyPaths: []string{"/admin"}})
	if got := r.list(t); len(got) != 0 {
		t.Fatalf("before any request: %v", got)
	}
	r.get(t, r.base+NoAnswerPath) // for the target: it goes there
	r.get(t, "http://app.test:9/a/%2e%2e/b?secret=1")
	r.get(t, "http://app.test:9/a/%2e%2e/b?secret=1")
	r.get(t, "http://app.test:9/a/%2e%2e/b?secret=2")
	r.get(t, "http://other.test/")
	r.get(t, r.base+"/admin/x")
	got := r.list(t)
	for u, n := range map[string]int{"http://app.test:9/a/%2e%2e/b?secret=1": 2, "http://app.test:9/a/%2e%2e/b?secret=2": 1, "http://other.test": 1, r.base + "/admin/x": 1} {
		if got[r.address(t, u)].Count != n {
			t.Errorf("%s: %+v, want %d", u, got[r.address(t, u)], n)
		}
	}
	if len(got) != 4 || len(r.asked) != 1 {
		t.Errorf("listed %v; the target was asked %v", got, r.asked)
	}
}

// A request the forwarder cannot read is listed by the address in its first
// line; only one without an address makes the list short.
func TestARequestThatCannotBeReadIsListedByItsAddress(t *testing.T) {
	r := newNoAnswerRig(t, nil)
	send := func(request string) {
		t.Helper()
		c, err := net.Dial("tcp", strings.TrimPrefix(r.relay, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = c.Close() }()
		_, _ = io.WriteString(c, request)
		if b, _ := io.ReadAll(c); !strings.HasPrefix(string(b), "HTTP/1.1 400 ") {
			t.Fatalf("%q: answered %q", request, b)
		}
	}
	for u, request := range map[string]string{
		r.base + "/a/%zz/b?x=1": "GET " + r.base + "/a/%zz/b?x=1 HTTP/1.1\r\nHost: app.test\r\n\r\n",
		r.base + "/two?a+b":     "GET " + r.base + "/two?a b  HTTP/1.1\r\nHost: app.test\r\n\r\n",
		r.base + "/bad-header":  "GET " + r.base + "/bad-header HTTP/1.1\r\nno header\r\n\r\n",
		"https://app.test/x":    "GET https://app.test/x HTTP/1.1\r\nHost: app.test\r\n\r\n",
	} {
		send(request)
		if got := r.list(t); got[r.address(t, u)].Count != 1 {
			t.Errorf("%s: not in %v", u, got)
		}
	}
	send("CONNECT app.test HTTP/1.1\r\n\r\n") // the tool knows that this failed
	if got := r.list(t); len(got) != 4 {
		t.Errorf("listed %v", got)
	}
	send("GET /x HTTP/1.1\r\nHost: app.test\r\n\r\n")
	if got, err := AskNoAnswer(t.Context(), r.relay); err != nil || !got.Short {
		t.Errorf("a request without an address: %+v, %v; want a short list", got, err)
	}
}

// A redirect of the target to an address that is refused: the list names the
// addresses that led there.
func TestTheForwarderKnowsWhichRedirectLedToARefusedAddress(t *testing.T) {
	r := newNoAnswerRig(t, &webscope.Scope{DenyPaths: []string{"/admin"}})
	r.get(t, r.base+"/start?to="+url.QueryEscape("/next?to=/admin/x"))
	u := r.list(t)[r.address(t, r.base+"/admin/x")]
	if u.Count != 1 || len(u.From) != 2 || u.From[0] != r.address(t, r.base+"/next?to=/admin/x") || u.From[1] != r.address(t, r.base+"/start?to=/next?to=/admin/x") {
		t.Errorf("got %+v", u)
	}
}

func TestAHostWithTooManyAddressesIsCounted(t *testing.T) {
	f := New(Scope{}, Limits{})
	for i := range maxHostUndelivered + 5 {
		f.noteUndelivered("a.example.com", 80, fmt.Sprintf("/%d", i))
	}
	f.noteUndelivered("b.example.com", 80, "/")
	got := f.noAnswer()
	if got.Hosts["a.example.com"] != maxHostUndelivered+5 || len(got.Requests) != 1 || got.Short {
		t.Errorf("hosts %v, %d requests, short %v", got.Hosts, len(got.Requests), got.Short)
	}
	f.noteUndelivered("", 0, "")
	if !f.noAnswer().Short {
		t.Error("a request that names no host: the list is not short")
	}
}

func TestAddressOf(t *testing.T) {
	k := NewHashKey()
	same := func(a, b string) bool {
		x, ok := k.AddressOf(a)
		y, ok2 := k.AddressOf(b)
		return ok && ok2 && x == y
	}
	for _, p := range [][2]string{{"http://A.example.com./x?y=/z", "http://a.example.com:80/x?y=%2Fz"}, {"https://u@a.example.com", "https://a.example.com:443/#f"}, {"http://[2001:DB8::1]/", "http://[2001:db8::1]:80"},
		{"http://a.example.com/%61/%20x/%C3%BC?q", "http://a.example.com/a/+x/%c3%bc?q"}, {"http://a.example.com?a=1 or 2 ", "http://a.example.com/?a=1+or%202+"},
		{"http://a.example.com/?a=%zz%20b", "http://a.example.com/?a=%zz+b"}, {"http://a.example.com/x?", "http://a.example.com/x"}, {"http://a.example.com/%2561", "http://a.example.com/a"}} {
		if !same(p[0], p[1]) {
			t.Errorf("%v differ", p)
		}
	}
	for _, p := range [][2]string{{"http://a.example.com/x", "https://a.example.com/x"}, {"http://a.example.com/a/../b", "http://a.example.com/b"},
		{"http://a.example.com/?a=1", "http://a.example.com/?a=2"}, {"http://a.example.com/?a=1", "http://a.example.com/"}} {
		if same(p[0], p[1]) {
			t.Errorf("%v are the same", p)
		}
	}
	for _, u := range []string{"a.example.com/x", "ftp://a.example.com/", "http://:80/", "http://a:99999999/"} {
		if a, ok := k.AddressOf(u); ok {
			t.Errorf("%s: %+v", u, a)
		}
	}
}

// The hashes of two tasks do not compare, and no key is printed.
func TestTheHashesAreKeyed(t *testing.T) {
	const u = "http://a.example.com/x?q=1"
	a, b := New(Scope{}, Limits{}), New(Scope{}, Limits{})
	x, _ := a.hashKey.AddressOf(u)
	y, _ := b.hashKey.AddressOf(u)
	if x.Path == y.Path || x.Query == y.Query || x.Dest != y.Dest {
		t.Errorf("%+v and %+v", x, y)
	}
	list, buf := a.noAnswer(), &strings.Builder{}
	slog.New(slog.NewTextHandler(buf, nil)).Info("x", "key", list.Key)
	for _, s := range []string{fmt.Sprint(list), fmt.Sprintf("%+v", list), fmt.Sprintf("%#v", list), buf.String()} {
		if !strings.Contains(s, "[key]") {
			t.Errorf("the key is printed: %s", s)
		}
	}
}

// Whatever is not the list is an error: nothing is known then.
func TestAskNoAnswerTakesOnlyTheList(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"an older relay": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) },
		"no list":        func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) },
		"no key":         func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"requests":[]}`) },
		"not JSON":       func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `<html>`) },
	} {
		s := httptest.NewServer(h)
		if got, err := AskNoAnswer(t.Context(), s.URL); err == nil {
			t.Errorf("%s: %+v", name, got)
		}
		s.Close()
	}
	if _, err := AskNoAnswer(t.Context(), ""); err == nil {
		t.Error("no relay: no error")
	}
}

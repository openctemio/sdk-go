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
	"slices"
	"testing"
)

// The forwarder says which destinations never answered an http:// request:
// a port nothing connects to, a destination the task may not reach, a path
// the web scope keeps the task from. One that answered once is not listed.
func TestTheForwarderListsWhatNeverAnswered(t *testing.T) {
	var asked []string
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		_, _ = io.WriteString(w, `{"ports":[]}`)
	}))
	defer site.Close()
	open := site.Listener.Addr().(*net.TCPAddr).Port
	const closed, flaky = 9, 7
	f := New(Scope{Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, Limits{})
	up := false
	f.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		switch {
		case addr == fmt.Sprintf("127.0.0.1:%d", closed), addr == fmt.Sprintf("127.0.0.1:%d", flaky) && !up:
			return nil, io.ErrUnexpectedEOF
		case addr == fmt.Sprintf("127.0.0.1:%d", flaky):
			addr = site.Listener.Addr().String()
		}
		return d.DialContext(ctx, network, addr)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = f.Serve(t.Context(), ln) }()
	relay := "http://" + ln.Addr().String()
	proxy, _ := url.Parse(relay)
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}}
	get := func(host string, port int, path string) {
		t.Helper()
		resp, err := client.Get(fmt.Sprintf("http://%s:%d%s", host, port, path))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	if got, err := AskNoAnswer(t.Context(), relay); err != nil || len(got.Ports) != 0 || got.Short {
		t.Fatalf("before any request: %+v, %v", got, err)
	}
	get("127.0.0.1", open, NoAnswerPath) // for the target: it goes there
	get("127.0.0.1", closed, "/")
	get("127.0.0.2", 80, "/")
	get("127.0.0.1", flaky, "/")
	up = true
	get("127.0.0.1", flaky, "/")
	up = false
	get("127.0.0.1", flaky, "/")
	got, err := AskNoAnswer(t.Context(), relay)
	slices.Sort(got.Ports)
	if want := []string{"127.0.0.1:9", "127.0.0.2:80"}; err != nil || !slices.Equal(got.Ports, want) || got.Short {
		t.Errorf("got %+v, %v; want %v", got, err, want)
	}
	if !slices.Equal(asked, []string{NoAnswerPath, "/"}) {
		t.Errorf("the target was asked %v", asked)
	}
}

func TestTheListOfWhatNeverAnsweredSaysWhenItIsShort(t *testing.T) {
	f := New(Scope{}, Limits{})
	for i := range maxPlainPorts + 1 {
		f.askedPlain(fmt.Sprintf("h%d.example.com", i), 80, false)
	}
	if got := f.noAnswer(); len(got.Ports) != maxPlainPorts || !got.Short {
		t.Errorf("%d kept, short %v", len(got.Ports), got.Short)
	}
	f.askedPlain("H1.example.com.", 80, true)
	if got := f.noAnswer(); len(got.Ports) != maxPlainPorts-1 {
		t.Errorf("one answered since: %d", len(got.Ports))
	}
}

// Whatever is not the list is an error: nothing is known then.
func TestAskNoAnswerTakesOnlyTheList(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"an older relay": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadRequest) },
		"no list":        func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{}`) },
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

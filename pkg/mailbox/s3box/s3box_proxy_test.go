package s3box

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/httpsec"
)

// proxiedStore is an HTTP proxy that answers as the bucket itself, for a
// host name this machine cannot resolve (.invalid never resolves).
type proxiedStore struct {
	srv      *httptest.Server
	store    *fakeS3
	mu       sync.Mutex
	hosts    []string
	redirect string
}

func newProxiedStore(t *testing.T) *proxiedStore {
	t.Helper()
	p := &proxiedStore{store: &fakeS3{objs: map[string][]byte{}}}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.hosts = append(p.hosts, r.URL.Host)
		redirect := p.redirect
		p.mu.Unlock()
		if redirect != "" {
			http.Redirect(w, r, redirect, http.StatusFound)
			return
		}
		p.store.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	s, err := httpsec.ParseProxySetting(p.srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	httpsec.SetContentProxy(s)
	t.Cleanup(func() { httpsec.SetContentProxy(httpsec.ProxySetting{}) })
	return p
}

func (p *proxiedStore) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.hosts...)
}

// page is a name an edge may write.
var page = func() string {
	l, err := syncfeed.NewLinkID()
	if err != nil {
		panic(err)
	}
	return syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1})
}()

func ownerBox(t *testing.T, endpoint string, pathStyle bool) *Box {
	t.Helper()
	b, err := New(Config{Endpoint: endpoint, Bucket: "bkt", Prefix: "edge", PathStyle: pathStyle,
		AccessKeyID: "AKID", SecretAccessKey: "secret", Side: syncfeed.WriterEdge, AllowHTTP: true, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// A host whose only way out is a proxy cannot resolve the bucket's name; the
// endpoint its owner wrote is still reached, through the proxy.
func TestS3OwnerEndpointThroughProxyWithoutLocalDNS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		pathStyle bool
		host      string
	}{
		{"path style", true, "store.invalid"},
		{"bucket in the host name", false, "bkt.store.invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProxiedStore(t)
			b := ownerBox(t, "http://store.invalid", tc.pathStyle)
			if err := b.Create(context.Background(), page, []byte("x")); err != nil {
				t.Fatalf("create through the proxy: %v", err)
			}
			got, err := b.Get(context.Background(), page)
			if err != nil || string(got) != "x" {
				t.Fatalf("get through the proxy: %q, %v", got, err)
			}
			if hosts := p.seen(); len(hosts) != 2 || hosts[0] != tc.host {
				t.Fatalf("proxy saw %v, want %s", hosts, tc.host)
			}

			// Only that exact host: the same client refuses every other one.
			for _, other := range []string{
				"http://other.invalid/x",
				"http://sub." + tc.host + "/x",
				"http://169.254.169.254/latest/meta-data",
				"http://10.0.0.5/x",
				"http://metadata.google.internal/x",
			} {
				resp, err := b.client.Get(other)
				if err == nil {
					_ = resp.Body.Close()
				}
				if !errors.Is(err, httpsec.ErrProxiedTargetBlocked) {
					t.Errorf("%s: err = %v, want a refusal before the proxy", other, err)
				}
			}
			if hosts := p.seen(); len(hosts) != 2 {
				t.Fatalf("the proxy was asked for refused hosts: %v", hosts)
			}
		})
	}
}

func TestS3OwnerEndpointFollowsNoRedirect(t *testing.T) {
	p := newProxiedStore(t)
	p.redirect = "http://203.0.113.7/elsewhere"
	b := ownerBox(t, "http://store.invalid", true)
	if _, err := b.Get(context.Background(), page); err == nil {
		t.Fatal("a redirect answer was accepted")
	}
	if hosts := p.seen(); len(hosts) != 1 {
		t.Fatalf("the redirect was followed: %v", hosts)
	}
}

// A metadata or private address written as the endpoint stays refused.
func TestS3OwnerEndpointAtBlockedAddressRefused(t *testing.T) {
	for _, endpoint := range []string{"http://169.254.169.254", "http://10.0.0.5", "http://metadata.google.internal"} {
		p := newProxiedStore(t)
		_, err := ownerBox(t, endpoint, true).Get(context.Background(), page)
		if !errors.Is(err, httpsec.ErrProxiedTargetBlocked) {
			t.Errorf("%s: err = %v", endpoint, err)
		}
		if hosts := p.seen(); len(hosts) != 0 {
			t.Errorf("%s: proxy saw %v", endpoint, hosts)
		}
	}
}

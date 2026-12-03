package s3box

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

// fakeS3 keeps objects in memory, refuses unsigned requests and keeps
// If-None-Match: *.
type fakeS3 struct {
	mu       sync.Mutex
	objs     map[string][]byte
	requests int
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	if !strings.HasPrefix(r.Header.Get("Authorization"), "AWS4-HMAC-SHA256 Credential=AKID/") || r.Header.Get("X-Amz-Content-Sha256") == "" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet:
		b, ok := f.objs[r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(b)
	case http.MethodPut:
		if _, ok := f.objs[r.URL.Path]; ok && r.Header.Get("If-None-Match") == "*" {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.objs[r.URL.Path] = b
	}
}

func newBox(t *testing.T, srv *httptest.Server, side syncfeed.Writer) *Box {
	t.Helper()
	b, err := New(Config{Endpoint: srv.URL, Bucket: "bkt", Prefix: "edge", PathStyle: true, AccessKeyID: "AKID", SecretAccessKey: "secret",
		Side: side, AllowHTTP: true, HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestS3CreateOnceGetAndSides(t *testing.T) {
	f := &fakeS3{objs: map[string][]byte{}}
	srv := httptest.NewServer(f)
	defer srv.Close()
	ctx := context.Background()
	edge, relay := newBox(t, srv, syncfeed.WriterEdge), newBox(t, srv, syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	page := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1})

	if _, err := relay.Get(ctx, page); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	if err := edge.Create(ctx, page, []byte("p1")); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.objs["/bkt/edge/"+page]; !ok {
		t.Fatalf("stored at %v", f.objs)
	}
	if err := edge.Create(ctx, page, []byte("p2")); !errors.Is(err, mailbox.ErrExists) {
		t.Fatalf("overwrite: %v", err)
	}
	if b, err := relay.Get(ctx, page); err != nil || string(b) != "p1" {
		t.Fatalf("%q %v", b, err)
	}
	before := f.requests
	if err := relay.Create(ctx, page, []byte("x")); !errors.Is(err, mailbox.ErrName) {
		t.Fatalf("relay wrote an edge name: %v", err)
	}
	if err := edge.Replace(ctx, page, []byte("x")); !errors.Is(err, mailbox.ErrName) {
		t.Fatalf("replace page: %v", err)
	}
	if _, err := relay.Get(ctx, "../secret"); !errors.Is(err, mailbox.ErrName) {
		t.Fatalf("traversal: %v", err)
	}
	if f.requests != before {
		t.Fatal("a refused name reached the store")
	}
	idx := syncfeed.IndexName(l)
	if err := edge.Replace(ctx, idx, []byte("i1")); err != nil {
		t.Fatal(err)
	}
	if err := edge.Replace(ctx, idx, []byte("i2")); err != nil {
		t.Fatal(err)
	}
}

func TestS3ConfigRefusals(t *testing.T) {
	base := Config{Endpoint: "https://s3.example.com", Bucket: "b", AccessKeyID: "a", SecretAccessKey: "s", Side: syncfeed.WriterEdge}
	for name, mut := range map[string]func(*Config){
		"http":            func(c *Config) { c.Endpoint = "http://s3.example.com" },
		"path":            func(c *Config) { c.Endpoint = "https://s3.example.com/x" },
		"userinfo":        func(c *Config) { c.Endpoint = "https://u:p@s3.example.com" },
		"bucket slash":    func(c *Config) { c.Bucket = "a/b" },
		"prefix dotdot":   func(c *Config) { c.Prefix = "../x" },
		"no credentials":  func(c *Config) { c.SecretAccessKey = "" },
		"no side":         func(c *Config) { c.Side = syncfeed.WriterNone },
		"absolute prefix": func(c *Config) { c.Prefix = "/x" },
	} {
		c := base
		mut(&c)
		if _, err := New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := New(base); err != nil {
		t.Fatal(err)
	}
}

func TestS3GetForbiddenIsNotNotFound(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
	defer srv.Close()
	b := newBox(t, srv, syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	_, err := b.Get(context.Background(), syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1}))
	if !errors.Is(err, ErrAccessDenied) || errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("403 must be ErrAccessDenied, got %v", err)
	}
}

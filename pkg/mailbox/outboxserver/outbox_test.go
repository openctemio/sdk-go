package outboxserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

type rig struct {
	srv        *Server
	url        string
	relayKey   ed25519.PrivateKey
	outDir     string
	inDir      string
	base       string
	link       syncfeed.LinkID
	logs       *bytes.Buffer
	shutdown   func()
	serverCert string
}

func key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func newRig(t *testing.T, mut func(*ServerConfig)) *rig {
	t.Helper()
	base := t.TempDir()
	r := &rig{relayKey: key(t), base: base, outDir: filepath.Join(base, "outbox"), inDir: filepath.Join(base, "inbox"), logs: &bytes.Buffer{}}
	r.link, _ = syncfeed.NewLinkID()
	pin, _ := outbox.Pin(r.relayKey.Public())
	var mu sync.Mutex
	cfg := ServerConfig{OutboxDir: r.outDir, InboxDir: r.inDir, TLSKey: key(t), ClientPins: []string{pin},
		Logger: slogTo(r.logs, &mu)}
	if mut != nil {
		mut(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	r.srv, r.url, r.serverCert = srv, "https://"+ln.Addr().String(), srv.Certificate()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	return r
}

func (r *rig) client(t *testing.T, k ed25519.PrivateKey) *outbox.Client {
	t.Helper()
	c, err := outbox.NewClient(outbox.ClientConfig{URL: r.url, Key: k, ServerCert: r.serverCert, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func (r *rig) writePage(t *testing.T, seq uint64, body string) string {
	t.Helper()
	edge, err := mailbox.OpenDir(r.outDir, syncfeed.WriterEdge)
	if err != nil {
		t.Fatal(err)
	}
	defer edge.Close()
	name := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: r.link, Seq: seq})
	if err := edge.Create(context.Background(), name, []byte(body)); err != nil {
		t.Fatal(err)
	}
	return name
}

func TestOutboxRoundTrip(t *testing.T) {
	r := newRig(t, nil)
	ctx := context.Background()
	page := r.writePage(t, 1, "sealed-page")
	c := r.client(t, r.relayKey)
	b, err := c.Get(ctx, page)
	if err != nil || string(b) != "sealed-page" {
		t.Fatalf("%q %v", b, err)
	}
	if _, err := c.Get(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: r.link, Seq: 2})); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("missing page: %v", err)
	}
	scope := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: r.link, Seq: 1})
	if err := c.Create(ctx, scope, []byte("sealed-scope")); err != nil {
		t.Fatal(err)
	}
	if err := c.Create(ctx, scope, []byte("again")); !errors.Is(err, mailbox.ErrExists) {
		t.Fatalf("overwrite scope: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(r.inDir, scope))
	if err != nil || string(got) != "sealed-scope" {
		t.Fatalf("inbox %q %v", got, err)
	}
	// The relay cannot read back the inbox or write the edge's names.
	if _, err := c.Get(ctx, scope); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("read inbox: %v", err)
	}
	if err := c.Create(ctx, page, []byte("x")); !errors.Is(err, mailbox.ErrName) {
		t.Fatalf("wrote an edge name: %v", err)
	}
}

// An unknown client key never gets past the TLS handshake, and its failed
// handshakes block its address.
func TestOutboxUnknownClientRefusedAtTLS(t *testing.T) {
	r := newRig(t, func(c *ServerConfig) { c.BlockAfter = 3 })
	page := r.writePage(t, 1, "sealed-page")
	stranger := r.client(t, key(t))
	for i := range 3 {
		_, err := stranger.Get(context.Background(), page)
		if err == nil || strings.Contains(err.Error(), "HTTP ") {
			t.Fatalf("attempt %d: an unknown client reached HTTP: %v", i, err)
		}
		if !strings.Contains(err.Error(), "tls") && !strings.Contains(err.Error(), "certificate") {
			t.Fatalf("attempt %d: not refused at the handshake: %v", i, err)
		}
	}
	// No certificate at all: also refused at the handshake.
	noCert, _ := outbox.ClientTLS(key(t), r.serverCert)
	noCert.Certificates = nil
	conn, err := tls.Dial("tcp", strings.TrimPrefix(r.url, "https://"), noCert)
	if err == nil {
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		if err == nil {
			buf := make([]byte, 16)
			_, err = conn.Read(buf)
		}
		_ = conn.Close()
	}
	if err == nil {
		t.Fatal("a client without a certificate got an answer")
	}
	// The address is now blocked: even the pinned relay from it is dropped.
	if _, err := r.client(t, r.relayKey).Get(context.Background(), page); err == nil {
		t.Fatal("blocked address served")
	}
	if !strings.Contains(r.logs.String(), "blocked") {
		t.Fatalf("no block logged: %s", r.logs.String())
	}
}

// A captured signed request is refused the second time.
func TestOutboxReplayRefused(t *testing.T) {
	r := newRig(t, nil)
	page := r.writePage(t, 1, "sealed-page")
	tlsCfg, err := outbox.ClientTLS(r.relayKey, r.serverCert)
	if err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: tlsCfg}
	hc := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	signer, _ := sensorsig.NewSigner(r.relayKey)
	req, _ := http.NewRequest(http.MethodGet, r.url+outbox.PathPrefix+page, nil)
	if err := signer.Sign(req, nil); err != nil {
		t.Fatal(err)
	}
	send := func() int {
		c := req.Clone(context.Background())
		resp, err := hc.Do(c)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := send(); code != http.StatusOK {
		t.Fatalf("first: %d", code)
	}
	if code := send(); code != http.StatusUnauthorized {
		t.Fatalf("replay: %d", code)
	}
	// Unsigned request from the pinned key: refused.
	plain, _ := http.NewRequest(http.MethodGet, r.url+outbox.PathPrefix+page, nil)
	resp, err := hc.Do(plain)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned: %d", resp.StatusCode)
	}
}

// The outbox serves only from its two folders: a link to a key file next to
// them is not followed, and a name outside the contract is not served.
func TestOutboxCannotReadKeyFiles(t *testing.T) {
	r := newRig(t, nil)
	keyFile := filepath.Join(r.base, "signing.key")
	if err := os.WriteFile(keyFile, []byte("PRIVATE KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: r.link, Seq: 1})
	if err := os.MkdirAll(filepath.Dir(filepath.Join(r.outDir, name)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyFile, filepath.Join(r.outDir, name)); err != nil {
		t.Fatal(err)
	}
	c := r.client(t, r.relayKey)
	b, err := c.Get(context.Background(), name)
	if err == nil || bytes.Contains(b, []byte("PRIVATE")) {
		t.Fatalf("served a key file: %q %v", b, err)
	}
	for _, p := range []string{"/v1/o/../signing.key", "/v1/o/%2e%2e/signing.key", "/signing.key", "/v1/o/"} {
		signer, _ := sensorsig.NewSigner(r.relayKey)
		req, _ := http.NewRequest(http.MethodGet, r.url+p, nil)
		_ = signer.Sign(req, nil)
		tlsCfg, _ := outbox.ClientTLS(r.relayKey, r.serverCert)
		resp, err := (&http.Transport{TLSClientConfig: tlsCfg}).RoundTrip(req)
		if err != nil {
			continue
		}
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK || strings.Contains(buf.String(), "PRIVATE") {
			t.Fatalf("%s served: %d", p, resp.StatusCode)
		}
	}
}

func TestOutboxRateLimitAndSize(t *testing.T) {
	r := newRig(t, func(c *ServerConfig) { c.Rate = 0.001; c.Burst = 2 })
	page := r.writePage(t, 1, "p")
	c := r.client(t, r.relayKey)
	var codes []string
	for range 3 {
		_, err := c.Get(context.Background(), page)
		codes = append(codes, errString(err))
	}
	if codes[0] != "" || codes[1] != "" || !strings.Contains(codes[2], "429") {
		t.Fatalf("codes %v", codes)
	}
	big := bytes.Repeat([]byte("x"), syncfeed.MaxObject+1)
	scope := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: r.link, Seq: 1})
	if err := r.client(t, r.relayKey).Create(context.Background(), scope, big); !errors.Is(err, mailbox.ErrTooLarge) {
		t.Fatalf("size: %v", err)
	}
}

func errString(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func TestServerConfigRefusals(t *testing.T) {
	dir := t.TempDir()
	pin, _ := outbox.Pin(key(t).Public())
	good := ServerConfig{OutboxDir: filepath.Join(dir, "o"), InboxDir: filepath.Join(dir, "i"), TLSKey: key(t), ClientPins: []string{pin}}
	for name, mut := range map[string]func(*ServerConfig){
		"no pins":    func(c *ServerConfig) { c.ClientPins = nil },
		"bad pin":    func(c *ServerConfig) { c.ClientPins = []string{"md5:abc"} },
		"same dirs":  func(c *ServerConfig) { c.InboxDir = c.OutboxDir },
		"no tls key": func(c *ServerConfig) { c.TLSKey = nil },
	} {
		c := good
		mut(&c)
		if _, err := NewServer(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	cert, _ := outbox.SelfSigned(key(t))
	if _, err := outbox.NewClient(outbox.ClientConfig{URL: "http://x", Key: key(t), ServerCert: outbox.CertificateText(cert)}); err == nil {
		t.Error("plain http client accepted")
	}
	if _, err := outbox.NewClient(outbox.ClientConfig{URL: "https://x", Key: key(t), ServerCert: "nope"}); err == nil {
		t.Error("bad server certificate accepted")
	}
}

// A server whose key is not the pinned one is refused by the client.
func TestClientRefusesUnpinnedServer(t *testing.T) {
	r := newRig(t, nil)
	otherCert, _ := outbox.SelfSigned(key(t))
	c, err := outbox.NewClient(outbox.ClientConfig{URL: r.url, Key: r.relayKey, ServerCert: outbox.CertificateText(otherCert), Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	page := r.writePage(t, 1, "p")
	if _, err := c.Get(context.Background(), page); err == nil {
		t.Fatal("talked to an unpinned server")
	}
}

func TestOutboxAllowFrom(t *testing.T) {
	r := newRig(t, func(c *ServerConfig) { c.AllowFrom = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")} })
	page := r.writePage(t, 1, "p")
	if _, err := r.client(t, r.relayKey).Get(context.Background(), page); err == nil {
		t.Fatal("a source outside the allow-list was served")
	}
	r2 := newRig(t, func(c *ServerConfig) { c.AllowFrom = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	page2 := r2.writePage(t, 1, "p")
	if _, err := r2.client(t, r2.relayKey).Get(context.Background(), page2); err != nil {
		t.Fatal(err)
	}
}

func TestSelfSignedIsStable(t *testing.T) {
	k := key(t)
	a, _ := outbox.SelfSigned(k)
	b, _ := outbox.SelfSigned(k)
	if outbox.CertificateText(a) != outbox.CertificateText(b) {
		t.Fatal("the certificate changes between starts; a pinned relay would be locked out")
	}
}

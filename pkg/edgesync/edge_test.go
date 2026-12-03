package edgesync

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/contract/syncfeed"
	ctis "github.com/openctemio/ctis/v2"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

var t0 = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

// platform plays the platform side with the contract only.
type platform struct {
	sign   *syncfeed.Signer
	dec    *syncfeed.DecryptionKey
	link   syncfeed.LinkID
	edge   *syncfeed.Peer
	toEdge *syncfeed.EncryptionKey
	scope  syncfeed.Cursor
	pages  syncfeed.Cursor
}

func newPlatform(t *testing.T) *platform {
	t.Helper()
	s, _ := syncfeed.GenerateSigner()
	d, _ := syncfeed.GenerateDecryptionKey()
	l, _ := syncfeed.NewLinkID()
	return &platform{sign: s, dec: d, link: l}
}

func (p *platform) writeScope(t *testing.T, mb mailbox.Mailbox, body []byte) {
	t.Helper()
	addr := p.scope.Next(syncfeed.KindScope, p.link)
	obj, d, err := syncfeed.SealChained(p.sign, p.toEdge, syncfeed.SealInput{Addr: addr, IssuedAt: t0, Prev: p.scope.Digest, Body: body})
	if err != nil {
		t.Fatal(err)
	}
	if err := mb.Create(context.Background(), syncfeed.ObjectName(addr), obj); err != nil {
		t.Fatal(err)
	}
	p.scope = syncfeed.Cursor{Seq: addr.Seq, Digest: d, IssuedAt: t0}
}

func scopeBody(t *testing.T, mut func(*syncfeed.ScopeInput)) []byte {
	t.Helper()
	in := syncfeed.ScopeInput{
		Roots: []string{"example.com"}, Ranges: []string{"203.0.113.0/24"}, Exclusions: []string{"vpn.example.com"},
		Active: []string{"example.com"}, Plan: syncfeed.Plan{PassiveEveryS: 3600, ActiveEveryS: 86400, MaxRate: 10},
		ExpiresAt: t0.Add(30 * 24 * time.Hour),
	}
	if mut != nil {
		mut(&in)
	}
	s, _, err := syncfeed.BuildScope(in, t0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := syncfeed.EncodeScope(&s, t0)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pair runs the one-code pairing through mailbox views of both sides.
func pair(t *testing.T) (*platform, *Edge, *mailbox.Dir, *mailbox.Dir, string) {
	t.Helper()
	ctx := context.Background()
	box := t.TempDir()
	edgeMB, _ := mailbox.OpenDir(box, syncfeed.WriterEdge)
	relayMB, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	p := newPlatform(t)
	code, _ := syncfeed.NewPairingCode()
	offer, err := syncfeed.SealOffer(code, p.sign, syncfeed.Offer{Link: p.link.String(), SignKey: p.sign.Public(), EncKey: p.dec.Public().Bytes(), ExpiresAt: t0.Add(10 * time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	name, _ := syncfeed.OfferName(code)
	if _, err := RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(p.link), Put: []Object{{Name: name, Data: offer}}}); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(t.TempDir(), "edge")
	e, err := Open(stateDir, "0.1.0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	check, err := e.Pair(ctx, edgeMB, code)
	if err != nil {
		t.Fatal(err)
	}
	res, err := RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(p.link), Hello: true})
	if err != nil || res.Hello == nil {
		t.Fatalf("hello not ferried: %v", err)
	}
	h, err := syncfeed.OpenHello(p.sign, []*syncfeed.DecryptionKey{p.dec}, p.link, res.Hello, t0)
	if err != nil {
		t.Fatal(err)
	}
	if h.Check != check {
		t.Fatalf("checks differ %s %s", h.Check, check)
	}
	p.edge, _ = syncfeed.NewPeer(h.SignKey)
	p.toEdge = h.EncKey
	return p, e, edgeMB, relayMB, stateDir
}

// staticSource returns fixed reports, including things the scope filter
// must drop.
type staticSource struct{ reports []*ctis.Report }

func (s *staticSource) Describe() Manifest {
	return Manifest{ID: "test.static", Name: "Static", Version: "1.0.0", Emits: []string{"domain_name", "ip_address", "service", "finding"},
		RateLimit: RateLimit{PerSecond: 1, Burst: 1}, Label: "Static"}
}

func (s *staticSource) Pull(context.Context, Run, []byte) (Batch, []byte, error) {
	return Batch{Reports: s.reports, Gone: []syncfeed.Gone{
		{Kind: "asset", Key: "old.example.com", Reason: "not_seen", At: t0},
		{Kind: "asset", Key: "db.corp.local", Reason: "not_seen", At: t0},
	}}, []byte("c1"), nil
}

func mixedReport(t *testing.T) *ctis.Report {
	t.Helper()
	r := ctis.NewReport()
	add := func(a ctis.Asset, err error) ctis.Asset {
		if err != nil {
			t.Fatal(err)
		}
		r.Assets = append(r.Assets, a)
		return a
	}
	www := add(DomainAsset("www.example.com"))
	add(DomainAsset("vpn.example.com"))                  // excluded
	add(DomainAsset("intranet.corp"))                    // internal name
	add(DomainAsset("other.example.org"))                // out of scope
	add(AddressAsset("10.1.2.3"))                        // internal
	add(AddressAsset("203.0.113.9"))                     // public
	svc := add(ServiceAsset("db.internal", 5432, "tcp")) // internal host
	r.Assets = append(r.Assets, ctis.Asset{ID: "x1", Type: ctis.AssetTypeHost, Value: "laptop-17"})
	r.Findings = []ctis.Finding{
		{Type: ctis.FindingTypeMisconfiguration, Title: "kept", Severity: ctis.SeverityLow, AssetRef: www.ID},
		{Type: ctis.FindingTypeMisconfiguration, Title: "dropped", Severity: ctis.SeverityHigh, AssetRef: svc.ID},
	}
	return r
}

func openPages(t *testing.T, p *platform, res FerryResult) []*syncfeed.Page {
	t.Helper()
	var out []*syncfeed.Page
	for _, o := range res.Pages {
		seq, err := syncfeed.ParseObjectName(p.link, syncfeed.KindPage, o.Name)
		if err != nil {
			t.Fatal(err)
		}
		op, err := syncfeed.Open([]*syncfeed.DecryptionKey{p.dec}, p.edge, syncfeed.Address{Kind: syncfeed.KindPage, Link: p.link, Seq: seq}, o.Data)
		if err != nil {
			t.Fatal(err)
		}
		if p.pages, err = p.pages.Advance(op, t0); err != nil {
			t.Fatal(err)
		}
		pg, err := syncfeed.DecodePage(op.Body)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, pg)
	}
	return out
}

func TestEndToEndNothingInternalLeavesTheEdge(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, _ := pair(t)
	if _, err := e.Publish(ctx, edgeMB, &staticSource{}); !errors.Is(err, ErrNoScope) {
		t.Fatalf("published without a scope: %v", err)
	}
	p.writeScope(t, relayMB, scopeBody(t, nil))
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	n, err := e.Publish(ctx, edgeMB, &staticSource{reports: []*ctis.Report{mixedReport(t)}})
	if err != nil || n != 1 {
		t.Fatalf("published %d: %v", n, err)
	}
	res, err := RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(p.link)})
	if err != nil {
		t.Fatal(err)
	}
	pages := openPages(t, p, res)
	if len(pages) != 1 || pages[0].Source.ID != "test.static" || pages[0].ScopeSeq != 1 {
		t.Fatalf("pages %+v", pages)
	}
	raw, _ := json.Marshal(pages[0])
	for _, bad := range []string{"10.1.2.3", "intranet.corp", "db.internal", "laptop-17", "vpn.example.com", "other.example.org", "db.corp.local", "dropped"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Errorf("page carries %q", bad)
		}
	}
	for _, good := range []string{"www.example.com", "203.0.113.9", "kept", "old.example.com"} {
		if !bytes.Contains(raw, []byte(good)) {
			t.Errorf("page lost %q", good)
		}
	}
	d := e.Stats().Dropped
	if d.Internal != 3 || d.OutOfScope != 3 || d.Type != 1 || d.Orphan != 1 {
		t.Fatalf("dropped %+v", d)
	}
	idx, _, err := syncfeed.OpenIndex([]*syncfeed.DecryptionKey{p.dec}, p.edge, p.link, res.Index, time.Time{}, t0)
	if err != nil || idx.First != 1 || idx.Last != 1 {
		t.Fatalf("index %+v %v", idx, err)
	}
	// Nothing new: the next ferry brings nothing.
	res2, _ := RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(p.link), After: 1})
	if len(res2.Pages) != 0 {
		t.Fatal("pages repeated")
	}
}

func TestScopeRefusals(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, _ := pair(t)
	p.writeScope(t, relayMB, scopeBody(t, nil))
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	// A scope that holds a private range, signed by the real platform key
	// (a platform bug), is refused at decode and the last good one kept.
	raw := []byte(`{"rev":1,"roots":["example.com"],"ranges":["10.0.0.0/8"],"exclusions":[],"active":[],"plan":{"passive_every_s":3600,"active_every_s":0,"max_rate":10},"ack_seq":0,"expires_at":"2026-12-30T00:00:00Z"}`)
	var gzb bytes.Buffer
	zw := gzip.NewWriter(&gzb)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	p.writeScope(t, relayMB, gzb.Bytes())
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(e.Scope().Ranges, ","); got != "203.0.113.0/24" {
		t.Fatalf("scope replaced by a bad one: %s", got)
	}
	// A scope signed by anyone else is refused, and the edge does not move on.
	other := newPlatform(t)
	forged, _, _ := syncfeed.SealChained(other.sign, p.toEdge, syncfeed.SealInput{
		Addr: syncfeed.Address{Kind: syncfeed.KindScope, Link: p.link, Seq: 3}, IssuedAt: t0, Prev: p.scope.Digest, Body: scopeBody(t, nil)})
	_ = relayMB.Create(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: p.link, Seq: 3}), forged)
	if err := e.SyncScope(ctx, edgeMB); !errors.Is(err, syncfeed.ErrSignature) {
		t.Fatalf("forged scope: %v", err)
	}
	if e.Stats().ScopeSeq != 2 {
		t.Fatalf("moved past a forged scope: %d", e.Stats().ScopeSeq)
	}
}

func TestRevokeWipesKeys(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, dir := pair(t)
	rev, _ := syncfeed.EncodeScope(&syncfeed.Scope{Rev: 1, Revoked: true}, t0)
	p.writeScope(t, relayMB, rev)
	if err := e.SyncScope(ctx, edgeMB); !errors.Is(err, ErrRevoked) {
		t.Fatalf("revoke: %v", err)
	}
	for _, f := range []string{"sign.key", "enc.key", "state.json"} {
		if _, err := os.Stat(filepath.Join(dir, f)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still there", f)
		}
	}
	if e.Paired() {
		t.Fatal("still paired")
	}
}

func TestKeyFilesPrivateAndCrashReplay(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, dir := pair(t)
	for _, f := range []string{"sign.key", "enc.key", "state.json"} {
		st, err := os.Stat(filepath.Join(dir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v", f, st.Mode())
		}
	}
	p.writeScope(t, relayMB, scopeBody(t, nil))
	_ = e.SyncScope(ctx, edgeMB)
	if _, err := e.Publish(ctx, edgeMB, &staticSource{reports: []*ctis.Report{mixedReport(t)}}); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after the page was written but before pending.obj
	// was removed: the replay is the same object and is accepted.
	obj, _ := edgeMB.Get(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: p.link, Seq: 1}))
	_ = os.WriteFile(filepath.Join(dir, "pending.obj"), obj, 0o600)
	e2, err := Open(dir, "0.1.0", func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e2.Publish(ctx, edgeMB, &staticSource{}); err != nil {
		t.Fatal(err)
	}
	// A different object under the same name means a second writer.
	_ = os.WriteFile(filepath.Join(dir, "pending.obj"), []byte("other"), 0o600)
	if _, err := e2.Publish(ctx, edgeMB, &staticSource{}); err == nil || !strings.Contains(err.Error(), "second writer") {
		t.Fatalf("fork not detected: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "0.1.0", nil); err == nil {
		t.Fatal("opened a state folder others can read")
	}
}

func TestPruneOnlyAcked(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, _ := pair(t)
	p.writeScope(t, relayMB, scopeBody(t, nil))
	_ = e.SyncScope(ctx, edgeMB)
	for range 3 {
		if _, err := e.Publish(ctx, edgeMB, &staticSource{reports: []*ctis.Report{mixedReport(t)}}); err != nil {
			t.Fatal(err)
		}
	}
	p.writeScope(t, relayMB, scopeBody(t, func(in *syncfeed.ScopeInput) { in.AckSeq = 2 }))
	_ = e.SyncScope(ctx, edgeMB)
	n, err := e.Prune(ctx, edgeMB, edgeMB)
	if err != nil || n != 2 {
		t.Fatalf("pruned %d %v", n, err)
	}
	for seq, want := range map[uint64]bool{1: false, 2: false, 3: true} {
		_, err := relayMB.Get(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: p.link, Seq: seq}))
		if (err == nil) != want {
			t.Errorf("page %d present=%v", seq, err == nil)
		}
	}
	if e.Stats().FirstRetained != 3 {
		t.Fatalf("first retained %d", e.Stats().FirstRetained)
	}
}

func TestFerryRefusals(t *testing.T) {
	ctx := context.Background()
	box := t.TempDir()
	relayMB, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	other, _ := syncfeed.NewLinkID()
	tok := syncfeed.LinkToken(l)
	for name, req := range map[string]FerryRequest{
		"bad token":          {Token: "../x"},
		"edge name":          {Token: tok, Put: []Object{{Name: syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1})}}},
		"other link's scope": {Token: tok, Put: []Object{{Name: syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: other, Seq: 1})}}},
		"path":               {Token: tok, Put: []Object{{Name: "l/../../etc"}}},
		"too many puts":      {Token: tok, Put: make([]Object, MaxFerryPuts+1)},
	} {
		if _, err := RunFerry(ctx, relayMB, req); !errors.Is(err, ErrFerry) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFerryBounds(t *testing.T) {
	ctx := context.Background()
	box := t.TempDir()
	edgeMB, _ := mailbox.OpenDir(box, syncfeed.WriterEdge)
	relayMB, _ := mailbox.OpenDir(box, syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	for seq := uint64(1); seq <= 5; seq++ {
		_ = edgeMB.Create(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: seq}), []byte("0123456789"))
	}
	res, _ := RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(l), After: 1, MaxPages: 2})
	if len(res.Pages) != 2 || !res.More || !strings.HasSuffix(res.Pages[0].Name, "02") {
		t.Fatalf("%+v", res)
	}
	res, _ = RunFerry(ctx, relayMB, FerryRequest{Token: syncfeed.LinkToken(l), MaxBytes: 25})
	if len(res.Pages) != 2 || !res.More {
		t.Fatalf("bytes bound: %d", len(res.Pages))
	}
}

func TestManifestAndMapping(t *testing.T) {
	good := (&staticSource{}).Describe()
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*Manifest){
		"id":         func(m *Manifest) { m.ID = "Bad ID" },
		"emits host": func(m *Manifest) { m.Emits = []string{"host"} },
		"capability": func(m *Manifest) { m.Capabilities = []string{"scan.ports@2"} },
		"rate":       func(m *Manifest) { m.RateLimit = RateLimit{} },
		"schema":     func(m *Manifest) { m.ConfigSchema = json.RawMessage(`[1`) },
	} {
		m := good
		mut(&m)
		if err := m.Validate(); !errors.Is(err, ErrManifest) {
			t.Errorf("%s accepted", name)
		}
	}
	for in, want := range map[string]ctis.Severity{"Critical": ctis.SeverityCritical, "9.8": ctis.SeverityCritical, "7.0": ctis.SeverityHigh,
		"moderate": ctis.SeverityMedium, "0.1": ctis.SeverityLow, "0": ctis.SeverityInfo, "weird": ctis.SeverityUnknown, "11": ctis.SeverityUnknown} {
		if got := Severity(in); got != want {
			t.Errorf("Severity(%q) = %s", in, got)
		}
	}
	if CVE("cve-2024-12345") != "CVE-2024-12345" || CVE("CVE-24-1") != "" || CWE("cwe-79") != "CWE-79" || CWE("CWE-x") != "" {
		t.Error("ids")
	}
	a, _ := DomainAsset("WWW.Example.COM.")
	b, _ := DomainAsset("www.example.com")
	if a.ID != b.ID || a.Value != "www.example.com" {
		t.Errorf("identity not canonical: %+v %+v", a, b)
	}
	if _, err := CertificateAsset("AB:CD"); err == nil {
		t.Error("short fingerprint")
	}
}

func TestHardStopAfterExpiryGrace(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, dir := pair(t)
	p.writeScope(t, relayMB, scopeBody(t, nil))
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	exp := e.Scope().ExpiresAt
	at := func(d time.Time) *Edge {
		x, err := Open(dir, "0.1.0", func() time.Time { return d })
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	if r, err := at(exp.Add(time.Hour)).Run(); err != nil || r.Active {
		t.Fatalf("inside grace: passive only, got %v %v", r.Active, err)
	}
	e2 := at(exp.Add(ExpiryGrace))
	if _, err := e2.Run(); !errors.Is(err, ErrScopeExpired) {
		t.Fatalf("after grace Run must stop: %v", err)
	}
	if _, err := e2.Publish(ctx, edgeMB, &staticSource{}); !errors.Is(err, ErrScopeExpired) {
		t.Fatalf("after grace Publish must stop: %v", err)
	}
}

func TestPairCrashBeforeHelloIsRecoverable(t *testing.T) {
	ctx := context.Background()
	p, _, edgeMB, relayMB, dir := pair(t)
	// Simulate: keys saved, hello never reached the mailbox.
	hello, err := os.ReadFile(filepath.Join(dir, "hello.obj"))
	if err == nil {
		t.Fatalf("hello.obj must be removed once the hello is written, found %d bytes", len(hello))
	}
	e := func() *Edge {
		x, err := Open(dir, "0.1.0", func() time.Time { return t0 })
		if err != nil {
			t.Fatal(err)
		}
		return x
	}()
	name := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindHello, Link: p.link, Seq: 1})
	obj, err := edgeMB.Get(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	// Put the file back as a crash would have left it; the hello is
	// already in the mailbox, so the retry accepts the identical object.
	_ = os.WriteFile(filepath.Join(dir, "hello.obj"), obj, 0o600)
	p.writeScope(t, relayMB, scopeBody(t, nil))
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "hello.obj")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("hello.obj not cleared")
	}
	// A different hello under the name is refused.
	_ = os.WriteFile(filepath.Join(dir, "hello.obj"), []byte("other"), 0o600)
	if err := e.SyncScope(ctx, edgeMB); err == nil {
		t.Fatal("a different hello must be refused")
	}
}

type countingSource struct {
	staticSource
	pulls int
}

func (c *countingSource) Pull(ctx context.Context, r Run, cur []byte) (Batch, []byte, error) {
	c.pulls++
	return c.staticSource.Pull(ctx, r, cur)
}

func TestIdleScopeCallsNoAdapter(t *testing.T) {
	ctx := context.Background()
	p, e, edgeMB, relayMB, _ := pair(t)
	p.writeScope(t, relayMB, scopeBody(t, func(in *syncfeed.ScopeInput) {
		in.Roots, in.Ranges = []string{"example.com"}, []string{"203.0.113.0/24"}
		in.Exclusions = []string{"example.com", "203.0.113.0/24"}
		in.Active = nil
		in.Plan.ActiveEveryS = 0
	}))
	if err := e.SyncScope(ctx, edgeMB); err != nil {
		t.Fatal(err)
	}
	src := &countingSource{}
	if _, err := e.Run(); !errors.Is(err, ErrNoScope) {
		t.Fatalf("idle scope: Run = %v", err)
	}
	if _, err := e.Publish(ctx, edgeMB, src); !errors.Is(err, ErrNoScope) {
		t.Fatalf("idle scope: Publish = %v", err)
	}
	if src.pulls != 0 {
		t.Fatalf("adapter called %d times under an idle scope", src.pulls)
	}
}

func TestIdleRules(t *testing.T) {
	mk := func(roots, ranges, ex []string) *syncfeed.Scope {
		return &syncfeed.Scope{Roots: roots, Ranges: ranges, Exclusions: ex}
	}
	if !Idle(mk([]string{"a.example.com"}, []string{"203.0.113.0/25"}, []string{"example.com", "203.0.113.0/24"})) {
		t.Fatal("covered by parent exclusions must be idle")
	}
	if Idle(mk([]string{"example.com"}, nil, []string{"vpn.example.com"})) {
		t.Fatal("a sub-exclusion does not idle the root")
	}
	if Idle(mk([]string{"example.com"}, []string{"203.0.113.0/24"}, []string{"example.com"})) {
		t.Fatal("an uncovered range keeps the scope live")
	}
	if Idle(mk(nil, []string{"203.0.113.0/24"}, []string{"203.0.113.0/25"})) {
		t.Fatal("a narrower exclusion does not cover the range")
	}
}

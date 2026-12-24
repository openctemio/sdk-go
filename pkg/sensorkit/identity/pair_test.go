package identity

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorproto/pairing"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

// fakePlatform implements the platform side of pairing with the shared
// protocol package, verifying every request signature like the API does.
type fakePlatform struct {
	t *testing.T

	mu          sync.Mutex
	platformKey ed25519.PrivateKey
	sensorPub   ed25519.PublicKey
	commitment  []byte
	nonceP      []byte
	revealed    []byte
	status      string
	starts      int
	lastCode    string
	codes       []string // the code of every start
	confirmed   bool
	sas         pairing.SAS
	unsigned    int

	// knobs
	tamperSignature bool
	grantKeyID      string // identity for another key
	// instance grants a shared sensor identity (no tenant); refuseToken
	// answers a start with an enrollment token 401; lastToken is the token
	// the last start carried.
	instance    bool
	refuseToken bool
	lastToken   string
	lastScope   string
	lastOrg     string // the organization the last start named
	finalStatus string // what the poll answers after the first poll
	// signedJobs is what the signed grant states (and the hello lists);
	// nil: a platform that does not sign jobs.
	signedJobs *protov2.SignedJobs
	// tlsAnchors is what the signed grant names as the TLS root CAs.
	tlsAnchors []string
	// noGrant: a platform from before signed pairing answers. mitmGrant
	// rewrites the grant statement after the platform signed it (re-signed
	// with mitmKey when set, else sent with the platform's signature).
	// grantFor replaces the grant with one the platform signed for another
	// sensor (a replay).
	noGrant   bool
	mitmGrant func(step string, g *pairing.Grant)
	mitmKey   ed25519.PrivateKey
	grantFor  *pairing.SignedGrant
	// contentSigning is what the granted identity lists (nil: none).
	contentSigning *pairing.ContentSigning
	helloAsked     int
	// publicHello: the features a hello asked before pairing answers
	// (nil: 401, a platform that serves hello only to paired sensors);
	// preHellos counts those requests.
	publicHello []string
	preHellos   int
	// startReplies answer the next starts, one each, before a normal start.
	startReplies []func(w http.ResponseWriter)
	// link: a platform that answers every start with its code and the
	// approval links (the code the start carried, else a new one).
	link string
}

func newFakePlatform(t *testing.T) (*fakePlatform, *httptest.Server) {
	_, pk, _ := ed25519.GenerateKey(rand.Reader)
	f := &fakePlatform{t: t, platformKey: pk, finalStatus: pairing.StatusApproved}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakePlatform) verify(r *http.Request, pub ed25519.PublicKey) []byte {
	body, _ := io.ReadAll(r.Body)
	if r.Header.Get("Authorization") != "" {
		f.unsigned++
	}
	p, err := sensorsig.Parse(r.Header)
	if err != nil || p.CheckWindow(time.Now()) != nil || p.Verify(r, pub) != nil {
		f.unsigned++
		return body
	}
	if len(body) > 0 && sensorsig.VerifyContentDigest(r.Header.Get(sensorsig.HeaderContentDigest), body) != nil {
		f.unsigned++
	}
	return body
}

const pid = "0f8e1d5c-2b3a-4c5d-8e9f-0a1b2c3d4e5f"

func (f *fakePlatform) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	base := "/api/v2/sensor/pairings"
	switch {
	case r.Method == http.MethodPost && r.URL.Path == base:
		raw, _ := io.ReadAll(r.Body)
		var req pairing.StartRequest
		_ = json.Unmarshal(raw, &req)
		pub, _ := pairing.DecodeKey(req.PublicKey)
		r.Body = io.NopCloser(bytes.NewReader(raw))
		f.verify(r, pub)
		f.sensorPub = pub
		f.commitment, _ = pairing.DecodeFixed(req.Commitment, 32)
		f.nonceP, _ = pairing.NewNonce()
		f.lastCode = req.Code
		f.codes = append(f.codes, req.Code)
		f.lastToken = req.EnrollmentToken
		f.lastScope = req.EnrollmentScope
		f.lastOrg = req.Organization
		f.starts++
		if len(f.startReplies) > 0 {
			reply := f.startReplies[0]
			f.startReplies = f.startReplies[1:]
			reply(w)
			return
		}
		if req.EnrollmentToken != "" && f.refuseToken {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		f.status = pairing.StatusPending
		f.revealed = nil
		exp := time.Now().Add(10 * time.Minute).Truncate(time.Second)
		ppub, _ := f.platformKey.Public().(ed25519.PublicKey)
		sig := ed25519.Sign(f.platformKey, pairing.PlatformTranscript(pid, pub, f.commitment, ppub, f.nonceP, exp))
		if f.tamperSignature {
			sig[0] ^= 1
		}
		resp := pairing.StartResponse{PairingID: pid, PlatformKey: pairing.Encode(ppub), PlatformNonce: pairing.Encode(f.nonceP),
			PlatformSignature: pairing.Encode(sig), ExpiresAt: exp, PollSeconds: 1}
		if req.Code == "" {
			resp.UserCode = "K7QM-4ZTD"
		}
		if f.link != "" {
			if req.Code != "" {
				resp.UserCode = pairing.FormatCode(req.Code)
			}
			resp.VerificationURI = f.link
			resp.VerificationURIComplete = f.link + "?code=" + resp.UserCode
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(resp)
	case r.Method == http.MethodPut && r.URL.Path == base+"/"+pid+"/nonce":
		body := f.verify(r, f.sensorPub)
		var req pairing.RevealRequest
		_ = json.Unmarshal(body, &req)
		n, _ := pairing.DecodeFixed(req.SensorNonce, 32)
		if pairing.CheckCommitment(f.commitment, n) != nil {
			http.Error(w, "commitment", http.StatusBadRequest)
			return
		}
		f.revealed = n
		ppub, _ := f.platformKey.Public().(ed25519.PublicKey)
		f.sas = pairing.ComputeSAS(f.sensorPub, ppub, n, f.nonceP)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Path == base+"/"+pid:
		f.verify(r, f.sensorPub)
		if f.revealed == nil {
			http.Error(w, "not revealed", http.StatusNotFound)
			return
		}
		if f.status == pairing.StatusPending {
			f.status = f.finalStatus
			_ = json.NewEncoder(w).Encode(pairing.StatusResponse{Status: pairing.StatusPending, PollSeconds: 1})
			return
		}
		st := pairing.StatusResponse{Status: f.status}
		// The platform repeats the grant after the confirm, so a sensor
		// whose confirm answer was lost can ask again.
		if f.status == pairing.StatusApproved || f.status == pairing.StatusCompleted {
			st.Identity = f.identity()
			st.Grant = f.signedGrant("approval", st.Identity)
		}
		_ = json.NewEncoder(w).Encode(st)
	case r.Method == http.MethodPost && r.URL.Path == base+"/"+pid+"/complete":
		body := f.verify(r, f.sensorPub)
		var req pairing.ConfirmRequest
		_ = json.Unmarshal(body, &req)
		sig, _ := pairing.DecodeFixed(req.Signature, ed25519.SignatureSize)
		tenant := "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
		if f.instance {
			tenant = ""
		}
		msg := pairing.ConfirmTranscript(pid, req.SensorID, tenant, req.KeyID)
		if !ed25519.Verify(f.sensorPub, msg, sig) {
			http.Error(w, "bad confirm", http.StatusBadRequest)
			return
		}
		f.confirmed = true
		f.status = pairing.StatusCompleted
		ident := f.identity()
		_ = json.NewEncoder(w).Encode(pairing.StatusResponse{Status: pairing.StatusCompleted, Identity: ident,
			Grant: f.signedGrant("confirm", ident)})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v2/sensor/hello" && f.sensorPub == nil:
		f.preHellos++
		if f.publicHello == nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(protov2.Hello{Protocol: 2, Features: f.publicHello})
	case r.Method == http.MethodGet && r.URL.Path == "/api/v2/sensor/hello" && f.signedJobs != nil:
		f.verify(r, f.sensorPub)
		f.helloAsked++
		_ = json.NewEncoder(w).Encode(protov2.Hello{Protocol: 2, Features: []string{protov2.FeatureSignedJobs}, SignedJobs: f.signedJobs})
	default:
		http.NotFound(w, r)
	}
}

// identity is what the approval granted.
func (f *fakePlatform) identity() *pairing.Identity {
	kid := sensorsig.Thumbprint(f.sensorPub)
	if f.grantKeyID != "" {
		kid = f.grantKeyID
	}
	id := &pairing.Identity{SensorID: "11111111-2222-3333-4444-555555555555", TenantID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
		TenantName: "Acme", Name: "dmz-01", KeyID: kid}
	id.ContentSigning = f.contentSigning
	if f.instance {
		id.TenantID, id.TenantName, id.Scope = "", "", pairing.ScopeInstance
	}
	return id
}

// signedGrant is the platform's signed statement of the identity, the job
// signer and the TLS anchors, as a man in the middle may have changed it.
func (f *fakePlatform) signedGrant(step string, ident *pairing.Identity) *pairing.SignedGrant {
	if f.noGrant {
		return nil
	}
	if f.grantFor != nil {
		return f.grantFor
	}
	g := &pairing.Grant{PairingID: pid, SensorKey: pairing.Encode(f.sensorPub), SensorNonce: pairing.Encode(f.revealed),
		Identity: *ident, TLSAnchors: f.tlsAnchors}
	if sj := f.signedJobs; sj != nil {
		g.SignedJobs = &pairing.JobSigning{PayloadType: sj.PayloadType, KeySet: sj.KeySet, Keys: []pairing.JobKey{}}
		for _, k := range sj.Keys {
			g.SignedJobs.Keys = append(g.SignedJobs.Keys, pairing.JobKey{KeyID: k.KeyID, Algorithm: k.Algorithm, PublicKey: k.PublicKey})
		}
	}
	sg, err := pairing.SignGrant(f.platformKey, g)
	if err != nil {
		f.t.Fatal(err)
	}
	if f.mitmGrant != nil {
		f.mitmGrant(step, g)
		if f.mitmKey != nil {
			sg, _ = pairing.SignGrant(f.mitmKey, g)
		} else {
			b, _ := json.Marshal(g)
			sg.Payload = pairing.Encode(b)
		}
	}
	return sg
}

func opts(t *testing.T, srv *httptest.Server, out io.Writer) PairOptions {
	t.Helper()
	return PairOptions{BaseURL: srv.URL, Store: NewStore(t.TempDir()), Out: out, HTTPClient: srv.Client(),
		Host:  DefaultHostFacts("openctemio-sensor", "0.0.0-test", "dmz-01"),
		sleep: func(context.Context, time.Duration) error { return nil }}
}

func TestPairForwardMode(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	id, err := Pair(context.Background(), o)
	if err != nil {
		t.Fatalf("pair: %v\n%s", err, out.String())
	}
	if !f.confirmed || f.unsigned != 0 {
		t.Fatalf("confirmed=%v unsigned requests=%d", f.confirmed, f.unsigned)
	}
	// The person sees the code and exactly the SAS the platform computed.
	for _, want := range []string{"K7QM-4ZTD", f.sas.String()} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	got, sg, err := o.Store.Load()
	if err != nil || got.SensorID != id.SensorID || sg.KeyID() != sensorsig.Thumbprint(f.sensorPub) {
		t.Fatalf("load: %v %+v", err, got)
	}
	for path, mode := range map[string]os.FileMode{o.Store.Dir(): 0o700, filepath.Join(o.Store.Dir(), KeyFile): 0o600,
		filepath.Join(o.Store.Dir(), IdentityFile): 0o600} {
		fi, err := os.Stat(path)
		if err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v mode %v, want %v", path, err, fi.Mode().Perm(), mode)
		}
	}
	// Nothing secret in the identity file.
	b, _ := os.ReadFile(filepath.Join(o.Store.Dir(), IdentityFile))
	if strings.Contains(string(b), "PRIVATE") {
		t.Fatal("identity.json holds key material")
	}
	// Pairing no longer writes the fail-closed flag: the local policy is optional.
	if id.RequireLocalPolicy || got.RequireLocalPolicy || strings.Contains(string(b), "require_local_policy") {
		t.Fatalf("pairing wrote require_local_policy: %s", b)
	}
}

func TestPairReverseModeSendsTheCodeAndPrintsNoCode(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	o.Code = "k7qm-4ztd"
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.lastCode != "K7QM4ZTD" {
		t.Fatalf("code sent %q", f.lastCode)
	}
	if strings.Contains(out.String(), "Code:") || !strings.Contains(out.String(), f.sas.String()) {
		t.Fatalf("output:\n%s", out.String())
	}
}

// A code from the configuration is named by its source, never printed, on a
// platform that sends no approval link.
func TestPairReverseModeWithCodeLabelHidesTheCode(t *testing.T) {
	f, srv := newFakePlatform(t)
	var out bytes.Buffer
	o := opts(t, srv, &out)
	o.Code = "k7qm-4ztd"
	o.CodeLabel = "SENSOR_PAIRING_CODE"
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.lastCode != "K7QM4ZTD" {
		t.Fatalf("code sent %q", f.lastCode)
	}
	if strings.Contains(out.String(), "K7QM") || !strings.Contains(out.String(), "from SENSOR_PAIRING_CODE") {
		t.Fatalf("output:\n%s", out.String())
	}
}

func TestPairRefusesATamperedPlatformSignature(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.tamperSignature = true
	o := opts(t, srv, io.Discard)
	if _, err := Pair(context.Background(), o); !errors.Is(err, pairing.ErrPlatformSignature) {
		t.Fatalf("err = %v", err)
	}
	if f.revealed != nil {
		t.Fatal("the nonce must not be revealed to an unverified platform")
	}
}

func TestPairRefusesAnotherPlatformKeyThanThePinned(t *testing.T) {
	f, srv := newFakePlatform(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	o := opts(t, srv, io.Discard)
	o.PlatformKeyPin = sensorsig.Thumbprint(other.Public().(ed25519.PublicKey))
	if _, err := Pair(context.Background(), o); !errors.Is(err, pairing.ErrPlatformKeyPin) {
		t.Fatalf("err = %v", err)
	}
	// The right pin passes.
	o.PlatformKeyPin = "SHA256:" + sensorsig.Thumbprint(f.platformKey.Public().(ed25519.PublicKey))
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
}

func TestPairRefusesAnIdentityForAnotherKey(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.grantKeyID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	o := opts(t, srv, io.Discard)
	if _, err := Pair(context.Background(), o); err == nil || f.confirmed {
		t.Fatalf("err = %v confirmed = %v", err, f.confirmed)
	}
	if _, _, err := o.Store.Load(); !errors.Is(err, ErrNoIdentity) {
		t.Fatalf("an identity was saved: %v", err)
	}
}

func TestPairDeniedAndExpired(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.finalStatus = pairing.StatusDenied
	if _, err := Pair(context.Background(), opts(t, srv, io.Discard)); !errors.Is(err, ErrDenied) {
		t.Fatalf("denied: %v", err)
	}
	f.finalStatus = pairing.StatusExpired
	if _, err := Pair(context.Background(), opts(t, srv, io.Discard)); !errors.Is(err, ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
}

func TestPairRetryStartsANewRequestWithTheSameKey(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.finalStatus = pairing.StatusExpired
	o := opts(t, srv, io.Discard)
	o.Retry = true
	var firstKey ed25519.PublicKey
	o.sleep = func(context.Context, time.Duration) error {
		if f.starts == 1 && firstKey == nil {
			firstKey = f.sensorPub
		}
		if f.starts >= 2 {
			f.finalStatus = pairing.StatusApproved
		}
		return nil
	}
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if f.starts < 2 || !firstKey.Equal(f.sensorPub) {
		t.Fatalf("starts=%d, same key=%v", f.starts, firstKey.Equal(f.sensorPub))
	}
}

func TestStoreRefusesLoosePermissionsWithTheFix(t *testing.T) {
	s := NewStore(t.TempDir())
	if _, err := s.EnsureKey(); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(s.Dir(), KeyFile)
	if err := os.Chmod(key, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := s.LoadKey()
	var pe *PermissionError
	if !errors.As(err, &pe) || pe.Fix != "chmod 0600 "+key {
		t.Fatalf("err = %v", err)
	}
	_ = os.Chmod(key, 0o600)
	if err := os.Chmod(s.Dir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadKey(); !errors.As(err, &pe) || pe.Fix != "chmod 0700 "+s.Dir() {
		t.Fatalf("dir: %v", err)
	}
	_ = os.Chmod(s.Dir(), 0o700)
	// A symbolic link in place of the key is refused.
	_ = os.Rename(key, key+".real")
	if err := os.Symlink(key+".real", key); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadKey(); !errors.As(err, &pe) {
		t.Fatalf("symlink: %v", err)
	}
}

func TestStoreKeyMismatchIsRefused(t *testing.T) {
	s := NewStore(t.TempDir())
	sg, err := s.EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Save(&Identity{SensorID: "s", KeyID: "another"}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Load(); err == nil || !strings.Contains(err.Error(), sg.KeyID()) {
		t.Fatalf("err = %v", err)
	}
	// RotateKey stages a new key and leaves the identity and the key alone.
	ng, err := s.RotateKey()
	if err != nil || ng.KeyID() == sg.KeyID() {
		t.Fatalf("rotate: %v", err)
	}
	if got, err := s.LoadKey(); err != nil || got.KeyID() != sg.KeyID() {
		t.Fatalf("signing.key changed by RotateKey: %v", err)
	}
}

func TestEnsureKeyKeepsTheKeyAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	a, err := NewStore(dir).EnsureKey()
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewStore(dir).EnsureKey()
	if err != nil || a.KeyID() != b.KeyID() {
		t.Fatalf("restart made a new key: %v", err)
	}
}

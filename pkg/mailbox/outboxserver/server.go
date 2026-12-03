// Package outboxserver is the HTTPS outbox server (see package outbox for
// the model): a separate process on the edge host that holds no link key.
// It lives apart from the client so a sensor binary never links a
// listener.
//
// Stability: Experimental (docs/STABILITY.md).
package outboxserver

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/mailbox/outbox"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

// Defaults.
const (
	DefaultRate       = 5.0 // requests per second per client key
	DefaultBurst      = 50
	DefaultMaxConns   = 16
	DefaultBlockAfter = 5 // failed handshakes from one address
	DefaultBlockFor   = 15 * time.Minute
	maxTracked        = 4096
	maxNonces         = 100000
)

// ServerConfig configures the outbox.
type ServerConfig struct {
	// OutboxDir holds what the edge wrote (pages, hello, index). The server
	// only reads it; mount it read-only.
	OutboxDir string
	// InboxDir receives what the platform's relay writes (scope documents,
	// pairing offers), create-only.
	InboxDir string
	// TLSKey is the server's TLS key, the only key this server holds.
	TLSKey ed25519.PrivateKey
	// ClientPins are the SPKI pins of the relay keys allowed to connect.
	ClientPins []string
	// AllowFrom, when not empty, is the only source ranges whose connections
	// are accepted (public mode requires it; the firewall applies the same
	// list). Others are closed at accept, before TLS.
	AllowFrom []netip.Prefix
	// Rate and Burst limit requests per client key.
	Rate  float64
	Burst int
	// MaxConns bounds open connections.
	MaxConns int
	// BlockAfter failed handshakes from one address block it for BlockFor.
	BlockAfter int
	BlockFor   time.Duration
	// Logger receives one line per refused connection or request. Nothing
	// it logs carries a body or key material.
	Logger *slog.Logger
	// Now is the clock (tests).
	Now func() time.Time
}

// Server is the HTTPS outbox.
type Server struct {
	cfg    ServerConfig
	out    *mailbox.Dir
	in     *mailbox.Dir
	pins   map[string]bool
	cert   tls.Certificate
	log    *slog.Logger
	now    func() time.Time
	mu     sync.Mutex
	fails  map[string]*failState
	nonces map[string]time.Time
	tokens map[string]*bucket
	http   *http.Server
}

type failState struct {
	n     int
	until time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

// NewServer checks the configuration.
func NewServer(cfg ServerConfig) (*Server, error) {
	if len(cfg.TLSKey) != ed25519.PrivateKeySize {
		return nil, errors.New("outbox: TLS key missing")
	}
	if len(cfg.ClientPins) == 0 {
		return nil, errors.New("outbox: no client pins: no relay could connect")
	}
	if cfg.OutboxDir == "" || cfg.InboxDir == "" || cfg.OutboxDir == cfg.InboxDir {
		return nil, errors.New("outbox: outbox and inbox must be two different folders")
	}
	pins := map[string]bool{}
	for _, p := range cfg.ClientPins {
		q, err := outbox.ParsePin(p)
		if err != nil {
			return nil, err
		}
		pins[q] = true
	}
	if cfg.Rate <= 0 {
		cfg.Rate = DefaultRate
	}
	if cfg.Burst <= 0 {
		cfg.Burst = DefaultBurst
	}
	if cfg.MaxConns <= 0 {
		cfg.MaxConns = DefaultMaxConns
	}
	if cfg.BlockAfter <= 0 {
		cfg.BlockAfter = DefaultBlockAfter
	}
	if cfg.BlockFor <= 0 {
		cfg.BlockFor = DefaultBlockFor
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	out, err := mailbox.OpenDir(cfg.OutboxDir, syncfeed.WriterNone)
	if err != nil {
		return nil, err
	}
	in, err := mailbox.OpenDir(cfg.InboxDir, syncfeed.WriterPlatform)
	if err != nil {
		_ = out.Close()
		return nil, err
	}
	cert, err := outbox.SelfSigned(cfg.TLSKey)
	if err != nil {
		return nil, err
	}
	s := &Server{
		cfg: cfg, out: out, in: in, pins: pins, cert: cert, log: cfg.Logger, now: cfg.Now,
		fails: map[string]*failState{}, nonces: map[string]time.Time{}, tokens: map[string]*bucket{},
	}
	s.http = &http.Server{
		Handler:           s,
		TLSConfig:         s.TLSConfig(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	return s, nil
}

// Certificate is the certificate the relay pins (CertificateText).
func (s *Server) Certificate() string { return outbox.CertificateText(s.cert) }

// TLSConfig is the server's TLS configuration: TLS 1.3, a client
// certificate required, and its key checked against the pins during the
// handshake. A failed handshake counts against the address.
func (s *Server) TLSConfig() *tls.Config {
	base := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{s.cert},
		ClientAuth:   tls.RequestClientCert,
		NextProtos:   []string{"http/1.1"},
	}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		addr := hostOf(hello.Conn.RemoteAddr())
		c := base.Clone()
		c.GetConfigForClient = nil
		c.VerifyConnection = func(cs tls.ConnectionState) error {
			var raw [][]byte
			for _, cert := range cs.PeerCertificates {
				raw = append(raw, cert.Raw)
			}
			if _, err := outbox.PeerKey(raw, s.pins); err != nil {
				s.fail(addr, "handshake: "+err.Error())
				return err
			}
			return nil
		}
		return c, nil
	}
	return base
}

// Serve accepts connections on ln (a plain TCP listener; TLS is added
// here) until Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	l := &guardListener{Listener: ln, s: s, sem: make(chan struct{}, s.cfg.MaxConns)}
	return s.http.Serve(tls.NewListener(l, s.http.TLSConfig))
}

// Shutdown stops the server.
func (s *Server) Shutdown(ctx context.Context) error {
	err := s.http.Shutdown(ctx)
	_ = s.out.Close()
	_ = s.in.Close()
	return err
}

func hostOf(a net.Addr) string {
	if a == nil {
		return ""
	}
	h, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return a.String()
	}
	return h
}

func (s *Server) fail(addr, why string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[addr]
	if f == nil {
		if len(s.fails) >= maxTracked {
			s.pruneFailsLocked()
		}
		f = &failState{}
		s.fails[addr] = f
	}
	f.n++
	if f.n >= s.cfg.BlockAfter {
		f.until = s.now().Add(s.cfg.BlockFor)
		f.n = 0
		s.log.Warn("outbox: address blocked after failed handshakes", "addr", addr, "for", s.cfg.BlockFor.String())
		return
	}
	s.log.Info("outbox: refused", "addr", addr, "why", why)
}

func (s *Server) pruneFailsLocked() {
	now := s.now()
	for k, f := range s.fails {
		if f.until.Before(now) {
			delete(s.fails, k)
		}
	}
	if len(s.fails) >= maxTracked {
		clear(s.fails)
	}
}

func (s *Server) blocked(addr string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	f := s.fails[addr]
	return f != nil && s.now().Before(f.until)
}

func (s *Server) allowedSource(a net.Addr) bool {
	if len(s.cfg.AllowFrom) == 0 {
		return true
	}
	ip, err := netip.ParseAddr(hostOf(a))
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	for _, p := range s.cfg.AllowFrom {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// guardListener drops blocked addresses at accept and bounds open
// connections.
type guardListener struct {
	net.Listener
	s   *Server
	sem chan struct{}
}

func (l *guardListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if !l.s.allowedSource(c.RemoteAddr()) || l.s.blocked(hostOf(c.RemoteAddr())) {
			_ = c.Close()
			continue
		}
		select {
		case l.sem <- struct{}{}:
			_ = c.SetDeadline(time.Now().Add(10 * time.Second)) // handshake; http timeouts take over
			return &limitedConn{Conn: c, release: func() { <-l.sem }}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(c.release)
	return err
}

func unauthorized(w http.ResponseWriter) {
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		unauthorized(w)
		return
	}
	var raw [][]byte
	for _, c := range r.TLS.PeerCertificates {
		raw = append(raw, c.Raw)
	}
	pub, err := outbox.PeerKey(raw, s.pins)
	if err != nil {
		unauthorized(w)
		return
	}
	pin, _ := outbox.Pin(pub)
	if !s.allow(pin) {
		http.Error(w, "slow down", http.StatusTooManyRequests)
		return
	}
	var body []byte
	if r.Method == http.MethodPut {
		if r.ContentLength > int64(syncfeed.MaxObject) {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
		body, err = mailbox.ReadAllLimited(http.MaxBytesReader(w, r.Body, int64(syncfeed.MaxObject)+1))
		if err != nil {
			http.Error(w, "too large", http.StatusRequestEntityTooLarge)
			return
		}
	}
	if err := s.verify(r, pub, body); err != nil {
		s.log.Info("outbox: request refused", "addr", hostOf(addrOf(r)), "why", err.Error())
		unauthorized(w)
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, outbox.PathPrefix)
	if !ok || r.URL.RawQuery != "" || !syncfeed.ValidName(name) {
		http.NotFound(w, r)
		return
	}
	switch {
	case r.Method == http.MethodGet && syncfeed.WriterOf(name) == syncfeed.WriterEdge:
		b, err := s.out.Get(r.Context(), name)
		if errors.Is(err, mailbox.ErrNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(b) //nolint:gosec // a sealed object served as octet-stream with nosniff to a pinned relay, never rendered

	case r.Method == http.MethodPut && syncfeed.WriterOf(name) == syncfeed.WriterPlatform:
		err := s.in.Create(r.Context(), name, body)
		switch {
		case errors.Is(err, mailbox.ErrExists):
			http.Error(w, "exists", http.StatusConflict)
		case err != nil:
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusCreated)
		}
	default:
		http.NotFound(w, r)
	}
}

func addrOf(r *http.Request) net.Addr {
	a, err := net.ResolveTCPAddr("tcp", r.RemoteAddr)
	if err != nil {
		return nil
	}
	return a
}

// verify checks the RFC 9421 signature by the connection's own key, its
// window, the body digest and the nonce (once per window).
func (s *Server) verify(r *http.Request, pub ed25519.PublicKey, body []byte) error {
	p, err := sensorsig.Parse(r.Header)
	if err != nil {
		return err
	}
	now := s.now()
	if err := p.CheckWindow(now); err != nil {
		return err
	}
	if err := p.Verify(r, pub); err != nil {
		return err
	}
	if len(body) > 0 || r.Header.Get(sensorsig.HeaderContentDigest) != "" {
		if err := sensorsig.VerifyContentDigest(r.Header.Get(sensorsig.HeaderContentDigest), body); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.nonces) >= maxNonces {
		for k, exp := range s.nonces {
			if exp.Before(now) {
				delete(s.nonces, k)
			}
		}
		if len(s.nonces) >= maxNonces {
			return errors.New("outbox: nonce store full")
		}
	}
	key := p.Params.KeyID + "/" + p.Params.Nonce
	if exp, seen := s.nonces[key]; seen && exp.After(now) {
		return errors.New("outbox: nonce replayed")
	}
	s.nonces[key] = p.Params.Expires.Add(sensorsig.MaxClockSkew)
	return nil
}

func (s *Server) allow(pin string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	b := s.tokens[pin]
	if b == nil {
		b = &bucket{tokens: float64(s.cfg.Burst), last: now}
		s.tokens[pin] = b
	}
	b.tokens = min(float64(s.cfg.Burst), b.tokens+now.Sub(b.last).Seconds()*s.cfg.Rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

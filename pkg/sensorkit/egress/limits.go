package egress

// Scope limits (scopelimit, from the job's signed statement): a limited
// host is reached only on its allowed ports, and on a port whose limits
// name path prefixes every HTTP request is read and checked before it goes
// upstream. TLS to such a port is terminated here with a per-forwarder
// certificate authority and opened again to the target, so the check sees
// the request a server sees; anything that is not HTTP/1.x fails there.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/adapt"
	"github.com/openctemio/sdk-go/pkg/reqlog"
	"github.com/openctemio/sdk-go/pkg/scopelimit"
)

// ProtocolHTTPPath is the Record protocol of an HTTP request the path
// guard read (allowed requests are not recorded one by one; refusals are).
const ProtocolHTTPPath = "http-path"

// insecureSkipTargetVerify: the connection the guard opens to a target
// does not verify the target's certificate. Scanners probe targets with
// self-signed and expired certificates and do not verify them; the guard
// stands in for the tool's own connection, which would not either. The
// request's authority is checked on the tool's side (Host, server name)
// and the address was pinned at admission.
const insecureSkipTargetVerify = true

// maxLeafCerts bounds the per-host certificates a forwarder keeps.
const maxLeafCerts = 256

// limitHosts are the limited hosts whose limits apply to a connection to
// host (a name, or an address): the name itself, or for an address every
// limited name pinned to it and the address when it is limited itself.
// nil: the destination is not limited. An address that carries limits is
// limited whatever else resolves to it (the narrower reading).
func (f *Forwarder) limitHosts(host string) []string {
	if f.scopeLimits.Empty() {
		return nil
	}
	h := normName(strings.Trim(host, "[]"))
	if a, err := netip.ParseAddr(h); err == nil {
		return f.addrLimits[a.Unmap()]
	}
	if f.scopeLimits.Limited(h) {
		return []string{h}
	}
	return nil
}

// limitPortAllowed reports whether a connection to host:port is within the
// limits.
func (f *Forwarder) limitPortAllowed(host string, port int) bool {
	hosts := f.limitHosts(host)
	return len(hosts) == 0 || slices.ContainsFunc(hosts, func(h string) bool { return f.scopeLimits.AllowsPort(h, port) })
}

// indexLimits maps every limited name's pinned addresses, and every
// limited address, to the limited hosts they serve.
func (f *Forwarder) indexLimits() {
	f.addrLimits = map[netip.Addr][]string{}
	for _, h := range f.scopeLimits.Hosts() {
		if a, err := netip.ParseAddr(h); err == nil {
			f.addrLimits[a.Unmap()] = append(f.addrLimits[a.Unmap()], h)
			continue
		}
		for _, a := range f.names[h] {
			f.addrLimits[a.Unmap()] = append(f.addrLimits[a.Unmap()], h)
		}
	}
}

// guard is the request check of one connection: to a path-limited port,
// or to any destination of a task with a web scope.
type guard struct {
	f    *Forwarder
	host string // as dialed (a name, or an address)
	port int
	// hosts are the limited hosts behind the destination (limitHosts).
	hosts []string
	// tls is set once the guard terminated TLS on the connection.
	tls bool
}

// guardFor returns the guard of a connection to host:port, or nil when no
// limit of the destination names a path for that port and the task has no
// web scope.
func (f *Forwarder) guardFor(host string, port int) *guard {
	hosts := f.limitHosts(host)
	g := &guard{f: f, host: normName(strings.Trim(host, "[]")), port: port, hosts: hosts}
	for _, h := range hosts {
		if _, guarded := f.scopeLimits.PathPrefixes(h, port); guarded {
			return g
		}
	}
	if f.scope.Web != nil || f.scope.Identity != nil {
		return g
	}
	return nil
}

// allowsName reports whether a request (its Host, or a TLS server name)
// may name name on this connection: the host dialed, a limited host
// behind the dialed address.
func (g *guard) allowsName(name string) bool {
	name = normName(strings.Trim(name, "[]"))
	return name != "" && (name == g.host || slices.Contains(g.hosts, name))
}

// check decides one request: its Host must name the destination, its path
// must be under the prefixes that host's limits give this port, and the
// request must be inside the task's web scope.
func (g *guard) check(req *http.Request) error {
	if req.URL == nil || req.URL.Opaque != "" || req.Method == http.MethodConnect {
		return closesConn(fmt.Errorf("%w: not an origin-form request", scopelimit.ErrOutside))
	}
	if req.Header.Get("Upgrade") != "" {
		return closesConn(fmt.Errorf("%w: protocol upgrade", scopelimit.ErrOutside))
	}
	host := req.Host
	if h, p, err := net.SplitHostPort(host); err == nil {
		if n, err := strconv.Atoi(p); err != nil || n != g.port {
			return closesConn(fmt.Errorf("%w: Host names port %s, the connection is to %d", scopelimit.ErrOutside, p, g.port))
		}
		host = h
	}
	if !g.allowsName(host) {
		return closesConn(fmt.Errorf("%w: Host %q is not the destination", scopelimit.ErrOutside, clipString(host, 128)))
	}
	name := normName(strings.Trim(host, "[]"))
	if len(g.hosts) > 0 {
		if err := g.checkLimits(req, name); err != nil {
			return err
		}
	}
	if err := g.checkWeb(req, name); err != nil {
		return err
	}
	return g.f.spendWebRequest(name)
}

// checkLimits is the limit check of a request that names name on a
// connection to a limited destination.
func (g *guard) checkLimits(req *http.Request, name string) error {
	if !g.f.scopeLimits.Limited(name) {
		// A request by address to a name's address: only the address's
		// own limits could allow it, and it has none.
		return fmt.Errorf("%w: requests to %s must name the limited host", scopelimit.ErrOutside, clipString(name, 128))
	}
	prefixes, guarded := g.f.scopeLimits.PathPrefixes(name, g.port)
	if !guarded {
		if !g.f.scopeLimits.AllowsPort(name, g.port) {
			return fmt.Errorf("%w: port %d of %s", scopelimit.ErrOutside, g.port, name)
		}
		return nil
	}
	return scopelimit.PathAllowed(req.URL.EscapedPath(), prefixes)
}

// refuse records a refused request.
func (g *guard) refuse(host string, err error) {
	g.f.record(Record{Time: time.Now().UTC(), Protocol: ProtocolHTTPPath, Host: clipString(host, 256), Port: g.port,
		Verdict: Refused, Reason: err.Error()})
}

// bufConn reads what a bufio.Reader already buffered before the conn.
type bufConn struct {
	net.Conn
	r io.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveGuarded serves the tunnel client<->up of a guarded connection: TLS
// is terminated when the client starts it, then every request is checked.
func (f *Forwarder) serveGuarded(ctx context.Context, c net.Conn, br *bufio.Reader, up net.Conn, g *guard, rec *Record) {
	var out, in int64
	// The forwarder stopping ends the connection, as does a client idle
	// between requests for longer than the handshake timeout.
	stop := context.AfterFunc(ctx, func() { _ = c.Close(); _ = up.Close() })
	defer stop()
	defer func() {
		_ = up.Close()
		rec.BytesOut, rec.BytesIn = out, in
		f.record(*rec)
	}()
	// Closed with the upstream connection when another connection to the
	// host takes the slots of this one while it is idle (hostbudget.go).
	slotsOf(up).attach(c)
	_ = c.SetReadDeadline(time.Now().Add(f.limits.HandshakeTimeout))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	client, upstream := net.Conn(&bufConn{Conn: c, r: br}), up
	if first[0] == 0x16 { // a TLS handshake record
		var sni string
		srv := tls.Server(client, &tls.Config{
			MinVersion: tls.VersionTLS12,
			NextProtos: []string{"http/1.1"},
			GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
				sni = hello.ServerName
				if sni != "" && !g.allowsName(sni) {
					return nil, fmt.Errorf("server name %q is not the destination", clipString(sni, 128))
				}
				name := sni
				if name == "" {
					name = g.host
				}
				return f.leafCert(name)
			},
		})
		if err := srv.Handshake(); err != nil {
			g.refuse(g.host, fmt.Errorf("%w: TLS: %v", scopelimit.ErrOutside, err))
			return
		}
		serverName := sni
		if serverName == "" {
			if _, err := netip.ParseAddr(g.host); err != nil {
				serverName = g.host
			}
		}
		upTLS := tls.Client(up, &tls.Config{ServerName: serverName, InsecureSkipVerify: insecureSkipTargetVerify, //nolint:gosec // see insecureSkipTargetVerify
			NextProtos: []string{"http/1.1"}, MinVersion: tls.VersionTLS12})
		// A host that drips its handshake keeps the connection only for
		// the head window, not for as long as each byte beats the idle
		// bound.
		hctx, cancel := context.WithTimeout(ctx, f.responseHeadTimeout())
		err := upTLS.HandshakeContext(hctx)
		cancel()
		if err != nil {
			reason := adapt.FailureReason(err)
			if reason == "" && ctx.Err() == nil {
				reason = adapt.ReasonTLS
			}
			if reason != "" {
				f.report(peerOfRecord(rec), adapt.Event{Signal: adapt.Failed, Reason: reason})
			}
			return
		}
		client, upstream = srv, upTLS
		g.tls = true
	}
	_ = c.SetReadDeadline(time.Time{})
	lr := &io.LimitedReader{R: client, N: maxHeaderBytes}
	cbr := bufio.NewReader(lr)
	cw, uw := &countWriter{w: client}, &countWriter{w: upstream}
	defer func() { out, in = uw.n.Load(), cw.n.Load() }()
	// The response head is bounded as the request's is: at most
	// maxHeaderBytes (every informational response before the final one
	// included), read within the head window. http.ReadResponse reads a
	// header line without limit, so a host that sent an endless header
	// grew the forwarder's heap until the sensor ran out of memory, and
	// every task on it with it.
	ulr := &io.LimitedReader{R: upstream, N: maxHeaderBytes}
	ubr := bufio.NewReader(ulr)
	readHead := func(req *http.Request) (*http.Response, error) {
		ulr.N = maxHeaderBytes
		_ = upstream.SetReadDeadline(time.Now().Add(f.responseHeadTimeout()))
		resp, err := http.ReadResponse(ubr, req)
		for err == nil && resp.StatusCode >= 100 && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
			if werr := resp.Write(cw); werr != nil {
				return nil, werr
			}
			resp, err = http.ReadResponse(ubr, req)
		}
		if err != nil {
			return nil, err
		}
		_ = upstream.SetReadDeadline(time.Time{})
		ulr.N = math.MaxInt64
		return resp, nil
	}
	host := peerOfRecord(rec)
	// The connection is idle once an answer was passed on, and busy again
	// with its next request; while idle, another connection to the host
	// may close it for its slots (hostbudget.go).
	sl := slotsOf(up)
	for n := 0; ; n++ {
		lr.N = maxHeaderBytes
		_ = c.SetReadDeadline(time.Now().Add(f.limits.HandshakeTimeout))
		req, err := http.ReadRequest(cbr)
		if err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		lr.N = math.MaxInt64
		if err := g.check(req); err != nil {
			g.refuse(req.Host, err)
			f.noteUndelivered(g.host, g.port, sentPath(req))
			// A request outside the scope gets a complete 403 and the
			// connection stays open for the next request (checked the
			// same way): a tool must not read a refusal as a broken
			// host and give up on its allowed paths too.
			keep := refusalKeepsConn(req, err) && drainRefused(c, req, f.limits.HandshakeTimeout)
			writeRefusal(cw, err, keep)
			if !keep {
				return
			}
			continue
		}
		// The connection's first request was paced when it was dialed;
		// each further one on it waits for the host's rate too.
		if n > 0 {
			if err := f.nextRequest(ctx, sl, host); err != nil {
				if !errors.Is(err, errSlotEvicted) {
					if !clientLeft(c, cbr) {
						f.noteUndelivered(g.host, g.port, sentPath(req))
					}
					writeHTTPStatus(cw, http.StatusServiceUnavailable, err)
				}
				return
			}
		}
		req.Header.Del("Proxy-Authorization")
		req.Header.Del("Proxy-Connection")
		f.scope.Identity.apply(req, req.Host)
		resp, err := f.exchange(rec, req, uw, readHead)
		if err != nil {
			f.observeErr(host, err)
			return
		}
		f.observeResponse(host, resp, bufferedBody(ubr, resp))
		scheme := "http"
		if g.tls {
			scheme = "https"
		}
		f.noteRedirect(scheme, g.host, g.port, sentPath(req), resp)
		if resp.StatusCode == http.StatusSwitchingProtocols {
			_ = resp.Body.Close()
			return
		}
		werr := resp.Write(cw)
		_ = resp.Body.Close()
		if werr != nil || resp.Close || req.Close {
			return
		}
		f.answered(sl)
	}
}

// exchange sends one request and reads the head of its answer, and writes
// both to the request log.
func (f *Forwarder) exchange(rec *Record, req *http.Request, w io.Writer, readHead func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	sent, status := time.Now(), 0
	defer func() { f.logRequest(reqlog.KindRequest, rec, sent, req, status) }()
	if err := req.Write(w); err != nil {
		return nil, err
	}
	resp, err := readHead(req)
	if err == nil {
		status = resp.StatusCode
	}
	return resp, err
}

// responseHeadTimeout bounds reading a response head from a host: the
// upstream idle bound, or DefaultUpstreamIdle when that is off.
func (f *Forwarder) responseHeadTimeout() time.Duration {
	if f.limits.UpstreamIdle > 0 {
		return f.limits.UpstreamIdle
	}
	return DefaultUpstreamIdle
}

// closesConnError marks a refusal after which the connection closes: the
// request is not an origin-form request to this destination (CONNECT, an
// upgrade, another Host), so what follows on it may not be HTTP to it. Its
// text is the refusal's.
type closesConnError struct{ error }

func (e closesConnError) Unwrap() error { return e.error }

func closesConn(err error) error { return closesConnError{err} }

// maxRefusedBody is the most of a refused request's body the forwarder
// reads and discards to keep the connection; a larger body closes it.
const maxRefusedBody = 1 << 20

// refusalKeepsConn reports whether the connection may stay open after a
// refused request: a well-formed request for this destination that the
// client did not ask to close and whose body it is not waiting to send
// (Expect: 100-continue).
func refusalKeepsConn(req *http.Request, err error) bool {
	var cc closesConnError
	return !errors.As(err, &cc) && !req.Close && req.Header.Get("Expect") == ""
}

// drainRefused reads and discards a refused request's body, never sent
// upstream, so the next request on the connection starts where it should.
// It reports false when the body is larger than maxRefusedBody, malformed
// or too slow: the connection then closes.
func drainRefused(c net.Conn, req *http.Request, timeout time.Duration) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()
	_, err := io.CopyN(io.Discard, req.Body, maxRefusedBody+1)
	_ = req.Body.Close()
	return errors.Is(err, io.EOF)
}

// writeRefusal answers a refused request with a complete 403; keep says
// whether the connection stays open.
func writeRefusal(w io.Writer, err error, keep bool) {
	writeHTTPResponse(w, http.StatusForbidden, err, keep)
}

// writeHTTPStatus answers a request the forwarder did not pass on (the
// connection then closes).
func writeHTTPStatus(w io.Writer, status int, err error) { writeHTTPResponse(w, status, err, false) }

func writeHTTPResponse(w io.Writer, status int, err error, keep bool) {
	msg := strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, err.Error())
	msg = clipString(msg, 256)
	conn := "close"
	if keep {
		conn = "keep-alive"
	}
	_, _ = fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Type: text/plain\r\n%s: %s\r\nConnection: %s\r\nContent-Length: %d\r\n\r\n%s",
		status, http.StatusText(status), AnswerHeader, AnswerRefused, conn, len(msg), msg)
}

// tlsAuthority is a forwarder's own certificate authority: created on the
// first terminated connection, valid for a day, never written to disk.
type tlsAuthority struct {
	once  sync.Once
	err   error
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	pem   []byte
	mu    sync.Mutex
	leafs map[string]*tls.Certificate
}

func (a *tlsAuthority) init() error {
	a.once.Do(func() {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			a.err = err
			return
		}
		now := time.Now()
		tmpl := &x509.Certificate{
			SerialNumber: serial(), Subject: pkix.Name{CommonName: "openctem task egress (ephemeral)"},
			NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true,
			KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
		if err != nil {
			a.err = err
			return
		}
		a.cert, _ = x509.ParseCertificate(der)
		a.key = key
		a.pem = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		a.leafs = map[string]*tls.Certificate{}
	})
	return a.err
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return big.NewInt(time.Now().UnixNano())
	}
	return n
}

// leafCert is the certificate the forwarder presents for name.
func (f *Forwarder) leafCert(name string) (*tls.Certificate, error) {
	a := &f.authority
	if err := a.init(); err != nil {
		return nil, err
	}
	name = normName(name)
	a.mu.Lock()
	defer a.mu.Unlock()
	if c, ok := a.leafs[name]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: name},
		NotBefore: now.Add(-time.Minute), NotAfter: a.cert.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		tmpl.IPAddresses = []net.IP{ip.AsSlice()}
	} else {
		tmpl.DNSNames = []string{name}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &key.PublicKey, a.key)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, a.cert.Raw}, PrivateKey: key}
	if len(a.leafs) < maxLeafCerts {
		a.leafs[name] = c
	}
	return c, nil
}

// AuthorityPEM is the forwarder's certificate authority (PEM), the issuer
// of the certificates it presents on terminated connections, for a tool
// that verifies TLS; nil before the first terminated connection or on an
// error. Always non-nil after CreateAuthority.
func (f *Forwarder) AuthorityPEM() []byte {
	if f.authority.pem == nil {
		return nil
	}
	return append([]byte(nil), f.authority.pem...)
}

// CreateAuthority creates the forwarder's certificate authority now (it is
// otherwise created on the first terminated connection), so AuthorityPEM
// can be handed to a tool before it starts. A forwarder without path
// limits does not need one.
func (f *Forwarder) CreateAuthority() error { return f.authority.init() }

func clipString(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

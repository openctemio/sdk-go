package client

// Transport negotiation for sensor protocol v3 (openctem api RFC-059 T13):
// gRPC over mTLS first, Connect over HTTPS on a transport-level failure,
// protocol v2 when the platform has no v3. Identity errors never cause a
// fallback. The client certificate certifies the sensor's own key and is
// renewed at two thirds of its lifetime.

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/httpsec"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	sensorv3 "github.com/openctemio/sdk-go/pkg/sensorproto/v3"
	"github.com/openctemio/sdk-go/pkg/sensorproto/v3/sensorv3connect"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

// TransportMode is SENSOR_TRANSPORT.
type TransportMode string

// Transport modes.
const (
	// TransportAuto: gRPC, then HTTPS on a transport failure, then v2.
	TransportAuto TransportMode = "auto"
	// TransportGRPC: gRPC only; a failure is an error.
	TransportGRPC TransportMode = "grpc"
	// TransportHTTPS: the HTTPS binding only (v2 if the platform has no v3).
	TransportHTTPS TransportMode = "https"
	// TransportV2: protocol v2 only.
	TransportV2 TransportMode = "v2"
)

// ParseTransportMode reads SENSOR_TRANSPORT ("" is auto).
func ParseTransportMode(s string) (TransportMode, error) {
	switch m := TransportMode(strings.ToLower(strings.TrimSpace(s))); m {
	case "":
		return TransportAuto, nil
	case TransportAuto, TransportGRPC, TransportHTTPS, TransportV2:
		return m, nil
	}
	return TransportAuto, fmt.Errorf("SENSOR_TRANSPORT=%q is not one of auto, grpc, https, v2", s)
}

// Fallback reasons reported on the heartbeat.
const (
	ReasonForcedByConfig      = "forced_by_config"
	ReasonNotKeyBound         = "not_key_bound"
	ReasonPlatformWithoutV3   = "platform_without_v3"
	ReasonPlatformWithoutGRPC = "platform_without_grpc"
	ReasonCertificates        = "certificates_unavailable"
	ReasonGRPCUnreachable     = "grpc_unreachable"
	ReasonHandshakeFailed     = "handshake_failed"
	ReasonHTTP2Refused        = "http2_refused"
	ReasonStreamReset         = "stream_reset"
	ReasonGRPCUnimplemented   = "grpc_unimplemented"
	ReasonGRPCFailed          = "grpc_failed"
	ReasonHTTPSUnavailable    = "https_binding_unavailable"
	ReasonIdentityRefused     = "identity_refused"
	// ReasonSharedSensor: a shared sensor of the instance; the platform
	// serves protocol v3 only to an organization's sensors.
	ReasonSharedSensor = "shared_sensor"
	// ReasonPlatformCertificate: the gRPC endpoint's certificate does not
	// verify against the pinned platform CA bundle. Never a fallback.
	ReasonPlatformCertificate = "platform_certificate_refused"
	// ReasonPlatformUnreachable: the platform did not answer the
	// negotiation (restarting, a gateway 502, the network). It says nothing
	// about v3: a working binding is kept, and the negotiation is retried
	// soon.
	ReasonPlatformUnreachable = "platform_unreachable"
)

// SensorALPN is the ALPN protocol id the gRPC binding's client offers next to
// h2. The platform's gateway routes a ClientHello that offers it to the mTLS
// listener at layer 4, so the binding shares the platform's own port with
// the web UI and the API (an IP address or one host name, no extra port).
// The listener negotiates h2. The id only routes: the client certificate is
// the identity, and the server certificate is verified against the pinned
// sensor CA as on any other endpoint.
const SensorALPN = "openctem-sensor/3"

// grpcEndpoint is the gRPC endpoint to dial from a v2 hello: the one reached
// by offering SensorALPN when the platform names it, else the plain one.
func grpcEndpoint(t *protov2.TransportV3) string {
	if t.GRPCALPNEndpoint != "" {
		return t.GRPCALPNEndpoint
	}
	return t.GRPCEndpoint
}

// ErrIdentityRefused is an identity error from the platform on v3: no
// weaker transport is tried.
var ErrIdentityRefused = errors.New("protocol v3: the platform refused the sensor's identity")

// ErrPlatformCertificate is a gRPC endpoint whose certificate does not
// verify against the pinned platform CA bundle (a TLS-inspecting proxy, a
// rogue endpoint): the client sends nothing until a later negotiation
// verifies it, and never falls back to the HTTPS binding or v2.
var ErrPlatformCertificate = errors.New("protocol v3: the gRPC endpoint's certificate does not verify against the pinned platform CA; no other binding is tried")

// ErrCABundleChanged is a certificate answer with another gRPC CA bundle
// than the pinned one, received over a channel that is not pinned itself.
var ErrCABundleChanged = errors.New("protocol v3: the platform sent another gRPC CA bundle over an unpinned channel; keeping the pinned one")

// TransportOptions configure protocol v3 (Client.EnableTransportV3).
type TransportOptions struct {
	// Mode is SENSOR_TRANSPORT.
	Mode TransportMode
	// Shared: the sensor is enrolled as a shared sensor of the instance. It
	// uses protocol v2 and never asks for v3, whatever Mode says.
	Shared bool
	// CertDir keeps the client certificate and the pinned CA (0600 files
	// in an existing 0700 directory, e.g. the identity directory). ""
	// keeps them in memory.
	CertDir string
	// ReprobeInterval is how often a sensor not on gRPC tries gRPC again
	// (auto mode). Zero is 30 minutes (jittered).
	ReprobeInterval time.Duration
	// FailureThreshold is how many consecutive transport failures of the
	// binding in use trigger a new negotiation. Zero is 3.
	FailureThreshold int
	// Logf receives one line per transport change (nil: none).
	Logf func(format string, args ...any)
}

// TransportStatus is the transport in use.
type TransportStatus struct {
	Binding        Binding
	FallbackReason string
	Since          time.Time
	// CertificateNotAfter is the client certificate's expiry (gRPC).
	CertificateNotAfter time.Time
}

const (
	certFile          = "transport-v3-client.pem"
	pinFile           = "transport-v3-platform-ca.pem"
	probeTimeout      = 15 * time.Second
	blockedRetry      = time.Minute
	defaultReprobe    = 30 * time.Minute
	streamMaxBackoff  = 30 * time.Second
	defaultFailStreak = 3
)

type v3Manager struct {
	c      *Client
	opts   TransportOptions
	signer *sensorsig.Signer
	next   http.RoundTripper // the signed v2 transport
	rt     *v3RoundTripper

	state atomic.Pointer[v3State]

	mu       sync.Mutex
	cert     atomic.Pointer[tls.Certificate]
	notAfter time.Time
	renewAt  time.Time
	pin      *x509.CertPool
	pinPEM   string
	endpoint string
	// sticky is the pinned gRPC CA bundle (PEM): the first one received,
	// persisted in CertDir. A different bundle replaces it only when it
	// arrives over a pinned channel (the gRPC binding itself, or the HTTPS
	// binding of a sensor with a platform TLS pin).
	sticky       string
	stickyLoaded bool
	// httpsPinned: the HTTPS requests enforce a platform TLS pin.
	httpsPinned bool
	failures    int
	// rebuild: repeated failures asked for a negotiation; the binding gets
	// new clients even if the answer is the same.
	rebuild bool
	// sel is the remembered outcome of the last gRPC attempt (CertDir).
	sel       selection
	selLoaded bool
	renegoNow chan struct{}
	// retrySoon: the last negotiation kept the binding because the
	// platform did not answer; the next one comes after platformRetry.
	retrySoon atomic.Bool
	onEvent   func(*core.HeartbeatHints)
	streamGen chan struct{} // closed when the binding changes
}

// EnableTransportV3 installs protocol v3 under the client (key-bound
// clients only; a bearer-key client stays on v2). StartTransport negotiates.
func (c *Client) EnableTransportV3(opts TransportOptions) {
	if opts.Shared {
		opts.Mode = TransportV2 // no gRPC probes later either
	}
	if opts.Mode == "" {
		opts.Mode = TransportAuto
	}
	if opts.ReprobeInterval <= 0 {
		opts.ReprobeInterval = defaultReprobe
	}
	if opts.FailureThreshold <= 0 {
		opts.FailureThreshold = defaultFailStreak
	}
	m := &v3Manager{c: c, opts: opts, renegoNow: make(chan struct{}, 1), streamGen: make(chan struct{}),
		httpsPinned: httpsec.HasAPIPin() && strings.HasPrefix(strings.ToLower(c.baseURL), "https://")}
	if st, ok := c.httpClient.Transport.(*sensorsig.Transport); ok && c.signed {
		m.signer = st.Signer
	}
	m.next = c.httpClient.Transport
	base := ""
	if u, err := urlPath(c.baseURL); err == nil {
		base = u
	}
	m.rt = &v3RoundTripper{next: m.next, state: &m.state, prefix: base + protov2.PathPrefix, failed: m.failed}
	c.httpClient.Transport = m.rt
	c.v3 = m
}

// SetControlEventHandler receives the control stream's events (the doorbell,
// pushed); a sensor hands them to core.Doorbell.Handle.
func (c *Client) SetControlEventHandler(f func(*core.HeartbeatHints)) {
	if c.v3 == nil {
		return
	}
	c.v3.mu.Lock()
	c.v3.onEvent = f
	c.v3.mu.Unlock()
}

// TransportStatus is the transport in use (v2 without protocol v3).
func (c *Client) TransportStatus() TransportStatus {
	if c.v3 == nil {
		return TransportStatus{Binding: BindingV2}
	}
	st := c.v3.state.Load()
	if st == nil {
		return TransportStatus{Binding: BindingV2}
	}
	c.v3.mu.Lock()
	na := c.v3.notAfter
	c.v3.mu.Unlock()
	out := TransportStatus{Binding: st.binding, FallbackReason: st.reason, Since: st.since}
	if st.binding == BindingGRPC {
		out.CertificateNotAfter = na
	}
	return out
}

// StartTransport negotiates the transport now and keeps it current until
// ctx ends: renews the certificate, re-probes gRPC, renegotiates after
// repeated transport failures and runs the control stream. It returns the
// first negotiation's error (an identity refusal); the client then sends
// nothing but hello and the heartbeat until the identity is accepted again
// (no downgrade).
func (c *Client) StartTransport(ctx context.Context) error {
	m := c.v3
	if m == nil {
		return nil
	}
	err := m.negotiate(ctx)
	go m.loop(ctx)
	go m.streamLoop(ctx)
	return err
}

func (m *v3Manager) logf(format string, args ...any) {
	if m.opts.Logf != nil {
		m.opts.Logf(format, args...)
	}
}

// set installs a binding and restarts the control stream. ctl is the
// binding's control client (its own connection; nil: the control traffic
// shares svc). path is the v3 path of the HTTPS binding ("" otherwise).
func (m *v3Manager) set(svc, ctl sensorv3connect.SensorServiceClient, b Binding, reason, path string) {
	old := m.state.Load()
	if old != nil && old.blocked == nil && old.binding == b && old.reason == reason && old.svc == svc {
		return
	}
	since := time.Now()
	if old != nil && old.binding == b {
		since = old.since
	}
	m.mu.Lock()
	m.state.Store(&v3State{svc: svc, ctl: ctl, binding: b, reason: reason, path: path, since: since})
	m.failures = 0
	m.rebuild = false
	close(m.streamGen)
	m.streamGen = make(chan struct{})
	m.mu.Unlock()
	if reason != "" {
		m.logf("transport: %s (%s)", b, reason)
	} else {
		m.logf("transport: %s", b)
	}
}

// confirm puts old back when a negotiation ended where old already was on
// the HTTPS binding (same reason, same path): same clients, same since, and
// the control stream stays open. Not after repeated failures on the binding,
// whose connection may be broken. It reports whether it did.
func (m *v3Manager) confirm(old *v3State, reason, path string) bool {
	if old == nil || old.blocked != nil || old.svc == nil || old.binding != BindingHTTPS ||
		old.reason != reason || old.path != path {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.rebuild {
		return false
	}
	m.failures = 0
	m.state.Store(old)
	return true
}

// block stops all traffic (a hard transport error): see v3State.blocked.
func (m *v3Manager) block(b Binding, reason string, err error) {
	now := time.Now()
	st := &v3State{binding: b, reason: reason, since: now, blocked: err, said: now}
	say := true
	if old := m.state.Load(); old != nil && old.blocked != nil && old.reason == reason {
		// Not on every negotiation that ends the same: once a day.
		st.since = old.since
		if say = now.Sub(old.said) >= core.RefusalLogInterval; !say {
			st.said = old.said
		}
	}
	m.state.Store(st)
	m.mu.Lock()
	m.failures = 0
	close(m.streamGen)
	m.streamGen = make(chan struct{})
	m.mu.Unlock()
	if say {
		m.logf("transport: no binding, sending nothing (%s): %v", reason, err)
	}
}

// failed counts a transport failure of the binding in use.
func (m *v3Manager) failed(b Binding, _ error) {
	m.mu.Lock()
	st := m.state.Load()
	if st == nil || st.binding != b {
		m.mu.Unlock()
		return
	}
	m.failures++
	trip := m.failures >= m.opts.FailureThreshold
	if trip {
		m.failures = 0
		m.rebuild = true
	}
	m.mu.Unlock()
	if trip {
		select {
		case m.renegoNow <- struct{}{}:
		default:
		}
	}
}

// negotiate picks the binding (RFC-059 T13).
func (m *v3Manager) negotiate(ctx context.Context) error {
	mode := m.opts.Mode
	if m.opts.Shared {
		m.set(nil, nil, BindingV2, ReasonSharedSensor, "")
		return nil
	}
	if mode == TransportV2 {
		m.set(nil, nil, BindingV2, ReasonForcedByConfig, "")
		return nil
	}
	if m.signer == nil {
		m.set(nil, nil, BindingV2, ReasonNotKeyBound, "")
		return nil
	}
	// The v2 hello says whether and where v3 is served. It runs on v2;
	// a blocked sensor, or one that must use gRPC, lets only the hello
	// through meanwhile.
	old := m.state.Load()
	if mode == TransportGRPC || (old != nil && old.blocked != nil) {
		blocked := errors.New("protocol v3: negotiating the transport")
		if old != nil && old.blocked != nil {
			blocked = old.blocked
		}
		m.state.Store(&v3State{binding: BindingGRPC, reason: "negotiating", since: time.Now(), blocked: blocked})
	} else {
		m.state.Store(&v3State{binding: BindingV2, since: time.Now()})
	}
	hello, err := m.c.Hello(ctx)
	if err != nil {
		// No answer is not "no v3": a platform restart or a gateway 502
		// must not move a sensor off its binding.
		if m.keep(old, mode, err) {
			return nil
		}
		if mode == TransportGRPC {
			return m.grpcRequired(ReasonPlatformUnreachable)
		}
		m.set(nil, nil, BindingV2, ReasonPlatformUnreachable, "")
		return nil
	}
	if hello.TransportV3 == nil || hello.TransportV3.HTTPSPath == "" {
		if mode == TransportGRPC {
			return m.grpcRequired(ReasonPlatformWithoutV3)
		}
		m.set(nil, nil, BindingV2, ReasonPlatformWithoutV3, "")
		return nil
	}
	https := m.httpsClient(hello.TransportV3.HTTPSPath)

	reason := ""
	switch {
	case mode == TransportHTTPS:
		reason = ReasonForcedByConfig
	case grpcEndpoint(hello.TransportV3) == "":
		if mode == TransportGRPC {
			return m.grpcRequired(ReasonPlatformWithoutGRPC)
		}
		reason = ReasonPlatformWithoutGRPC
	case mode == TransportAuto && m.skipsGRPC(&reason):
	default:
		svc, r, err := m.tryGRPC(ctx, https, grpcEndpoint(hello.TransportV3))
		switch {
		case errors.Is(err, ErrPlatformCertificate):
			m.block(BindingGRPC, ReasonPlatformCertificate, err)
			return err
		case err != nil:
			m.block(BindingV2, ReasonIdentityRefused, err)
			return err
		}
		if svc != nil {
			m.remember(BindingGRPC, "", time.Now())
			// Heartbeats and command polls get a connection of their own,
			// so a large result upload never holds them up.
			m.set(svc, m.grpcClient(grpcEndpoint(hello.TransportV3)), BindingGRPC, "", "")
			return nil
		}
		if mode == TransportGRPC {
			return m.grpcRequired(r)
		}
		m.remember(BindingHTTPS, r, time.Now())
		reason = r
	}

	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	_, err = https.Hello(pctx, connect.NewRequest(&sensorv3.HelloRequest{}))
	cancel()
	switch {
	case err == nil:
		if path := hello.TransportV3.HTTPSPath; !m.confirm(old, reason, path) {
			m.set(https, m.httpsControlClient(path), BindingHTTPS, reason, path)
		}
		return nil
	case identityError(err):
		err = fmt.Errorf("%w: %v", ErrIdentityRefused, err)
		m.block(BindingV2, ReasonIdentityRefused, err)
		return err
	case connect.CodeOf(err) == connect.CodeUnavailable && m.keep(old, mode, err):
		return nil
	}
	m.set(nil, nil, BindingV2, ReasonHTTPSUnavailable, "")
	return nil
}

// keep puts back the working v3 binding old when the platform did not
// answer the negotiation, and asks for a retry soon. It reports whether it
// did.
func (m *v3Manager) keep(old *v3State, mode TransportMode, err error) bool {
	if mode == TransportGRPC || old == nil || old.blocked != nil || old.svc == nil {
		return false
	}
	m.state.Store(old)
	m.retrySoon.Store(true)
	m.logf("transport: the platform did not answer the negotiation (%s); staying on %s", strings.TrimSpace(err.Error()), old.binding)
	return true
}

// skipsGRPC reports whether the remembered network failure's backoff is
// still running, and sets *reason to that failure.
func (m *v3Manager) skipsGRPC(reason *string) bool {
	r, skip := m.skipGRPC(time.Now())
	if skip {
		*reason = r
		m.logf("transport: gRPC binding skipped until its backoff ends (last failure: %s)", r)
	}
	return skip
}

// grpcRequired blocks a sensor with SENSOR_TRANSPORT=grpc whose gRPC
// binding is unavailable: it never drops to the HTTPS binding or v2, and
// tries again later.
func (m *v3Manager) grpcRequired(reason string) error {
	err := fmt.Errorf("protocol v3 gRPC binding unavailable (%s) and SENSOR_TRANSPORT=grpc: not falling back", reason)
	m.block(BindingGRPC, reason, err)
	return err
}

// httpsClient is the HTTPS binding's client: the platform host, the signed
// v2 transport (RFC 9421) underneath.
func (m *v3Manager) httpsClient(path string) sensorv3connect.SensorServiceClient {
	// No redirect is followed: the platform does not issue any, and the
	// signing transport underneath would sign the RPC again for whatever
	// host a 307/308 names (the signature does not cover the host), sending
	// the body there, even over plain http.
	hc := &http.Client{Transport: m.next, CheckRedirect: httpsec.RefuseRedirects}
	// The same answer size limit as v2 (maxResponseBodyBytes): an answer
	// over it is ErrResponseTooLarge on both bindings (v3ReadLimitExceeded).
	return sensorv3connect.NewSensorServiceClient(hc, strings.TrimRight(m.c.baseURL, "/")+path,
		connect.WithReadMaxBytes(maxResponseBodyBytes))
}

// httpsControlClient is the HTTPS binding's client for control traffic
// (heartbeats, command polls): the same signed transport as httpsClient,
// on a connection pool of its own and the platform path's proxy
// (SENSOR_CONTROL_PROXY), as the v2 control client has. Over HTTP/2 one
// connection carries every request, so a large slow upload would otherwise
// hold a heartbeat behind it until the sensor looks stale.
func (m *v3Manager) httpsControlClient(path string) sensorv3connect.SensorServiceClient {
	hc := &http.Client{Transport: ownPool(m.next), CheckRedirect: httpsec.RefuseRedirects}
	return sensorv3connect.NewSensorServiceClient(hc, strings.TrimRight(m.c.baseURL, "/")+path,
		connect.WithReadMaxBytes(maxResponseBodyBytes))
}

// ownPool is rt on a connection pool of its own: the *http.Transport
// underneath (below the request signer, which is kept) is cloned with the
// platform path's proxy. Another kind of transport is returned as it is.
func ownPool(rt http.RoundTripper) http.RoundTripper {
	inner, signer := rt, (*sensorsig.Transport)(nil)
	if st, ok := inner.(*sensorsig.Transport); ok {
		inner, signer = st.Base, st
	}
	tr, ok := inner.(*http.Transport)
	if !ok {
		return rt
	}
	ctl := tr.Clone()
	ctl.Proxy = httpsec.APIProxy().Func()
	if signer != nil {
		return &sensorsig.Transport{Signer: signer.Signer, Base: ctl, MaxBody: signer.MaxBody}
	}
	return ctl
}

// tryGRPC gets a certificate when needed and says hello over gRPC. It
// returns the client on success, or the fallback reason; err is an identity
// refusal (no fallback).
func (m *v3Manager) tryGRPC(ctx context.Context, https sensorv3connect.SensorServiceClient, endpoint string) (sensorv3connect.SensorServiceClient, string, error) {
	fresh := false
	if !m.haveCert(endpoint) {
		if err := m.issue(ctx, https, m.httpsPinned); err != nil {
			if identityError(err) {
				return nil, "", fmt.Errorf("%w: %v", ErrIdentityRefused, err)
			}
			return nil, ReasonCertificates, nil
		}
		fresh = true
	}
	for attempt := 0; attempt < 2; attempt++ {
		svc := m.grpcClient(endpoint)
		pctx, cancel := context.WithTimeout(ctx, probeTimeout)
		_, err := svc.Hello(pctx, connect.NewRequest(&sensorv3.HelloRequest{}))
		cancel()
		if err == nil {
			return svc, "", nil
		}
		if platformCertRejected(err) {
			return nil, ReasonPlatformCertificate, fmt.Errorf("%w (%s): %v", ErrPlatformCertificate, endpoint, err)
		}
		if !identityError(err) && !certRefused(err) {
			m.logf("transport: gRPC binding at %s unavailable: %v", endpoint, err)
			return nil, fallbackReason(err), nil
		}
		// The platform refused the certificate: a new one, once. A second
		// refusal is the identity's, not the certificate's.
		if fresh || attempt == 1 {
			return nil, "", fmt.Errorf("%w: %v", ErrIdentityRefused, err)
		}
		if err := m.issue(ctx, https, m.httpsPinned); err != nil {
			if identityError(err) {
				return nil, "", fmt.Errorf("%w: %v", ErrIdentityRefused, err)
			}
			return nil, ReasonCertificates, nil
		}
		fresh = true
	}
	return nil, ReasonGRPCFailed, nil
}

// grpcClient speaks gRPC over HTTP/2 with the client certificate, trusting
// only the pinned sensor CA for the platform's certificate.
func (m *v3Manager) grpcClient(endpoint string) sensorv3connect.SensorServiceClient {
	host := endpoint
	if h, port, err := net.SplitHostPort(endpoint); err == nil {
		host = h
		// TLS 1.3 against the pinned CA with ServerName host: the
		// last-known-good fallback is safe here too.
		httpsec.APILastGood().Track(host, port)
	}
	m.mu.Lock()
	pin := m.pin
	m.mu.Unlock()
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: host,
		RootCAs:    pin,
		// h2 is what the listener negotiates; SensorALPN lets the gateway
		// route this connection to it on the platform's own port.
		NextProtos: []string{"h2", SensorALPN},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			if c := m.cert.Load(); c != nil {
				return c, nil
			}
			return &tls.Certificate{}, nil
		},
	}
	p := new(http.Protocols)
	p.SetHTTP2(true)
	// The API client's transport (dial guard, platform proxy), HTTP/2 only,
	// with this TLS configuration.
	tr, ok := httpsec.NewAPIClient(0).Transport.(*http.Transport)
	if !ok {
		tr = &http.Transport{Proxy: httpsec.APIProxy().Func()}
	}
	tr = tr.Clone()
	tr.TLSClientConfig = cfg
	tr.Protocols = p
	tr.TLSHandshakeTimeout = 10 * time.Second
	tr.IdleConnTimeout = 90 * time.Second
	tr.ForceAttemptHTTP2 = true
	return sensorv3connect.NewSensorServiceClient(&http.Client{Transport: tr, CheckRedirect: httpsec.RefuseRedirects}, "https://"+endpoint, connect.WithGRPC(),
		connect.WithReadMaxBytes(maxResponseBodyBytes))
}

// haveCert loads a cached certificate for endpoint that is not yet due for
// renewal.
func (m *v3Manager) haveCert(endpoint string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.cert.Load() != nil && m.endpoint == endpoint && time.Now().Before(m.renewAt) {
		return true
	}
	if m.opts.CertDir == "" {
		return false
	}
	chain, err1 := os.ReadFile(filepath.Join(m.opts.CertDir, certFile))
	pinPEM, err2 := os.ReadFile(filepath.Join(m.opts.CertDir, pinFile))
	if err1 != nil || err2 != nil {
		return false
	}
	var cached struct {
		Endpoint string `json:"endpoint"`
	}
	if b, err := os.ReadFile(filepath.Join(m.opts.CertDir, certFile+".json")); err == nil {
		_ = json.Unmarshal(b, &cached)
	}
	if cached.Endpoint != endpoint {
		return false
	}
	return m.install(string(chain), string(pinPEM), endpoint) == nil && time.Now().Before(m.renewAt)
}

// install parses and installs a certificate chain for the sensor key and
// the CA bundle to pin. Callers hold m.mu.
func (m *v3Manager) install(chainPEM, caPEM, endpoint string) error {
	var cert tls.Certificate
	for rest := []byte(chainPEM); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			cert.Certificate = append(cert.Certificate, b.Bytes)
		}
	}
	if len(cert.Certificate) == 0 {
		return errors.New("no certificate")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return err
	}
	// The certificate must be for this sensor's key: never present one for
	// another key.
	if pub, ok := leaf.PublicKey.(interface{ Equal(crypto.PublicKey) bool }); !ok || !pub.Equal(m.signer.PublicKey()) {
		return errors.New("the certificate is not for the sensor key")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("no CA to pin")
	}
	cert.PrivateKey = m.signer.TLSKey()
	cert.Leaf = leaf
	m.cert.Store(&cert)
	m.notAfter = leaf.NotAfter
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	m.renewAt = leaf.NotBefore.Add(life * 2 / 3)
	m.pin, m.pinPEM, m.endpoint = pool, caPEM, endpoint
	m.sticky, m.stickyLoaded = caPEM, true
	return nil
}

// loadSticky reads the pinned gRPC CA bundle persisted by an earlier run,
// whatever endpoint it was for: an endpoint change alone never replaces
// it. Callers hold m.mu.
func (m *v3Manager) loadSticky() {
	if m.stickyLoaded {
		return
	}
	m.stickyLoaded = true
	if m.opts.CertDir == "" {
		return
	}
	if b, err := os.ReadFile(filepath.Join(m.opts.CertDir, pinFile)); err == nil && len(certificatesOf(string(b))) > 0 {
		m.sticky = string(b)
	}
}

// certificatesOf is the DER of each certificate in a PEM bundle.
func certificatesOf(pemData string) []string {
	var out []string
	for rest := []byte(pemData); ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, string(b.Bytes))
		}
	}
}

// sameCertificates reports whether two PEM bundles hold the same set of
// certificates.
func sameCertificates(a, b string) bool {
	ca, cb := certificatesOf(a), certificatesOf(b)
	slices.Sort(ca)
	slices.Sort(cb)
	return slices.Equal(slices.Compact(ca), slices.Compact(cb))
}

// issue asks the platform for a certificate (over svc) and installs it.
// pinned says whether svc's channel authenticates the platform by a pin
// (the gRPC binding, or the HTTPS binding under a platform TLS pin): only
// then may the answer replace the pinned gRPC CA bundle.
func (m *v3Manager) issue(ctx context.Context, svc sensorv3connect.SensorServiceClient, pinned bool) error {
	pctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	r, err := svc.IssueCertificate(pctx, connect.NewRequest(&sensorv3.IssueCertificateRequest{}))
	if err != nil {
		return err
	}
	msg := r.Msg
	m.mu.Lock()
	defer m.mu.Unlock()
	m.loadSticky()
	if m.sticky != "" && !pinned && !sameCertificates(m.sticky, msg.GetCaBundlePem()) {
		m.logf("transport: %v (re-pair, set SENSOR_CA_FINGERPRINT, or remove %s to accept it)", ErrCABundleChanged, pinFile)
		return ErrCABundleChanged
	}
	if err := m.install(msg.GetCertificateChainPem(), msg.GetCaBundlePem(), msg.GetGrpcEndpoint()); err != nil {
		return err
	}
	if !msg.GetRenewAfter().AsTime().IsZero() {
		m.renewAt = msg.GetRenewAfter().AsTime()
	}
	if m.opts.CertDir != "" {
		m.persist(msg.GetCertificateChainPem(), msg.GetCaBundlePem(), msg.GetGrpcEndpoint())
	}
	m.logf("transport: client certificate valid until %s", m.notAfter.UTC().Format(time.RFC3339))
	return nil
}

// persist writes the certificate, the pin and the endpoint (0600). Callers
// hold m.mu. A failure only costs a new certificate at the next start.
func (m *v3Manager) persist(chain, ca, endpoint string) {
	write := func(name, data string) {
		tmp := filepath.Join(m.opts.CertDir, "."+name+".tmp")
		if err := os.WriteFile(tmp, []byte(data), 0o600); err != nil {
			return
		}
		_ = os.Rename(tmp, filepath.Join(m.opts.CertDir, name))
	}
	write(certFile, chain)
	write(pinFile, ca)
	b, _ := json.Marshal(map[string]string{"endpoint": endpoint})
	write(certFile+".json", string(b))
}

// loop renews the certificate, re-probes gRPC and renegotiates after
// repeated failures until ctx ends.
func (m *v3Manager) loop(ctx context.Context) {
	for {
		st := m.state.Load()
		wait := m.nextNegotiation(st)
		m.mu.Lock()
		renewIn := time.Until(m.renewAt)
		m.mu.Unlock()
		if st != nil && st.binding == BindingGRPC && renewIn > 0 && renewIn < wait {
			wait = renewIn
		}
		if st != nil && st.blocked == nil && st.binding == BindingGRPC && renewIn <= 0 {
			wait = time.Second
		}
		if st != nil && st.blocked != nil {
			wait = blockedRetry + jitterDuration(blockedRetry/2)
		}
		select {
		case <-ctx.Done():
			return
		case <-m.renegoNow:
			m.logf("transport: repeated failures on %s, negotiating again", st.binding)
			_ = m.negotiate(ctx)
		case <-time.After(wait):
			st = m.state.Load()
			switch {
			case st != nil && st.blocked != nil:
				_ = m.negotiate(ctx)
			case st != nil && st.binding == BindingGRPC:
				m.mu.Lock()
				due := !time.Now().Before(m.renewAt)
				m.mu.Unlock()
				if due {
					// Over the gRPC binding, which the pinned CA bundle authenticates.
					if err := m.issue(ctx, st.svc, true); err != nil {
						m.logf("transport: certificate renewal failed: %v", err)
						if identityError(err) {
							_ = m.negotiate(ctx)
						}
					}
				}
			case m.opts.Mode == TransportAuto && (st == nil || st.reason != ReasonNotKeyBound):
				_ = m.negotiate(ctx)
			}
		}
	}
}

// streamLoop keeps the control stream open on a v3 binding and hands its
// events to the handler. A lost stream costs latency only: the heartbeat
// still carries the same hints.
func (m *v3Manager) streamLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		st := m.state.Load()
		m.mu.Lock()
		gen := m.streamGen
		onEvent := m.onEvent
		m.mu.Unlock()
		if st == nil || st.svc == nil || onEvent == nil {
			select {
			case <-ctx.Done():
				return
			case <-gen:
			case <-time.After(5 * time.Second):
			}
			continue
		}
		sctx, cancel := context.WithCancel(ctx)
		go func() {
			select {
			case <-gen:
				cancel()
			case <-sctx.Done():
			}
		}()
		started := time.Now()
		err := m.subscribe(sctx, st.svc, onEvent)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err != nil && sctx.Err() == nil {
			m.logf("transport: control stream on %s ended: %v", st.binding, err)
		}
		if connect.CodeOf(err) == connect.CodeUnimplemented {
			m.failed(st.binding, err)
		}
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff + jitterDuration(backoff/2)):
		}
		backoff = min(backoff*2, streamMaxBackoff)
	}
}

func (m *v3Manager) subscribe(ctx context.Context, svc sensorv3connect.SensorServiceClient, onEvent func(*core.HeartbeatHints)) error {
	stream, err := svc.Subscribe(ctx, connect.NewRequest(&sensorv3.SubscribeRequest{}))
	if err != nil {
		return err
	}
	defer func() { _ = stream.Close() }()
	for stream.Receive() {
		ev := stream.Msg()
		if ev.GetKeepalive() {
			continue
		}
		onEvent(hintsOf(ev))
	}
	return stream.Err()
}

// hintsOf is a stream event as heartbeat hints (the same parser).
func hintsOf(ev *sensorv3.SubscribeResponse) *core.HeartbeatHints {
	pending := int(ev.GetPendingJobs())
	cv := ev.GetConfigVersion()
	raw, _ := json.Marshal(map[string]any{
		"status": ev.GetStatus(), "pending_jobs": pending, "actions": nonNilStrings(ev.GetActions()),
		"cancel_command_ids": nonNilStrings(ev.GetCancelCommandIds()), "config_version": cv,
	})
	return core.ParseHeartbeatHints(raw)
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// identityError reports a refusal by the platform of the sensor's identity.
func identityError(err error) bool {
	c := connect.CodeOf(err)
	return c == connect.CodeUnauthenticated || c == connect.CodePermissionDenied
}

// certRefused reports a TLS alert from the server about our certificate.
func certRefused(err error) bool {
	s := err.Error()
	return strings.Contains(s, "remote error: tls: bad certificate") ||
		strings.Contains(s, "remote error: tls: certificate required") ||
		strings.Contains(s, "remote error: tls: unknown certificate authority") ||
		strings.Contains(s, "remote error: tls: expired certificate") ||
		strings.Contains(s, "remote error: tls: revoked certificate") ||
		strings.Contains(s, "remote error: tls: certificate unknown")
}

// platformCertRejected reports a gRPC endpoint certificate this client
// refused (unknown authority, wrong name, expired): never a reason to fall
// back, unlike a network or ALPN failure.
func platformCertRejected(err error) bool {
	var cve *tls.CertificateVerificationError
	var ua x509.UnknownAuthorityError
	var he x509.HostnameError
	var ci x509.CertificateInvalidError
	if errors.As(err, &cve) || errors.As(err, &ua) || errors.As(err, &he) || errors.As(err, &ci) {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "tls: failed to verify certificate") || strings.Contains(s, "x509:")
}

// fallbackReason classifies a transport failure of the gRPC binding.
func fallbackReason(err error) string {
	s := err.Error()
	switch {
	case connect.CodeOf(err) == connect.CodeUnimplemented:
		return ReasonGRPCUnimplemented
	case strings.Contains(s, "x509:") || strings.Contains(s, "tls:") || strings.Contains(s, "handshake"):
		return ReasonHandshakeFailed
	case strings.Contains(s, "HTTP/1") || strings.Contains(s, "http2") || strings.Contains(s, "malformed HTTP") ||
		strings.Contains(s, "unexpected ALPN") || strings.Contains(s, "proxyconnect"):
		return ReasonHTTP2Refused
	case strings.Contains(s, "RST_STREAM") || strings.Contains(s, "stream error") || strings.Contains(s, "GOAWAY"):
		return ReasonStreamReset
	case strings.Contains(s, "dial") || strings.Contains(s, "connection refused") || strings.Contains(s, "no such host") ||
		strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline"):
		return ReasonGRPCUnreachable
	}
	return ReasonGRPCFailed
}

func jitterDuration(maxDur time.Duration) time.Duration {
	if maxDur <= 0 {
		return 0
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(maxDur)))
	if err != nil {
		return 0
	}
	return time.Duration(n.Int64())
}

package outbox

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

// ClientConfig is the relay's view of one outbox.
type ClientConfig struct {
	// URL is the outbox base, https://<address>:<port> (the edge's
	// WireGuard address by default).
	URL string
	// Key is the relay's outbox key: its TLS client key and its request
	// signing key. Keep it 0600 on the relay host.
	Key ed25519.PrivateKey
	// ServerCert is the outbox's certificate (CertificateText), taken from
	// the edge's install output. It is the only certificate trusted.
	ServerCert string
	// Timeout bounds one request (default 60s).
	Timeout time.Duration
}

// Client is the relay side of an outbox: it reads the edge's objects and
// creates the platform's.
type Client struct {
	base *url.URL
	hc   *http.Client
}

var _ mailbox.Mailbox = (*Client)(nil)

// NewClient checks cfg. The connection is made only to URL, never through
// a proxy, and only to the server whose certificate the relay pinned.
func NewClient(cfg ClientConfig) (*Client, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, errors.New("outbox: URL must be a bare https URL")
	}
	tlsCfg, err := ClientTLS(cfg.Key, cfg.ServerCert)
	if err != nil {
		return nil, err
	}
	signer, err := sensorsig.NewSigner(cfg.Key)
	if err != nil {
		return nil, err
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     false,
		MaxIdleConns:          2,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second,
	}
	hc := &http.Client{
		Transport:     &sensorsig.Transport{Signer: signer, Base: tr, MaxBody: int64(syncfeed.MaxObject)},
		Timeout:       cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return &Client{base: u, hc: hc}, nil
}

// ClientTLS is the relay's TLS configuration for one outbox: TLS 1.3, its
// own key as the client certificate, and the pinned server certificate as
// the only trusted root, under the fixed ServerName. The leaf's key must
// also equal the pinned certificate's key.
func ClientTLS(key ed25519.PrivateKey, serverCert string) (*tls.Config, error) {
	sc, err := parseCertificateText(serverCert)
	if err != nil {
		return nil, err
	}
	pin, err := Pin(sc.PublicKey)
	if err != nil {
		return nil, err
	}
	cert, err := SelfSigned(key)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(sc)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   ServerName,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errNoCert
			}
			p, err := Pin(cs.PeerCertificates[0].PublicKey)
			if err != nil || p != pin {
				return errNotPinned
			}
			return nil
		},
	}, nil
}

func (c *Client) url(name string) string {
	u := *c.base
	u.Path = PathPrefix + name
	return u.String()
}

// Get implements mailbox.Mailbox.
func (c *Client) Get(ctx context.Context, name string) ([]byte, error) {
	if err := mailbox.CheckRead(name); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url(name), nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		return mailbox.ReadAllLimited(resp.Body)
	case http.StatusNotFound:
		return nil, mailbox.ErrNotFound
	}
	return nil, fmt.Errorf("outbox: get: HTTP %d", resp.StatusCode)
}

// Create implements mailbox.Mailbox (platform names only).
func (c *Client) Create(ctx context.Context, name string, data []byte) error {
	if err := mailbox.CheckWrite(syncfeed.WriterPlatform, name, len(data), false); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.url(name), bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer drain(resp)
	switch resp.StatusCode {
	case http.StatusCreated, http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusConflict:
		return mailbox.ErrExists
	}
	return fmt.Errorf("outbox: put: HTTP %d", resp.StatusCode)
}

// Replace implements mailbox.Mailbox: the relay replaces nothing.
func (c *Client) Replace(context.Context, string, []byte) error { return mailbox.ErrName }

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

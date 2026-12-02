// Package s3box is the S3-compatible bucket backend of a sync-feed
// mailbox (pkg/mailbox). Both sides dial out to the bucket over HTTPS; the
// bucket sees only sealed objects named by a link token and a sequence
// number.
//
// Writes are create-only: PUT with "If-None-Match: *", so an object is
// never replaced (412 or 409 means the name is taken). The page index is
// the one exception. Credentials are the customer's, scoped per side by a
// bucket policy (the edge may put its own names and get the platform's,
// the relay the reverse, neither may delete); this package also refuses
// the other side's names before sending anything.
//
// Requests are signed with AWS Signature Version 4. Endpoints must be
// https unless AllowHTTP is set (tests). Requests go through the SSRF-safe
// client by default; an on-premises object store at a private address
// needs AllowPrivateEndpoint.
//
// Stability: Experimental (docs/STABILITY.md).
package s3box

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	v4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/httpsec"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

// Config locates the bucket.
type Config struct {
	// Endpoint is the service URL, for example https://s3.eu-west-1.amazonaws.com.
	Endpoint string
	// Region is the signing region ("us-east-1" when empty).
	Region string
	// Bucket is the bucket name.
	Bucket string
	// Prefix is an optional key prefix inside the bucket.
	Prefix string
	// PathStyle addresses the bucket in the path instead of the host name.
	PathStyle bool
	// AccessKeyID, SecretAccessKey and SessionToken are this side's
	// credentials. Keep them on the host (file 0600); never log them.
	AccessKeyID, SecretAccessKey, SessionToken string
	// Side is who uses this view (syncfeed.WriterEdge or
	// syncfeed.WriterPlatform for the relay).
	Side syncfeed.Writer
	// HTTPClient overrides the client (tests).
	HTTPClient *http.Client
	// AllowHTTP permits a plain-http endpoint (tests only).
	AllowHTTP bool
	// AllowPrivateEndpoint permits an endpoint at a private address.
	AllowPrivateEndpoint bool
	// Timeout bounds one request (default 60s).
	Timeout time.Duration
}

// Box is a bucket mailbox.
type Box struct {
	cfg    Config
	base   *url.URL
	client *http.Client
	signer *v4.Signer
	now    func() time.Time
}

var _ mailbox.Mailbox = (*Box)(nil)

// New checks cfg and returns the mailbox.
func New(cfg Config) (*Box, error) {
	u, err := url.Parse(cfg.Endpoint)
	if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return nil, errors.New("s3box: endpoint must be a bare https URL")
	}
	if u.Scheme != "https" && !(cfg.AllowHTTP && u.Scheme == "http") {
		return nil, errors.New("s3box: endpoint must use https")
	}
	if cfg.Bucket == "" || strings.ContainsAny(cfg.Bucket, "/?#") {
		return nil, errors.New("s3box: bucket name")
	}
	if strings.Contains(cfg.Prefix, "..") || strings.HasPrefix(cfg.Prefix, "/") {
		return nil, errors.New("s3box: prefix")
	}
	if cfg.AccessKeyID == "" || cfg.SecretAccessKey == "" {
		return nil, errors.New("s3box: credentials missing")
	}
	if cfg.Side != syncfeed.WriterEdge && cfg.Side != syncfeed.WriterPlatform {
		return nil, errors.New("s3box: side")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 60 * time.Second
	}
	c := cfg.HTTPClient
	if c == nil {
		if cfg.AllowPrivateEndpoint {
			c = &http.Client{Timeout: cfg.Timeout}
		} else {
			c = httpsec.SafeHTTPClient(cfg.Timeout)
		}
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &Box{cfg: cfg, base: u, client: c, signer: v4.NewSigner(), now: time.Now}, nil
}

func (b *Box) objectURL(name string) string {
	key := strings.TrimSuffix(b.cfg.Prefix, "/")
	if key != "" {
		key += "/"
	}
	key += name
	u := *b.base
	if b.cfg.PathStyle {
		u.Path = "/" + b.cfg.Bucket + "/" + key
	} else {
		u.Host = b.cfg.Bucket + "." + u.Host
		u.Path = "/" + key
	}
	return u.String()
}

func (b *Box) do(ctx context.Context, method, name string, body []byte, hdr http.Header) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, b.objectURL(name), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if body == nil {
		req.Body = http.NoBody
	}
	req.ContentLength = int64(len(body))
	for k, v := range hdr {
		req.Header[k] = v
	}
	sum := sha256.Sum256(body)
	ph := hex.EncodeToString(sum[:])
	req.Header.Set("X-Amz-Content-Sha256", ph)
	creds := aws.Credentials{AccessKeyID: b.cfg.AccessKeyID, SecretAccessKey: b.cfg.SecretAccessKey, SessionToken: b.cfg.SessionToken}
	if err := b.signer.SignHTTP(ctx, creds, req, ph, "s3", b.cfg.Region, b.now()); err != nil {
		return nil, fmt.Errorf("s3box: sign: %w", err)
	}
	return b.client.Do(req)
}

// statusErr maps a failed response to an error that carries no response
// body (the body is the store's, not ours to log).
func statusErr(op string, code int) error {
	return fmt.Errorf("s3box: %s: HTTP %d", op, code)
}

// Get implements mailbox.Mailbox.
func (b *Box) Get(ctx context.Context, name string) ([]byte, error) {
	if err := mailbox.CheckRead(name); err != nil {
		return nil, err
	}
	resp, err := b.do(ctx, http.MethodGet, name, nil, nil)
	if err != nil {
		return nil, err
	}
	defer drain(resp)
	switch resp.StatusCode {
	case http.StatusOK:
		return mailbox.ReadAllLimited(resp.Body)
	case http.StatusNotFound:
		return nil, mailbox.ErrNotFound
	case http.StatusForbidden:
		// Without list permission a missing key answers 403.
		return nil, mailbox.ErrNotFound
	}
	return nil, statusErr("get", resp.StatusCode)
}

// Create implements mailbox.Mailbox with a conditional create.
func (b *Box) Create(ctx context.Context, name string, data []byte) error {
	if err := mailbox.CheckWrite(b.cfg.Side, name, len(data), false); err != nil {
		return err
	}
	resp, err := b.do(ctx, http.MethodPut, name, data, http.Header{"If-None-Match": {"*"}, "Content-Type": {"application/octet-stream"}})
	if err != nil {
		return err
	}
	defer drain(resp)
	switch resp.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		return nil
	case http.StatusPreconditionFailed, http.StatusConflict:
		return mailbox.ErrExists
	}
	return statusErr("put", resp.StatusCode)
}

// Replace implements mailbox.Mailbox (page index only).
func (b *Box) Replace(ctx context.Context, name string, data []byte) error {
	if err := mailbox.CheckWrite(b.cfg.Side, name, len(data), true); err != nil {
		return err
	}
	resp, err := b.do(ctx, http.MethodPut, name, data, http.Header{"Content-Type": {"application/octet-stream"}})
	if err != nil {
		return err
	}
	defer drain(resp)
	if resp.StatusCode/100 == 2 {
		return nil
	}
	return statusErr("put", resp.StatusCode)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	_ = resp.Body.Close()
}

// Package dnsposture answers lookup jobs of capability check.dns_posture@1
// (contract package dnsposture): the DNS facts behind the platform's DNS
// checks, for one registrable domain and names under it. The contract's
// collector decides what is asked; this package is its DNS client and the
// job handler.
//
// Questions go to the host's recursive resolver over UDP, and over TCP when
// an answer does not fit. A question to a name server directly goes to port
// 53 of a public address only: the collector refuses a private or reserved
// one, and the client refuses it once more before it dials. One limiter paces
// every question of the sensor.
//
// Stability: Beta (docs/STABILITY.md).
package dnsposture

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/time/rate"

	"github.com/openctemio/contract/addrscope"
	contract "github.com/openctemio/contract/dnsposture"
)

// Config configures a Client.
type Config struct {
	// Resolvers are recursive resolvers (address or address:port), the
	// first one first. Empty: the name servers of ResolvConf.
	Resolvers []string
	// ResolvConf is a resolv.conf file (default /etc/resolv.conf).
	ResolvConf string
	// PerSecond bounds the questions of all jobs together (default 20).
	PerSecond float64
}

const (
	defaultPerSecond = 20
	// firstTry is how long the first datagram may stay unanswered before
	// the question is sent once more.
	firstTry   = 2 * time.Second
	resolvConf = "/etc/resolv.conf"
)

// Client asks DNS questions. It is safe for concurrent use.
type Client struct {
	resolvers []string // address:port
	limit     *rate.Limiter
	opts      contract.Options
	dial      func(ctx context.Context, network, address string) (net.Conn, error)
}

// New checks the configuration.
func New(cfg Config) (*Client, error) {
	resolvers := make([]string, 0, len(cfg.Resolvers))
	for _, r := range cfg.Resolvers {
		a, err := resolverAddress(r)
		if err != nil {
			return nil, err
		}
		resolvers = append(resolvers, a)
	}
	if len(resolvers) == 0 {
		path := cfg.ResolvConf
		if path == "" {
			path = resolvConf
		}
		f, err := os.Open(path) // #nosec G304 -- the host's resolver configuration
		if err != nil {
			return nil, fmt.Errorf("dnsposture: no resolver configured: %w", err)
		}
		defer func() { _ = f.Close() }()
		if resolvers, err = systemResolvers(f); err != nil {
			return nil, err
		}
	}
	per := cfg.PerSecond
	if per <= 0 {
		per = defaultPerSecond
	}
	return &Client{resolvers: resolvers, limit: rate.NewLimiter(rate.Limit(per), max(int(per), 1)), dial: (&net.Dialer{}).DialContext}, nil
}

// Resolvers returns the resolvers in use, "address:port".
func (c *Client) Resolvers() []string { return append([]string(nil), c.resolvers...) }

func resolverAddress(s string) (string, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil {
		return net.JoinHostPort(a.String(), "53"), nil
	}
	if ap, err := netip.ParseAddrPort(s); err == nil && ap.Port() != 0 {
		return ap.String(), nil
	}
	return "", fmt.Errorf("dnsposture: resolver %q is not an address or address:port", clip(s))
}

// systemResolvers reads the name servers of a resolv.conf.
func systemResolvers(r io.Reader) ([]string, error) {
	b, err := io.ReadAll(io.LimitReader(r, 64<<10))
	if err != nil {
		return nil, fmt.Errorf("dnsposture: resolver configuration: %w", err)
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || f[0] != "nameserver" {
			continue
		}
		if a, err := resolverAddress(f[1]); err == nil {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("dnsposture: the resolver configuration names no name server")
	}
	return out, nil
}

// errServer: a direct question to an address that is not public.
var errServer = errors.New("dnsposture: the name server address is not public")

// Ask implements the contract's Asker: one question, sent at most twice.
func (c *Client) Ask(ctx context.Context, q contract.Question) (contract.Reply, error) {
	servers := c.resolvers
	if q.Server != "" {
		a, err := netip.ParseAddr(q.Server)
		if err != nil || a.Zone() != "" || addrscope.IsInternal(a) { // a zone is an interface of this host
			return contract.Reply{}, errServer
		}
		servers = []string{net.JoinHostPort(a.String(), "53")}
	}
	if err := c.limit.Wait(ctx); err != nil {
		return contract.Reply{}, contract.ErrTimeout // no slot before the question's time is up
	}
	query, err := newQuery(q)
	if err != nil {
		return contract.Reply{}, err
	}
	wait := firstTry
	if d, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(d)/2)
	}
	tryCtx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	rep, err := c.exchange(tryCtx, servers[0], query)
	if err == nil || errors.Is(err, contract.ErrMalformed) || ctx.Err() != nil {
		return rep, err
	}
	return c.exchange(ctx, servers[1%len(servers)], query)
}

// exchange sends the query and reads the response, over TCP when it does not
// fit in a datagram.
func (c *Client) exchange(ctx context.Context, server string, q query) (contract.Reply, error) {
	b, err := c.udp(ctx, server, q)
	if err != nil {
		return contract.Reply{}, err
	}
	rep, truncated, err := q.parse(b)
	if err != nil || !truncated {
		return rep, err
	}
	if b, err = c.tcp(ctx, server, q); err != nil {
		return contract.Reply{}, err
	}
	rep, truncated, err = q.parse(b)
	if err == nil && truncated {
		err = contract.ErrMalformed
	}
	return rep, err
}

func (c *Client) open(ctx context.Context, network, server string) (net.Conn, error) {
	conn, err := c.dial(ctx, network, server)
	if err != nil {
		return nil, netErr(ctx, err)
	}
	if d, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(d)
	}
	return conn, nil
}

func (c *Client) udp(ctx context.Context, server string, q query) ([]byte, error) {
	conn, err := c.open(ctx, "udp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	if _, err := conn.Write(q.packed); err != nil {
		return nil, netErr(ctx, err)
	}
	buf := make([]byte, 64<<10)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, netErr(ctx, err)
		}
		if q.answeredBy(buf[:n]) { // else a late or forged datagram
			return buf[:n], nil
		}
	}
}

func (c *Client) tcp(ctx context.Context, server string, q query) ([]byte, error) {
	conn, err := c.open(ctx, "tcp", server)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(q.packed))) // #nosec G115 -- one question is under 512 bytes
	if _, err := conn.Write(append(framed, q.packed...)); err != nil {
		return nil, netErr(ctx, err)
	}
	var size [2]byte
	if _, err := io.ReadFull(conn, size[:]); err != nil {
		return nil, netErr(ctx, err)
	}
	b := make([]byte, int(size[0])<<8|int(size[1]))
	if _, err := io.ReadFull(conn, b); err != nil {
		return nil, netErr(ctx, err)
	}
	if !q.answeredBy(b) {
		return nil, contract.ErrMalformed
	}
	return b, nil
}

func netErr(ctx context.Context, err error) error {
	var ne net.Error
	if ctx.Err() != nil || (errors.As(err, &ne) && ne.Timeout()) {
		return contract.ErrTimeout
	}
	return fmt.Errorf("dnsposture: %w", err)
}

// ErrTargetMismatch: a job's input asks about another domain than its signed
// target.
var ErrTargetMismatch = errors.New("dnsposture: the input's domain is not the job's target")

// ErrNotRegistrable: the domain is a public suffix, or a name below a
// registrable domain.
var ErrNotRegistrable = errors.New("dnsposture: not a registrable domain")

// Job answers one lookup job (pkg/lookupjob Handler) for tenantID. target is
// the job's signed target; the input must ask about exactly that domain,
// which must be one that is registered at a registry.
func (c *Client) Job(ctx context.Context, tenantID, target string, input json.RawMessage) (any, error) {
	var in contract.Input
	dec := json.NewDecoder(bytes.NewReader(input))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		return nil, fmt.Errorf("%w: input: %w", contract.ErrInvalid, err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%w: input: trailing data", contract.ErrInvalid)
	}
	in, err := contract.CheckInput(in)
	if err != nil {
		return nil, err
	}
	switch {
	case tenantID == "":
		return nil, errors.New("dnsposture: a lookup job needs its organization")
	case strings.TrimSuffix(strings.ToLower(strings.TrimSpace(target)), ".") != in.Domain:
		return nil, ErrTargetMismatch
	case !registrable(in.Domain):
		return nil, ErrNotRegistrable
	}
	return contract.Collect(ctx, c, in, c.opts)
}

// registrable reports whether domain is one label below its public suffix.
// Only the ICANN section of the list counts: a suffix of its private section
// (a hosting provider's) is a domain that provider registered.
func registrable(domain string) bool {
	for rest := domain; ; {
		suffix, icann := publicsuffix.PublicSuffix(rest)
		if icann || !strings.Contains(suffix, ".") {
			below, ok := strings.CutSuffix(domain, "."+suffix)
			return ok && below != "" && !strings.Contains(below, ".")
		}
		_, rest, _ = strings.Cut(suffix, ".") // the suffix of the private suffix
	}
}

func clip(s string) string {
	if len(s) > 64 {
		return s[:64] + "..."
	}
	return s
}

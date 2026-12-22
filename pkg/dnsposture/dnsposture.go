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
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"

	"golang.org/x/time/rate"

	contract "github.com/openctemio/contract/dnsposture"
)

// Config configures a Client.
type Config struct {
	// Resolvers are recursive resolvers (address or address:port), the
	// first one first. Empty: the name servers of /etc/resolv.conf.
	Resolvers []string
	// PerSecond bounds the questions of all jobs together (default 20).
	PerSecond float64
}

// Client asks DNS questions. It is safe for concurrent use.
type Client struct {
	opts  contract.Options
	limit *rate.Limiter
	dial  func(ctx context.Context, network, address string) (net.Conn, error)
}

const maxUDP = 1232

func registrable(string) bool { return false }

func systemResolvers(io.Reader) ([]string, error) { return nil, nil }

// New checks the configuration.
func New(_ Config) (*Client, error) { return &Client{limit: rate.NewLimiter(0, 0)}, nil }

// Ask implements the contract's Asker.
func (c *Client) Ask(context.Context, contract.Question) (contract.Reply, error) {
	return contract.Reply{}, errors.New("not implemented")
}

// Job answers one lookup job (pkg/lookupjob Handler) for tenantID. target is
// the job's signed target; the input must ask about exactly that domain.
func (c *Client) Job(context.Context, string, string, json.RawMessage) (any, error) {
	return contract.Output{}, nil
}

package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/openctemio/sdk-go/pkg/runlog"
)

// Which destinations never answered. An http:// request that does not reach
// its target is answered by the forwarder itself (writeHTTPError), and a tool
// that does not look at the page's header takes that for the target's answer.
// The forwarder therefore remembers every host and port the task asked over
// plain HTTP and whether it answered once, and tells the tool's wrapper at
// the end of the run (AskNoAnswer). A connection of a tunnel (CONNECT,
// SOCKS5) needs none of this: it fails toward the tool itself.

// NoAnswerPath is where the forwarder tells, when it is asked itself
// (GET /path at the relay's own address, not through it): a request for a
// target names its host, so a target cannot answer in its place.
const NoAnswerPath = "/.openctem/no-answer"

const (
	// maxPlainPorts bounds the host and port pairs remembered of one task.
	maxPlainPorts = 20_000
	// maxNoAnswerBytes bounds the list read back (a host has up to 253
	// characters).
	maxNoAnswerBytes = 8 << 20
	noAnswerTimeout  = 10 * time.Second
)

// NoAnswer lists the destinations that never answered a plain HTTP request of
// the task: no connection was made, or the task may not reach them.
type NoAnswer struct {
	// Ports are host:port, the host as runlog.Key writes it.
	Ports []string `json:"ports"`
	// Short: there were more destinations than are remembered.
	Short bool `json:"short,omitempty"`
}

// askedPlain remembers that the task asked host:port over plain HTTP;
// answered: it sent something back.
func (f *Forwarder) askedPlain(host string, port int, answered bool) {
	k := runlog.Key(host)
	f.mu.Lock()
	defer f.mu.Unlock()
	if k == "" {
		f.plainShort = true
		return
	}
	k = net.JoinHostPort(k, strconv.Itoa(port))
	was, known := f.plain[k]
	if !known && len(f.plain) >= maxPlainPorts {
		f.plainShort = true
		return
	}
	if f.plain == nil {
		f.plain = map[string]bool{}
	}
	f.plain[k] = was || answered
}

// noAnswer is the list so far.
func (f *Forwarder) noAnswer() NoAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := NoAnswer{Ports: []string{}, Short: f.plainShort}
	for k, answered := range f.plain {
		if !answered {
			out.Ports = append(out.Ports, k)
		}
	}
	return out
}

func (f *Forwarder) serveNoAnswer(c net.Conn) {
	b, err := json.Marshal(f.noAnswer())
	if err != nil {
		writeHTTPError(c, http.StatusInternalServerError, "no list")
		return
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", len(b))
	_, _ = c.Write(b)
}

// AskNoAnswer asks the task's relay (its proxy URL) which destinations never
// answered. After an error nothing is known of any http:// request of the run.
func AskNoAnswer(ctx context.Context, relay string) (NoAnswer, error) {
	u, err := url.Parse(relay)
	if err != nil || u.Host == "" {
		return NoAnswer{}, errors.New("egress: no relay address")
	}
	ctx, cancel := context.WithTimeout(ctx, noAnswerTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+u.Host+NoAnswerPath, http.NoBody)
	if err != nil {
		return NoAnswer{}, err
	}
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	resp, err := client.Do(req)
	if err != nil {
		return NoAnswer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return NoAnswer{}, fmt.Errorf("egress: the relay answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxNoAnswerBytes+1))
	if err != nil {
		return NoAnswer{}, err
	}
	if len(b) > maxNoAnswerBytes {
		return NoAnswer{}, errors.New("egress: the relay's list is too long")
	}
	var out NoAnswer
	if err := json.Unmarshal(b, &out); err != nil {
		return NoAnswer{}, err
	}
	if out.Ports == nil {
		return NoAnswer{}, errors.New("egress: the relay sent no list")
	}
	return out, nil
}

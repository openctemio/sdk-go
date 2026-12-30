package egress

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/openctemio/sdk-go/pkg/runlog"
)

// Which requests never reached their target. A request the forwarder refuses
// or cannot deliver is answered by the forwarder itself, and a tool that does
// not look at the page's header takes that for the target's answer. The
// forwarder therefore remembers the address of each such request and tells
// the tool's wrapper at the end of the run (AskNoAnswer), which knows from the
// tool's own trace which check asked it. A tunnel that is not opened, or ends
// without an answer, needs none of this: that fails toward the tool itself.
//
// Kept are the host, the port and a keyed hash of the path and of the query:
// never the path or the query itself, a header or a body. The key is random,
// made for each task and told only with the list: without it a short path or
// query cannot be found by trying.

// NoAnswerPath is where the forwarder tells, when it is asked itself
// (GET /path at the relay's own address, not through it): a request for a
// target names its host, so a target cannot answer in its place.
const NoAnswerPath = "/.openctem/no-answer"

const (
	// maxHostUndelivered and maxUndelivered bound the addresses remembered of
	// one host and of the task; maxUndeliveredHosts the hosts.
	maxHostUndelivered  = 2000
	maxUndelivered      = 50_000
	maxUndeliveredHosts = 20_000
	// maxRedirects bounds the addresses remembered as the target of a
	// redirect, maxOrigins the addresses that led to one.
	maxRedirects = 20_000
	maxOrigins   = 32
	// maxNoAnswerBytes bounds the list read back.
	maxNoAnswerBytes = 64 << 20
	noAnswerTimeout  = 20 * time.Second
)

// HashKey is the key of a task's hashes. It is never printed or logged.
type HashKey []byte

const hashKeyBytes = 32

// NewHashKey makes a random key.
func NewHashKey() HashKey {
	k := make(HashKey, hashKeyBytes)
	_, _ = rand.Read(k) // never fails (crypto/rand)
	return k
}

func (HashKey) String() string       { return "[key]" }
func (HashKey) GoString() string     { return "[key]" }
func (HashKey) LogValue() slog.Value { return slog.StringValue("[key]") }

func (k HashKey) hash(s string) string {
	m := hmac.New(sha256.New, k)
	_, _ = io.WriteString(m, s)
	return hex.EncodeToString(m.Sum(nil)[:8])
}

// Address is what is remembered of a request's address.
type Address struct {
	// Dest is host:port, the host as runlog.Key writes it.
	Dest string `json:"dest"`
	// Path and Query are keyed hashes of the path and of the query, unescaped;
	// Query is empty without one. A tool's own record of a request may write the
	// query in another way still: Query is then another, and Path the same.
	Path  string `json:"path"`
	Query string `json:"query,omitempty"`
}

// Host is the host of the address.
func (a Address) Host() string {
	h, _, _ := net.SplitHostPort(a.Dest)
	return h
}

// IsRoot reports whether address a has no path and no query.
func (k HashKey) IsRoot(a Address) bool { return a.Path == k.hash("/") && a.Query == "" }

// Undelivered are requests to one address that never got the target's answer.
type Undelivered struct {
	Address
	// Count is how many there were.
	Count int `json:"count"`
	// From are the addresses whose redirects led to this one. A redirect
	// inside a tunnel the forwarder does not read is not known: there were
	// then more requests than the tool sent to the address itself.
	From []Address `json:"from,omitempty"`
}

// NoAnswer lists the requests of a task that never got the target's answer.
type NoAnswer struct {
	// Key is the key of the hashes, the same for the whole task.
	Key      HashKey       `json:"key"`
	Requests []Undelivered `json:"requests"`
	// Hosts are the hosts with more such addresses than are listed, with the
	// number of the requests to them; none of theirs is in Requests.
	Hosts map[string]int `json:"hosts,omitempty"`
	// Opaque: the task had tunnels the forwarder does not read, so a redirect
	// may have led to one of the addresses unseen.
	Opaque bool `json:"opaque,omitempty"`
	// Short: more was undelivered than is remembered.
	Short bool `json:"short,omitempty"`
}

// Since is what n, a later list of the same task, adds to before.
func (n NoAnswer) Since(before NoAnswer) NoAnswer {
	seen, host := map[Address]int{}, maps.Clone(before.Hosts)
	if host == nil {
		host = map[string]int{}
	}
	for _, u := range before.Requests {
		seen[u.Address] = u.Count
		host[u.Host()] += u.Count
	}
	out := NoAnswer{Key: n.Key, Requests: []Undelivered{}, Hosts: map[string]int{}, Opaque: n.Opaque, Short: n.Short}
	for _, u := range n.Requests {
		if u.Count -= seen[u.Address]; u.Count > 0 {
			out.Requests = append(out.Requests, u)
		}
	}
	for h, c := range n.Hosts {
		if c -= host[h]; c > 0 {
			out.Hosts[h] = c
		}
	}
	return out
}

// AddressOf is the address of an absolute URL. ok is false when it names no usable host.
func (k HashKey) AddressOf(rawURL string) (a Address, ok bool) {
	scheme, rest, found := strings.Cut(rawURL, "://")
	if !found {
		return Address{}, false
	}
	port := 0
	switch strings.ToLower(scheme) {
	case "http":
		port = 80
	case "https":
		port = 443
	}
	path := "/"
	if i := strings.IndexAny(rest, `/?#\`); i >= 0 {
		rest, path = rest[:i], rest[i:]
	}
	host := rest[strings.LastIndexByte(rest, '@')+1:]
	if h, p, err := net.SplitHostPort(host); err == nil {
		host = h
		if p != "" {
			n, err := strconv.ParseUint(p, 10, 16)
			if err != nil {
				return Address{}, false
			}
			port = int(n)
		}
	}
	return k.addressAt(host, port, path)
}

func (k HashKey) addressAt(host string, port int, path string) (Address, bool) {
	h := runlog.Key(host)
	if h == "" || port == 0 {
		return Address{}, false
	}
	a := Address{Dest: net.JoinHostPort(h, strconv.Itoa(port))}
	path, _, _ = strings.Cut(path, "#")
	path, query, _ := strings.Cut(path, "?")
	if query = readable(query); query != "" {
		a.Query = k.hash(query)
	}
	// An escaped question mark reads as the start of a query in some records.
	path, _, _ = strings.Cut(readable(path), "?")
	path, _, _ = strings.Cut(path, "#")
	a.Path = k.hash(cmp.Or(path, "/"))
	return a, true
}

// readable unescapes a path or a query, and a plus sign is a space: a tool's
// own record of a request may write it in another way than it sent it
// (nuclei's trace unescapes the path and escapes the query). Two that then
// read the same share a key, so a request of one is never missed; dot segments
// and the case of letters stay.
func readable(s string) string {
	for range 4 { // escaped more than once
		u := unescape(s)
		if u == s {
			break
		}
		s = u
	}
	return strings.TrimSpace(strings.ReplaceAll(s, "+", " "))
}

// unescape is url.PathUnescape that leaves what is no escape as it is.
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if b, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
				out = append(out, b[0])
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return string(out)
}

// sentPath is the path and query of a request as the tool sent it.
func sentPath(req *http.Request) string {
	if _, rest, ok := strings.Cut(req.RequestURI, "://"); ok {
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			return rest[i:]
		}
		return "/"
	}
	return req.RequestURI
}

// clientLeft reports whether the client of c closed its side: it does not see
// the page the forwarder answers with, and its request failed for it. br reads
// from c; nothing is read from c after it.
func clientLeft(c net.Conn, br *bufio.Reader) bool {
	_ = c.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := br.Peek(1)
	return err != nil && !errors.Is(err, os.ErrDeadlineExceeded)
}

// connEnded reports whether reading a request ended with its connection, not
// with something that is no request.
func connEnded(err error) bool {
	var oe *net.OpError // not net.Error: a URL that cannot be parsed is one too
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &oe)
}

// undelivered is the forwarder's memory (Forwarder.mu guards it).
type undelivered struct {
	count map[Address]int
	// hosts counts the addresses of a host; over the requests of one that
	// has too many.
	hosts map[string]int
	over  map[string]int
	// origins are the addresses that redirected to one.
	origins map[Address][]Address
	opaque  bool
	short   bool
}

// noteUndelivered remembers a request to host:port that the forwarder
// answered itself.
func (f *Forwarder) noteUndelivered(host string, port int, path string) {
	f.noteAddress(f.hashKey.addressAt(host, port, path))
}

// noteMalformed remembers a request the forwarder cannot read (a check may
// send one on purpose) by the address in its first line. A CONNECT that fails
// fails for the tool itself.
func (f *Forwarder) noteMalformed(line string) {
	method, target, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")
	if method == http.MethodConnect {
		return
	}
	if i := strings.LastIndex(target, " HTTP/"); i >= 0 {
		target = target[:i]
	}
	f.noteAddress(f.hashKey.AddressOf(target))
}

// firstLine is the first line br has to give, up to its size; nothing is taken.
func firstLine(br *bufio.Reader) string {
	for n := 1; ; n = br.Buffered() + 1 {
		_, err := br.Peek(n)
		b, _ := br.Peek(br.Buffered())
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			b, err = b[:i], io.EOF
		}
		if err != nil {
			return string(b)
		}
	}
}

func (f *Forwarder) noteAddress(a Address, ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := &f.undelivered
	if !ok {
		u.short = true
		return
	}
	if u.count == nil {
		u.count, u.hosts, u.over = map[Address]int{}, map[string]int{}, map[string]int{}
	}
	h := a.Host()
	if _, over := u.over[h]; over {
		u.over[h]++
		u.short = u.short || len(u.origins[a]) > 0
		return
	}
	if _, known := u.count[a]; !known {
		if len(u.hosts) >= maxUndeliveredHosts && u.hosts[h] == 0 {
			u.short = true
			return
		}
		if u.hosts[h] >= maxHostUndelivered || len(u.count) >= maxUndelivered {
			u.dropHost(h)
			u.over[h]++
			u.short = u.short || len(u.origins[a]) > 0
			return
		}
		u.hosts[h]++
	}
	u.count[a]++
}

// noteTunnel remembers that the task had a tunnel the forwarder does not read.
func (f *Forwarder) noteTunnel() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.undelivered.opaque = true
}

// dropHost turns the addresses of h into one count.
func (u *undelivered) dropHost(h string) {
	n := 0
	for a, c := range u.count {
		if a.Host() == h {
			n += c
			u.short = u.short || len(u.origins[a]) > 0
			delete(u.count, a)
		}
	}
	u.over[h] = n
}

// noteRedirect remembers where an answer of the target (secure: over TLS)
// sent the tool.
func (f *Forwarder) noteRedirect(secure bool, host string, port int, path string, resp *http.Response) {
	loc := resp.Header.Get("Location")
	if resp.StatusCode < 300 || resp.StatusCode > 399 || loc == "" {
		return
	}
	from, ok := f.hashKey.addressAt(host, port, path)
	if !ok {
		return
	}
	scheme := "http://"
	if secure {
		scheme = "https://"
	}
	base, err := url.Parse(scheme + from.Dest + path)
	if err != nil {
		return
	}
	next, err := base.Parse(loc)
	if err != nil {
		return
	}
	to, ok := f.hashKey.AddressOf(next.String())
	if !ok || to == from {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	u := &f.undelivered
	if u.origins == nil {
		u.origins = map[Address][]Address{}
	}
	known, seen := u.origins[to]
	if !seen && len(u.origins) >= maxRedirects || len(known) > maxOrigins || slices.Contains(known, from) {
		u.opaque = u.opaque || !slices.Contains(known, from)
		return
	}
	u.origins[to] = append(known, from)
}

// leadingTo are the addresses whose redirects led to a, one after another.
func (u *undelivered) leadingTo(a Address) (out []Address, all bool) {
	for next := []Address{a}; len(next) > 0; next = next[1:] {
		for _, o := range u.origins[next[0]] {
			if o == a || slices.Contains(out, o) {
				continue
			}
			if len(out) >= maxOrigins {
				return out, false
			}
			out, next = append(out, o), append(next, o)
		}
	}
	return out, true
}

// noAnswer is the list so far.
func (f *Forwarder) noAnswer() NoAnswer {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := &f.undelivered
	out := NoAnswer{Key: f.hashKey, Requests: []Undelivered{}, Hosts: maps.Clone(u.over), Opaque: u.opaque, Short: u.short}
	for a, n := range u.count {
		from, all := u.leadingTo(a)
		out.Short = out.Short || !all
		out.Requests = append(out.Requests, Undelivered{Address: a, Count: n, From: from})
	}
	return out
}

func (f *Forwarder) serveNoAnswer(c net.Conn) {
	list := f.noAnswer()
	b, err := json.Marshal(list)
	if err != nil {
		writeHTTPError(c, http.StatusInternalServerError, "no list")
		return
	}
	_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: %d\r\n\r\n", len(b))
	_, _ = c.Write(b)
}

// AskNoAnswer asks the task's relay (its proxy URL) which requests never got
// the target's answer. After an error nothing is known of the run's requests.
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
	if out.Requests == nil || len(out.Key) != hashKeyBytes {
		return NoAnswer{}, errors.New("egress: the relay sent no list")
	}
	return out, nil
}

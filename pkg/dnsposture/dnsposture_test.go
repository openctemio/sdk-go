package dnsposture

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	contract "github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"
)

func testClient(t *testing.T, w *wire) *Client {
	t.Helper()
	c, err := New(Config{Resolvers: []string{testResolver}, PerSecond: 10000})
	if err != nil {
		t.Fatal(err)
	}
	c.dial = w.dial
	c.opts.QuestionTimeout = 200 * time.Millisecond
	return c
}

// Every recorded zone, served as DNS messages: the same output as the
// contract's collector over the recorded replies.
func TestRecordedZones(t *testing.T) {
	for _, z := range zones.All() {
		t.Run(z.Name, func(t *testing.T) {
			want, err := contract.Collect(context.Background(), &zones.Asker{Zone: z}, z.Input, contract.Options{})
			if err != nil {
				t.Fatal(err)
			}
			// A server that never answers and a network failure look alike here.
			for i := range want.Answers {
				if want.Answers[i].Reason == contract.ReasonNetwork {
					want.Answers[i].Reason = contract.ReasonTimeout
				}
			}
			c := testClient(t, &wire{t: t, zone: z})
			in, _ := json.Marshal(z.Input)
			got, err := c.Job(context.Background(), "org", z.Input.Domain, in)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				a, _ := json.MarshalIndent(got, "", " ")
				b, _ := json.MarshalIndent(want, "", " ")
				t.Fatalf("got\n%s\nwant\n%s", a, b)
			}
		})
	}
}

// The job's input is checked against its signed target, and nothing is asked
// for a job outside the rules. The contract cannot tell a public suffix from
// a domain; the sensor can and refuses it.
func TestJobRefusals(t *testing.T) {
	w := &wire{t: t}
	c := testClient(t, w)
	for name, j := range map[string]struct{ tenant, target, input string }{
		"another target":           {"org", "example.org", `{"domain":"example.com","sets":["email"]}`},
		"no target":                {"org", "", `{"domain":"example.com","sets":["email"]}`},
		"no organization":          {"", "example.com", `{"domain":"example.com","sets":["email"]}`},
		"not JSON":                 {"org", "example.com", `x`},
		"trailing data":            {"org", "example.com", `{"domain":"example.com","sets":["email"]}{}`},
		"an unknown member":        {"org", "example.com", `{"domain":"example.com","sets":["email"],"server":"192.0.2.1"}`},
		"an unknown set":           {"org", "example.com", `{"domain":"example.com","sets":["any"]}`},
		"a name of another domain": {"org", "example.com", `{"domain":"example.com","names":["example.org"],"sets":["caa"]}`},
		"a public suffix":          {"org", "co.uk", `{"domain":"co.uk","names":["example.co.uk"],"sets":["email"]}`},
		"another public suffix":    {"org", "com.vn", `{"domain":"com.vn","sets":["email"]}`},
		"a name outside":           {"org", "mail.example.com", `{"domain":"mail.example.com","names":["www.example.com"],"sets":["caa"]}`},
	} {
		if _, err := c.Job(context.Background(), j.tenant, j.target, json.RawMessage(j.input)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if len(w.dialed) != 0 {
		t.Fatalf("dialed %v", w.dialed)
	}
}

// A job may name a registered domain or a name below it, which only narrows
// it: mail.example.com has e-mail records of its own. A suffix of the list's
// private section (a hosting provider's) is a registered domain too.
func TestPrivateSuffixIsNotARegistry(t *testing.T) {
	for d, want := range map[string]bool{"example.com": true, "example.co.uk": true, "github.io": true, "co.uk": false, "com": false,
		"a.github.io": true, "mail.example.com": true, "mail.example.co.uk": true, "example.unknown-tld": true} {
		if got := registrable(d); got != want {
			t.Errorf("%s: %v", d, got)
		}
	}
}

// The client does not rely on the collector: it refuses to dial an address
// that is not public.
func TestClientRefusesPrivateServers(t *testing.T) {
	w := &wire{t: t, zone: zones.Zone{Replies: []zones.Reply{}}}
	c := testClient(t, w)
	for _, server := range []string{"10.0.0.53", "127.0.0.1", "169.254.169.254", "::1", "fd00:ec2::254", "240.0.0.1",
		// An IPv4 address inside an IPv6 one is judged by the IPv4 address:
		// mapped, NAT64 (well-known and local-use prefix), 6to4.
		"::ffff:10.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "64:ff9b::10.0.0.1", "64:ff9b:1::a00:1", "2002:a00:1::",
		// A zone names an interface of this host: never a public server.
		"fe80::1%eth0", "::ffff:10.0.0.1%eth0", "2001:db8::1%eth0",
		"0.0.0.0", "ns1.example.com", "192.0.2.1:5353"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		_, err := c.Ask(ctx, contract.Question{Name: "example.com", Type: "SOA", Server: server})
		cancel()
		if !errors.Is(err, errServer) {
			t.Errorf("%s: %v", server, err)
		}
	}
	if len(w.dialed) != 0 {
		t.Fatalf("dialed %v", w.dialed)
	}
}

// An answer that does not fit in a datagram is read over TCP, whole.
func TestLargeAnswerOverTCP(t *testing.T) {
	long := "example.com TXT " + strings.Repeat("a", 3000)
	w := &wire{t: t, zone: zones.Zone{Name: "large", Replies: []zones.Reply{{Ask: "TXT example.com", Records: []string{long, long + "b"}}}}}
	rep, err := testClient(t, w).Ask(context.Background(), contract.Question{Name: "example.com", Type: "TXT"})
	if err != nil || len(rep.Records) != 2 || rep.Records[0].Data != strings.Repeat("a", 3000) {
		t.Fatalf("%d records, %v", len(rep.Records), err)
	}
	if want := []string{"udp " + testResolver, "tcp " + testResolver}; !slices.Equal(w.dialed, want) {
		t.Fatalf("dialed %v", w.dialed)
	}
}

// respond is a one-shot server: f turns the query into the datagrams sent.
func respond(t *testing.T, f func(q dnsmessage.Message) []dnsmessage.Message) func(context.Context, string, string) (net.Conn, error) {
	return func(context.Context, string, string) (net.Conn, error) {
		client, srv := net.Pipe()
		go func() {
			buf := make([]byte, 1500)
			n, err := srv.Read(buf)
			if err != nil {
				return
			}
			var q dnsmessage.Message
			if err := q.Unpack(buf[:n]); err != nil {
				t.Error(err)
			}
			for _, m := range f(q) {
				b, _ := m.Pack()
				if _, err := srv.Write(b); err != nil {
					return
				}
			}
		}()
		return client, nil
	}
}

// A datagram that does not answer this question (another id, another name, a
// query) is not an answer: the right one after it is.
func TestStrayDatagramsAreIgnored(t *testing.T) {
	w := &wire{t: t}
	c := testClient(t, w)
	c.dial = respond(t, func(q dnsmessage.Message) []dnsmessage.Message {
		good := dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true, RCode: dnsmessage.RCodeRefused}, Questions: q.Questions}
		otherID, otherName, query := good, good, good
		otherID.ID++
		otherName.Questions = []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.org."), Type: q.Questions[0].Type, Class: dnsmessage.ClassINET}}
		query.Response = false
		for _, m := range []*dnsmessage.Message{&otherID, &otherName, &query} {
			m.RCode = dnsmessage.RCodeSuccess
		}
		return []dnsmessage.Message{otherID, otherName, query, good}
	})
	rep, err := c.Ask(context.Background(), contract.Question{Name: "example.com", Type: "A"})
	if err != nil || rep.RCode != contract.RCodeRefused {
		t.Fatalf("%+v %v", rep, err)
	}
}

// A lost datagram costs a second try, at the next resolver when there is one.
func TestSecondTryAsksTheNextResolver(t *testing.T) {
	c, err := New(Config{Resolvers: []string{"192.0.2.1", "192.0.2.2:5300"}})
	if err != nil {
		t.Fatal(err)
	}
	var dialed []string
	c.dial = func(ctx context.Context, network, address string) (net.Conn, error) {
		dialed = append(dialed, address)
		if len(dialed) == 1 {
			client, srv := net.Pipe()
			go func() { _, _ = io.Copy(io.Discard, srv) }()
			return client, nil
		}
		return respond(t, func(q dnsmessage.Message) []dnsmessage.Message {
			return []dnsmessage.Message{{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}}
		})(ctx, network, address)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	rep, err := c.Ask(ctx, contract.Question{Name: "example.com", Type: "A"})
	if err != nil || rep.RCode != contract.RCodeNoError || !slices.Equal(dialed, []string{"192.0.2.1:53", "192.0.2.2:5300"}) {
		t.Fatalf("%+v %v, dialed %v", rep, err, dialed)
	}
}

// Over real sockets, once: a resolver on the loopback address.
func TestRealSockets(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			b := slices.Clone(buf[:n])
			binary.BigEndian.PutUint16(b[2:], binary.BigEndian.Uint16(b[2:])|0x8003) // a response, NXDOMAIN
			_, _ = pc.WriteTo(b, from)
		}
	}()
	c, err := New(Config{Resolvers: []string{pc.LocalAddr().String()}})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := c.Ask(context.Background(), contract.Question{Name: "example.com", Type: "NS"})
	if err != nil || rep.RCode != contract.RCodeNXDomain {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestConfig(t *testing.T) {
	for _, bad := range []string{"dns.example.com", "192.0.2.1:0", "192.0.2.1:99999", "https://192.0.2.1", "192.0.2.0/24"} {
		if _, err := New(Config{Resolvers: []string{bad}}); err == nil {
			t.Errorf("%s: accepted", bad)
		}
	}
	got, err := systemResolvers(strings.NewReader("# c\nsearch example.com\nnameserver 192.0.2.1\nnameserver fe80::1%eth0\nnameserver 2001:db8::1\n"))
	if err != nil || !slices.Equal(got, []string{"192.0.2.1:53", "[fe80::1%eth0]:53", "[2001:db8::1]:53"}) {
		t.Fatalf("%v %v", got, err)
	}
	if _, err := systemResolvers(strings.NewReader("search example.com\n")); err == nil {
		t.Fatal("no resolver accepted")
	}
}

// The questions of all jobs share one limit, and a canceled job stops
// waiting for it.
func TestPace(t *testing.T) {
	c, err := New(Config{Resolvers: []string{testResolver}, PerSecond: 0.001})
	if err != nil {
		t.Fatal(err)
	}
	for c.limit.Allow() {
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if _, err := c.Ask(ctx, contract.Question{Name: "example.com", Type: "A"}); !errors.Is(err, contract.ErrTimeout) {
		t.Fatal(err)
	}
}

// Whatever a server sends, the parser neither panics nor returns a record the
// contract's bounds do not catch.
func FuzzParse(f *testing.F) {
	for _, z := range zones.All() {
		w := &wire{zone: z}
		for _, r := range z.Replies {
			if r.Fail != "" {
				continue
			}
			w := *w
			m := dnsmessage.Message{Header: dnsmessage.Header{Response: true}, Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}, Answers: w.records(r.Records), Authorities: w.records(r.Authority)}
			if b, err := m.Pack(); err == nil {
				f.Add(b)
			}
		}
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		q, err := newQuery(contract.Question{Name: "example.com", Type: "A"})
		if err != nil {
			t.Fatal(err)
		}
		q.answeredBy(b)
		rep, _, err := q.parse(b)
		if err == nil && len(rep.Records) > contract.MaxRecords+1 {
			t.Fatalf("%d records", len(rep.Records))
		}
	})
}

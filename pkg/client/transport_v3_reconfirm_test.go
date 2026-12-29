package client

// A scheduled negotiation that ends where the sensor already is keeps the
// binding's clients and the control stream; a different answer, or repeated
// failures on the binding, replace both.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/openctemio/sdk-go/pkg/core"
	protov2 "github.com/openctemio/sdk-go/pkg/sensorproto/v2"
	sensorv3 "github.com/openctemio/sdk-go/pkg/sensorproto/v3"
	"github.com/openctemio/sdk-go/pkg/sensorproto/v3/sensorv3connect"
	"github.com/openctemio/sdk-go/pkg/sensorsig"
)

// streamPlatform serves the v2 hello, and hello and the control stream of
// the v3 HTTPS binding. It counts the streams opened and ended.
type streamPlatform struct {
	sensorv3connect.UnimplementedSensorServiceHandler

	mu            sync.Mutex
	path          string // advertised HTTPS binding path; "": no v3
	down          bool   // the v2 hello fails
	opened, ended int
	logs          []string
}

func (p *streamPlatform) Hello(context.Context, *connect.Request[sensorv3.HelloRequest]) (*connect.Response[sensorv3.HelloResponse], error) {
	return connect.NewResponse(&sensorv3.HelloResponse{HelloJson: []byte(`{}`)}), nil
}

func (p *streamPlatform) Subscribe(ctx context.Context, _ *connect.Request[sensorv3.SubscribeRequest], out *connect.ServerStream[sensorv3.SubscribeResponse]) error {
	p.mu.Lock()
	p.opened++
	p.mu.Unlock()
	defer func() {
		p.mu.Lock()
		p.ended++
		p.mu.Unlock()
	}()
	if err := out.Send(&sensorv3.SubscribeResponse{Keepalive: true}); err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

func (p *streamPlatform) with(f func()) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f()
}

func (p *streamPlatform) streams() (opened, ended int) {
	p.with(func() { opened, ended = p.opened, p.ended })
	return
}

// logged counts the log lines that start with prefix.
func (p *streamPlatform) logged(prefix string) (n int) {
	p.with(func() {
		for _, l := range p.logs {
			if strings.HasPrefix(l, prefix) {
				n++
			}
		}
	})
	return
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(15 * time.Second); !ok(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// streamClient is a key-bound client on the HTTPS binding with its control
// stream open.
func streamClient(t *testing.T) (*Client, *streamPlatform, context.Context) {
	t.Helper()
	p := &streamPlatform{path: "/v3a"}
	handler := http.NewServeMux()
	handler.Handle(sensorv3connect.NewSensorServiceHandler(p))
	mux := http.NewServeMux()
	mux.HandleFunc(protov2.PathPrefix+protov2.HelloPath, func(w http.ResponseWriter, _ *http.Request) {
		var h protov2.Hello
		var down bool
		p.with(func() {
			down = p.down
			if p.path != "" {
				h.TransportV3 = &protov2.TransportV3{HTTPSPath: p.path}
			}
		})
		if down {
			http.Error(w, "restarting", http.StatusBadGateway)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(h)
	})
	for _, path := range []string{"/v3a", "/v3b"} {
		mux.Handle(path+"/", http.StripPrefix(path, handler))
	}
	srv := httptest.NewUnstartedServer(mux)
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := sensorsig.NewSigner(key)
	if err != nil {
		t.Fatal(err)
	}
	c := New(&Config{BaseURL: srv.URL, MaxRetries: 1, RetryDelay: time.Millisecond})
	c.httpClient.Transport = &sensorsig.Transport{Signer: signer, Base: srv.Client().Transport}
	c.signed = true
	c.EnableTransportV3(TransportOptions{Logf: func(f string, a ...any) {
		p.with(func() { p.logs = append(p.logs, fmt.Sprintf(f, a...)) })
	}})
	c.SetControlEventHandler(func(*core.HeartbeatHints) {})
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel) // before srv.Close: ends the open stream
	if err := c.StartTransport(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.TransportStatus(); st.Binding != BindingHTTPS || st.FallbackReason != ReasonPlatformWithoutGRPC {
		t.Fatalf("transport %+v", st)
	}
	eventually(t, "the control stream", func() bool { o, _ := p.streams(); return o == 1 })
	return c, p, ctx
}

// settle gives a canceled stream the time to show at the platform.
func settle() { time.Sleep(500 * time.Millisecond) }

func TestV3_SameAnswerKeepsTheControlStream(t *testing.T) {
	c, p, ctx := streamClient(t)
	before := c.v3.state.Load()
	c.v3.mu.Lock()
	gen := c.v3.streamGen
	c.v3.mu.Unlock()

	for range 3 {
		// Failures below the threshold are forgotten by a confirmation.
		c.v3.failed(BindingHTTPS, errors.New("one failure"))
		c.v3.failed(BindingHTTPS, errors.New("two failures"))
		if err := c.v3.negotiate(ctx); err != nil {
			t.Fatal(err)
		}
		c.v3.mu.Lock()
		failures := c.v3.failures
		c.v3.mu.Unlock()
		if failures != 0 {
			t.Fatalf("%d failures after a confirmation", failures)
		}
	}
	settle()
	if o, e := p.streams(); o != 1 || e != 0 {
		t.Fatalf("streams: %d opened, %d ended, want the first one still open", o, e)
	}
	if after := c.v3.state.Load(); after != before {
		t.Fatalf("the binding's state was replaced: %+v, was %+v", after, before)
	}
	c.v3.mu.Lock()
	defer c.v3.mu.Unlock()
	if c.v3.streamGen != gen {
		t.Fatal("the stream generation was closed")
	}
	if n := p.logged("transport: https"); n != 1 {
		t.Fatalf("the binding was logged %d times, want once", n)
	}
}

func TestV3_ChangedAnswerRestartsTheControlStream(t *testing.T) {
	c, p, ctx := streamClient(t)
	before := c.v3.state.Load()
	p.with(func() { p.path = "/v3b" })
	if err := c.v3.negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a new stream on the new path", func() bool { o, e := p.streams(); return o == 2 && e == 1 })
	if after := c.v3.state.Load(); after.svc == before.svc {
		t.Fatal("the old path's client was kept")
	}

	// The platform stops offering v3: the stream ends.
	p.with(func() { p.path = "" })
	if err := c.v3.negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the stream to end", func() bool { _, e := p.streams(); return e == 2 })
	if st := c.TransportStatus(); st.Binding != BindingV2 {
		t.Fatalf("transport %+v", st)
	}
}

// Repeated failures on the binding mean its connection may be broken: the
// negotiation they ask for brings new clients and a new stream.
func TestV3_RepeatedFailuresRestartTheControlStream(t *testing.T) {
	c, p, _ := streamClient(t)
	before := c.v3.state.Load()
	for range defaultFailStreak {
		c.v3.failed(BindingHTTPS, errors.New("broken"))
	}
	eventually(t, "a new stream", func() bool { o, e := p.streams(); return o == 2 && e == 1 })
	if after := c.v3.state.Load(); after.svc == before.svc || after.ctl == before.ctl {
		t.Fatal("the clients were kept after repeated failures")
	}
}

// The platform not answering that negotiation does not lose it: the retry
// still brings new clients, and only the one after it keeps them.
func TestV3_RepeatedFailuresSurviveAnUnansweredNegotiation(t *testing.T) {
	c, p, ctx := streamClient(t)
	p.with(func() { p.down = true })
	for range defaultFailStreak {
		c.v3.failed(BindingHTTPS, errors.New("broken"))
	}
	eventually(t, "the kept binding", func() bool { return p.logged("transport: the platform did not answer") == 1 })
	p.with(func() { p.down = false })
	if err := c.v3.negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	eventually(t, "a new stream", func() bool { o, e := p.streams(); return o == 2 && e == 1 })
	rebuilt := c.v3.state.Load()
	if err := c.v3.negotiate(ctx); err != nil {
		t.Fatal(err)
	}
	if c.v3.state.Load() != rebuilt {
		t.Fatal("the rebuilt clients were replaced again")
	}
}

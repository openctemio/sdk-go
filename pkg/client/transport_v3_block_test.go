package client

import (
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// A transport that stays refused is logged when it starts and once a day, not
// on every negotiation, and keeps its start.
func TestBlockIsLoggedOnceADay(t *testing.T) {
	var logged []string
	m := &v3Manager{state: &atomic.Pointer[v3State]{}, streamGen: make(chan struct{}),
		opts: TransportOptions{Logf: func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }}}
	refused := errors.New("refused")
	for range 50 {
		m.block(BindingV2, ReasonIdentityRefused, refused)
	}
	if len(logged) != 1 {
		t.Fatalf("logged %d times: %v", len(logged), logged)
	}
	st := *m.state.Load()
	st.since, st.said = st.since.Add(-25*time.Hour), st.said.Add(-25*time.Hour)
	m.state.Store(&st)
	for range 50 {
		m.block(BindingV2, ReasonIdentityRefused, refused)
	}
	if len(logged) != 2 || !m.state.Load().since.Equal(st.since) {
		t.Fatalf("a day later: %d lines, since %v, want 2 and %v", len(logged), m.state.Load().since, st.since)
	}
	// Another reason is news.
	m.block(BindingGRPC, ReasonPlatformCertificate, refused)
	if len(logged) != 3 {
		t.Fatalf("another reason: %d lines", len(logged))
	}
}

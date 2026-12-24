package identity

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"testing"
	"time"
)

// OnWait names what each wait is for, before the wait.
func TestPairReportsItsWaits(t *testing.T) {
	f, srv := newFakePlatform(t)
	f.startReplies = []func(http.ResponseWriter){statusReply(429, "Retry-After", "7"), statusReply(503), clockSkewReply(15000), statusReply(400)}
	o := opts(t, srv, &bytes.Buffer{})
	o.RetryTransient = true
	var got []PairWait
	var slept, told []time.Duration
	o.OnWait = func(w PairWait, d time.Duration) { got, told = append(got, w), append(told, d) }
	o.sleep = func(_ context.Context, d time.Duration) error { slept = append(slept, d); return nil }
	if _, err := Pair(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	if want := []PairWait{PairBusy, PairNotReached, PairRefused, PairRefused, PairApproval}; !slices.Equal(got, want) || !slices.Equal(slept, told) {
		t.Fatalf("waits %v, want %v (told %v, slept %v)", got, want, told, slept)
	}
}

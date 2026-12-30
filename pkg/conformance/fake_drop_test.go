package conformance

import (
	"net/http"
	"testing"
)

// A request whose answer was dropped is on record as soon as the client sees
// the connection end: a test that counts requests right after must find it.
func TestFakePlatform_ADroppedRequestIsOnRecordAtOnce(t *testing.T) {
	f := NewFakePlatform(true)
	defer f.Close()
	f.SetFault(func(*http.Request, int) *FaultAnswer { return &FaultAnswer{Drop: true} })
	for i := range 2000 {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.URL()+"/drop", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err == nil {
			_ = resp.Body.Close()
			t.Fatal("the answer was not dropped")
		}
		if got := len(f.RequestsTo(http.MethodPost, "/drop")); got != i+1 {
			t.Fatalf("%d requests on record after %d", got, i+1)
		}
	}
}

package importcli

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
)

// A refusal caused by the kind of key names the fix.
func TestKeyHint(t *testing.T) {
	cases := map[string]string{
		"API keys are read-only":           "Import only",
		"This key can only send imports":   "export them with a read key",
		"This key only sends ctis uploads": "one format only",
	}
	for msg, want := range cases {
		if got := keyHint(http.StatusForbidden, msg); !strings.Contains(got, want) {
			t.Errorf("keyHint(%q) = %q, want it to mention %q", msg, got, want)
		}
	}
	if keyHint(http.StatusBadRequest, "API keys are read-only") != "" {
		t.Error("hint for a non-403")
	}
	var buf bytes.Buffer
	printReceipt(&buf, &importResponse{HTTPStatus: http.StatusForbidden, Message: "API keys are read-only"})
	if !strings.Contains(buf.String(), "Import only") {
		t.Errorf("receipt = %q", buf.String())
	}
}

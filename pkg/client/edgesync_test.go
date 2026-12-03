package client

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestUploadSyncObject(t *testing.T) {
	var gotPath, gotMethod, gotBody, gotDigest string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotMethod, gotDigest = r.URL.Path, r.Method, r.Header.Get("Content-Digest")
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c := New(&Config{BaseURL: srv.URL, APIKey: "k"})
	if err := c.UploadSyncObject(context.Background(), "cmd-1", SyncObjectPage, 7, []byte("sealed")); err != nil {
		t.Fatal(err)
	}
	if gotMethod != http.MethodPut || gotPath != "/api/v2/sensor/commands/cmd-1/sync-objects/page/7" || gotBody != "sealed" || gotDigest == "" {
		t.Fatalf("%s %s %q %q", gotMethod, gotPath, gotBody, gotDigest)
	}
	if err := c.UploadSyncObject(context.Background(), "c", "scope", 1, []byte("x")); err == nil {
		t.Fatal("a kind the relay never uploads was sent")
	}
	if err := c.UploadSyncObject(context.Background(), "c", SyncObjectPage, 1, nil); err == nil {
		t.Fatal("empty object sent")
	}
}

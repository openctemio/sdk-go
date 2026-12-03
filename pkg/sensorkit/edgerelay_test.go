package sensorkit

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/client"
	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/edgesync"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

type fakeUploader struct{ got []string }

func (f *fakeUploader) UploadSyncObject(_ context.Context, id, kind string, seq uint64, data []byte) error {
	f.got = append(f.got, id+"/"+kind+"/"+string(rune('0'+seq))+"="+string(data))
	return nil
}

func TestEdgeRelayCarriesObjects(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	edgeMB, _ := mailbox.OpenDir(dir, syncfeed.WriterEdge)
	relayMB, _ := mailbox.OpenDir(dir, syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	for seq := uint64(1); seq <= 2; seq++ {
		_ = edgeMB.Create(ctx, syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: seq}), []byte{'p', byte('0' + seq)})
	}
	_ = edgeMB.Replace(ctx, syncfeed.IndexName(l), []byte("idx"))
	scope := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: l, Seq: 1})
	up := &fakeUploader{}
	r := &EdgeRelay{Mailboxes: map[string]mailbox.Mailbox{"edge1": relayMB}, Uploader: up}
	payload, _ := json.Marshal(EdgeRelayPayload{Provider: "edge", Mailbox: "edge1", Ferry: edgesync.FerryRequest{
		Token: syncfeed.LinkToken(l), Put: []edgesync.Object{{Name: scope, Data: []byte("s1")}}}})
	res, err := r.Execute(ctx, &core.Command{ID: "c1", Type: "connector_sync", Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	var out EdgeRelayOutput
	_ = json.Unmarshal(res.Output, &out)
	if out.Pages != 2 || !out.Index || len(out.Put) != 1 || out.Put[0] != "created" {
		t.Fatalf("output %+v", out)
	}
	if len(up.got) != 3 || up.got[0] != "c1/index/1=idx" || up.got[1] != "c1/page/1=p1" {
		t.Fatalf("uploads %v", up.got)
	}
	if b, _ := edgeMB.Get(ctx, scope); string(b) != "s1" {
		t.Fatal("scope not written")
	}
}

func TestEdgeRelayRefusals(t *testing.T) {
	relayMB, _ := mailbox.OpenDir(t.TempDir(), syncfeed.WriterPlatform)
	l, _ := syncfeed.NewLinkID()
	r := &EdgeRelay{Mailboxes: map[string]mailbox.Mailbox{"edge1": relayMB}, Uploader: &fakeUploader{}}
	for name, p := range map[string]EdgeRelayPayload{
		"provider":    {Provider: "tenable", Mailbox: "edge1", Ferry: edgesync.FerryRequest{Token: syncfeed.LinkToken(l)}},
		"unknown box": {Provider: "edge", Mailbox: "other", Ferry: edgesync.FerryRequest{Token: syncfeed.LinkToken(l)}},
		"box name":    {Provider: "edge", Mailbox: "../x", Ferry: edgesync.FerryRequest{Token: syncfeed.LinkToken(l)}},
		"edge name":   {Provider: "edge", Mailbox: "edge1", Ferry: edgesync.FerryRequest{Token: syncfeed.LinkToken(l), Put: []edgesync.Object{{Name: syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1})}}}},
	} {
		raw, _ := json.Marshal(p)
		if _, err := r.Execute(context.Background(), &core.Command{ID: "c", Payload: raw}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := r.Execute(context.Background(), &core.Command{ID: "c", Payload: []byte("{")}); !errors.Is(err, ErrEdgeRelay) {
		t.Errorf("bad payload: %v", err)
	}
}

func TestLoadEdgeMailboxes(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ak := write("ak", "AKID\n", 0o600)
	sk := write("sk", "secret\n", 0o600)
	seed := write("key", string(make([]byte, 32)), 0o600)
	cfg := `{"mailboxes":{"bucket1":{"type":"s3","endpoint":"https://s3.example.com","bucket":"b","access_key_file":"` + ak + `","secret_key_file":"` + sk + `"},` +
		`"disk":{"type":"dir","path":"` + filepath.Join(dir, "box") + `"},` +
		`"vps":{"type":"outbox","url":"https://10.77.0.2:8443","key_file":"` + seed + `","server_cert":"bad"}}}`
	p := write("mailboxes.json", cfg, 0o600)
	if _, err := LoadEdgeMailboxes(p, syncfeed.WriterPlatform); err == nil {
		t.Fatal("bad server certificate accepted")
	}
	p = write("mailboxes2.json", `{"mailboxes":{"bucket1":{"type":"s3","endpoint":"https://s3.example.com","bucket":"b","access_key_file":"`+ak+`","secret_key_file":"`+sk+`"},"disk":{"type":"dir","path":"`+filepath.Join(dir, "box")+`"}}}`, 0o600)
	mbs, err := LoadEdgeMailboxes(p, syncfeed.WriterPlatform)
	if err != nil || len(mbs) != 2 {
		t.Fatalf("%v %d", err, len(mbs))
	}
	open := write("open.json", `{"mailboxes":{}}`, 0o644)
	if _, err := LoadEdgeMailboxes(open, syncfeed.WriterPlatform); err == nil {
		t.Fatal("a world-readable mailbox file was accepted")
	}
	if err := os.Chmod(sk, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadEdgeMailboxes(p, syncfeed.WriterPlatform); err == nil {
		t.Fatal("a world-readable secret file was accepted")
	}
	unknown := write("unknown.json", `{"mailboxes":{},"token":"x"}`, 0o600)
	if _, err := LoadEdgeMailboxes(unknown, syncfeed.WriterPlatform); err == nil {
		t.Fatal("unknown member accepted")
	}
}

type otherSync struct{}

func (otherSync) Execute(context.Context, *core.Command) (*core.CommandExecutionResult, error) {
	return nil, nil
}

func TestServeEdgeRelayKeepsAnExistingConnectorSyncHandler(t *testing.T) {
	mb, _ := mailbox.OpenDir(t.TempDir(), syncfeed.WriterPlatform)
	boxes := map[string]mailbox.Mailbox{"e": mb}
	k := &Kit{handlers: map[string]core.CommandExecutor{}, client: &client.Client{}}
	own := otherSync{}
	k.HandleCommand("connector_sync", own)
	if k.ServeEdgeRelay(boxes) {
		t.Fatal("ServeEdgeRelay must not replace a handler the host registered")
	}
	if k.handlers["connector_sync"] != core.CommandExecutor(own) {
		t.Fatal("host handler was replaced")
	}
	k2 := &Kit{handlers: map[string]core.CommandExecutor{}, client: &client.Client{}}
	if !k2.ServeEdgeRelay(boxes) {
		t.Fatal("relay not served on a clean kit")
	}
}

package mailbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/openctemio/contract/syncfeed"
)

func names(t *testing.T) (page, scope, index string) {
	t.Helper()
	l, err := syncfeed.NewLinkID()
	if err != nil {
		t.Fatal(err)
	}
	return syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: l, Seq: 1}),
		syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindScope, Link: l, Seq: 1}),
		syncfeed.IndexName(l)
}

func TestDirCreateOnceAndSides(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	edge, err := OpenDir(dir, syncfeed.WriterEdge)
	if err != nil {
		t.Fatal(err)
	}
	relay, err := OpenDir(dir, syncfeed.WriterPlatform)
	if err != nil {
		t.Fatal(err)
	}
	page, scope, index := names(t)

	if err := edge.Create(ctx, page, []byte("p1")); err != nil {
		t.Fatal(err)
	}
	if err := edge.Create(ctx, page, []byte("p2")); !errors.Is(err, ErrExists) {
		t.Fatalf("second create: %v", err)
	}
	if b, err := relay.Get(ctx, page); err != nil || string(b) != "p1" {
		t.Fatalf("get: %q %v", b, err)
	}
	if err := edge.Replace(ctx, page, []byte("p3")); !errors.Is(err, ErrName) {
		t.Fatalf("replace a page: %v", err)
	}
	if err := relay.Create(ctx, page, []byte("x")); !errors.Is(err, ErrName) {
		t.Fatalf("relay wrote an edge name: %v", err)
	}
	if err := edge.Create(ctx, scope, []byte("x")); !errors.Is(err, ErrName) {
		t.Fatalf("edge wrote a platform name: %v", err)
	}
	if err := relay.Create(ctx, scope, []byte("s1")); err != nil {
		t.Fatal(err)
	}
	if err := edge.Replace(ctx, index, []byte("i1")); err != nil {
		t.Fatal(err)
	}
	if err := edge.Replace(ctx, index, []byte("i2")); err != nil {
		t.Fatal(err)
	}
	if b, _ := relay.Get(ctx, index); string(b) != "i2" {
		t.Fatalf("index %q", b)
	}
	if _, err := relay.Get(ctx, "../../etc/passwd"); !errors.Is(err, ErrName) {
		t.Fatalf("traversal: %v", err)
	}
	if err := edge.Create(ctx, page[:len(page)-1]+"2", bytes.Repeat([]byte("x"), syncfeed.MaxObject+1)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("size: %v", err)
	}
	st, err := os.Stat(filepath.Join(dir, page))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v %v", st.Mode(), err)
	}
	if err := relay.Remove(page); !errors.Is(err, ErrName) {
		t.Fatalf("relay removed an edge object: %v", err)
	}
}

// A symbolic link inside the mailbox that points at a key file outside it
// is never followed.
func TestDirRefusesSymlinkOutside(t *testing.T) {
	base := t.TempDir()
	keyFile := filepath.Join(base, "signing.key")
	if err := os.WriteFile(keyFile, []byte("SECRET"), 0o600); err != nil {
		t.Fatal(err)
	}
	box := filepath.Join(base, "box")
	page, _, _ := names(t)
	if err := os.MkdirAll(filepath.Dir(filepath.Join(box, page)), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyFile, filepath.Join(box, page)); err != nil {
		t.Fatal(err)
	}
	d, err := OpenDir(box, syncfeed.WriterNone)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := d.Get(context.Background(), page); err == nil || bytes.Contains(b, []byte("SECRET")) {
		t.Fatalf("followed a link out of the mailbox: %q %v", b, err)
	}
}

func TestDirNotFound(t *testing.T) {
	d, _ := OpenDir(t.TempDir(), syncfeed.WriterNone)
	page, _, _ := names(t)
	if _, err := d.Get(context.Background(), page); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}
	if err := d.Create(context.Background(), page, nil); !errors.Is(err, ErrName) {
		t.Fatalf("read-only view wrote: %v", err)
	}
}

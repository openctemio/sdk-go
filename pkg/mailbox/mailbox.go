// Package mailbox moves sync-feed/v1 objects (github.com/openctemio/contract/
// syncfeed) between an edge outside a customer network and the relay
// sensor inside it, through a store neither of them listens on.
//
// Backends:
//
//   - Dir: a directory (tests, an air-gapped disk, the volume an HTTPS
//     outbox serves);
//   - s3box: an S3-compatible bucket the customer owns;
//   - outbox: the HTTPS outbox, a separate minimal server on the edge host
//     that only serves already-sealed objects, reached through WireGuard or
//     with pinned mutual TLS.
//
// Every object is already signed and sealed by its writer; a mailbox is
// untrusted transport. It still refuses what the contract does not allow:
//
//   - a name that syncfeed.ValidName refuses (no paths outside the mailbox);
//   - writing a name of the other side (syncfeed.WriterOf), so a bug on one
//     side cannot overwrite the other's objects;
//   - replacing an object: every name is created once, except the page
//     index;
//   - an object over syncfeed.MaxObject.
//
// Stability: Experimental (docs/STABILITY.md).
package mailbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"

	"github.com/openctemio/contract/syncfeed"
)

// Errors.
var (
	// ErrNotFound: no object has the name (yet).
	ErrNotFound = errors.New("mailbox: object not found")
	// ErrExists: the name is taken; objects are written once.
	ErrExists = errors.New("mailbox: object already exists")
	// ErrName: not a name of the contract, or not one this side may write.
	ErrName = errors.New("mailbox: name refused")
	// ErrTooLarge: the object is over syncfeed.MaxObject.
	ErrTooLarge = errors.New("mailbox: object too large")
)

// Mailbox is one side's view of a mailbox.
type Mailbox interface {
	// Get reads an object.
	Get(ctx context.Context, name string) ([]byte, error)
	// Create writes an object that must not exist yet.
	Create(ctx context.Context, name string, data []byte) error
	// Replace writes the page index (the only object a writer replaces).
	Replace(ctx context.Context, name string, data []byte) error
}

// CheckRead refuses a name the contract does not produce.
func CheckRead(name string) error {
	if !syncfeed.ValidName(name) {
		return ErrName
	}
	return nil
}

// CheckWrite refuses a name side may not write, a replace of anything but
// the index, and an oversized object.
func CheckWrite(side syncfeed.Writer, name string, size int, replace bool) error {
	if side == syncfeed.WriterNone || syncfeed.WriterOf(name) != side {
		return ErrName
	}
	if replace && !syncfeed.IsIndexName(name) {
		return ErrName
	}
	if size > syncfeed.MaxObject {
		return ErrTooLarge
	}
	return nil
}

// ReadAllLimited reads at most syncfeed.MaxObject bytes.
func ReadAllLimited(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, int64(syncfeed.MaxObject)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > syncfeed.MaxObject {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Dir is a mailbox in a directory. Every access goes through an os.Root,
// so a symbolic link cannot lead outside it. Files are 0600, folders 0700.
type Dir struct {
	root *os.Root
	side syncfeed.Writer
}

// OpenDir opens dir (created 0700 when missing) for side. A side of
// syncfeed.WriterNone opens it read-only.
func OpenDir(dir string, side syncfeed.Writer) (*Dir, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Dir{root: r, side: side}, nil
}

// Close releases the directory.
func (d *Dir) Close() error { return d.root.Close() }

// Get implements Mailbox.
func (d *Dir) Get(_ context.Context, name string) ([]byte, error) {
	if err := CheckRead(name); err != nil {
		return nil, err
	}
	f, err := d.root.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("mailbox: open: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, ErrNotFound
	}
	return ReadAllLimited(f)
}

// Create implements Mailbox: the object appears complete or not at all.
func (d *Dir) Create(_ context.Context, name string, data []byte) error {
	if err := CheckWrite(d.side, name, len(data), false); err != nil {
		return err
	}
	tmp, err := d.writeTemp(name, data)
	if err != nil {
		return err
	}
	defer func() { _ = d.root.Remove(tmp) }()
	if err := d.root.Link(tmp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrExists
		}
		return fmt.Errorf("mailbox: link: %w", err)
	}
	return nil
}

// Replace implements Mailbox.
func (d *Dir) Replace(_ context.Context, name string, data []byte) error {
	if err := CheckWrite(d.side, name, len(data), true); err != nil {
		return err
	}
	tmp, err := d.writeTemp(name, data)
	if err != nil {
		return err
	}
	if err := d.root.Rename(tmp, name); err != nil {
		_ = d.root.Remove(tmp)
		return fmt.Errorf("mailbox: rename: %w", err)
	}
	return nil
}

func (d *Dir) writeTemp(name string, data []byte) (string, error) {
	dir := path.Dir(name)
	if err := d.root.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("mailbox: mkdir: %w", err)
	}
	var rnd [8]byte
	_, _ = rand.Read(rnd[:])
	tmp := path.Join(dir, ".tmp-"+hex.EncodeToString(rnd[:]))
	f, err := d.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("mailbox: create: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = d.root.Remove(tmp)
		return "", err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = d.root.Remove(tmp)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = d.root.Remove(tmp)
		return "", err
	}
	return tmp, nil
}

// Remove deletes an object of this side's own (retention). Names of the
// other side are refused.
func (d *Dir) Remove(name string) error {
	if err := CheckWrite(d.side, name, 0, false); err != nil {
		return err
	}
	err := d.root.Remove(name)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

package edgesync

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/openctemio/contract/syncfeed"
	"github.com/openctemio/sdk-go/pkg/mailbox"
)

var timeZero time.Time

// Errors.
var (
	// ErrNotPaired: the edge has no link yet.
	ErrNotPaired = errors.New("edgesync: not paired")
	// ErrRevoked: the platform ended the link; keys and state are gone.
	ErrRevoked = errors.New("edgesync: link revoked by the platform")
	// ErrNoScope: no valid scope document yet; the edge does nothing.
	ErrNoScope = errors.New("edgesync: no scope document in force")
	// ErrPaired: the edge already has a link; unpair first.
	ErrPaired = errors.New("edgesync: already paired")
	// ErrScopeExpired: the scope document expired more than ExpiryGrace
	// ago and no newer one arrived; the edge stops all work.
	ErrScopeExpired = errors.New("edgesync: scope expired, all work stopped")
)

// ExpiryGrace is how long after a scope document's expiry the edge may
// still do passive work (publish what its sources saw) while it waits for
// a renewed document. Active checks stop at the expiry itself. After the
// grace nothing runs: a link nobody renews for a day is treated as
// abandoned, and the edge must not keep touching the network or the
// mailbox for a scope the platform no longer stands behind.
const ExpiryGrace = 24 * time.Hour

// state is what the edge keeps between runs (state.json, 0600). The keys
// are in their own files.
type state struct {
	Link          string            `json:"link"`
	PlatformSign  []byte            `json:"platform_sign"`
	PlatformEnc   []byte            `json:"platform_enc"`
	PageSeq       uint64            `json:"page_seq"`
	PageDigest    string            `json:"page_digest,omitempty"`
	FirstRetained uint64            `json:"first_retained"`
	ScopeCursor   cursorJSON        `json:"scope_cursor"`
	Scope         json.RawMessage   `json:"scope,omitempty"`
	SourceCursors map[string]string `json:"source_cursors,omitempty"`
	Dropped       Dropped           `json:"dropped"`
}

type cursorJSON struct {
	Seq      uint64    `json:"seq"`
	Digest   string    `json:"digest,omitempty"`
	IssuedAt time.Time `json:"issued_at"`
}

func (c cursorJSON) cursor() syncfeed.Cursor {
	out := syncfeed.Cursor{Seq: c.Seq, IssuedAt: c.IssuedAt}
	b, _ := hex.DecodeString(c.Digest)
	copy(out.Digest[:], b)
	return out
}

func toCursorJSON(c syncfeed.Cursor) cursorJSON {
	j := cursorJSON{Seq: c.Seq, IssuedAt: c.IssuedAt}
	if c.Seq > 0 {
		j.Digest = hex.EncodeToString(c.Digest[:])
	}
	return j
}

// Edge is the edge side of one link. It is not safe for concurrent use; run
// one Edge per link in one goroutine.
type Edge struct {
	dir     string
	version string
	now     func() time.Time
	sign    *syncfeed.Signer
	dec     *syncfeed.DecryptionKey
	st      *state
	link    syncfeed.LinkID
	peer    *syncfeed.Peer
	to      *syncfeed.EncryptionKey
	scope   *syncfeed.Scope
}

// Open loads (or starts) the edge state in dir (created 0700). version is
// the sensor's version, written into pages.
func Open(dir, version string, now func() time.Time) (*Edge, error) {
	if now == nil {
		now = time.Now
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkPrivate(dir); err != nil {
		return nil, err
	}
	e := &Edge{dir: dir, version: version, now: now}
	raw, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if errors.Is(err, os.ErrNotExist) {
		return e, nil
	}
	if err != nil {
		return nil, err
	}
	var st state
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("edgesync: state: %w", err)
	}
	if err := e.load(&st); err != nil {
		return nil, err
	}
	return e, nil
}

func checkPrivate(dir string) error {
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("edgesync: %s must not be readable by others (chmod 700)", dir)
	}
	return nil
}

func (e *Edge) load(st *state) error {
	seed, err := readKey(filepath.Join(e.dir, "sign.key"))
	if err != nil {
		return err
	}
	e.sign, err = syncfeed.NewSigner(ed25519.NewKeyFromSeed(seed))
	if err != nil {
		return err
	}
	encb, err := readKey(filepath.Join(e.dir, "enc.key"))
	if err != nil {
		return err
	}
	if e.dec, err = syncfeed.ParseDecryptionKey(encb); err != nil {
		return err
	}
	if e.link, err = syncfeed.ParseLinkID(st.Link); err != nil {
		return err
	}
	if e.peer, err = syncfeed.NewPeer(st.PlatformSign); err != nil {
		return err
	}
	if e.to, err = syncfeed.ParseEncryptionKey(st.PlatformEnc); err != nil {
		return err
	}
	if len(st.Scope) > 0 {
		var s syncfeed.Scope
		if err := json.Unmarshal(st.Scope, &s); err == nil {
			e.scope = &s
		}
	}
	e.st = st
	return nil
}

func readKey(p string) ([]byte, error) {
	st, err := os.Stat(p)
	if err != nil {
		return nil, err
	}
	if st.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("edgesync: key file %s must be 0600", filepath.Base(p))
	}
	return os.ReadFile(p)
}

func writeFile(p string, b []byte) error {
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func (e *Edge) save() error {
	raw, err := json.Marshal(e.st)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(e.dir, "state.json"), raw)
}

// Paired reports whether the edge has a link.
func (e *Edge) Paired() bool { return e.st != nil }

// Link is the link id (zero when not paired).
func (e *Edge) Link() syncfeed.LinkID { return e.link }

// Pair reads the platform's offer for code from mb, makes the edge's keys,
// writes the hello and returns the check to print. The person approving
// the edge in the console compares it with the console's.
func (e *Edge) Pair(ctx context.Context, mb mailbox.Mailbox, code string) (string, error) {
	if e.Paired() {
		return "", ErrPaired
	}
	name, err := syncfeed.OfferName(code)
	if err != nil {
		return "", err
	}
	obj, err := mb.Get(ctx, name)
	if err != nil {
		return "", fmt.Errorf("edgesync: pairing offer: %w", err)
	}
	off, err := syncfeed.OpenOffer(code, obj, e.now())
	if err != nil {
		return "", err
	}
	sign, err := syncfeed.GenerateSigner()
	if err != nil {
		return "", err
	}
	dec, err := syncfeed.GenerateDecryptionKey()
	if err != nil {
		return "", err
	}
	hello, err := syncfeed.SealHello(sign, dec.Public(), e.version, off, e.now())
	if err != nil {
		return "", err
	}
	// Keys, state and the sealed hello reach the disk before the hello
	// goes to the mailbox: the hello is create-once, so a crash between
	// the two must leave something that can finish the job. flushHello
	// resends it (SyncScope does so first).
	db, err := dec.Bytes()
	if err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(e.dir, "sign.key"), sign.Seed()); err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(e.dir, "enc.key"), db); err != nil {
		return "", err
	}
	if err := writeFile(filepath.Join(e.dir, "hello.obj"), hello); err != nil {
		return "", err
	}
	st := &state{Link: off.Link.String(), PlatformSign: off.SignKey, PlatformEnc: off.EncKey.Bytes(), FirstRetained: 1}
	if err := e.load(st); err != nil {
		return "", err
	}
	if err := e.save(); err != nil {
		return "", err
	}
	if err := e.flushHello(ctx, mb); err != nil {
		return "", fmt.Errorf("edgesync: hello (saved, retried on the next sync): %w", err)
	}
	return syncfeed.PairingCheck(off.Link, off.SignKey, off.EncKey, sign.Public(), dec.Public()), nil
}

// flushHello writes a saved hello (hello.obj) to the mailbox. The same
// object already there counts as done; another one means a second edge
// answered the offer.
func (e *Edge) flushHello(ctx context.Context, mb mailbox.Mailbox) error {
	p := filepath.Join(e.dir, "hello.obj")
	obj, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	name := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindHello, Link: e.link, Seq: 1})
	err = mb.Create(ctx, name, obj)
	if errors.Is(err, mailbox.ErrExists) {
		existing, gerr := mb.Get(ctx, name)
		if gerr != nil || !bytes.Equal(existing, obj) {
			return errors.New("edgesync: a different hello exists for this link (another edge answered the offer?)")
		}
		err = nil
	}
	if err != nil {
		return err
	}
	return os.Remove(p)
}

// Scope returns the scope document in force, or nil.
func (e *Edge) Scope() *syncfeed.Scope { return e.scope }

// SyncScope reads every new scope document from mb in order. A document
// that does not open, does not follow the last one, or does not validate is
// refused: the edge keeps the last good one (and its expiry). A revoked
// document wipes the edge's keys and state and returns ErrRevoked.
func (e *Edge) SyncScope(ctx context.Context, mb mailbox.Mailbox) error {
	if !e.Paired() {
		return ErrNotPaired
	}
	if err := e.flushHello(ctx, mb); err != nil {
		return err
	}
	keys := []*syncfeed.DecryptionKey{e.dec}
	for range 64 {
		cur := e.st.ScopeCursor.cursor()
		addr := cur.Next(syncfeed.KindScope, e.link)
		obj, err := mb.Get(ctx, syncfeed.ObjectName(addr))
		if errors.Is(err, mailbox.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		op, err := syncfeed.Open(keys, e.peer, addr, obj)
		if err != nil {
			return fmt.Errorf("edgesync: scope %d refused: %w", addr.Seq, err)
		}
		next, err := cur.Advance(op, e.now())
		if err != nil {
			return fmt.Errorf("edgesync: scope %d refused: %w", addr.Seq, err)
		}
		s, derr := syncfeed.DecodeScope(op.Body, e.now())
		e.st.ScopeCursor = toCursorJSON(next)
		if derr != nil {
			// Authentic but not usable (expired by the time it arrived):
			// step over it and keep the last good document.
			if err := e.save(); err != nil {
				return err
			}
			continue
		}
		if s.Revoked {
			return e.wipe()
		}
		raw, _ := json.Marshal(s)
		e.st.Scope, e.scope = raw, s
		if err := e.save(); err != nil {
			return err
		}
	}
	return nil
}

func (e *Edge) wipe() error {
	for _, f := range []string{"sign.key", "enc.key", "state.json", "pending.obj", "hello.obj"} {
		_ = os.Remove(filepath.Join(e.dir, f))
	}
	e.st, e.scope, e.sign, e.dec, e.peer, e.to = nil, nil, nil, nil, nil, nil
	e.link = syncfeed.LinkID{}
	return ErrRevoked
}

// Idle reports whether a scope leaves nothing to do: every root and every
// range is also covered by an exclusion. The platform seals such a scope
// when a tenant's scope is emptied; the edge then does no passive or active
// work and calls no adapter.
func Idle(s *syncfeed.Scope) bool {
	if s == nil || len(s.Roots)+len(s.Ranges) == 0 {
		return true
	}
	for _, r := range s.Roots {
		covered := false
		for _, x := range s.Exclusions {
			if r == x || strings.HasSuffix(r, "."+x) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	for _, r := range s.Ranges {
		pr, err := netip.ParsePrefix(r)
		if err != nil {
			return false
		}
		covered := false
		for _, x := range s.Exclusions {
			if px, err := netip.ParsePrefix(x); err == nil && px.Bits() <= pr.Bits() && px.Contains(pr.Addr()) {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// Run returns the run a source may do now, or ErrNoScope (also for an idle
// scope, see Idle). After the scope
// expires only passive work continues, and only for ExpiryGrace; then Run
// returns ErrScopeExpired.
func (e *Edge) Run() (Run, error) {
	if !e.Paired() {
		return Run{}, ErrNotPaired
	}
	if e.scope == nil || Idle(e.scope) {
		return Run{}, ErrNoScope
	}
	expired := !e.now().Before(e.scope.ExpiresAt)
	if !e.now().Before(e.scope.ExpiresAt.Add(ExpiryGrace)) {
		return Run{}, ErrScopeExpired
	}
	return Run{Scope: e.scope, Active: !expired && e.scope.Plan.ActiveEveryS > 0 && len(e.scope.Active) > 0, Snapshot: e.scope.Resync}, nil
}

// Publish pulls one batch from src and writes it as pages. The source's
// cursor is saved only after every page is in the mailbox, so a crash
// repeats a batch (the platform deduplicates) and never loses one.
func (e *Edge) Publish(ctx context.Context, mb mailbox.Mailbox, src Source) (int, error) {
	m := src.Describe()
	if err := m.Validate(); err != nil {
		return 0, err
	}
	if err := e.flushPending(ctx, mb); err != nil {
		return 0, err
	}
	run, err := e.Run()
	if err != nil {
		return 0, err
	}
	var cur []byte
	if c, ok := e.st.SourceCursors[m.ID]; ok && !run.Snapshot {
		cur, _ = hex.DecodeString(c)
	}
	batch, next, err := src.Pull(ctx, run, cur)
	if err != nil {
		return 0, fmt.Errorf("edgesync: source %s: %w", m.ID, err)
	}
	if len(next) > MaxCursor {
		return 0, fmt.Errorf("edgesync: source %s cursor too large", m.ID)
	}
	pages, dropped, err := e.pages(run, m, batch)
	if err != nil {
		return 0, err
	}
	for _, body := range pages {
		if err := e.writePage(ctx, mb, body); err != nil {
			return 0, err
		}
	}
	if e.st.SourceCursors == nil {
		e.st.SourceCursors = map[string]string{}
	}
	e.st.SourceCursors[m.ID] = hex.EncodeToString(next)
	e.st.Dropped.Add(dropped)
	if err := e.save(); err != nil {
		return 0, err
	}
	return len(pages), e.writeIndex(ctx, mb)
}

// pages filters a batch through the scope and packs it into page bodies
// under the contract's bounds.
func (e *Edge) pages(run Run, m Manifest, b Batch) ([][]byte, Dropped, error) {
	var dropped Dropped
	var reports []json.RawMessage
	for _, r := range b.Reports {
		if r == nil {
			continue
		}
		f, d := FilterReport(run.Scope, r)
		dropped.Add(d)
		if len(f.Assets) == 0 && len(f.Findings) == 0 {
			continue
		}
		raw, err := json.Marshal(f)
		if err != nil {
			return nil, dropped, err
		}
		reports = append(reports, raw)
	}
	var gone []syncfeed.Gone
	for _, g := range b.Gone {
		if g.Kind == "asset" && judgeGoneKey(run.Scope, g.Key) != keep {
			dropped.OutOfScope++
			continue
		}
		gone = append(gone, g)
	}
	mode := "delta"
	var snapID string
	if run.Snapshot {
		mode = "snapshot"
		var id [16]byte
		_, _ = rand.Read(id[:])
		snapID = hex.EncodeToString(id[:])
	}
	src := syncfeed.SourceInfo{ID: m.ID, Version: m.Version}
	var out [][]byte
	var parts []*syncfeed.Page
	newPage := func() *syncfeed.Page {
		return &syncfeed.Page{Rev: 1, Mode: mode, ScopeSeq: e.st.ScopeCursor.Seq, Reports: []json.RawMessage{}, Source: src}
	}
	p := newPage()
	size := 0
	for _, r := range reports {
		if len(r) > syncfeed.MaxDecoded/2 {
			dropped.Orphan++ // a single report this large is a producer bug
			continue
		}
		if len(p.Reports) >= syncfeed.MaxReports || size+len(r) > syncfeed.MaxDecoded/2 {
			parts = append(parts, p)
			p, size = newPage(), 0
		}
		p.Reports = append(p.Reports, r)
		size += len(r)
	}
	for len(gone) > 0 {
		n := min(len(gone), syncfeed.MaxGone)
		p.Gone = gone[:n]
		gone = gone[n:]
		if len(gone) > 0 {
			parts = append(parts, p)
			p = newPage()
		}
	}
	if len(p.Reports) > 0 || len(p.Gone) > 0 || len(parts) == 0 && run.Snapshot {
		parts = append(parts, p)
	}
	for i, pg := range parts {
		if run.Snapshot {
			pg.Snapshot = &syncfeed.SnapshotPart{ID: snapID, Part: i + 1, Last: i == len(parts)-1 && b.Complete}
		}
		body, err := syncfeed.EncodePage(pg)
		if err != nil {
			return nil, dropped, err
		}
		out = append(out, body)
	}
	return out, dropped, nil
}

func judgeGoneKey(s *syncfeed.Scope, key string) verdict {
	if h, ok := serviceHost(key); ok {
		return judgeHost(s, h)
	}
	return judgeHost(s, key)
}

// writePage seals the next page and writes it. The sealed object and the
// advanced chain are saved first (pending.obj), so a crash between the save
// and the write replays the same object, never a different one under the
// same sequence number.
func (e *Edge) writePage(ctx context.Context, mb mailbox.Mailbox, body []byte) error {
	seq := e.st.PageSeq + 1
	var prev [32]byte
	if e.st.PageDigest != "" {
		b, _ := hex.DecodeString(e.st.PageDigest)
		copy(prev[:], b)
	}
	obj, digest, err := syncfeed.SealChained(e.sign, e.to, syncfeed.SealInput{
		Addr: syncfeed.Address{Kind: syncfeed.KindPage, Link: e.link, Seq: seq}, IssuedAt: e.now(), Prev: prev, Body: body,
	})
	if err != nil {
		return err
	}
	if err := writeFile(filepath.Join(e.dir, "pending.obj"), obj); err != nil {
		return err
	}
	e.st.PageSeq, e.st.PageDigest = seq, hex.EncodeToString(digest[:])
	if err := e.save(); err != nil {
		return err
	}
	return e.flushPending(ctx, mb)
}

func (e *Edge) flushPending(ctx context.Context, mb mailbox.Mailbox) error {
	p := filepath.Join(e.dir, "pending.obj")
	obj, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	name := syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: e.link, Seq: e.st.PageSeq})
	err = mb.Create(ctx, name, obj)
	if errors.Is(err, mailbox.ErrExists) {
		existing, gerr := mb.Get(ctx, name)
		if gerr != nil || !bytes.Equal(existing, obj) {
			return fmt.Errorf("edgesync: page %d exists with other content (a second writer for this link?)", e.st.PageSeq)
		}
		err = nil
	}
	if err != nil {
		return err
	}
	return os.Remove(p)
}

func (e *Edge) writeIndex(ctx context.Context, mb mailbox.Mailbox) error {
	idx, err := syncfeed.SealIndex(e.sign, e.to, e.link, syncfeed.Index{First: e.st.FirstRetained, Last: e.st.PageSeq}, e.now())
	if err != nil {
		return err
	}
	return mb.Replace(ctx, syncfeed.IndexName(e.link), idx)
}

// Remover is a mailbox the edge may delete its own objects from (a
// directory the HTTPS outbox serves). A bucket deletes by its lifecycle
// rule instead.
type Remover interface {
	Remove(name string) error
}

// Prune deletes the edge's pages the platform applied (Scope.AckSeq) from
// a mailbox it owns, and updates the index. Nothing unapplied is deleted.
func (e *Edge) Prune(ctx context.Context, mb mailbox.Mailbox, rm Remover) (int, error) {
	if !e.Paired() || e.scope == nil {
		return 0, nil
	}
	ack := min(e.scope.AckSeq, e.st.PageSeq)
	n := 0
	for seq := e.st.FirstRetained; seq <= ack; seq++ {
		if err := rm.Remove(syncfeed.ObjectName(syncfeed.Address{Kind: syncfeed.KindPage, Link: e.link, Seq: seq})); err != nil {
			return n, err
		}
		n++
	}
	if ack+1 > e.st.FirstRetained {
		e.st.FirstRetained = ack + 1
		if err := e.save(); err != nil {
			return n, err
		}
		return n, e.writeIndex(ctx, mb)
	}
	return n, nil
}

// Stats is what the edge reports locally (never to the platform).
type Stats struct {
	PageSeq       uint64  `json:"page_seq"`
	FirstRetained uint64  `json:"first_retained"`
	ScopeSeq      uint64  `json:"scope_seq"`
	Dropped       Dropped `json:"dropped"`
}

// Stats returns local counters.
func (e *Edge) Stats() Stats {
	if e.st == nil {
		return Stats{}
	}
	return Stats{PageSeq: e.st.PageSeq, FirstRetained: e.st.FirstRetained, ScopeSeq: e.st.ScopeCursor.Seq, Dropped: e.st.Dropped}
}

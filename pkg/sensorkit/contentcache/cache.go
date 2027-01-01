// Package contentcache is the sensor's cache of content packs (api
// docs/rfcs/RFC-061-content-packs.md §3.4): immutable archives of templates,
// rules and wordlists, addressed by their sha256 digest and signed by the
// platform.
//
// A pack is stored only after:
//   - the downloaded bytes hash to the digest;
//   - its DSSE statement verifies against a key the operator pinned (the
//     tenant content key for an organization's pack, the platform content
//     key for a platform pack; a key the platform merely sends is never
//     trusted), and names the same digest, and, for an organization's pack,
//     this sensor's organization;
//   - the archive passes the canonical rules again (regular files only,
//     clean relative paths, size and count caps).
//
// It is unpacked read-only under <root>/packs/sha256-<hex>/. Tasks read a
// pack through the tool host's per-task read grants (K1); the root itself
// is private to the sensor.
//
// Stability: Experimental (docs/STABILITY.md).
package contentcache

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/core"
	"github.com/openctemio/sdk-go/pkg/localstore"
)

// Scopes of a pack.
const (
	ScopeTenant   = "tenant"
	ScopePlatform = "platform"
)

// StatementPayloadType and StatementKind are the platform's pack statement.
const (
	StatementPayloadType = "application/vnd.openctem.content-pack+json"
	StatementKind        = "openctem.content-pack/v1"
)

var digestRE = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// Errors.
var (
	ErrNotHeld  = core.NewClassedError("content pack not in the cache", core.FailureContentUnavailable, "")
	ErrRevoked  = core.NewClassedError("content pack revoked", core.FailureContentUnavailable, core.ReasonContentRevoked)
	ErrVerify   = core.NewClassedError("content pack refused", core.FailureContentUnavailable, core.ReasonVerificationRefused)
	ErrTooLarge = core.NewClassedError("content pack larger than allowed", core.FailureContentUnavailable, "")
)

// Pack is one pack of the platform's desired set.
type Pack struct {
	Digest string `json:"digest"`
	// Scope is tenant (an organization's pack) or platform.
	Scope string `json:"scope"`
	Size  int64  `json:"size"`
	// Signature is the platform's DSSE envelope of the pack statement.
	Signature json.RawMessage `json:"signature"`
}

// Statement is the signed description of a pack.
type Statement struct {
	Kind     string `json:"kind"`
	Scope    string `json:"scope,omitempty"`
	TenantID string `json:"tenant_id"`
	PackID   string `json:"pack_id"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Content  string `json:"content_kind"`
	Digest   string `json:"digest"`
	Size     int64  `json:"size"`
	Files    int    `json:"files"`
	Tier     string `json:"tier"`
}

// Fetcher downloads a pack's canonical archive by digest.
type Fetcher interface {
	Fetch(ctx context.Context, digest string) (io.ReadCloser, error)
}

// Options configure a Cache.
type Options struct {
	// TenantID is the sensor's organization: an organization's pack must
	// name it.
	TenantID string
	// TenantKeys and PlatformKeys are the pinned content-signing keys.
	TenantKeys, PlatformKeys []ed25519.PublicKey
	// Budget is the bytes the cache may hold (0: localstore.DefaultPackBudget,
	// the one disk budget the sensor's janitor also applies: the sensor
	// passes its policy's pack budget here, so the cache and the janitor
	// never disagree). Least recently used packs outside the desired set
	// and not in use go first.
	Budget int64
	// Limits bound one archive (zero: DefaultLimits).
	Limits Limits
	Fetch  Fetcher
	// Index seals each installed pack's file index (a *localstore.Sealer
	// for the pack's tenant): loads are then checked against it. Without
	// it, loads rebuild the canonical archive (see verify.go).
	Index IndexSealer
	// State persists the revocation set (a localstore namespace). Without
	// it, revocations last until the process ends.
	State *localstore.KV
	// ReverifyEvery is how long a full load check of an unchanged pack
	// holds (0: DefaultReverifyEvery).
	ReverifyEvery time.Duration
}

// Cache is the content pack cache of one sensor.
type Cache struct {
	root   string
	opts   Options
	mu     sync.Mutex
	inUse  map[string]int
	used   map[string]time.Time
	banned map[string]bool // revoked
	// revocationsUnknown: the persisted revocation set failed
	// authentication; every load fails until the next Sync.
	revocationsUnknown bool
	// revocationsPersisted: the revocation record exists (read at Open or
	// written since). A cache that holds packs but has no record lost it:
	// it fails closed until the next Sync.
	revocationsPersisted bool
	verified             map[string]verified
	// desired is the digest set of the last Sync (nil before the first).
	desired map[string]bool
	// flights are the installs in progress by digest: concurrent callers
	// for one digest share a single download.
	flights map[string]*flight
	now     func() time.Time
	stats   statsBox
}

// flight is one install in progress.
type flight struct {
	done chan struct{}
	err  error
}

// Open opens (creating) a cache rooted at root, private to the sensor.
func Open(root string, opts Options) (*Cache, error) {
	if opts.Budget <= 0 {
		opts.Budget = localstore.DefaultPackBudget
	}
	if opts.Limits == (Limits{}) {
		opts.Limits = DefaultLimits
	}
	if opts.ReverifyEvery <= 0 {
		opts.ReverifyEvery = DefaultReverifyEvery
	}
	for _, d := range []string{root, filepath.Join(root, "packs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(d, 0o700); err != nil { //nolint:gosec // the private cache root, a directory
			return nil, err
		}
	}
	c := &Cache{root: root, opts: opts, inUse: map[string]int{}, used: map[string]time.Time{}, banned: map[string]bool{},
		verified: map[string]verified{}, flights: map[string]*flight{}, now: time.Now}
	c.loadRevocations()
	// Leftover staging from an interrupted install goes.
	entries, _ := os.ReadDir(filepath.Join(root, "packs"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".staging-") {
			_ = removeTree(filepath.Join(root, "packs", e.Name()))
		}
	}
	// Packs held without a revocation record: the record was removed (or a
	// snapshot of the packs restored next to an empty store). What was
	// revoked is unknown until the next Sync.
	if opts.State != nil && !c.revocationsPersisted && !c.revocationsUnknown && len(c.Held()) > 0 {
		c.revocationsUnknown = true
	}
	// Packs revoked while the sensor was stopped go now.
	for _, d := range c.Held() {
		if c.banned[d] {
			c.remove(d)
		}
	}
	return c, nil
}

// SetPinnedKeys replaces the pinned content-signing keys (a key rotation).
// Every earlier load check is forgotten: a held pack is verified in full
// again at its next Acquire, so a pack signed only by a key that is no
// longer pinned stops loading at once, not after ReverifyEvery.
func (c *Cache) SetPinnedKeys(tenant, platform []ed25519.PublicKey) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.opts.TenantKeys, c.opts.PlatformKeys = tenant, platform
	clear(c.verified)
}

// Root is the cache root (a tool host's ContentRoot).
func (c *Cache) Root() string { return c.root }

func (c *Cache) dir(digest string) string {
	return filepath.Join(c.root, "packs", "sha256-"+strings.TrimPrefix(digest, "sha256:"))
}

// Path is the directory of a held pack.
func (c *Cache) Path(digest string) (string, bool) {
	if !digestRE.MatchString(digest) {
		return "", false
	}
	d := c.dir(digest)
	if st, err := os.Stat(d); err != nil || !st.IsDir() {
		return "", false
	}
	return d, true
}

// Held lists the digests in the cache, sorted.
func (c *Cache) Held() []string {
	entries, _ := os.ReadDir(filepath.Join(c.root, "packs"))
	var out []string
	for _, e := range entries {
		if hexd, ok := strings.CutPrefix(e.Name(), "sha256-"); ok && e.IsDir() {
			out = append(out, "sha256:"+hexd)
		}
	}
	sort.Strings(out)
	return out
}

// Acquire marks a held pack in use by one task and returns its directory
// and the release; a pack in use is never removed. The pack is verified on
// every load (verify.go): a revoked, tampered or no longer trusted pack is
// refused.
func (c *Cache) Acquire(digest string) (string, func(), error) {
	c.mu.Lock()
	unknown, banned := c.revocationsUnknown, c.banned[digest]
	c.mu.Unlock()
	if unknown {
		return "", nil, ErrRevocationsUnknown
	}
	if banned {
		return "", nil, fmt.Errorf("%w: %s", ErrRevoked, digest)
	}
	p, ok := c.Path(digest)
	if !ok {
		return "", nil, fmt.Errorf("%w: %s", ErrNotHeld, digest)
	}
	if err := c.verifyHeld(digest, p); err != nil {
		c.refuseTampered(digest)
		return "", nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.banned[digest] { // revoked while it was being checked
		return "", nil, fmt.Errorf("%w: %s", ErrRevoked, digest)
	}
	if _, ok := c.Path(digest); !ok {
		return "", nil, fmt.Errorf("%w: %s", ErrNotHeld, digest)
	}
	at := c.now()
	c.inUse[digest]++
	c.used[digest] = at
	touch(p, at)
	var once sync.Once
	return p, func() {
		once.Do(func() {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.inUse[digest]--; c.inUse[digest] <= 0 {
				delete(c.inUse, digest)
			}
		})
	}, nil
}

// SetBudget sets the bytes the cache may hold (the sensor's pack budget; a
// value <= 0 keeps the current one). Sync trims to it and the janitor prunes
// to its own copy of the same policy.
func (c *Cache) SetBudget(n int64) {
	if n <= 0 {
		return
	}
	c.mu.Lock()
	c.opts.Budget = n
	c.mu.Unlock()
}

// Install downloads, verifies and stores one pack; a held pack is kept.
// Concurrent calls for the same digest share one download and one stored
// copy: the others wait for the first and return its result.
func (c *Cache) Install(ctx context.Context, p Pack) (string, error) {
	if !digestRE.MatchString(p.Digest) {
		return "", fmt.Errorf("%w: invalid digest", ErrVerify)
	}
	for {
		c.mu.Lock()
		if f, ok := c.flights[p.Digest]; ok {
			c.mu.Unlock()
			select {
			case <-f.done:
			case <-ctx.Done():
				return "", ctx.Err()
			}
			// The first caller's own deadline is not ours: try again.
			if f.err != nil && (errors.Is(f.err, context.Canceled) || errors.Is(f.err, context.DeadlineExceeded)) && ctx.Err() == nil {
				continue
			}
			if f.err != nil {
				return "", f.err
			}
			if d, ok := c.Path(p.Digest); ok {
				return d, nil
			}
			continue // removed again at once: install it again
		}
		f := &flight{done: make(chan struct{})}
		c.flights[p.Digest] = f
		c.mu.Unlock()
		dir, err := c.install(ctx, p)
		c.mu.Lock()
		delete(c.flights, p.Digest)
		c.mu.Unlock()
		f.err = err
		close(f.done)
		return dir, err
	}
}

func (c *Cache) install(ctx context.Context, p Pack) (string, error) {
	c.mu.Lock()
	banned := c.banned[p.Digest]
	c.mu.Unlock()
	if banned {
		return "", fmt.Errorf("%w: %s", ErrRevoked, p.Digest)
	}
	if d, ok := c.Path(p.Digest); ok {
		c.stats.add(func(s *Stats) { s.Hits++; s.BytesSaved += p.Size })
		return d, nil
	}
	st, err := c.verifyStatement(p)
	if err != nil {
		return "", err
	}
	if st.Size > c.opts.Limits.MaxUpload {
		return "", fmt.Errorf("%w: %d bytes", ErrTooLarge, st.Size)
	}
	if c.opts.Fetch == nil {
		return "", errors.New("content cache: no fetcher")
	}
	if df, ok := c.opts.Fetch.(IndexFetcher); ok {
		// A delta install falls back to the full archive on any failure:
		// the result is verified the same way either way.
		if files, err := c.installDelta(withWaits(ctx, requestWaits), df, p.Digest, st.Size); err == nil {
			c.stats.add(func(s *Stats) { s.Misses++ })
			return c.store(p.Digest, files, p.Signature)
		}
	}
	rc, err := c.opts.Fetch.Fetch(withWaits(ctx, requestWaits), p.Digest)
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", p.Digest, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, st.Size+1))
	if err != nil {
		return "", fmt.Errorf("fetch %s: %w", p.Digest, err)
	}
	if int64(len(data)) != st.Size {
		return "", fmt.Errorf("%w: %s is %d bytes, the statement says %d", ErrVerify, p.Digest, len(data), st.Size)
	}
	sum := sha256.Sum256(data)
	if "sha256:"+hex.EncodeToString(sum[:]) != p.Digest {
		return "", fmt.Errorf("%w: %s does not match its digest", ErrVerify, p.Digest)
	}
	files, err := readArchive(data, c.opts.Limits)
	if err != nil {
		return "", fmt.Errorf("%w: %s: %w", ErrVerify, p.Digest, err)
	}
	c.stats.add(func(s *Stats) { s.Misses++; s.BytesDownloaded += int64(len(data)) })
	return c.store(p.Digest, files, p.Signature)
}

// verifyStatement checks the pack's DSSE statement against the pinned key
// of its scope and returns it.
func (c *Cache) verifyStatement(p Pack) (*Statement, error) {
	var keys []ed25519.PublicKey
	c.mu.Lock()
	tenantKeys, platformKeys := c.opts.TenantKeys, c.opts.PlatformKeys
	c.mu.Unlock()
	switch p.Scope {
	case ScopeTenant:
		keys = tenantKeys
	case ScopePlatform:
		keys = platformKeys
	default:
		return nil, fmt.Errorf("%w: unknown scope %q", ErrVerify, p.Scope)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: no pinned %s content key", ErrVerify, p.Scope)
	}
	var env core.SignedEnvelope
	if err := json.Unmarshal(p.Signature, &env); err != nil || env.PayloadType != StatementPayloadType {
		return nil, fmt.Errorf("%w: not a pack statement", ErrVerify)
	}
	pae := core.DSSEPreAuthEncoding(env.PayloadType, env.Payload)
	ok := false
	for _, sig := range env.Signatures {
		for _, k := range keys {
			if sig.KeyID == core.TemplateKeyID(k) && ed25519.Verify(k, pae, sig.Sig) {
				ok = true
			}
		}
	}
	if !ok {
		return nil, fmt.Errorf("%w: not signed by a pinned %s content key", ErrVerify, p.Scope)
	}
	var st Statement
	if err := json.Unmarshal(env.Payload, &st); err != nil {
		return nil, fmt.Errorf("%w: statement: %w", ErrVerify, err)
	}
	switch {
	case st.Kind != StatementKind:
		return nil, fmt.Errorf("%w: unknown statement kind", ErrVerify)
	case st.Digest != p.Digest:
		return nil, fmt.Errorf("%w: the statement names another digest", ErrVerify)
	case p.Scope == ScopePlatform && st.Scope != ScopePlatform:
		return nil, fmt.Errorf("%w: not a platform statement", ErrVerify)
	case p.Scope == ScopeTenant && (st.Scope != "" || c.opts.TenantID == "" || st.TenantID != c.opts.TenantID):
		return nil, fmt.Errorf("%w: the pack is not this organization's", ErrVerify)
	case st.Size <= 0:
		return nil, fmt.Errorf("%w: no size", ErrVerify)
	}
	return &st, nil
}

// store unpacks files read-only into the pack's directory (staging, then
// one rename).
func (c *Cache) store(digest string, files []file, statement []byte) (string, error) {
	packs := filepath.Join(c.root, "packs")
	staging, err := os.MkdirTemp(packs, ".staging-")
	if err != nil {
		return "", err
	}
	defer func() { _ = removeTree(staging) }()
	base := filepath.Clean(staging) + string(os.PathSeparator)
	for _, f := range files {
		dst := filepath.Join(staging, filepath.FromSlash(f.path))
		// readArchive already refused unclean paths; this keeps every write
		// inside the staging directory whatever the entry says.
		if !strings.HasPrefix(dst, base) {
			return "", fmt.Errorf("%w: %q leaves the pack directory", ErrVerify, f.path)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return "", err
		}
		if err := os.WriteFile(dst, f.data, 0o400); err != nil {
			return "", err
		}
	}
	if err := os.WriteFile(filepath.Join(staging, ".statement.json"), statement, 0o400); err != nil {
		return "", err
	}
	if err := writeIndex(staging, files); err != nil {
		return "", err
	}
	if err := c.sealIndex(staging, digest, files); err != nil {
		return "", err
	}
	if err := sealTree(staging); err != nil {
		return "", err
	}
	dst := c.dir(digest)
	if err := os.Rename(staging, dst); err != nil {
		if _, ok := c.Path(digest); ok { // a concurrent install won
			return dst, nil
		}
		return "", err
	}
	at := c.now()
	c.mu.Lock()
	c.used[digest] = at
	c.mu.Unlock()
	touch(dst, at)
	return dst, nil
}

// sealTree makes directories 0500 (files are written 0400).
func sealTree(root string) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.Chmod(p, 0o500) //nolint:gosec // a directory: owner read and search only
		}
		return nil
	})
}

// removeTree removes a pack directory made read-only by sealTree.
func removeTree(root string) error {
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700) //nolint:gosec // a directory of the sensor, made writable to remove it
		}
		return nil
	})
	return os.RemoveAll(root)
}

// SyncReport is what one Sync did.
type SyncReport struct {
	Installed []string          `json:"installed,omitempty"`
	Removed   []string          `json:"removed,omitempty"`
	Failed    map[string]string `json:"failed,omitempty"`
	// RevocationsError: the revocation set could not be persisted (it
	// still holds in memory).
	RevocationsError string `json:"revocations_error,omitempty"`
}

// Sync makes the cache hold the desired set: missing packs are installed
// (two at a time; a failure leaves the rest and the previous good packs in
// place), revoked digests are removed at once and refused from now on, and
// packs outside the desired set and not in use are removed, least recently
// used first, while the cache is over its budget.
func (c *Cache) Sync(ctx context.Context, desired []Pack, revoked []string) SyncReport {
	rep := SyncReport{Failed: map[string]string{}}
	c.mu.Lock()
	added := false
	for _, d := range revoked {
		if digestRE.MatchString(d) && !c.banned[d] {
			c.banned[d] = true
			added = true
		}
	}
	// A sync is the platform's current list: the cache knows again what
	// is revoked (and keeps every earlier revocation: the set only grows).
	if added || c.revocationsUnknown || (c.opts.State != nil && !c.revocationsPersisted) {
		if err := c.saveRevocations(); err != nil {
			rep.RevocationsError = err.Error()
		} else {
			c.revocationsPersisted = true
		}
	}
	c.revocationsUnknown = false
	c.mu.Unlock()
	for _, d := range revoked {
		if c.remove(d) {
			rep.Removed = append(rep.Removed, d)
		}
	}

	ctx = withWaits(ctx, syncWaits)
	want := map[string]bool{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 2)
	for _, p := range desired {
		want[p.Digest] = true
		if _, ok := c.Path(p.Digest); ok {
			continue
		}
		wg.Add(1)
		go func(p Pack) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			_, err := c.Install(ctx, p)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rep.Failed[p.Digest] = err.Error()
			} else {
				rep.Installed = append(rep.Installed, p.Digest)
			}
		}(p)
	}
	wg.Wait()
	c.mu.Lock()
	c.desired = want
	c.mu.Unlock()
	rep.Removed = append(rep.Removed, c.collect(want)...)
	sort.Strings(rep.Installed)
	return rep
}

// remove deletes a pack that is not in use. The check and the removal
// happen under the lock Acquire takes, so a pack acquired meanwhile is
// never removed (Acquire then finds it missing).
func (c *Cache) remove(digest string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.inUse[digest] > 0 {
		return false
	}
	d, ok := c.Path(digest)
	if !ok {
		return false
	}
	if removeTree(d) != nil {
		return false
	}
	delete(c.used, digest)
	delete(c.verified, digest)
	return true
}

// collect removes packs outside keep, not in use, least recently used
// first, until the cache is within its budget.
func (c *Cache) collect(keep map[string]bool) []string {
	type entry struct {
		digest string
		size   int64
		used   time.Time
	}
	var all []entry
	var total int64
	for _, d := range c.Held() {
		p, _ := c.Path(d)
		size := dirSize(p)
		total += size
		c.mu.Lock()
		u := c.used[d]
		c.mu.Unlock()
		all = append(all, entry{d, size, u})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].used.Before(all[j].used) })
	var removed []string
	for _, e := range all {
		if total <= c.budget() {
			break
		}
		if keep[e.digest] {
			continue
		}
		if c.remove(e.digest) {
			total -= e.size
			removed = append(removed, e.digest)
		}
	}
	return removed
}

func dirSize(root string) int64 {
	var n int64
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if info, ierr := d.Info(); ierr == nil {
				n += info.Size()
			}
		}
		return nil
	})
	return n
}

func (c *Cache) budget() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.opts.Budget
}

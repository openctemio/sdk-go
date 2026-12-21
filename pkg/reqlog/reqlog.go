// Package reqlog is the sensor's request log: one line for every request a
// job sent to a target, kept on the sensor's own disk for the day somebody
// asks "was this you?" and the job's summary (package runlog) is not enough.
//
// # What a line holds
//
// The time, the host and address, the port, and what the sender could see
// of the request: the method, the path and the answer's status for plain
// HTTP, or for a request a tool reported itself. On an HTTPS connection the
// forwarder does not open TLS, so a line it writes has no method, path or
// status there (Entry.Kind is KindConnect or KindTunnel). No line ever holds a body, a
// header, a query string or a fragment, and a path segment that looks like a
// credential is replaced (CleanPath).
//
// # Storage
//
// A job's lines are JSON lines, compressed and sealed in chunks under the
// data key of the organization the job belongs to (localstore.Sealer), so
// erasing an organization's key erases its request logs. Each job is capped
// (MaxJobBytes), the whole store is capped and lines expire (Policy). The log
// never holds up or fails a scan: what cannot be written is dropped and
// counted.
//
// Stability: Beta (docs/STABILITY.md).
package reqlog

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/sdk-go/pkg/runlog"
)

// Bounds.
const (
	// MaxJobBytes caps the stored (compressed) lines of one job.
	MaxJobBytes = 64 << 20
	// DefaultMaxAge and DefaultMaxBytes are the retention defaults.
	DefaultMaxAge   = 30 * 24 * time.Hour
	DefaultMaxBytes = 1 << 30

	chunkBytes = 256 << 10 // compressed bytes that close a chunk
	chunkRaw   = 4 << 20   // uncompressed bytes that close a chunk
	chunkEvery = time.Minute
	chunkExt   = ".rlz"
	// maxSealed bounds one stored chunk read back.
	maxSealed = 8 << 20
)

// Kinds of line.
const (
	// KindRequest is a request whose method and path were visible.
	KindRequest = "request"
	// KindConnect is a connection the forwarder passes on without reading it
	// (TLS, or not HTTP), with the first request on it if there was one.
	KindConnect = "connect"
	// KindTunnel is a further request on such a connection, told apart by
	// its records.
	KindTunnel = "tunnel"
)

// Errors.
var (
	// ErrNotFound: no request log for the job (never written, expired, or
	// removed for space).
	ErrNotFound = errors.New("reqlog: no request log for this job")
	// ErrInvalidID: a tenant or job id that cannot name a directory.
	ErrInvalidID = errors.New("reqlog: invalid id")
)

// Entry is one line.
type Entry struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Host   string    `json:"host"`
	Addr   string    `json:"addr,omitempty"`
	Port   int       `json:"port,omitempty"`
	Method string    `json:"method,omitempty"`
	// Path is the request's path without query and fragment (CleanPath).
	Path   string `json:"path,omitempty"`
	Status int    `json:"status,omitempty"`
	Tool   string `json:"tool,omitempty"`
	Check  string `json:"check,omitempty"`
	// Endpoint is the proxy endpoint that carried it, when one did.
	Endpoint string `json:"endpoint,omitempty"`
}

// end is the last line of every writer's run: what the reader needs to know
// about the lines that are missing.
type end struct {
	End     bool  `json:"end"`
	Lines   int64 `json:"lines"`
	Dropped int64 `json:"dropped"`
}

// Policy is how long and how much is kept. Off keeps nothing new; what is
// stored still expires.
type Policy struct {
	Off      bool          `json:"off,omitempty"`
	MaxAge   time.Duration `json:"max_age,omitempty"`
	MaxBytes int64         `json:"max_bytes,omitempty"`
}

// Normalize fills the defaults and clamps every field (1 to 180 days, 16 MiB
// to 64 GiB).
func (p Policy) Normalize() Policy {
	const day = 24 * time.Hour
	if p.MaxAge <= 0 {
		p.MaxAge = DefaultMaxAge
	}
	p.MaxAge = min(max(p.MaxAge, day), 180*day)
	if p.MaxBytes <= 0 {
		p.MaxBytes = DefaultMaxBytes
	}
	p.MaxBytes = min(max(p.MaxBytes, 16<<20), 64<<30)
	return p
}

// Sealer seals and opens a named blob under an organization's key
// (*localstore.Sealer).
type Sealer interface {
	Seal(name string, plaintext []byte) ([]byte, error)
	Open(name string, blob []byte) ([]byte, error)
}

// Options configure a Store.
type Options struct {
	// Dir is the store's own directory (created 0700).
	Dir string
	// Sealer returns the sealer of an organization's request logs.
	Sealer func(tenant string) (Sealer, error)
	// Policy returns the policy of an organization (nil: the defaults).
	Policy func(tenant string) Policy
	// MaxBytes caps every organization together (0: DefaultMaxBytes).
	MaxBytes int64
	// DiskLow, when it returns true, stops writing (a low disk is for
	// results, not for logs).
	DiskLow func() bool
	now     func() time.Time
}

// Store keeps the request logs of a sensor.
type Store struct {
	o  Options
	mu sync.Mutex
	// open holds the open writers of each job ("tenant/job"): a job in
	// progress is never removed for space, and an organization that leaves
	// ends them. Lock order: Writer.mu before Store.mu.
	open map[string]map[*Writer]bool
}

// Open returns the store in o.Dir.
func Open(o Options) (*Store, error) {
	if o.Dir == "" || o.Sealer == nil {
		return nil, errors.New("reqlog: a directory and a sealer are needed")
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("reqlog: %w", err)
	}
	if o.now == nil {
		o.now = time.Now
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	return &Store{o: o, open: map[string]map[*Writer]bool{}}, nil
}

func (s *Store) policy(tenant string) Policy {
	if s.o.Policy == nil {
		return Policy{}.Normalize()
	}
	return s.o.Policy(tenant).Normalize()
}

func validID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' {
			return false
		}
	}
	return true
}

func (s *Store) jobDir(tenant, job string) (string, error) {
	if !validID(tenant) || !validID(job) {
		return "", ErrInvalidID
	}
	return filepath.Join(s.o.Dir, tenant, job), nil
}

// Writer returns the writer of a job's lines, or nil when the organization
// keeps none (a nil Writer drops everything). A job that runs again adds to
// its log. Close it when the job ends.
func (s *Store) Writer(tenant, job string) (*Writer, error) {
	if s == nil || s.policy(tenant).Off {
		return nil, nil
	}
	dir, err := s.jobDir(tenant, job)
	if err != nil {
		return nil, err
	}
	seal, err := s.o.Sealer(tenant)
	if err != nil {
		return nil, fmt.Errorf("reqlog: %w", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	chunks, size, _, err := listChunks(dir)
	if err != nil {
		return nil, err
	}
	next := 0
	if n := len(chunks); n > 0 {
		next = chunks[n-1] + 1
	}
	w := &Writer{s: s, tenant: tenant, job: job, dir: dir, seal: seal, seq: next, stored: size}
	k := tenant + "/" + job
	if s.open[k] == nil {
		s.open[k] = map[*Writer]bool{}
	}
	s.open[k][w] = true
	return w, nil
}

// Writer adds lines to one job's log. Its methods are safe for concurrent
// use and on a nil Writer.
type Writer struct {
	s           *Store
	tenant, job string
	dir         string
	seal        Sealer

	mu      sync.Mutex
	buf     bytes.Buffer
	zw      *gzip.Writer
	raw     int
	opened  time.Time
	seq     int
	stored  int64
	lines   int64
	dropped int64
	full    bool
	closed  bool
}

// Add writes one line. The host is kept in its canonical form and the path
// is cleaned; a line without a usable host is dropped.
func (w *Writer) Add(e Entry) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return
	}
	if e.At.IsZero() {
		e.At = w.s.o.now()
	}
	e.At = e.At.UTC()
	e.Host = runlog.Key(e.Host)
	if e.Host == "" || w.full {
		w.dropped++
		return
	}
	if _, err := netip.ParseAddr(e.Addr); err != nil {
		e.Addr = ""
	}
	if e.Status < 100 || e.Status > 599 {
		e.Status = 0
	}
	e.Method, e.Path = cleanWord(e.Method, 16), CleanPath(e.Path)
	e.Tool, e.Check, e.Endpoint = cleanWord(e.Tool, 64), cleanWord(e.Check, 200), cleanWord(e.Endpoint, 64)
	if w.write(e) {
		w.lines++
	} else {
		w.dropped++
	}
	if w.raw >= chunkRaw || w.buf.Len() >= chunkBytes || w.s.o.now().Sub(w.opened) >= chunkEvery {
		w.flush()
	}
}

func (w *Writer) write(v any) bool {
	b, err := json.Marshal(v)
	if err != nil {
		return false
	}
	if w.zw == nil {
		// Fast compression: Add runs in the forwarder's request path.
		if w.zw, err = gzip.NewWriterLevel(&w.buf, gzip.BestSpeed); err != nil {
			return false
		}
		w.opened = w.s.o.now()
	}
	w.raw += len(b) + 1
	_, err = w.zw.Write(append(b, '\n'))
	return err == nil
}

// flush seals the open chunk to disk. A chunk that cannot be written is
// lost and stops the log: a hole would read as "no request".
func (w *Writer) flush() {
	if w.zw == nil {
		return
	}
	err := w.zw.Close()
	data := append([]byte(nil), w.buf.Bytes()...)
	w.zw, w.raw = nil, 0
	w.buf.Reset()
	if err == nil && w.s.o.DiskLow != nil && w.s.o.DiskLow() {
		err = errors.New("disk low")
	}
	if err == nil {
		err = w.store(data)
	}
	if err != nil || w.stored >= MaxJobBytes {
		w.full = true
	}
}

func (w *Writer) store(data []byte) error {
	name := chunkName(w.seq)
	blob, err := w.seal.Seal(w.job+"/"+name, data)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(w.dir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(w.dir, name+".tmp")
	if err := os.WriteFile(tmp, blob, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(w.dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	w.seq++
	w.stored += int64(len(blob))
	return nil
}

// Lines is how many lines were written so far.
func (w *Writer) Lines() int64 {
	if w == nil {
		return 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.lines
}

// Close writes the open chunk with the log's end line, and returns how many
// lines were written and dropped.
func (w *Writer) Close() (lines, dropped int64) {
	if w == nil {
		return 0, 0
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.lines, w.dropped
	}
	w.closed = true
	if w.lines+w.dropped > 0 {
		w.flush()
		w.write(end{End: true, Lines: w.lines, Dropped: w.dropped})
		w.flush()
	}
	k := w.tenant + "/" + w.job
	w.s.mu.Lock()
	if delete(w.s.open[k], w); len(w.s.open[k]) == 0 {
		delete(w.s.open, k)
	}
	w.s.mu.Unlock()
	return w.lines, w.dropped
}

func chunkName(n int) string { return fmt.Sprintf("%06d%s", n, chunkExt) }

// listChunks returns a job's chunk numbers in order, their bytes and the
// time of the newest.
func listChunks(dir string) (seqs []int, size int64, newest time.Time, err error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0, newest, nil
	}
	if err != nil {
		return nil, 0, newest, fmt.Errorf("reqlog: %w", err)
	}
	for _, e := range ents {
		n, perr := strconv.Atoi(strings.TrimSuffix(e.Name(), chunkExt))
		if perr != nil || !strings.HasSuffix(e.Name(), chunkExt) || !e.Type().IsRegular() {
			continue
		}
		fi, ierr := e.Info()
		if ierr != nil {
			continue
		}
		seqs = append(seqs, n)
		size += fi.Size()
		if fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	sort.Ints(seqs)
	return seqs, size, newest, nil
}

// Export writes a job's whole log to out as one gzip stream of JSON lines.
// ErrNotFound when there is none.
func (s *Store) Export(ctx context.Context, tenant, job string, out io.Writer) error {
	dir, err := s.jobDir(tenant, job)
	if err != nil {
		return err
	}
	seqs, _, _, err := listChunks(dir)
	if err != nil {
		return err
	}
	if len(seqs) == 0 {
		return ErrNotFound
	}
	seal, err := s.o.Sealer(tenant)
	if err != nil {
		return fmt.Errorf("reqlog: %w", err)
	}
	for _, n := range seqs {
		if err := ctx.Err(); err != nil {
			return err
		}
		name := chunkName(n)
		blob, err := readBounded(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("reqlog: chunk %d: %w", n, err)
		}
		data, err := seal.Open(job+"/"+name, blob)
		if err != nil {
			return fmt.Errorf("reqlog: chunk %d: %w", n, err)
		}
		// gzip members one after the other are one gzip stream.
		if _, err := out.Write(data); err != nil {
			return err
		}
	}
	return nil
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // our own path, built from checked ids
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, maxSealed+1))
	if err == nil && len(b) > maxSealed {
		err = errors.New("chunk too large")
	}
	return b, err
}

type stored struct {
	tenant, job string
	size        int64
	newest      time.Time
}

// Sweep removes the logs past their organization's age, then the oldest
// until each organization and the store are within their caps; with evict
// (the disk is needed for results) half of what is stored goes. A job with
// an open writer stays. It returns the jobs removed and the bytes freed.
func (s *Store) Sweep(ctx context.Context, evict bool) (removed int, freed int64, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var all []stored
	tenants, err := os.ReadDir(s.o.Dir)
	if err != nil {
		return 0, 0, fmt.Errorf("reqlog: %w", err)
	}
	var errs []error
	for _, t := range tenants {
		if !t.IsDir() || !validID(t.Name()) {
			continue
		}
		jobs, rerr := os.ReadDir(filepath.Join(s.o.Dir, t.Name()))
		if rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		for _, j := range jobs {
			if ctx.Err() != nil {
				return removed, freed, ctx.Err()
			}
			if !j.IsDir() || !validID(j.Name()) || len(s.open[t.Name()+"/"+j.Name()]) > 0 {
				continue
			}
			_, size, newest, lerr := listChunks(filepath.Join(s.o.Dir, t.Name(), j.Name()))
			if lerr != nil {
				errs = append(errs, lerr)
				continue
			}
			all = append(all, stored{t.Name(), j.Name(), size, newest})
		}
	}
	sort.Slice(all, func(i, k int) bool { return all[i].newest.After(all[k].newest) })
	limit := s.o.MaxBytes
	if evict {
		var sum int64
		for _, l := range all {
			sum += l.size
		}
		limit = min(limit, sum/2)
	}
	now, total, per, pols := s.o.now(), int64(0), map[string]int64{}, map[string]Policy{}
	for _, l := range all { // newest first: what does not fit is the oldest
		p, ok := pols[l.tenant]
		if !ok {
			p = s.policy(l.tenant)
			pols[l.tenant] = p
		}
		if now.Sub(l.newest) <= p.MaxAge && per[l.tenant]+l.size <= p.MaxBytes && total+l.size <= limit {
			per[l.tenant] += l.size
			total += l.size
			continue
		}
		if rerr := os.RemoveAll(filepath.Join(s.o.Dir, l.tenant, l.job)); rerr != nil {
			errs = append(errs, rerr)
			continue
		}
		removed++
		freed += l.size
	}
	return removed, freed, errors.Join(errs...)
}

// Bytes is what the store holds on disk.
func (s *Store) Bytes() int64 {
	var n int64
	_ = filepath.WalkDir(s.o.Dir, func(_ string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() {
			if fi, ierr := d.Info(); ierr == nil {
				n += fi.Size()
			}
		}
		return nil
	})
	return n
}

// end stops the writer for good: its open chunk is dropped and nothing more
// is written. It waits for a chunk that is being written.
func (w *Writer) end() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	w.zw, w.raw = nil, 0
	w.buf = bytes.Buffer{}
}

// EraseTenant removes every log of an organization that left the sensor. The
// writers of its running jobs end first, so none of them writes the
// directory again.
func (s *Store) EraseTenant(tenant string) error {
	if !validID(tenant) {
		return ErrInvalidID
	}
	// A writer holds its own lock before the store's (Close), so the
	// writers are ended without the store's lock.
	var writers []*Writer
	s.mu.Lock()
	for k, ws := range s.open {
		if strings.HasPrefix(k, tenant+"/") {
			for w := range ws {
				writers = append(writers, w)
			}
			delete(s.open, k)
		}
	}
	s.mu.Unlock()
	for _, w := range writers {
		w.end()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return os.RemoveAll(filepath.Join(s.o.Dir, tenant))
}

type ctxKey struct{}

// WithWriter returns ctx carrying w: the sensor core writes the job's
// requests to it.
func WithWriter(ctx context.Context, w *Writer) context.Context {
	return context.WithValue(ctx, ctxKey{}, w)
}

// FromContext returns the job's writer, or nil.
func FromContext(ctx context.Context) *Writer {
	w, _ := ctx.Value(ctxKey{}).(*Writer)
	return w
}

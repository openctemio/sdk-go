package reqlog

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/localstore"
)

func testStore(t *testing.T, o Options) (*Store, *localstore.Store) {
	t.Helper()
	ls, err := localstore.Open(localstore.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ls.Close() })
	o.Dir = filepath.Join(t.TempDir(), "requests")
	o.Sealer = func(tenant string) (Sealer, error) { return ls.Sealer(tenant, "reqlog") }
	s, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return s, ls
}

func lines(t *testing.T, s *Store, tenant, job string) []map[string]any {
	t.Helper()
	var b bytes.Buffer
	if err := s.Export(context.Background(), tenant, job, &b); err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(&b)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		out = append(out, m)
	}
	return out
}

func TestWriter_ExportHoldsEveryLineWithoutSecrets(t *testing.T) {
	s, _ := testStore(t, Options{})
	for run := range 2 { // a retried job adds to its log
		w, err := s.Writer("org-a", "job-1")
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Go(func() {
				for range 50 {
					w.Add(Entry{Kind: KindRequest, Host: "App.Example.com.", Addr: "198.51.100.7", Port: 80, Method: "GET",
						Path: "http://u:hunter2@app.example.com/a/b?token=topsecret#x", Status: 200})
				}
			})
		}
		wg.Wait()
		w.Add(Entry{Host: "not a host"})
		if n, d := w.Close(); n != 200 || d != 1 {
			t.Fatalf("run %d: %d lines, %d dropped", run, n, d)
		}
	}
	got := lines(t, s, "org-a", "job-1")
	if len(got) != 402 {
		t.Fatalf("%d lines, want 2 x (200 + end)", len(got))
	}
	if got[0]["host"] != "app.example.com" || got[0]["path"] != "/a/b" || got[200]["end"] != true || got[200]["dropped"] != 1.0 {
		t.Errorf("first %v, end %v", got[0], got[200])
	}
	raw, _ := json.Marshal(got)
	for _, secret := range []string{"hunter2", "topsecret"} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Errorf("%q is in the log", secret)
		}
	}
	// On disk nothing is readable without the organization's key.
	_ = filepath.WalkDir(s.o.Dir, func(p string, d os.DirEntry, _ error) error {
		if b, err := os.ReadFile(p); err == nil && bytes.Contains(b, []byte("example.com")) {
			t.Errorf("%s holds clear text", p)
		}
		return nil
	})
}

func TestStore_OrganizationsStayApart(t *testing.T) {
	s, ls := testStore(t, Options{})
	w, _ := s.Writer("org-a", "job-1")
	w.Add(Entry{Host: "app.example.com"})
	w.Close()
	if err := s.Export(context.Background(), "org-b", "job-1", &bytes.Buffer{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("another organization: %v", err)
	}
	// Its file put under another organization or job does not open.
	src := filepath.Join(s.o.Dir, "org-a", "job-1", chunkName(0))
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"org-b/job-1", "org-a/job-2"} {
		_ = os.MkdirAll(filepath.Join(s.o.Dir, d), 0o700)
		_ = os.WriteFile(filepath.Join(s.o.Dir, d, chunkName(0)), b, 0o600)
		tenant, job, _ := strings.Cut(d, "/")
		if err := s.Export(context.Background(), tenant, job, &bytes.Buffer{}); err == nil {
			t.Errorf("a moved chunk opened as %s", d)
		}
	}
	for _, id := range []string{"", "..", "a/b", strings.Repeat("a", 65)} {
		if _, err := s.Writer(id, "job"); !errors.Is(err, ErrInvalidID) {
			t.Errorf("tenant %q: %v", id, err)
		}
		if err := s.Export(context.Background(), "org-a", id, &bytes.Buffer{}); !errors.Is(err, ErrInvalidID) {
			t.Errorf("job %q: %v", id, err)
		}
		if err := s.EraseTenant(id); !errors.Is(err, ErrInvalidID) {
			t.Errorf("erase %q: %v", id, err)
		}
	}
	if err := ls.EraseTenant("org-a"); err != nil {
		t.Fatal(err)
	}
	if err := s.Export(context.Background(), "org-a", "job-1", &bytes.Buffer{}); err == nil {
		t.Error("the log opens after its organization's key was erased")
	}
}

func TestSweep_AgeCapAndOpenJobs(t *testing.T) {
	now := time.Now()
	s, _ := testStore(t, Options{now: func() time.Time { return now },
		Policy: func(tenant string) Policy {
			if tenant == "short" {
				return Policy{MaxAge: 48 * time.Hour}
			}
			return Policy{}
		}})
	put := func(tenant, job string, age time.Duration) int64 {
		w, err := s.Writer(tenant, job)
		if err != nil {
			t.Fatal(err)
		}
		w.Add(Entry{Host: "app.example.com"})
		w.Close()
		dir := filepath.Join(s.o.Dir, tenant, job)
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			_ = os.Chtimes(filepath.Join(dir, e.Name()), now.Add(-age), now.Add(-age))
		}
		_, size, _, _ := listChunks(dir)
		return size
	}
	const day = 24 * time.Hour
	size := put("org-a", "new", day)
	put("org-a", "old", 31*day)
	put("org-a", "older-but-kept", 20*day)
	put("org-a", "running", 40*day)
	put("short", "gone", 3*day)
	running, _ := s.Writer("org-a", "running")
	has := func(tenant, job string) bool {
		_, err := os.Stat(filepath.Join(s.o.Dir, tenant, job))
		return err == nil
	}
	if n, freed, err := s.Sweep(context.Background(), false); err != nil || n != 2 || freed <= 0 {
		t.Fatalf("by age: %d removed, %d bytes, %v", n, freed, err)
	}
	if has("org-a", "old") || has("short", "gone") || !has("org-a", "older-but-kept") || !has("org-a", "running") {
		t.Error("wrong logs removed by age")
	}
	running.Close()
	if n, _, err := s.Sweep(context.Background(), true); err != nil || n != 2 || !has("org-a", "new") {
		t.Errorf("evict: %d removed, %v; the newest must stay", n, err)
	}
	put("org-a", "older-but-kept", 20*day)
	put("org-a", "running", 25*day)
	s.o.MaxBytes = size + size/2 // room for one: the oldest go
	if _, _, err := s.Sweep(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !has("org-a", "new") || has("org-a", "older-but-kept") || has("org-a", "running") {
		t.Error("the cap must remove the oldest first")
	}
}

func TestWriter_NeverFailsTheJob(t *testing.T) {
	low := true
	s, _ := testStore(t, Options{DiskLow: func() bool { return low },
		Policy: func(tenant string) Policy { return Policy{Off: tenant == "off"} }})
	w, err := s.Writer("off", "job")
	if w != nil || err != nil {
		t.Fatalf("off: %v %v", w, err)
	}
	w.Add(Entry{Host: "app.example.com"})
	w.Close()
	w, _ = s.Writer("org-a", "job")
	w.Add(Entry{Host: "app.example.com"})
	w.Close()
	w.Add(Entry{Host: "app.example.com"}) // after Close: ignored
	if err := s.Export(context.Background(), "org-a", "job", &bytes.Buffer{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("low disk must store nothing: %v", err)
	}
}

func TestCleanPath(t *testing.T) {
	for in, want := range map[string]string{
		"/a/b?token=x#y":                                 "/a/b",
		"https://u:p@app.example.com/x?y":                "/x",
		"https://app.example.com":                        "/",
		"/.git/config":                                   "/.git/config",
		"/cgi-bin/..%2f..%2fetc/passwd":                  "/cgi-bin/..%2f..%2fetc/passwd",
		"/a;jsessionid=abc/b":                            "/a/b",
		"/a%3Ftoken=x":                                   "/a",
		"/a%253Ftoken=x":                                 "/" + Redacted,
		"/reset-password/abc123":                         "/reset-password/" + Redacted,
		"/invites/abc/next":                              "/invites/" + Redacted + "/next",
		"/api/eyJhbGciOiJIUzI1NiJ9.e30.abc":              "/api/" + Redacted,
		"/v1/access_token=abc":                           "/v1/" + Redacted,
		"/h/0123456789abcdef0123456789abcde":             "/h/" + Redacted,
		"/h/Ab3_xY9-Ab3_xY9-Ab3_xY9-Ab3_xY9-Ab3_xY9-Ab3": "/h/" + Redacted,
		"/orders/3f1c2b9a-1d2e-4f5a-8b7c-0a1b2c3d4e5f":   "/orders/3f1c2b9a-1d2e-4f5a-8b7c-0a1b2c3d4e5f",
		"/wp-content/plugins/very-long-plugin-name-here": "/wp-content/plugins/very-long-plugin-name-here",
		"/a\r\nX: y":                                     "/aX: y",
		"":                                               "",
	} {
		if got := CleanPath(in); got != want {
			t.Errorf("CleanPath(%q) = %q, want %q", in, got, want)
		}
	}
	if got := CleanPath("/" + strings.Repeat("é", 600)); len(got) > maxPath {
		t.Errorf("%d bytes", len(got))
	}
}

// SECURITY: once an organization left, nothing of it is written again, not
// by a job that is still running and not by a chunk being written then.
func TestEraseTenant_EndsRunningJobs(t *testing.T) {
	for round := range 20 {
		s, _ := testStore(t, Options{})
		big := strings.Repeat("a/", 200)
		var wg sync.WaitGroup
		started := make(chan struct{}, 4)
		stop := make(chan struct{})
		for i := range 4 {
			w, err := s.Writer("org-a", "job-"+string(rune('0'+i%2)))
			if err != nil {
				t.Fatal(err)
			}
			wg.Go(func() {
				for n := 0; ; n++ {
					select {
					case <-stop:
						w.Close()
						return
					default:
					}
					w.Add(Entry{Host: "app.example.com", Path: "/" + big})
					if n%20 == 0 { // many chunks, so the erase meets one being written
						w.mu.Lock()
						w.flush()
						w.mu.Unlock()
					}
					if n == 40 {
						started <- struct{}{}
					}
				}
			})
		}
		other, err := s.Writer("org-ab", "job-1") // its id starts with the other's
		if err != nil {
			t.Fatal(err)
		}
		other.Add(Entry{Host: "app.example.com"})
		for range 4 {
			<-started
		}
		if err := s.EraseTenant("org-a"); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		time.Sleep(2 * time.Millisecond) // the jobs go on for a while
		close(stop)
		wg.Wait()
		if _, err := os.Stat(filepath.Join(s.o.Dir, "org-a")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("round %d: the organization's directory is back: %v", round, err)
		}
		if len(s.open) != 1 {
			t.Fatalf("round %d: open writers left: %v", round, s.open)
		}
		other.Close()
		if got := lines(t, s, "org-ab", "job-1"); len(got) != 2 {
			t.Fatalf("round %d: another organization lost lines: %v", round, got)
		}
	}
}

func BenchmarkWriterAdd(b *testing.B) {
	ls, err := localstore.Open(localstore.Options{Dir: b.TempDir(), CreateKey: true})
	if err != nil {
		b.Fatal(err)
	}
	defer func() { _ = ls.Close() }()
	s, err := Open(Options{Dir: b.TempDir(), Sealer: func(tenant string) (Sealer, error) { return ls.Sealer(tenant, "reqlog") },
		DiskLow: func() bool { ok, _ := ls.AcceptsWork(); return !ok }})
	if err != nil {
		b.Fatal(err)
	}
	paths := make([]string, 4096)
	for i := range paths {
		paths[i] = "/app/" + strconv.Itoa(i*7919) + "/wp-content/plugins/name-" + strconv.Itoa(i) + "/readme.txt?v=" + strconv.Itoa(i)
	}
	w, err := s.Writer("org-a", "job-1")
	if err != nil {
		b.Fatal(err)
	}
	var worst time.Duration
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		at := time.Now()
		w.Add(Entry{Kind: KindRequest, Host: "app.example.com", Addr: "198.51.100.7", Port: 443, Method: "GET", Path: paths[i%len(paths)], Status: 404, Tool: "nuclei"})
		worst = max(worst, time.Since(at))
	}
	lines, dropped := w.Close()
	b.ReportMetric(float64(worst.Microseconds()), "worst-us")
	b.ReportMetric(float64(w.stored)/float64(max(lines, 1)), "stored-B/line")
	if dropped > 0 {
		b.ReportMetric(float64(dropped), "dropped")
	}
}

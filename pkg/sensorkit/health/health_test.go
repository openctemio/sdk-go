package health

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// host is a clock a test moves: time passes on both clocks, a step moves the
// wall clock only.
type host struct {
	wall time.Time
	boot time.Duration
	id   string
}

func newHost() *host {
	return &host{wall: time.Date(2026, 12, 24, 14, 0, 0, 0, time.UTC), boot: time.Hour, id: "boot-1"}
}
func (h *host) read() (time.Time, string, time.Duration) { return h.wall, h.id, h.boot }
func (h *host) pass(d time.Duration)                     { h.wall, h.boot = h.wall.Add(d), h.boot+d }

func recorder(t *testing.T, h *host) (*Recorder, string, *int) {
	t.Helper()
	warnings := new(int)
	r := NewRecorder(t.TempDir(), func(string, ...any) { *warnings++ })
	r.now = h.read
	return r, r.dir, warnings
}

func want(t *testing.T, r Result, ok bool, parts ...string) {
	t.Helper()
	if r.OK != ok {
		t.Fatalf("healthy=%v, want %v: %s", r.OK, ok, r.Line)
	}
	for _, p := range parts {
		if !strings.Contains(r.Line, p) {
			t.Fatalf("%q lacks %q", r.Line, p)
		}
	}
	if strings.Contains(r.Line, "\n") {
		t.Fatalf("more than one line: %q", r.Line)
	}
}

func TestEveryState(t *testing.T) {
	for _, tc := range []struct {
		state  State
		reason string
		ok     bool
		line   string
	}{
		{Starting, "", true, "starting"},
		{Waiting, "", true, "waiting for approval"},
		{Working, "", true, "working"},
		{Refused, "http_401", false, "refused by the platform (http_401) since 2026-12-24 14:00 UTC"},
		{NotReached, "", true, "platform not reached since"},
	} {
		h := newHost()
		r, dir, _ := recorder(t, h)
		r.Set(tc.state, tc.reason, 0, time.Minute)
		want(t, check(dir, false, h.read), tc.ok, tc.line)
		want(t, check(dir, true, h.read), true)
		fi, err := os.Stat(filepath.Join(dir, FileName))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v (%v)", fi.Mode(), err)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
			t.Fatalf("temporary files left: %v", left)
		}
	}
}

func TestNotReachedFailsAfterFiveMinutes(t *testing.T) {
	h := newHost()
	r, dir, _ := recorder(t, h)
	r.Set(Working, "", 0, time.Minute)
	for range 6 {
		h.pass(time.Minute)
		r.Set(NotReached, "", 0, time.Minute)
	}
	want(t, check(dir, false, h.read), true) // five minutes since the first failure
	h.pass(time.Minute)
	r.Set(NotReached, "", 0, time.Minute)
	want(t, check(dir, false, h.read), false, "platform not reached since 2026-12-24 14:01 UTC")
	want(t, check(dir, true, h.read), true)
	r.Set(Working, "", 0, time.Minute)
	want(t, check(dir, false, h.read), true, "working")
}

// A running job is not cut off by a restart that would not help anyway.
func TestNotReachedWhileAJobRunsIsHealthy(t *testing.T) {
	h := newHost()
	r, dir, _ := recorder(t, h)
	for range 240 {
		r.Set(NotReached, "", 1, time.Minute)
		want(t, check(dir, false, h.read), true, "a job is still running")
		h.pass(time.Minute)
	}
	r.Set(NotReached, "", 0, time.Minute)
	want(t, check(dir, false, h.read), false)
}

func TestAnOldReport(t *testing.T) {
	h := newHost()
	r, dir, _ := recorder(t, h)
	r.Set(Working, "", 1, 2*time.Minute)
	h.pass(6 * time.Minute)
	want(t, check(dir, false, h.read), true)
	h.pass(time.Second)
	want(t, check(dir, false, h.read), false, "no report for 6m1s")
	want(t, check(dir, true, h.read), false, "no report for")
	// Short intervals count as one minute.
	r.Set(Waiting, "", 0, 2*time.Second)
	h.pass(3 * time.Minute)
	want(t, check(dir, true, h.read), true)
}

// The wall clock is stepped (NTP, a restored machine): the report is as old
// as it is.
func TestAClockStep(t *testing.T) {
	for _, step := range []time.Duration{48 * time.Hour, -48 * time.Hour} {
		h := newHost()
		r, dir, _ := recorder(t, h)
		r.Set(NotReached, "", 0, time.Minute)
		h.wall = h.wall.Add(step)
		h.pass(time.Minute)
		want(t, check(dir, false, h.read), true)
		h.pass(3 * time.Minute)
		want(t, check(dir, true, h.read), false, "no report for 4m0s")
	}
	// Without a clock since boot: a clock that went back makes nothing old.
	h := newHost()
	h.id = ""
	r, dir, _ := recorder(t, h)
	r.Set(Working, "", 0, time.Minute)
	h.wall = h.wall.Add(-time.Hour)
	want(t, check(dir, false, h.read), true)
}

func TestAReportFromBeforeAReboot(t *testing.T) {
	h := newHost()
	r, dir, _ := recorder(t, h)
	r.Set(Working, "", 0, time.Minute)
	h.pass(time.Minute)
	h.id, h.boot = "boot-2", 10*time.Second
	want(t, check(dir, true, h.read), false, "no report for 1m0s")
}

// Without a file nothing is known: the check fails and says why, but a
// liveness probe does not restart a sensor that works.
func TestNothingToRead(t *testing.T) {
	h := newHost()
	dir := t.TempDir()
	want(t, check(dir, false, h.read), false, "cannot tell", "does not exist", dir)
	want(t, check(dir, true, h.read), true, "cannot tell")
	for _, body := range []string{"", "{}", "not json", `{"state":"dancing","updated_at":"2026-12-24T14:00:00Z"}`} {
		if err := os.WriteFile(filepath.Join(dir, FileName), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		want(t, check(dir, false, h.read), false, "cannot tell")
	}
}

func TestAFolderThatCannotBeWrittenWarnsOnce(t *testing.T) {
	h := newHost()
	r, dir, warnings := recorder(t, h)
	r.Set(Working, "", 0, time.Minute)
	// A directory in the file's place fails the rename for any user.
	path := filepath.Join(dir, FileName)
	if err := errors.Join(os.Remove(path), os.MkdirAll(filepath.Join(path, "x"), 0o700)); err != nil {
		t.Fatal(err)
	}
	for range 100 {
		r.Set(Working, "", 0, time.Minute)
	}
	if *warnings != 1 {
		t.Fatalf("warned %d times", *warnings)
	}
	want(t, check(dir, false, h.read), false, "cannot tell")
	if left, _ := filepath.Glob(filepath.Join(dir, ".*")); len(left) != 0 {
		t.Fatalf("temporary files left: %v", left)
	}
	if err := errors.Join(os.Remove(filepath.Join(path, "x")), os.Remove(path)); err != nil {
		t.Fatal(err)
	}
	r.Set(Working, "", 0, time.Minute)
	want(t, check(dir, false, h.read), true, "working")
}

func TestCommand(t *testing.T) {
	dir := t.TempDir()
	run := func(args ...string) (int, string) {
		var out, errw bytes.Buffer
		return Command(args, &out, &errw, "sensor", func(d string) string {
			if d == "" {
				return dir
			}
			return d
		}), out.String()
	}
	NewRecorder(dir, nil).Set(Refused, "http_401", 0, time.Minute)
	for _, tc := range []struct {
		args []string
		code int
	}{
		{nil, 1}, {[]string{"--live"}, 0}, {[]string{"-state-dir", t.TempDir()}, 1}, {[]string{"-h"}, 0}, {[]string{"--no-such"}, 2}, {[]string{"now"}, 2},
	} {
		if code, out := run(tc.args...); code != tc.code {
			t.Fatalf("%v: exit %d, want %d: %s", tc.args, code, tc.code, out)
		}
	}
	if _, out := run(); strings.Count(out, "\n") != 1 || !strings.HasPrefix(out, "refused by the platform") {
		t.Fatalf("output %q", out)
	}
}

func TestANilRecorder(*testing.T) {
	var r *Recorder
	r.Set(Working, "", 0, time.Minute)
}

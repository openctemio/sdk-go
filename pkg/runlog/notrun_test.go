package runlog

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func wire(t *testing.T, r *Recorder) string {
	t.Helper()
	b, err := json.Marshal(r.Summary())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// Not said, said none and said some are three different things.
func TestRecorder_ChecksNotRunSaysWhetherTheToolCanTell(t *testing.T) {
	r := NewRecorder()
	r.AddChecks("CVE-1")
	if w := wire(t, r); strings.Contains(w, "checks_not_run") {
		t.Errorf("a tool that did not say: %s", w)
	}
	r.AddChecksNotRun(nil, 0)
	if w := wire(t, r); !strings.Contains(w, `"checks_not_run":[]`) {
		t.Errorf("a tool whose checks were all answered: %s", w)
	}
	r.AddChecksNotRun([]NotRun{{Check: "CVE-2", Hosts: []string{"B.example.com", "a.example.com"}}}, 0)
	r.AddChecksNotRun([]NotRun{{Check: "CVE-2", Hosts: []string{"a.example.com"}}}, 0) // the same pair again
	if w := wire(t, r); !strings.Contains(w, `"checks_not_run":[{"check":"CVE-2","hosts":["a.example.com","b.example.com"]}],"checks_not_run_total":2`) {
		t.Errorf("two pairs: %s", w)
	}
}

// A list that is not complete says so: the total is above what it holds.
func TestRecorder_ChecksNotRunThatWereCutAreCounted(t *testing.T) {
	kept := func(s Summary) (n int) {
		for _, c := range s.ChecksNotRun {
			n += len(c.Hosts)
		}
		return n
	}
	for name, add := range map[string]func(r *Recorder){
		"past the bound": func(r *Recorder) {
			for i := range MaxNotRun + 5 {
				r.AddChecksNotRun([]NotRun{{Check: fmt.Sprintf("CVE-%d", i), Hosts: []string{"h"}}}, 0)
			}
		},
		"cut by the tool":  func(r *Recorder) { r.AddChecksNotRun([]NotRun{{Check: "CVE-1", Hosts: []string{"h"}}}, 9) },
		"an unusable id":   func(r *Recorder) { r.AddChecksNotRun([]NotRun{{Check: "a b\n", Hosts: []string{"h"}}}, 0) },
		"an unusable host": func(r *Recorder) { r.AddChecksNotRun([]NotRun{{Check: "CVE-1", Hosts: []string{""}}}, 0) },
	} {
		r := NewRecorder()
		add(r)
		if s := r.Summary(); s.ChecksNotRunTotal <= kept(s) {
			t.Errorf("%s: total %d, kept %d", name, s.ChecksNotRunTotal, kept(s))
		}
		if kept(r.Summary()) > MaxNotRun {
			t.Errorf("%s: more than the bound kept", name)
		}
	}
}

// A check without hosts could not be sent: it is one entry whatever the
// number of hosts, and hosts named for it add nothing.
func TestRecorder_ACheckThatCouldNotBeSentHasNoHosts(t *testing.T) {
	r := NewRecorder()
	r.AddChecksNotRun([]NotRun{{Check: "ftp", Hosts: []string{"a", "b"}}, {Check: "web", Hosts: []string{"a"}}}, 0)
	r.AddChecksNotRun([]NotRun{{Check: "ftp"}, {Check: "ftp"}, {Check: "ftp", Hosts: []string{"c"}}, {Check: "redis"}}, 0)
	want := `"checks_not_run":[{"check":"ftp"},{"check":"redis"},{"check":"web","hosts":["a"]}],"checks_not_run_total":3`
	if w := wire(t, r); !strings.Contains(w, want) {
		t.Errorf("got %s\nwant %s", w, want)
	}
	r = NewRecorder()
	for i := range MaxNotRun + 5 {
		r.AddChecksNotRun([]NotRun{{Check: fmt.Sprintf("c-%d", i)}}, 0)
	}
	if s := r.Summary(); len(s.ChecksNotRun) != MaxNotRun || s.ChecksNotRunTotal != MaxNotRun+5 {
		t.Errorf("%d kept, total %d", len(s.ChecksNotRun), s.ChecksNotRunTotal)
	}
}

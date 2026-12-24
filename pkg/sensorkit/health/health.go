// Package health keeps a sensor's own view of its state in one small local
// file, and reads it back for `openctemio-sensor health` and a container's
// health check. The file informs; nothing the sensor does depends on it. It
// holds no address, no name and no key, and nothing is sent anywhere.
//
// Stability: Experimental (docs/STABILITY.md).
package health

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// FileName is the health file in the state directory.
const FileName = "health.json"

// State is what a sensor is doing.
type State string

// The states.
const (
	// Starting: not yet accepted by the platform.
	Starting State = "starting"
	// Waiting: the pairing request waits for an administrator.
	Waiting State = "waiting_for_approval"
	// Working: the platform answered the last heartbeat. A paused sensor and
	// one on an older protocol are working.
	Working State = "working"
	// Refused: the platform answers and says no to this sensor's identity.
	Refused State = "refused"
	// NotReached: the platform does not answer.
	NotReached State = "platform_not_reached"
)

const (
	// notReachedGrace is how long the platform may be away before the check
	// fails: a restart or an upgrade of the platform is shorter.
	notReachedGrace = 5 * time.Minute
	// minInterval is the shortest time between two reports the check counts
	// with; a report is old after three intervals.
	minInterval = time.Minute
	maxFile     = 4 << 10
)

// report is the file. UpdatedBoot and SinceBoot are the host's time since
// boot in the boot BootID names: a step of the wall clock moves neither.
type report struct {
	State       State     `json:"state"`
	Reason      string    `json:"reason,omitempty"`
	Since       time.Time `json:"since"`
	UpdatedAt   time.Time `json:"updated_at"`
	NextSeconds int       `json:"next_seconds"`
	Jobs        int       `json:"jobs,omitempty"`
	BootID      string    `json:"boot_id,omitempty"`
	SinceBoot   int64     `json:"since_boot,omitempty"`
	UpdatedBoot int64     `json:"updated_boot,omitempty"`
}

// clock is the wall clock and, where the host has one, the time since boot
// (id is empty without it).
type clock func() (wall time.Time, id string, boot time.Duration)

func hostClock() (time.Time, string, time.Duration) {
	id, boot := sinceBoot()
	return time.Now(), id, boot
}

// Recorder writes the health file. A nil Recorder does nothing.
type Recorder struct {
	dir  string
	warn func(format string, args ...any)
	now  clock

	mu     sync.Mutex
	last   report
	warned bool
}

// NewRecorder reports into the state directory dir. When the file cannot be
// written warn is called once and the sensor goes on without it.
func NewRecorder(dir string, warn func(format string, args ...any)) *Recorder {
	return &Recorder{dir: dir, warn: warn, now: hostClock}
}

// Set reports the state. reason is a short code (http_401), never text from
// the platform; jobs is how many jobs run now; next is when the sensor will
// report again.
func (r *Recorder) Set(state State, reason string, jobs int, next time.Duration) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	wall, id, boot := r.now()
	n := report{State: state, Reason: reason, Since: wall.UTC(), SinceBoot: int64(boot / time.Second), UpdatedAt: wall.UTC(),
		UpdatedBoot: int64(boot / time.Second), BootID: id, Jobs: jobs, NextSeconds: int(next / time.Second)}
	if r.last.State == state {
		n.Since, n.SinceBoot = r.last.Since, r.last.SinceBoot
	}
	r.last = n
	err := write(r.dir, n)
	if err == nil {
		r.warned = false
		return
	}
	// An old report would soon read as a sensor that hangs.
	_ = os.Remove(filepath.Join(r.dir, FileName))
	if !r.warned && r.warn != nil {
		r.warn("the health file cannot be written, so `health` cannot tell how this sensor is doing (the sensor itself goes on): %v", err)
	}
	r.warned = true
}

func write(dir string, n report) error {
	b, err := json.Marshal(n)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	// CreateTemp makes the file 0600; the rename replaces the old report
	// whole, so a reader never sees half of one.
	tmp, err := os.CreateTemp(dir, "."+FileName+".*")
	if err != nil {
		return err
	}
	_, err = tmp.Write(append(b, '\n'))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), filepath.Join(dir, FileName))
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}
	return err
}

// Result is what a check found: one line for a person, and whether the
// sensor is healthy.
type Result struct {
	Line string
	OK   bool
}

// Check reads the report in the state directory dir. With live it only asks
// whether the sensor still reports: a restart helps a sensor that hangs, not
// one the platform refuses or cannot be reached from.
func Check(dir string, live bool) Result { return check(dir, live, hostClock) }

func check(dir string, live bool, now clock) Result {
	path := filepath.Join(dir, FileName)
	b, err := readFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return Result{fmt.Sprintf("cannot tell: %s does not exist. The sensor has not started, runs with another state folder, or cannot write to this one", path), live}
	case err != nil:
		return Result{fmt.Sprintf("cannot tell: %v", err), live}
	}
	var r report
	if json.Unmarshal(b, &r) != nil || r.State == "" || r.UpdatedAt.IsZero() {
		return Result{fmt.Sprintf("cannot tell: %s is not a health report", path), live}
	}
	wall, id, boot := now()
	// ago is the time since a moment of the report. A wall clock that went
	// back counts as no time at all.
	ago := func(at time.Time, atBoot int64) time.Duration {
		if id != "" && id == r.BootID {
			return max(boot-time.Duration(atBoot)*time.Second, 0)
		}
		return max(wall.Sub(at), 0)
	}
	old := 3 * max(time.Duration(r.NextSeconds)*time.Second, minInterval)
	age := ago(r.UpdatedAt, r.UpdatedBoot)
	if rebooted := id != "" && r.BootID != "" && id != r.BootID; age > old || rebooted {
		return Result{fmt.Sprintf("no report for %s: the sensor hangs or has stopped", age.Round(time.Second)), false}
	}
	since := "since " + r.Since.UTC().Format("2006-01-02 15:04 UTC")
	switch r.State {
	case Starting, Waiting, Working:
		return Result{map[State]string{Starting: "starting", Waiting: "waiting for approval", Working: "working"}[r.State], true}
	case Refused:
		return Result{fmt.Sprintf("refused by the platform (%s) %s", r.Reason, since), live}
	case NotReached:
		line := "platform not reached " + since
		if r.Jobs > 0 {
			return Result{line + ", a job is still running", true}
		}
		return Result{line, live || ago(r.Since, r.SinceBoot) <= notReachedGrace}
	}
	return Result{fmt.Sprintf("cannot tell: unknown state %q (written by a newer sensor?)", r.State), live}
}

func readFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator's own state directory
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, maxFile))
}

// Command runs `health [--live] [-state-dir DIR]` and returns the exit code:
// 0 healthy, 1 not healthy or not known, 2 usage. resolve gives the state
// directory for the flag's value.
func Command(args []string, stdout, stderr io.Writer, bin string, resolve func(string) string) int {
	flags := flag.NewFlagSet("health", flag.ContinueOnError)
	flags.SetOutput(stderr)
	live := flags.Bool("live", false, "Only ask whether the sensor still reports (for a liveness probe: a restart does not help a sensor that is refused or cannot reach the platform)")
	dir := flags.String("state-dir", "", "State directory of the sensor (or SENSOR_STATE_DIR env)")
	flags.Usage = func() {
		_, _ = fmt.Fprintf(flags.Output(), "Usage: %s health [flags]\n\nPrints how the sensor on this host is doing, from its own report. Exit code 0: healthy.\n\nFlags:\n", bin)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if flags.NArg() > 0 {
		flags.Usage()
		return 2
	}
	r := Check(resolve(*dir), *live)
	_, _ = fmt.Fprintln(stdout, r.Line)
	if !r.OK {
		return 1
	}
	return 0
}

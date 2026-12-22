//go:build unix

package core

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// consentFile points the host's consent file into a test directory owned by
// the test's user (who stands in for root) and returns its path.
func consentFile(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "openctem")
	if err := os.Mkdir(dir, 0o755); err != nil { //nolint:gosec // G301: the mode under test
		t.Fatal(err)
	}
	path, owner := hostPrivatePath, hostPrivateOwner
	hostPrivatePath, hostPrivateOwner = filepath.Join(dir, "allow-private"), uint32(os.Getuid()) //nolint:gosec // G115: a uid
	t.Cleanup(func() { hostPrivatePath, hostPrivateOwner = path, owner })
	t.Setenv(EnvSensorAllowPrivateTargets, "")
	return hostPrivatePath
}

func touch(t *testing.T, path string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func absentForTest(t *testing.T) *LocalPolicy {
	t.Helper()
	lp, err := LoadLocalPolicy(LocalPolicyOptions{DefaultPath: filepath.Join(t.TempDir(), "none.yaml")})
	if err != nil {
		t.Fatal(err)
	}
	return lp
}

// The host's owner creates the file: private targets are admitted from the
// next check on, everywhere the sensor checks a target, without a restart.
// Removing the file closes them again.
func TestHostPrivateFile_FollowedLive(t *testing.T) {
	noLoopback(t)
	file := consentFile(t)
	ctx := context.Background()
	absent := absentForTest(t)
	policy, err := ParseLocalPolicy([]byte("apiVersion: openctem.io/sensor-policy/v1\ntargets:\n  allow_private: true\n"), LocalPolicyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	narrow, err := ParseLocalPolicy([]byte("apiVersion: openctem.io/sensor-policy/v1\ntargets:\n  allow_private: false\n"), LocalPolicyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	scan := LiveScanTargetPolicy()
	exec := NewDefaultCommandExecutor(nil)

	check := func(step string, want bool) {
		t.Helper()
		for name, err := range map[string]error{
			"no policy":         absent.CheckTarget(ctx, "10.1.2.3"),
			"no policy, range":  absent.CheckTarget(ctx, "10.1.0.0/16"),
			"policy":            policy.CheckTarget(ctx, "10.1.2.3"),
			"policy, range":     policy.CheckTarget(ctx, "10.1.0.0/16"),
			"scan target":       scan.ValidateNetworkTarget(ctx, "10.1.2.3"),
			"scan target range": scan.ValidateNetworkTarget(ctx, "10.1.0.0/16"),
			"executor":          exec.ScanTargetPolicy().ValidateNetworkTarget(ctx, "10.1.2.3"),
		} {
			if (err == nil) != want {
				t.Errorf("%s: %s: %v, want admitted %t", step, name, err, want)
			}
		}
		if _, err := absent.CheckDial(ctx, "tcp", "10.1.2.3:443"); (err == nil) != want {
			t.Errorf("%s: dial: %v, want admitted %t", step, err, want)
		}
		for name, lp := range map[string]*LocalPolicy{"no policy": absent, "policy": policy} {
			r := lp.Report()
			if r.AllowPrivate != want || (r.AllowPrivateSource == HostPrivateByFile) != want || lp.NetworkScope().NoPrivate == want {
				t.Errorf("%s: %s report: allow_private %t source %q", step, name, r.AllowPrivate, r.AllowPrivateSource)
			}
		}
		// A policy that refuses private targets still does.
		if narrow.CheckTarget(ctx, "10.1.2.3") == nil || narrow.Report().AllowPrivate {
			t.Errorf("%s: the consent file widened a policy that refuses private targets", step)
		}
		// Addresses that are never scanned stay refused.
		for _, never := range []string{"169.254.169.254", "169.254.1.1", "127.0.0.1", "::1"} {
			if absent.CheckTarget(ctx, never) == nil || policy.CheckTarget(ctx, never) == nil || scan.ValidateNetworkTarget(ctx, never) == nil {
				t.Errorf("%s: %s is admitted", step, never)
			}
		}
	}
	check("before", false)
	touch(t, file, 0o644)
	check("file created", true)
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	check("file removed", false)
}

// The environment switch keeps its meaning, and an explicit 0 wins over the
// file.
func TestHostPrivateFile_EnvironmentWins(t *testing.T) {
	file := consentFile(t)
	touch(t, file, 0o644)
	for _, c := range []struct {
		env, source string
		want        bool
	}{
		{"", HostPrivateByFile, true},
		{"1", HostPrivateByEnv, true},
		{"0", "", false},
		{"true", "", false}, // CheckEnv refuses it at start; it never opens anything
	} {
		t.Setenv(EnvSensorAllowPrivateTargets, c.env)
		r := absentForTest(t).Report()
		if r.AllowPrivate != c.want || r.AllowPrivateSource != c.source || DefaultScanTargetPolicy().AllowPrivate != c.want {
			t.Errorf("env %q: allow_private %t source %q, want %t %q", c.env, r.AllowPrivate, r.AllowPrivateSource, c.want, c.source)
		}
	}
}

// A file somebody other than the host's owner could have made is ignored,
// and the report says why.
func TestHostPrivateFile_OnlyTheHostOwnersCounts(t *testing.T) {
	for _, c := range []struct {
		name  string
		setup func(t *testing.T, file string)
		says  string
	}{
		{"group may write it", func(t *testing.T, f string) { touch(t, f, 0o664) }, "can be written by others"},
		{"everyone may write it", func(t *testing.T, f string) { touch(t, f, 0o646) }, "can be written by others"},
		{"its directory may be written by others", func(t *testing.T, f string) {
			touch(t, f, 0o644)
			if err := os.Chmod(filepath.Dir(f), 0o777); err != nil { //nolint:gosec // G302: the mode under test
				t.Fatal(err)
			}
		}, "can be written by others"},
		{"another owner", func(t *testing.T, f string) { touch(t, f, 0o644); hostPrivateOwner++ }, "not root"},
		{"a link", func(t *testing.T, f string) {
			target := filepath.Join(filepath.Dir(f), "real")
			touch(t, target, 0o644)
			if err := os.Symlink(target, f); err != nil {
				t.Fatal(err)
			}
		}, "not a regular file"},
		{"a directory", func(t *testing.T, f string) {
			if err := os.Mkdir(f, 0o755); err != nil { //nolint:gosec // G301: the mode under test
				t.Fatal(err)
			}
		}, "not a regular file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := consentFile(t)
			c.setup(t, f)
			r := absentForTest(t).Report()
			if r.AllowPrivate || r.AllowPrivateSource != "" {
				t.Fatalf("admitted: %+v", r)
			}
			w := strings.Join(r.Warnings, "\n")
			if !strings.Contains(w, f) || !strings.Contains(w, c.says) {
				t.Fatalf("warnings do not say why: %q", w)
			}
		})
	}
}

// The pinned ranges shorthand accepts private ranges once the host's owner
// consented, by file or by environment.
func TestHostPrivateFile_PinnedRanges(t *testing.T) {
	file := consentFile(t)
	opts := LocalPolicyOptions{DefaultPath: filepath.Join(t.TempDir(), "none.yaml"), LookupEnv: env(map[string]string{EnvAllowedRanges: "10.1.0.0/16"})}
	if _, err := LoadLocalPolicy(opts); err == nil || !strings.Contains(err.Error(), file) {
		t.Fatalf("a private pin without consent must name both ways to consent: %v", err)
	}
	touch(t, file, 0o644)
	lp, err := LoadLocalPolicy(opts)
	if err != nil {
		t.Fatal(err)
	}
	if lp.CheckTarget(context.Background(), "10.1.2.3") != nil || lp.CheckTarget(context.Background(), "10.2.2.3") == nil {
		t.Fatal("the pin does not hold")
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	if lp.CheckTarget(context.Background(), "10.1.2.3") == nil {
		t.Fatal("the pin outlived the consent")
	}
}

// The source reaches the platform on every heartbeat and is left out when
// nothing allows private targets.
func TestHostPrivateFile_SourceOnTheWire(t *testing.T) {
	file := consentFile(t)
	b, _ := json.Marshal(absentForTest(t).Report())
	if strings.Contains(string(b), "allow_private_source") {
		t.Fatalf("source sent without consent: %s", b)
	}
	touch(t, file, 0o644)
	status := &SensorStatus{LocalPolicy: absentForTest(t).Report()}
	slimHeartbeat(status)
	if status.LocalPolicy.AllowPrivateSource != HostPrivateByFile {
		t.Fatalf("slim heartbeat lost the source: %+v", status.LocalPolicy)
	}
}

// The platform tells the host's owner to create the file only where the
// sensor would see it: an installation that mounts another folder (Compose,
// Kubernetes) keeps the environment setting.
func TestHostPrivateFile_ReportsWhetherTheHostsFileIsSeen(t *testing.T) {
	file := consentFile(t)
	dir := filepath.Dir(file)
	mounts, first := hostMountInfo, hostInitComm
	t.Cleanup(func() { hostMountInfo, hostInitComm = mounts, first })
	proc := t.TempDir()
	hostMountInfo, hostInitComm = filepath.Join(proc, "mountinfo"), filepath.Join(proc, "comm")
	set := func(mount, comm string) {
		t.Helper()
		line := "36 35 98:0 / " + mount + " ro,relatime - ext4 /dev/sda1 rw\n"
		for path, content := range map[string]string{hostMountInfo: "22 1 0:21 / /proc rw - proc proc rw\n" + line, hostInitComm: comm + "\n"} {
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	seen := func() bool { return absentForTest(t).Report().AllowPrivateFile }
	for _, c := range []struct {
		name, mount, comm string
		want              bool
	}{
		{"docker, the host's folder mounted", dir, "openctemio-sens", true},
		{"a service on the host", "/", "systemd", true},
		{"compose, only its policy folder mounted", dir + "/policy", "openctemio-sens", false},
		{"kubernetes, one file mounted", dir + "/sensor-policy.yaml", "openctemio-sens", false},
		{"an image's own folder", "/", "tini", false},
	} {
		set(c.mount, c.comm)
		if got := seen(); got != c.want {
			t.Errorf("%s: %t, want %t", c.name, got, c.want)
		}
	}
	set(dir, "openctemio-sens")
	if err := os.Chmod(dir, 0o777); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	if seen() {
		t.Error("a folder everyone can write to is offered")
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	status := &SensorStatus{LocalPolicy: absentForTest(t).Report()}
	slimHeartbeat(status)
	if !status.LocalPolicy.AllowPrivateFile {
		t.Error("the heartbeat lost it")
	}
}

// The deprecated constant names the same variable, so a sensor configured
// through it keeps its private targets.
func TestHostPrivate_TheDeprecatedNameIsTheSameVariable(t *testing.T) {
	if EnvAllowPrivateTargets != EnvSensorAllowPrivateTargets {
		t.Fatalf("%s and %s differ: hostPrivate reads only the second", EnvAllowPrivateTargets, EnvSensorAllowPrivateTargets)
	}
}

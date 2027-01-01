//go:build linux

package sensorkit

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/sdk-go/pkg/sensorkit/executor"
	settingsreg "github.com/openctemio/sdk-go/pkg/sensorkit/settings"
)

// EnvRealNuclei names a real nuclei binary for the end-to-end content test
// (skipped without it).
const EnvRealNuclei = "NUCLEI_REAL_BIN"

// contentLayouts are the places a data directory can be in. Each returns the
// store directory; the content directory is next to it.
var contentLayouts = map[string]func(t *testing.T) string{
	"plain": func(t *testing.T) string { return filepath.Join(t.TempDir(), "data", "store") },
	"data directory reached through a symlink": func(t *testing.T) string {
		base := t.TempDir()
		mkdirs(t, filepath.Join(base, "real"))
		symlink(t, filepath.Join(base, "real"), filepath.Join(base, "data"))
		return filepath.Join(base, "data", "store")
	},
	"content directory is a symlink": func(t *testing.T) string {
		base := t.TempDir()
		mkdirs(t, filepath.Join(base, "volume", "packs-here"), filepath.Join(base, "data"))
		symlink(t, filepath.Join(base, "volume", "packs-here"), filepath.Join(base, "data", "content"))
		return filepath.Join(base, "data", "store")
	},
	"below the hidden task root": func(t *testing.T) string {
		t.Setenv("TMPDIR", t.TempDir())
		mkdirs(t, executor.TaskRoot())
		return filepath.Join(executor.TaskRoot(), "data", "store")
	},
}

func mkdirs(t *testing.T, dirs ...string) {
	t.Helper()
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// sandboxedContentKit is a kit with the real tool sandbox installed.
func sandboxedContentKit(t *testing.T, p *contentPlatform, storeDir string) *Kit {
	t.Helper()
	k := contentKitAt(t, p, false, storeDir)
	k.doc = newDoctor(settingsreg.New(), nil)
	k.opts.Sandbox = "auto"
	t.Setenv(EnvSandboxNetwork, "off")
	t.Setenv(EnvToolCgroups, "off")
	t.Cleanup(func() { executor.SetCurrent(nil) })
	if err := k.setupSandbox(); err != nil {
		t.Fatal(err)
	}
	if st := executor.Current().Status(); !st.Sandboxed || st.Landlock == 0 {
		if os.Getenv(EnvRealNuclei) != "" {
			t.Fatalf("this host was asked to prove the sandbox and cannot give it: %+v", st)
		}
		t.Skipf("the tool sandbox is not available here: %+v", st)
	}
	if strings.Contains(k.errw.(*syncBuffer).String(), contentNotHidden) {
		t.Fatal("the sensor says the directory is not hidden although the sandbox hides it")
	}
	return k
}

// runTask runs argv as a task that was granted read.
func runTask(t *testing.T, read []string, argv ...string) (stdout, stderr string) {
	t.Helper()
	var out, errb bytes.Buffer
	task, err := executor.Current().Prepare(executor.TaskSpec{Argv: argv, Env: []string{"PATH=/usr/bin:/bin"},
		ReadPaths: read, Network: executor.NetworkAny, Passive: true, Stdout: &out, Stderr: &errb})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = task.Cleanup() }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if err := task.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Wait(); err != nil {
		t.Fatalf("wait: %v (%s)", err, errb.String())
	}
	return out.String(), errb.String()
}

// SECURITY: a task reads every file of the pack it was given, wherever the
// content directory lies, and nothing of another pack: not by its path, not
// by listing the directory, not through its real path.
func TestTaskReadsOnlyThePacksItWasGiven(t *testing.T) {
	for name, layout := range contentLayouts {
		t.Run(name, func(t *testing.T) {
			p := newContentPlatform(t)
			k := sandboxedContentKit(t, p, layout(t))
			mine := p.pack(t, p.key, map[string]string{"a/one.txt": "mine-one\n", "two.txt": "mine-two\n"})
			other := p.pack(t, p.key, map[string]string{"a/one.txt": "other-one\n"})
			paths := map[string]string{}
			for _, pk := range []string{mine.Digest, other.Digest} {
				pack := mine
				if pk == other.Digest {
					pack = other
				}
				t.Cleanup(holdOne(t, k.contentCache(), pack))
				path, ok := k.contentCache().Path(pk)
				if !ok {
					t.Fatal("the pack is not held")
				}
				paths[pk] = path
			}
			in, out := paths[mine.Digest], paths[other.Digest]

			got, errText := runTask(t, []string{in}, "cat", filepath.Join(in, "a", "one.txt"), filepath.Join(in, "two.txt"))
			if got != "mine-one\nmine-two\n" {
				t.Fatalf("the task did not read its own pack: %q (%s)", got, errText)
			}
			if got, _ := runTask(t, []string{in}, "find", in, "-type", "f"); !strings.Contains(got, filepath.Join(in, "a", "one.txt")+"\n") ||
				!strings.Contains(got, filepath.Join(in, "two.txt")+"\n") {
				t.Fatalf("the task did not list its own pack: %q", got)
			}

			root, err := filepath.EvalSymlinks(k.contentRoot())
			if err != nil {
				t.Fatal(err)
			}
			realOther, err := filepath.EvalSymlinks(out)
			if err != nil {
				t.Fatal(err)
			}
			for _, dir := range []string{out, realOther} {
				if got, _ := runTask(t, []string{in}, "cat", filepath.Join(dir, "a", "one.txt")); got != "" {
					t.Errorf("the task read a pack it was not given: %q", got)
				}
			}
			for _, dir := range []string{k.contentRoot(), root, out} {
				if got, _ := runTask(t, []string{in}, "ls", dir); got != "" {
					t.Errorf("the task listed %s: %q", dir, got)
				}
			}
			if got, _ := runTask(t, nil, "cat", filepath.Join(in, "two.txt")); got != "" {
				t.Errorf("a task without packs read one: %q", got)
			}
		})
	}
}

var templatesLoaded = regexp.MustCompile(`Templates loaded for current scan: (\d+)`)

// nucleiPack is n templates; template i matches the page /<id>/<i>.
func nucleiPack(id string, n int) map[string]string {
	files := map[string]string{}
	for i := range n {
		files[fmt.Sprintf("http/%s-%d.yaml", id, i)] = fmt.Sprintf(`id: %s-%d
info: {name: %s, author: openctem, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/%s/%d"]
    matchers:
      - type: word
        words: ["page /%s/%d"]
`, id, i, id, id, i, id, i)
	}
	return files
}

// SECURITY (acceptance): the real nuclei binary in the real sandbox loads
// every template of the pack it was given, in every layout, each template
// finds its page, and it loads none of a pack it was not given. The number
// is checked: fewer templates would look like a clean target.
func TestRealNucleiLoadsEveryTemplateOfItsPack(t *testing.T) {
	bin := os.Getenv(EnvRealNuclei)
	if bin == "" {
		t.Skipf("%s is not set", EnvRealNuclei)
	}
	const want = 7
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "page %s", r.URL.Path) //nolint:gosec // a test page
	}))
	defer srv.Close()
	for name, layout := range contentLayouts {
		t.Run(name, func(t *testing.T) {
			p := newContentPlatform(t)
			k := sandboxedContentKit(t, p, layout(t))
			mine, other := p.pack(t, p.key, nucleiPack("mine", want)), p.pack(t, p.key, nucleiPack("other", 3))
			t.Cleanup(holdOne(t, k.contentCache(), mine))
			t.Cleanup(holdOne(t, k.contentCache(), other))
			in, _ := k.contentCache().Path(mine.Digest)
			out, _ := k.contentCache().Path(other.Digest)
			scan := func(dirs ...string) (loaded string, found map[string]bool, text string) {
				argv := []string{bin, "-u", srv.URL, "-timeout", "5", "-retries", "0", "-disable-update-check", "-no-interactsh", "-jsonl", "-no-color"}
				for _, d := range dirs {
					argv = append(argv, "-t", d)
				}
				o, e := runTask(t, []string{in}, argv...)
				found = map[string]bool{}
				for _, m := range regexp.MustCompile(`"template-id":"([^"]+)"`).FindAllStringSubmatch(o, -1) {
					found[m[1]] = true
				}
				if m := templatesLoaded.FindStringSubmatch(e); m != nil {
					loaded = m[1]
				}
				return loaded, found, o + e
			}
			loaded, found, text := scan(in)
			if loaded != fmt.Sprint(want) || len(found) != want {
				t.Fatalf("nuclei loaded %q templates and %d matched, want %d of each:\n%s", loaded, len(found), want, text)
			}
			t.Logf("nuclei loaded %s templates, %d matched", loaded, len(found))
			loaded, found, text = scan(in, out)
			if loaded != fmt.Sprint(want) || len(found) != want || found["other-0"] {
				t.Fatalf("with a pack it was not given nuclei loaded %q templates and %d matched, want %d:\n%s", loaded, len(found), want, text)
			}
		})
	}
}

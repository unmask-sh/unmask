package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/moduletrial"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// An nginx newer than the package runs a module built for the release before
// it, and doctor says which.
func TestDoctorNamesTheTriedModule(t *testing.T) {
	was := moduletrial.NotePath
	t.Cleanup(func() { moduletrial.NotePath = was })
	moduletrial.NotePath = filepath.Join(t.TempDir(), ".module-tried")
	dir := t.TempDir()
	says := func(host string) string {
		var out []string
		checkTriedModule(host, dir, func(title, m string) { out = append(out, title+": "+m) })
		return strings.Join(out, "\n")
	}
	if got := says("1.30.10"); got != "" {
		t.Errorf("without a note: %s", got)
	}
	n := moduletrial.Note{Nginx: moduletrial.Version{Major: 1, Minor: 30, Patch: 10}, Module: moduletrial.Version{Major: 1, Minor: 30, Patch: 9},
		Tried: time.Now(), Checks: 2529, NginxSum: "a", ModuleSum: "b"}
	if err := n.Write(moduletrial.NotePath); err != nil {
		t.Fatal(err)
	}
	if got := says("1.30.10"); !strings.HasPrefix(got, "nginx module: nginx 1.30.10 ") || !strings.Contains(got, "its module for nginx 1.30.9") || !strings.Contains(got, "Nothing to do") {
		t.Errorf("the tried module: %q", got)
	}
	// Of an nginx that is gone, of a trial that failed, or while the module is
	// out, it says nothing.
	if got := says("1.30.11"); got != "" {
		t.Errorf("another nginx: %s", got)
	}
	failed := n
	failed.Failed = "worker process 7 exited on signal 11"
	if err := failed.Write(moduletrial.NotePath); err != nil {
		t.Fatal(err)
	}
	if got := says("1.30.10"); got != "" {
		t.Errorf("a trial that failed: %s", got)
	}
	if err := n.Write(moduletrial.NotePath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("reason: x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := says("1.30.10"); got != "" {
		t.Errorf("under the fail-safe: %s", got)
	}
}

// doctor looks for the note where the plugin's scripts have it.
func TestTheTrialsNoteIsWhereTheScriptsHaveIt(t *testing.T) {
	for file, want := range map[string]string{
		"place-module.sh":           "\nTRIED_NOTE=" + moduletrial.NotePath + "\n",
		"preremove-plugin-nginx.sh": "\"$FALLBACK_SO_DIR/" + filepath.Base(moduletrial.NotePath) + "\"",
	} {
		b, err := os.ReadFile(filepath.Join("..", "..", "..", "rpm", "scripts", file))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(b), want) {
			t.Errorf("%s does not name it: %q", file, want)
		}
		if home := "\nFALLBACK_SO_DIR=" + filepath.Dir(moduletrial.NotePath) + "\n"; !strings.Contains(string(b), home) {
			t.Errorf("%s has another directory for it", file)
		}
	}
}

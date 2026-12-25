package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The bypass list nginx's module reads, against what config.yml renders: a
// list the daemon could not write is out of date while http.inc is fresh,
// and doctor says so; no list, or nothing rendered, is nothing to say.
func TestCheckBypassListFreshness(t *testing.T) {
	const header = "# Written by unmask at every render\n"
	dir := t.TempDir()
	fresh, live := filepath.Join(dir, "fresh.txt"), filepath.Join(dir, "live.txt")
	write := func(p, body string) {
		t.Helper()
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	none := func([]byte) ([]byte, []string) { return nil, nil } // no list is kept
	run := func() *checks {
		c, ok, warn, _ := newCaptures()
		checkBypassListFreshness(fresh, live, none, warn, ok)
		return c
	}

	write(fresh, header+"203.0.113.0/24\n192.0.2.9\n")
	if c := run(); len(c.ok)+len(c.warn) != 0 {
		t.Errorf("no live list: ok=%v warn=%v, want nothing", c.ok, c.warn)
	}

	write(live, header+"203.0.113.0/24\n192.0.2.9\n")
	if c := run(); len(c.ok) != 1 || len(c.warn) != 0 || !strings.Contains(c.ok[0], "(2 entries)") {
		t.Errorf("the same list: ok=%v warn=%v", c.ok, c.warn)
	}

	write(live, header+"203.0.113.0/24\n198.51.100.0/24\n192.0.2.9\n")
	c := run()
	if len(c.warn) != 1 || len(c.ok) != 0 {
		t.Fatalf("an old list: ok=%v warn=%v, want one warning", c.ok, c.warn)
	}
	for _, want := range []string{live, "3 entries in it, 2 rendered", "198.51.100.0/24", "unmask render-nginx", "bypass list for the module not written"} {
		if !strings.Contains(c.warn[0], want) {
			t.Errorf("the warning lacks %q:\n%s", want, c.warn[0])
		}
	}

	// Nothing to compare with: a list the dry-run did not write, or a module
	// that reads none.
	c, ok, warn, _ := newCaptures()
	checkBypassListFreshness(filepath.Join(dir, "none.txt"), live, none, warn, ok)
	checkBypassListFreshness(fresh, "", none, warn, ok)
	if len(c.ok)+len(c.warn) != 0 {
		t.Errorf("nothing to compare: ok=%v warn=%v", c.ok, c.warn)
	}
}

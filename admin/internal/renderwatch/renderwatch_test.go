package renderwatch

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestEvaluate pins the rule: behind = a line from another configuration
// after the file was written (plus the grace), and none from the current one
// since.  Everything else says nothing.
func TestEvaluate(t *testing.T) {
	w0 := time.Date(2026, 10, 12, 15, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return w0.Add(d) }
	cases := []struct {
		name    string
		current string
		seen    map[string]time.Time
		pending bool
		fresh   bool
		running string
	}{
		{"no lines at all: nothing to say", "bbb", map[string]time.Time{}, false, false, ""},
		{"no id on disk: nothing to compare", "", map[string]time.Time{"aaa": at(time.Hour)}, false, false, ""},
		{"older id after the grace: behind", "bbb", map[string]time.Time{"aaa": at(2 * time.Minute)}, true, false, "aaa"},
		{"a line without rv= after the grace: behind (a config from before ids)", "bbb", map[string]time.Time{"": at(2 * time.Minute)}, true, false, ""},
		{"older id inside the grace: not yet", "bbb", map[string]time.Time{"aaa": at(30 * time.Second)}, false, false, ""},
		{"current id since the write: up to date", "bbb", map[string]time.Time{"bbb": at(10 * time.Second)}, false, true, ""},
		{"current id since the write, old workers still draining: up to date", "bbb",
			map[string]time.Time{"bbb": at(10 * time.Second), "aaa": at(5 * time.Minute)}, false, true, ""},
		{"current id seen only before this write (A, B, back to A), older id after: behind", "aaa",
			map[string]time.Time{"aaa": at(-time.Hour), "bbb": at(3 * time.Minute)}, true, false, "bbb"},
		{"the latest of two older ids is named", "ccc",
			map[string]time.Time{"aaa": at(2 * time.Minute), "bbb": at(4 * time.Minute)}, true, false, "bbb"},
	}
	for _, c := range cases {
		st := Evaluate(c.current, w0, c.seen)
		if st.Pending != c.pending || st.Fresh() != c.fresh || st.Running != c.running {
			t.Errorf("%s: pending=%v fresh=%v running=%q, want pending=%v fresh=%v running=%q",
				c.name, st.Pending, st.Fresh(), st.Running, c.pending, c.fresh, c.running)
		}
	}
}

// renderTo renders a minimal configuration into dir, as the daemon does.
func renderTo(t *testing.T, dir string, observe bool) {
	t.Helper()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	// The access log reaches the daemon on this install: the render then
	// leaves the reload marker (an install without the log could never
	// clear it, so the render writes none there).
	s.NginxLog.Enabled = true
	s.NginxLog.SocketPath = "/run/unmask/log.sock"
	if observe {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	}
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
}

// TestWatchOverARender: the watch reads the id from the http.inc a render
// wrote, and a re-render that changes the configuration is noticed (the
// file is looked at again, not the cached id kept).
func TestWatchOverARender(t *testing.T) {
	dir := t.TempDir()
	renderTo(t, dir, false)
	first, written := nginxconf.RenderIDOnDisk(dir)
	if first == "" {
		t.Fatal("the render wrote no id")
	}
	w := New(func() string { return dir })
	w.Saw(first, written.Add(5*time.Second))
	if st := w.State(); !st.Fresh() || st.Pending {
		t.Fatalf("nginx logs the rendered id: want fresh, got %+v", st)
	}

	// The settings change; nginx keeps logging the first id.
	time.Sleep(20 * time.Millisecond) // a distinct mtime
	renderTo(t, dir, true)
	second, written2 := nginxconf.RenderIDOnDisk(dir)
	if second == first {
		t.Fatal("a changed configuration kept its id")
	}
	w.statAt = time.Time{} // look at the file now rather than in statEvery
	w.Saw(first, written2.Add(2*time.Minute))
	st := w.State()
	if !st.Pending || st.Current != second || st.Running != first {
		t.Fatalf("nginx still logs the first id: want pending (running %s, current %s), got %+v", first, second, st)
	}

	// The reload: the new id appears, old workers drain.
	w.Saw(second, written2.Add(3*time.Minute))
	w.Saw(first, written2.Add(4*time.Minute))
	if st := w.State(); st.Pending || !st.Fresh() {
		t.Fatalf("after the reload: want fresh, got %+v", st)
	}
}

// TestTakingAChangeBackIsNotReadFromAnOldConnection: a change is saved and
// nginx reloaded, and then the change is taken back, so the id on disk is the
// first one again.  A worker from before the reload still holds a WebSocket
// then, and logs the first id when it closes; that is no nginx that has
// loaded what is on disk, and the notice and the reload marker stay.
func TestTakingAChangeBackIsNotReadFromAnOldConnection(t *testing.T) {
	dir := t.TempDir()
	renderTo(t, dir, false)
	first, _ := nginxconf.RenderIDOnDisk(dir)
	w := New(func() string { return dir })
	began := time.Now().Add(-time.Hour)
	w.Saw(first, began)

	time.Sleep(20 * time.Millisecond)
	renderTo(t, dir, true)
	second, _ := nginxconf.RenderIDOnDisk(dir)
	w.Saw(second, time.Now()) // the reload

	time.Sleep(20 * time.Millisecond)
	renderTo(t, dir, false)
	back, written := nginxconf.RenderIDOnDisk(dir)
	if back != first || second == first {
		t.Fatalf("ids %s, %s, %s: want the first one back", first, second, back)
	}
	w.statAt = time.Time{}
	w.Saw(second, written.Add(2*time.Minute)) // nginx goes on with the change
	w.Saw(first, began.Add(time.Second))      // the WebSocket closes: its line is new, its request is not
	st := w.Settle()
	if !st.Pending || st.Running != second {
		t.Errorf("nginx runs the change that was taken back: want pending (running %s), got %+v", second, st)
	}
	if _, waiting := nginxconf.ReloadNeeded(dir); !waiting {
		t.Error("the marker of the reload that is still needed is gone")
	}

	// The reload that was asked for.
	w.Saw(first, written.Add(3*time.Minute))
	if st := w.Settle(); st.Pending || !st.Fresh() {
		t.Errorf("after the reload: want fresh, got %+v", st)
	}
}

// TestSaveLoad: what the daemon saw survives in the state file, for
// `unmask doctor` and for the daemon's next start.
func TestSaveLoad(t *testing.T) {
	dir := t.TempDir()
	w := New(func() string { return dir })
	t0 := time.Date(2026, 10, 12, 15, 0, 0, 0, time.UTC)
	w.Saw("aaaaaaaaaaaa", t0)
	w.Saw("", t0.Add(time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	seen, err := LoadSeen(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !seen["aaaaaaaaaaaa"].Equal(t0) || !seen[""].Equal(t0.Add(time.Minute)) || len(seen) != 2 {
		t.Fatalf("state file round trip: %v", seen)
	}
	// Nothing new: no write (the file keeps its content even if removed
	// from under us -- Save only writes when it saw something).
	if err := os.Remove(filepath.Join(dir, StateFile)); err != nil {
		t.Fatal(err)
	}
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, StateFile)); !os.IsNotExist(err) {
		t.Error("Save wrote although nothing was seen since the last one")
	}

	w2 := New(func() string { return dir })
	w2.Saw("bbbbbbbbbbbb", t0.Add(2*time.Minute))
	if err := w.Save(); err != nil { // nothing new for w: still no file
		t.Fatal(err)
	}
	w.Saw("aaaaaaaaaaaa", t0.Add(5*time.Minute))
	if err := w.Save(); err != nil {
		t.Fatal(err)
	}
	w2.Load()
	w2.mu.Lock()
	defer w2.mu.Unlock()
	if !w2.seen["aaaaaaaaaaaa"].Equal(t0.Add(5*time.Minute)) || !w2.seen["bbbbbbbbbbbb"].Equal(t0.Add(2*time.Minute)) {
		t.Fatalf("Load merged %v", w2.seen)
	}
}

// TestSawIsBounded: ids made up by whatever writes to the socket cannot
// grow the map without end.
func TestSawIsBounded(t *testing.T) {
	w := New(nil)
	t0 := time.Date(2026, 10, 12, 15, 0, 0, 0, time.UTC)
	for i := 0; i < 100; i++ {
		w.Saw(fmt.Sprintf("%012x", i), t0.Add(time.Duration(i)*time.Second))
	}
	if len(w.seen) > maxIDs {
		t.Fatalf("%d ids kept, want at most %d", len(w.seen), maxIDs)
	}
	if _, ok := w.seen[fmt.Sprintf("%012x", 99)]; !ok {
		t.Error("the newest id was dropped")
	}
}

// TestSettleClearsTheReloadMarker: the render leaves a marker naming the id
// it wrote; Settle removes it once a line carries that id after the write --
// and not before, and not for an id the marker does not name.
func TestSettleClearsTheReloadMarker(t *testing.T) {
	dir := t.TempDir()
	renderTo(t, dir, false)
	id, written := nginxconf.RenderIDOnDisk(dir)
	if got, ok := nginxconf.ReloadNeeded(dir); !ok || got != id {
		t.Fatalf("the render left marker=%q ok=%v, want %q", got, ok, id)
	}
	w := New(func() string { return dir })

	// No line yet: nothing is known, the marker stays.
	if st := w.Settle(); st.Fresh() {
		t.Fatalf("fresh with no line seen: %+v", st)
	}
	if _, ok := nginxconf.ReloadNeeded(dir); !ok {
		t.Fatal("the marker went before nginx logged the render")
	}
	// nginx still logs the older configuration: the marker stays.
	w.Saw("000000000000", written.Add(2*time.Minute))
	if st := w.Settle(); !st.Pending {
		t.Fatalf("an older id after the grace: want pending, got %+v", st)
	}
	if _, ok := nginxconf.ReloadNeeded(dir); !ok {
		t.Fatal("the marker went while nginx logged an older render")
	}
	// nginx logs the render: the marker goes.
	w.Saw(id, written.Add(3*time.Minute))
	if st := w.Settle(); !st.Fresh() {
		t.Fatalf("the current id since the write: want fresh, got %+v", st)
	}
	if _, ok := nginxconf.ReloadNeeded(dir); ok {
		t.Fatal("the marker stayed after nginx logged the render")
	}

	// A newer render's marker is not this verdict's to clear: the watch
	// still holds the old id as current until it looks at the file again.
	time.Sleep(20 * time.Millisecond)
	renderTo(t, dir, true)
	id2, _ := nginxconf.RenderIDOnDisk(dir)
	if id2 == id {
		t.Fatal("a changed configuration kept its id")
	}
	w.mu.Lock()
	w.statAt = time.Now() // as if the file had just been looked at, before the render
	w.mu.Unlock()
	w.Settle()
	if got, ok := nginxconf.ReloadNeeded(dir); !ok || got != id2 {
		t.Fatalf("the new render's marker: %q ok=%v, want %q kept", got, ok, id2)
	}
}

// TestModuleSince pins the rule for whether the running nginx still has the
// module the fail-safe took out of the configuration on disk: a line without
// a module id says it has not, whatever the draining workers log; lines with
// one say it has, once they cannot be the last of an nginx that was stopped;
// and what was logged before says nothing.
func TestModuleSince(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 20, 0, 0, 0, time.UTC)
	at := func(d time.Duration) time.Time { return t0.Add(d) }
	cases := []struct {
		name string
		seen map[string]time.Time
		want ModuleAfter
		line time.Time
	}{
		{"no line at all", map[string]time.Time{}, ModuleUnheard, time.Time{}},
		{"lines from before only", map[string]time.Time{"aaa": at(-time.Second), "": at(-time.Hour)}, ModuleUnheard, time.Time{}},
		{"the last lines of an nginx that was stopped for it", map[string]time.Time{"aaa": at(2 * time.Second)}, ModuleUnheard, time.Time{}},
		{"lines that go on naming the module", map[string]time.Time{"aaa": at(time.Minute), "bbb": at(-time.Hour)}, ModuleKept, at(time.Minute)},
		{"a line without one", map[string]time.Time{"": at(time.Second)}, ModuleGone, at(time.Second)},
		{"a line without one, old workers still draining", map[string]time.Time{"": at(time.Minute), "aaa": at(5 * time.Minute)}, ModuleGone, at(time.Minute)},
		{"nginx ran without it earlier, and has it now", map[string]time.Time{"": at(-time.Minute), "aaa": at(time.Minute)}, ModuleKept, at(time.Minute)},
	}
	for _, c := range cases {
		got, line := ModuleSince(c.seen, t0)
		if got != c.want || !line.Equal(c.line) {
			t.Errorf("%s: %v (line %v), want %v (line %v)", c.name, got, line, c.want, c.line)
		}
	}

	// The watch answers by the same rule, and no watch has heard nothing.
	w := New(func() string { return t.TempDir() })
	w.SawModule("aaa", "", at(time.Minute))
	if got, _ := w.ModuleSince(t0); got != ModuleKept {
		t.Errorf("the watch: %v, want ModuleKept", got)
	}
	w.SawModule("", "", at(2*time.Minute))
	if got, _ := w.ModuleSince(t0); got != ModuleGone {
		t.Errorf("the watch after a line without a module: %v, want ModuleGone", got)
	}
	if got, _ := (*Watch)(nil).ModuleSince(t0); got != ModuleUnheard {
		t.Errorf("no watch: %v, want ModuleUnheard", got)
	}
}

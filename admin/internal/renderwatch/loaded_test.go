package renderwatch

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// loadedDir is an output directory whose http.inc carries a render id the
// test chooses, written when the test says.
type loadedDir struct {
	t   *testing.T
	dir string
}

func (d loadedDir) write(id string, at time.Time) {
	d.t.Helper()
	p := filepath.Join(d.dir, "http.inc")
	conf := "log_format unmask_minimal '$msec kind=$bv_kind rv=" + id + " rt=$request_time';\n"
	if err := os.WriteFile(p, []byte(conf), 0o640); err != nil {
		d.t.Fatal(err)
	}
	if err := os.Chtimes(p, at, at); err != nil {
		d.t.Fatal(err)
	}
	if got, _ := nginxconf.RenderIDOnDisk(d.dir); got != id {
		d.t.Fatalf("the test's http.inc carries %q, want %q", got, id)
	}
}

const (
	idA = "aaaaaaaaaaaa"
	idB = "bbbbbbbbbbbb"
)

// Loaded says when nginx is known to run the configuration on disk and no
// other -- by a line of its access log or by a request it passed on -- and is
// silent in every other case: whoever asks takes silence for "not yet".
func TestLoaded(t *testing.T) {
	w0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	at := func(d time.Duration) time.Time { return w0.Add(d) }
	type step struct {
		line, passed string        // an id on a log line / on a request passed on
		since        time.Duration // when, after the file was written
	}
	cases := []struct {
		name  string
		steps []step
		ask   time.Duration // when Loaded is asked, and a minute later again
		want  string
	}{
		{"nothing heard", nil, 10 * time.Minute, ""},
		{"a line under it", []step{{line: idB, since: 20 * time.Second}}, 2 * time.Minute, idB},
		{"a line under it from before it was written (B, A, back to B)", []step{{line: idB, since: -time.Second}}, 2 * time.Minute, ""},
		{"only lines under the one before", []step{{line: idA, since: 3 * time.Minute}}, 5 * time.Minute, ""},
		{"a line under it, and one under the one before within the minute",
			[]step{{line: idB, since: 3 * time.Minute}, {line: idA, since: 4 * time.Minute}, {line: idA, since: 5*time.Minute + 30*time.Second}}, 5 * time.Minute, ""},
		{"the same, the last of those over a minute ago",
			[]step{{line: idB, since: 3 * time.Minute}, {line: idA, since: 2 * time.Minute}}, 5 * time.Minute, idB},
		{"a line without an id within the minute", []step{{line: idB, since: 3 * time.Minute}, {line: "", since: 5*time.Minute + 30*time.Second}}, 5 * time.Minute, ""},
		{"a request passed on under it", []step{{passed: idB, since: 2 * time.Minute}}, 3 * time.Minute, idB},
		{"a request passed on under it, too soon to be sure of (B, A, back to B)", []step{{passed: idB, since: 40 * time.Second}}, 3 * time.Minute, ""},
		{"requests passed on under the one before", []step{{passed: idA, since: 2 * time.Minute}}, 3 * time.Minute, ""},
		{"passed on under both within the minute", []step{{passed: idB, since: 5 * time.Minute}, {passed: idA, since: 5*time.Minute + 30*time.Second}}, 5 * time.Minute, ""},
		{"a line under it, a request passed on under the one before", []step{{line: idB, since: 5 * time.Minute}, {passed: idA, since: 5*time.Minute + 30*time.Second}}, 5 * time.Minute, ""},
		{"one under another id far ahead of the clock", []step{{line: idB, since: 3 * time.Minute}, {line: idA, since: 24 * time.Hour}}, 5 * time.Minute, idB},
	}
	for _, c := range cases {
		d := loadedDir{t, t.TempDir()}
		d.write(idB, w0)
		w := New(func() string { return d.dir })
		for _, s := range c.steps {
			if s.passed != "" {
				w.SawProxied(s.passed, at(s.since))
			} else {
				w.Saw(s.line, at(s.since))
			}
		}
		if got := w.Loaded(at(c.ask)); got != "" {
			t.Errorf("%s: Loaded = %q at the first look, want a minute of it", c.name, got)
		}
		if got := w.Loaded(at(c.ask + Grace)); got != c.want {
			t.Errorf("%s: Loaded = %q, want %q", c.name, got, c.want)
		}
	}
}

// The answer is for the file that is there: written again, under another id
// or the same one, it starts over.
func TestLoadedStartsOverWithTheFile(t *testing.T) {
	w0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	d := loadedDir{t, t.TempDir()}
	d.write(idA, w0)
	w := New(func() string { return d.dir })
	w.Saw(idA, w0.Add(time.Second))
	now := w0.Add(time.Minute)
	w.Loaded(now)
	if got := w.Loaded(now.Add(Grace)); got != idA {
		t.Fatalf("Loaded = %q, want %q", got, idA)
	}

	// At once, not at the next look in five seconds.
	written := now.Add(Grace + time.Second)
	d.write(idB, written)
	if got := w.Loaded(written); got != "" {
		t.Errorf("another configuration on disk: Loaded = %q", got)
	}
	// Taken back: nginx, which was reloaded in between, logs the other one;
	// A's lines are from before.
	w.Saw(idB, written.Add(10*time.Second))
	back := written.Add(20 * time.Second)
	d.write(idA, back)
	for _, after := range []time.Duration{0, Grace, 10 * Grace} {
		if got := w.Loaded(back.Add(after)); got != "" {
			t.Errorf("taken back, %s later: Loaded = %q, and nginx runs the other", after, got)
		}
	}
	w.Saw(idA, back.Add(11*Grace))
	w.Loaded(back.Add(11 * Grace))
	if got := w.Loaded(back.Add(12 * Grace)); got != idA {
		t.Errorf("reloaded: Loaded = %q, want %q", got, idA)
	}

	// The addresses in it changed, and nothing nginx has to load: the id
	// stays, and a line since says so again.
	again := back.Add(20 * Grace)
	d.write(idA, again)
	if got := w.Loaded(again); got != "" {
		t.Errorf("written again: Loaded = %q before a line since", got)
	}
	w.Saw(idA, again.Add(time.Second))
	w.Loaded(again.Add(2 * time.Second))
	if got := w.Loaded(again.Add(2*time.Second + Grace)); got != idA {
		t.Errorf("written again, a line since: Loaded = %q, want %q", got, idA)
	}
}

// No configuration, or one from before render ids: nothing is known.
func TestLoadedWithoutAnID(t *testing.T) {
	var none *Watch
	none.SawProxied(idA, time.Now())
	if got := none.Loaded(time.Now()); got != "" {
		t.Errorf("no watch: %q", got)
	}
	dir := t.TempDir()
	w := New(func() string { return dir })
	w.Saw("", time.Now())
	w.SawProxied("", time.Now())
	for range 2 {
		if got := w.Loaded(time.Now().Add(10 * Grace)); got != "" {
			t.Errorf("no file: %q", got)
		}
	}
	if len(w.proxied) != 0 {
		t.Errorf("a request that names no render was recorded: %v", w.proxied)
	}
	// What requests name is bounded, like the lines' ids.
	for i := range 3 * maxIDs {
		w.SawProxied(fmt.Sprintf("%012d", i), time.Now().Add(time.Duration(i)*time.Second))
	}
	if len(w.proxied) > maxIDs {
		t.Errorf("%d ids kept, want %d at most", len(w.proxied), maxIDs)
	}
}

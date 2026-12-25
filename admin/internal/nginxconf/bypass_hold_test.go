package nginxconf

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"text/template"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

var googleLists = []string{"google-common", "google-special", "google-user-triggered"}

// holdInstall is one configuration on disk and the nginx that reads it: each
// save renders it, and nginx runs what it was last reloaded into.
type holdInstall struct {
	t       *testing.T
	s       settings.Settings
	outDir  string
	list    string // the run-time bypass list
	running string // the render id nginx runs
	silent  bool   // nginx says nothing of what it runs
}

func newHoldInstall(t *testing.T) *holdInstall {
	t.Helper()
	s, outDir, banDir := bypassRenderSettings(t)
	s.Nginx.BypassIPEnabledPresets = shippedPresets(t)
	i := &holdInstall{t: t, s: s, outDir: outDir, list: filepath.Join(banDir, BypassRuntimeFile)}
	SetLoadedRender(func() string {
		if id, _ := RenderIDOnDisk(outDir); !i.silent && id == i.running {
			return id
		}
		return ""
	})
	t.Cleanup(func() { SetLoadedRender(nil) })
	i.save(nil)
	i.reload()
	return i
}

// save changes the settings and renders, as a save in the admin does.
func (i *holdInstall) save(change func(*settings.Nginx)) {
	i.t.Helper()
	if change != nil {
		change(&i.s.Nginx)
	}
	if err := Render(i.s, i.outDir, "test"); err != nil {
		i.t.Fatal(err)
	}
}

// reload: nginx takes the render on disk.
func (i *holdInstall) reload() { i.running, _ = RenderIDOnDisk(i.outDir) }

func (i *holdInstall) text() string {
	i.t.Helper()
	b, err := os.ReadFile(i.list)
	if err != nil {
		i.t.Fatal(err)
	}
	return string(b)
}

// has: which of the lists ids name are in the file, by an address of theirs
// no other list on this install has.
func (i *holdInstall) has(ids ...string) (in []string) {
	i.t.Helper()
	text := i.text()
	for _, id := range ids {
		if strings.Contains(text, "\n"+ownPrefix(i.t, id, shippedPresets(i.t)...)+"\n") {
			in = append(in, id)
		}
	}
	return in
}

// turnOff takes lists out of the settings, for good: not derived either.
func turnOff(ids ...string) func(*settings.Nginx) {
	return func(n *settings.Nginx) {
		n.BypassIPEnabledPresets = slices.DeleteFunc(slices.Clone(n.BypassIPEnabledPresets), func(id string) bool { return slices.Contains(ids, id) })
		n.BypassIPAutoExcluded = append(slices.Clone(n.BypassIPAutoExcluded), ids...)
	}
}

func turnOn(ids ...string) func(*settings.Nginx) {
	return func(n *settings.Nginx) {
		n.BypassIPEnabledPresets = append(slices.Clone(n.BypassIPEnabledPresets), ids...)
		n.BypassIPAutoExcluded = slices.DeleteFunc(slices.Clone(n.BypassIPAutoExcluded), func(id string) bool { return slices.Contains(ids, id) })
	}
}

// The one the search engines ride on: Google's lists turned off.  Whatever
// comes before the reload -- other saves, a daemon that starts over, a render
// by the command line -- they are in the file, and the first render after it
// takes them out.
func TestListTurnedOffStaysUntilNginxRunsTheRender(t *testing.T) {
	i := newHoldInstall(t)
	if got := i.has(googleLists...); len(got) != 3 {
		t.Fatalf("the lists are on, and in the file are %v", got)
	}
	if got := HeldBypassLists(i.s); len(got) != 0 {
		t.Fatalf("nothing turned off, and kept are %v", got)
	}

	i.save(turnOff(googleLists...))
	kept := func(when string) {
		t.Helper()
		if got := i.has(googleLists...); len(got) != 3 {
			t.Errorf("%s: of Google's lists only %v are in the file: Googlebot has neither its addresses nor, until nginx is reloaded, its name", when, got)
		}
		if got := HeldBypassLists(i.s); !slices.Equal(got, googleLists) {
			t.Errorf("%s: HeldBypassLists = %v", when, got)
		}
	}
	kept("saved")
	// Only the file has them: http.inc is the configuration as it is.
	conf, err := os.ReadFile(filepath.Join(i.outDir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if p := ownPrefix(t, "google-common", shippedPresets(t)...); strings.Contains(block(t, string(conf), bypassGeo), "    "+p+" ") {
		t.Errorf("the lists are off, and http.inc still has %s", p)
	}
	if !strings.Contains(block(t, string(conf), plainUAMap), uaKey("Googlebot-Image")) {
		t.Error("the lists are off, and http.inc does not let Googlebot through by name")
	}

	// A row of the operator's own comes and goes with each save.
	i.save(func(n *settings.Nginx) { n.BypassIPs = []string{"203.0.113.0/24", "192.0.2.77"} })
	kept("another save")
	if text := i.text(); !strings.Contains(text, "\n192.0.2.77\n") || strings.Contains(text, "198.51.100.7") {
		t.Errorf("the operator's own rows are not the saved ones:\n%.700s", text)
	}
	i.save(turnOff("bing"))
	if got := HeldBypassLists(i.s); !slices.Equal(got, append([]string{"bing"}, googleLists...)) {
		t.Errorf("a second list turned off: kept are %v", got)
	}
	// nginx is reloaded into an older render than the one on disk.
	older, _ := RenderIDOnDisk(i.outDir)
	i.save(func(n *settings.Nginx) { n.StatsExcludeIPs = []string{"192.0.2.10"} })
	i.running = older
	i.save(nil)
	if got := i.has(append([]string{"bing"}, googleLists...)...); len(got) != 4 {
		t.Errorf("nginx runs an earlier render: in the file are %v", got)
	}
	// A process that cannot ask: the daemon as it starts, the command line.
	i.reload()
	hook := loadedRender.Swap(nil)
	i.save(nil)
	if got := i.has(append([]string{"bing"}, googleLists...)...); len(got) != 4 {
		t.Errorf("rendered by a process that does not know what nginx runs: in the file are %v", got)
	}
	loadedRender.Store(hook)
	// Nor is an nginx nobody has heard of since taken for reloaded.
	i.silent = true
	i.save(nil)
	if got := i.has(append([]string{"bing"}, googleLists...)...); len(got) != 4 {
		t.Errorf("nginx has said nothing: in the file are %v", got)
	}
	i.silent = false

	i.save(nil)
	if got := i.has(append([]string{"bing"}, googleLists...)...); len(got) != 0 {
		t.Errorf("nginx runs the render without them: still in the file are %v", got)
	}
	if got := HeldBypassLists(i.s); len(got) != 0 {
		t.Errorf("nginx runs the render without them: still kept are %v", got)
	}
	if got := i.has("applebot", "claude", "openai-gptbot"); len(got) != 3 {
		t.Errorf("of the lists that are on, only %v are in the file", got)
	}
}

// A list turned off and on again before the reload is on, and nothing is kept.
func TestListTurnedOffAndOnAgain(t *testing.T) {
	i := newHoldInstall(t)
	first := i.text()
	i.save(turnOff(googleLists...))
	i.save(turnOn(googleLists...))
	if got := HeldBypassLists(i.s); len(got) != 0 {
		t.Errorf("on again, and kept are %v", got)
	}
	entries := func(text string) []string {
		lines := slices.DeleteFunc(strings.Split(text, "\n"), func(l string) bool { return strings.HasPrefix(l, "#") })
		slices.Sort(lines)
		return lines
	}
	if !slices.Equal(entries(i.text()), entries(first)) {
		t.Error("off and on again: the file is not the first one")
	}
}

// What no crawler's name leans on goes with the save, as a row of the
// operator's own does: a service's list they turned on, and Chrome's prefetch
// addresses.
func TestListWithNoNameBehindItGoesAtOnce(t *testing.T) {
	i := newHoldInstall(t)
	i.save(turnOn("uptimerobot", "chrome-prefetch-proxy"))
	i.reload()
	if got := i.has("uptimerobot", "chrome-prefetch-proxy"); len(got) != 2 {
		t.Fatalf("turned on: in the file are %v", got)
	}
	i.save(turnOff("uptimerobot", "chrome-prefetch-proxy"))
	if got := i.has("uptimerobot", "chrome-prefetch-proxy"); len(got) != 0 {
		t.Errorf("turned off: still in the file are %v", got)
	}
}

// A crawler set to Stop takes its list out the same way: another crawler of
// the list has no name in the running configuration until the reload.
func TestRestingListStaysUntilNginxRunsTheRender(t *testing.T) {
	i := newHoldInstall(t)
	i.save(func(n *settings.Nginx) {
		n.SearchBots.UpstreamPatternMode = map[string]string{"[cC]laude[bB]ot": classify.GroupModeBlack}
	})
	if got := i.has("claude"); len(got) != 1 {
		t.Error("ClaudeBot stopped, nginx not reloaded: Claude-User has neither its addresses nor its name")
	}
	i.reload()
	i.save(nil)
	if got := i.has("claude"); len(got) != 0 {
		t.Error("nginx runs the render: the stopped crawler's addresses still pass")
	}
}

// The file as 0.1.63 and before wrote it says nothing of its lists -- after
// an upgrade, and after a rollback and an upgrade -- and there may be none at
// all.  What passed is then read from the entries: the file's, or where there
// is none http.inc's.
func TestListTurnedOffWithAFileFromBefore(t *testing.T) {
	strip := func(text string) string {
		var out []string
		for _, l := range strings.Split(text, "\n") {
			if !strings.HasPrefix(l, bypassListsLine) {
				out = append(out, l)
			}
		}
		return strings.Join(out, "\n")
	}
	for name, before := range map[string]func(i *holdInstall){
		"a file without the line": func(i *holdInstall) {
			old := strip(i.text())
			if old == i.text() {
				t.Fatal("the file does not name its lists")
			}
			if err := os.WriteFile(i.list, []byte(old), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		// The vendor's list has moved on since: a tenth of it is new.
		"the same, some of its ranges older than the list": func(i *holdInstall) {
			var out []string
			for k, l := range strings.Split(strip(i.text()), "\n") {
				if k%10 != 9 || strings.HasPrefix(l, "#") || l == "" {
					out = append(out, l)
				}
			}
			if err := os.WriteFile(i.list, []byte(strings.Join(out, "\n")), 0o644); err != nil {
				t.Fatal(err)
			}
		},
		"no file": func(i *holdInstall) {
			if err := os.Remove(i.list); err != nil {
				t.Fatal(err)
			}
		},
	} {
		i := newHoldInstall(t)
		before(i)
		i.silent = true
		i.save(turnOff(googleLists...))
		if got := HeldBypassLists(i.s); !slices.Equal(got, googleLists) {
			t.Errorf("%s: kept are %v, want Google's three", name, got)
		}
		if got := i.has(googleLists...); len(got) != 3 {
			t.Errorf("%s: in the file are %v", name, got)
		}
	}
	// Off in the settings and not in the file: it was off before, and stays.
	i := newHoldInstall(t)
	i.save(turnOff(googleLists...))
	i.reload()
	i.save(nil)
	if err := os.WriteFile(i.list, []byte(strip(i.text())), 0o644); err != nil {
		t.Fatal(err)
	}
	i.silent = true
	i.save(nil)
	if got := i.has(googleLists...); len(got) != 0 {
		t.Errorf("lists that were off all along came back: %v", got)
	}
}

// Every published list is told by its entries, alone and among the others.
func TestListsAmong(t *testing.T) {
	for i := range BypassIPGroups {
		g := &BypassIPGroups[i]
		if g.PrefixCount() == 0 {
			continue
		}
		if got := listsAmong([]byte(strings.Join(g.Prefixes(), "\n"))); !slices.Contains(got, g.ID) {
			t.Errorf("%s: a file of its prefixes is taken for %v", g.ID, got)
		}
	}
	shipped := shippedPresets(t)
	got := listsAmong([]byte(strings.Join(FlattenBypassPresets(shipped), "\n")))
	slices.Sort(got)
	slices.Sort(shipped)
	if !slices.Equal(got, shipped) {
		t.Errorf("the shipped lists' entries are taken for\n  %v\nwant\n  %v", got, shipped)
	}
	if got := listsAmong(nil); got != nil {
		t.Errorf("no entries: %v", got)
	}
}

// A preview shows the list the configuration comes to -- nothing kept -- and
// neither reads nor writes the one in use.
func TestPreviewKeepsNoList(t *testing.T) {
	i := newHoldInstall(t)
	before := i.text()
	off := i.s
	turnOff(googleLists...)(&off.Nginx)
	dir := t.TempDir()
	if err := Render(off, dir, "test"); err != nil {
		t.Fatal(err)
	}
	if i.text() != before {
		t.Fatal("the preview wrote the list nginx reads")
	}
	b, err := os.ReadFile(filepath.Join(dir, BypassRuntimeFile))
	if err != nil {
		t.Fatal(err)
	}
	if p := ownPrefix(t, "google-common", shippedPresets(t)...); strings.Contains(string(b), "\n"+p+"\n") {
		t.Errorf("the preview's list has %s of a list that is off", p)
	}
	if ids, known := listsInFile(b); !known || slices.Contains(ids, "google-common") || !slices.Contains(ids, "claude") {
		t.Errorf("the preview's list names %v (%v)", ids, known)
	}
}

// The list is written before http.inc is moved into place, and is not touched
// by a render that fails: at no time is there an http.inc nginx could load
// whose crawlers' addresses are not in the list.
func TestBypassListIsWrittenFirst(t *testing.T) {
	i := newHoldInstall(t)
	i.save(turnOff(googleLists...))
	i.reload()
	i.save(nil)
	without := i.text()

	turnOn(googleLists...)(&i.s.Nginx)
	was := execTemplate
	execTemplate = func(tm *template.Template, w io.Writer, data any) error {
		if tm.Name() == "upstream.conf" {
			return os.ErrInvalid
		}
		return was(tm, w, data)
	}
	err := Render(i.s, i.outDir, "test")
	execTemplate = was
	if err == nil {
		t.Fatal("the render did not fail")
	}
	if i.text() != without {
		t.Error("a render that failed changed the list nginx reads")
	}

	// http.inc cannot be moved into place: the list has the addresses by then.
	httpInc := filepath.Join(i.outDir, "http.inc")
	if err := os.Remove(httpInc); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(httpInc, "in the way"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Render(i.s, i.outDir, "test"); err == nil {
		t.Fatal("http.inc was moved over a directory")
	}
	if got := i.has(googleLists...); len(got) != 3 {
		t.Errorf("http.inc was up before the list had the addresses it leans on: %v", got)
	}
}

// BypassListInUse: what the file in use should say, the kept lists as the
// file has them -- and none for a file that does not name its lists.
func TestBypassListInUse(t *testing.T) {
	i := newHoldInstall(t)
	i.silent = true
	i.save(turnOff(googleLists...))
	cur := i.text()
	want, held := BypassListInUse(i.s, []byte(cur))
	if string(want) != cur || !slices.Equal(held, googleLists) {
		t.Errorf("the file the render wrote is not the one expected (kept: %v)", held)
	}
	// Turned on since, and not rendered: another text, nothing kept.
	on := i.s
	turnOn(googleLists...)(&on.Nginx)
	if want, held := BypassListInUse(on, []byte(cur)); string(want) == cur || len(held) != 0 {
		t.Errorf("the lists are on again: kept are %v, the same text: %v", held, string(want) == cur)
	}
	if _, held := BypassListInUse(i.s, []byte("192.0.2.1\n")); held != nil {
		t.Errorf("a file that names no lists: kept are %v", held)
	}
}

// Every location that asks the daemon says itself which render nginx runs, or
// that it does not say: a header a location does not name goes through as the
// client sent it.
func TestEveryDaemonLocationOverwritesTheRenderItNames(t *testing.T) {
	srv := renderServerInc(t, func(s *settings.Settings) {
		s.Nginx.AdvancedEnabled = true
		s.Nginx.WebBotAuth.Enabled = true
		s.Nginx.PrivacyPass.Enabled = true
	})
	asks := 0
	for _, block := range strings.Split(withoutComments(srv), "\n}") {
		if !strings.Contains(strings.Join(strings.Fields(block), " "), "proxy_pass http://unmask_daemon") {
			continue
		}
		asks++
		for _, header := range []string{"X-Unmask-Local-Port", "X-Unmask-Render"} {
			if !strings.Contains(strings.Join(strings.Fields(block), " "), "proxy_set_header "+header+" ") {
				t.Errorf("a client's own %s reaches the daemon through\n%s", header, block)
			}
		}
	}
	if asks < 4 {
		t.Errorf("%d locations ask the daemon, want the admin's, the catch-all and the two verifications", asks)
	}
}

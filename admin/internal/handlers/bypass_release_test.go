package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// listInstall is a handler over a configuration rendered into a directory of
// its own, with the run-time bypass list beside the ban file.
func listInstall(t *testing.T) (h *Handler, list string, render func(change func(*settings.Nginx))) {
	t.Helper()
	root := t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\ncommunity_bans:\n  subscribe_mode: \"off\"\n")
	if err != nil {
		t.Fatal(err)
	}
	s.Nginx.OutputDir = filepath.Join(root, "out")
	s.Nginx.ConfPath = filepath.Join(root, "nginx.conf")
	s.Nginx.Honeypot.BanFilePath = filepath.Join(root, "ban", "banned.txt")
	h = &Handler{Version: "test"}
	h.SetSettings(s)
	h.RenderWatch = renderwatch.New(h.renderOutDir)
	nginxconf.SetLoadedRender(func() string { return h.RenderWatch.Loaded(time.Now()) })
	t.Cleanup(func() { nginxconf.SetLoadedRender(nil) })
	render = func(change func(*settings.Nginx)) {
		t.Helper()
		next := *h.cfg()
		if change != nil {
			change(&next.Nginx)
		}
		h.SetSettings(next)
		if err := nginxconf.RenderFor(next, "", h.Version, nginxconf.RenderCause{}); err != nil {
			t.Fatal(err)
		}
	}
	render(nil)
	return h, filepath.Join(root, "ban", nginxconf.BypassRuntimeFile), render
}

// googleOff turns Google's lists off, for good.
func googleOff(n *settings.Nginx) {
	google := []string{"google-common", "google-special", "google-user-triggered"}
	n.BypassIPEnabledPresets = slices.DeleteFunc(slices.Clone(n.BypassIPEnabledPresets), func(id string) bool { return slices.Contains(google, id) })
	n.BypassIPAutoExcluded = google
}

// A list that was turned off leaves the run-time bypass list by itself, some
// time after nginx was reloaded -- known from the access log, or, where the
// daemon gets none, from the requests nginx passes on -- and not before.
func TestListsTurnedOffAreLetGoAfterTheReload(t *testing.T) {
	has := func(list string) bool {
		t.Helper()
		b, err := os.ReadFile(list)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Contains(string(b), "google-common")
	}
	for name, hear := range map[string]func(h *Handler, id string, at time.Time){
		"the access log": func(h *Handler, id string, at time.Time) { h.RenderWatch.Saw(id, at) },
		"the requests passed on": func(h *Handler, id string, at time.Time) {
			h.RenderWatch.SawProxied(id, at)
		},
	} {
		h, list, render := listInstall(t)
		first, _ := nginxconf.RenderIDOnDisk(h.renderOutDir())
		render(googleOff)
		second, _ := nginxconf.RenderIDOnDisk(h.renderOutDir())
		if first == second {
			t.Fatal("the lists turned off, and the render is the same")
		}
		// The watch reads the clock from the file and from what it is told;
		// the renders read the real one.  So the file is an hour old, and the
		// looks are minutes apart in the past.
		old := time.Now().Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(h.renderOutDir(), "http.inc"), old, old); err != nil {
			t.Fatal(err)
		}
		at := func(d time.Duration) time.Time { return old.Add(d) }

		for m := range 5 {
			h.releaseBypassLists(at(time.Duration(m) * time.Minute))
		}
		hear(h, first, at(5*time.Minute))
		h.releaseBypassLists(at(5 * time.Minute))
		h.releaseBypassLists(at(7 * time.Minute))
		if !has(list) {
			t.Errorf("%s: nginx runs the render before, and the list is gone", name)
		}

		// Reloaded.
		hear(h, second, at(20*time.Minute))
		h.releaseBypassLists(at(20 * time.Minute))
		if !has(list) {
			t.Errorf("%s: the list went with the first request after the reload", name)
		}
		h.releaseBypassLists(at(20*time.Minute + renderwatch.Grace))
		if has(list) {
			t.Errorf("%s: nginx has run the render without the list for a minute, and it is still there", name)
		}
		if got := nginxconf.HeldBypassLists(*h.cfg()); len(got) != 0 {
			t.Errorf("%s: still kept: %v", name, got)
		}
	}
}

// A render that fails is tried again after a while, not at every look.
func TestListReleaseThatFailsWaits(t *testing.T) {
	h, _, render := listInstall(t)
	render(googleOff)
	id, _ := nginxconf.RenderIDOnDisk(h.renderOutDir())
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(h.renderOutDir(), "http.inc"), old, old); err != nil {
		t.Fatal(err)
	}
	at := func(d time.Duration) time.Time { return old.Add(d) }
	h.RenderWatch.Saw(id, at(time.Second))
	h.releaseBypassLists(at(time.Minute))

	good := *h.cfg()
	bad := good
	bad.Nginx.UpstreamAddr = "no address" // which every render refuses
	h.SetSettings(bad)
	h.releaseBypassLists(at(2 * time.Minute))
	h.SetSettings(good)
	h.releaseBypassLists(at(3 * time.Minute))
	if held := nginxconf.HeldBypassLists(good); len(held) != 3 {
		t.Errorf("tried again a minute after the failure: kept %v", held)
	}
	h.releaseBypassLists(at(2*time.Minute + listReleaseRetry))
	if held := nginxconf.HeldBypassLists(good); len(held) != 0 {
		t.Errorf("not tried again after the wait: kept %v", held)
	}
}

// Which requests say what nginx runs: a GET or a HEAD that came through
// server.inc and names its render.
func TestWithRenderWatch(t *testing.T) {
	h, _, _ := listInstall(t)
	id, _ := nginxconf.RenderIDOnDisk(h.renderOutDir())
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(h.renderOutDir(), "http.inc"), old, old); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, method, render, port string
		want                       bool
	}{
		{"a page", http.MethodGet, id, "443", true},
		{"a HEAD", http.MethodHead, id, "443", true},
		{"a form sent", http.MethodPost, id, "443", false},
		{"a request that came by itself", http.MethodGet, id, "", false},
		{"an nginx from before", http.MethodGet, "", "443", false},
	} {
		h.RenderWatch = renderwatch.New(h.renderOutDir)
		served := false
		r := httptest.NewRequest(c.method, "/", nil)
		if c.render != "" {
			r.Header.Set("X-Unmask-Render", c.render)
		}
		if c.port != "" {
			r.Header.Set("X-Unmask-Local-Port", c.port)
		}
		h.WithRenderWatch(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { served = true })).ServeHTTP(httptest.NewRecorder(), r)
		if !served {
			t.Fatalf("%s: not handed on", c.what)
		}
		now := time.Now()
		h.RenderWatch.Loaded(now)
		if got := h.RenderWatch.Loaded(now.Add(renderwatch.Grace)) != ""; got != c.want {
			t.Errorf("%s: says what nginx runs = %v, want %v", c.what, got, c.want)
		}
	}
	h.RenderWatch = nil
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header.Set("X-Unmask-Render", id)
	r.Header.Set("X-Unmask-Local-Port", "443")
	h.WithRenderWatch(http.NotFoundHandler()).ServeHTTP(httptest.NewRecorder(), r) // no watch, no harm
}

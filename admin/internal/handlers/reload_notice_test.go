package handlers

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// reloadHandler: an installed handler whose render watch looks at a real
// render in a scratch dir.  It returns the id that render wrote and when.
func reloadHandler(t *testing.T) (*Handler, string, time.Time) {
	t.Helper()
	h := installedHandler(t)
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	h.SetSettings(s)
	if err := nginxconf.Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	id, written := nginxconf.RenderIDOnDisk(dir)
	if id == "" {
		t.Fatal("the render wrote no id")
	}
	h.RenderWatch = renderwatch.New(func() string { return dir })
	return h, id, written
}

// TestReloadNoticeOnEveryPage: while nginx logs an older configuration than
// the one written, every page says so -- in the operator's language, with
// the commands that apply it behind the pages' shared help tip, which pins,
// and the popover assets that tip needs linked on the page -- and once nginx
// logs the new one, no page does.
func TestReloadNoticeOnEveryPage(t *testing.T) {
	h, id, written := reloadHandler(t)

	// nginx runs a configuration from before render ids: its lines carry none.
	h.RenderWatch.Saw("", written.Add(2*time.Minute))
	for path, fn := range pagesWithTheHeader(h) {
		body := renderAs(t, fn, path, user.RoleViewer, "en")
		at := strings.Index(body, `id="rlnote"`)
		if at < 0 || !strings.Contains(body, "nginx is still running the previous configuration") {
			t.Errorf("%s: the reload notice is missing", path)
			continue
		}
		notice := body[at:]
		if end := strings.Index(notice, "</div>"); end >= 0 {
			notice = notice[:end]
		}
		if !strings.Contains(notice, "nginx -t &amp;&amp; sudo nginx -s reload") || strings.Contains(notice, "reload_notice.") {
			t.Errorf("%s: the notice lacks the command, or shows a raw key", path)
		}
		if !strings.Contains(notice, `<time class="js-datetime" data-ts="`) {
			t.Errorf("%s: the notice does not say when the configuration was written", path)
		}
		// The "?" is the shared help tip: hover opens it, a click pins it as
		// a window the command is copied from, titled by the tip itself (it
		// sits in no heading or label a title would be read from).
		if !strings.Contains(notice, `class="info-tip"`) || !strings.Contains(notice, `class="info-popup"`) ||
			!strings.Contains(notice, `data-pin-title="nginx is still running the previous configuration"`) {
			t.Errorf("%s: the notice's help is not the shared, pinnable tip", path)
		}
		// The tip opens and pins through the popover assets, which the page
		// links with the build stamp like every page that has tips.
		for _, asset := range []string{"popover-pin.css", "popover-pin.js"} {
			if !strings.Contains(body, asset+"?v=") {
				t.Errorf("%s: the page does not link %s, which the notice's help tip opens and pins with", path, asset)
			}
		}
	}
	ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja")
	if !strings.Contains(ja, "nginx がまだ前の設定で動いています") {
		t.Error("ja: the notice is not in Japanese")
	}

	// The reload: nginx logs the configuration on disk.
	h.RenderWatch.Saw(id, written.Add(3*time.Minute))
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "rlnote") {
			t.Errorf("%s: still carries the reload notice after nginx logged the current configuration", path)
		}
	}
}

// TestReloadNoticeNamesWhatTheGatewayRefuses: the container gateway loads what
// is written by itself, so where the notice stands there nginx did not take
// it, and the help says what it has against it -- the operator is at the page
// where that is put right, and the container's log is not.
func TestReloadNoticeNamesWhatTheGatewayRefuses(t *testing.T) {
	h, _, written := reloadHandler(t)
	h.RenderWatch.Saw("", written.Add(2*time.Minute))
	status := filepath.Join(t.TempDir(), "gateway-nginx.status")
	t.Setenv("UNMASK_GATEWAY_STATUS", status)
	const why = `[emerg] invalid parameter "<b>" in /etc/unmask/http.inc:7`
	notice := func(gateway bool, line string) string {
		t.Helper()
		s := *h.cfg()
		s.Gateway.Upstream = ""
		if gateway {
			s.Gateway.Upstream = "http://app:80"
		}
		h.SetSettings(s)
		if err := os.WriteFile(status, []byte("location_source=admin\n"+line), 0o644); err != nil {
			t.Fatal(err)
		}
		body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
		_, body, _ = strings.Cut(body, `id="rlnote"`)
		body, _, _ = strings.Cut(body, "</div>")
		return body
	}
	const named = "nginx does not accept this configuration: <code>[emerg] invalid parameter &#34;&lt;b&gt;&#34; in /etc/unmask/http.inc:7</code>"
	if got := notice(true, "refused="+why+"\n"); !strings.Contains(got, named) || strings.Contains(got, "docker logs") || strings.Contains(got, "nginx -s reload") {
		t.Errorf("the help does not name what nginx refuses, or a command for it:\n%s", got)
	}
	if got := notice(true, ""); !strings.Contains(got, "Check the container&#39;s log") && !strings.Contains(got, "Check the container's log") {
		t.Errorf("a gateway that says nothing:\n%s", got)
	}
	if got := notice(false, "refused="+why+"\n"); strings.Contains(got, "does not accept") {
		t.Errorf("no gateway, and the help is the gateway's:\n%s", got)
	}
}

// TestReloadNoticeHelpIsPinnableOnEveryPage: the notice rides with the header
// onto every signed-in page, and its help tip opens and pins through
// popover-pin.css and .js, so every page template with the header links the
// popover assets.  The test above renders a handful of pages; this reads
// every page template, so a page added without the assets fails here and not
// in front of an operator whose "?" opens nothing.
func TestReloadNoticeHelpIsPinnableOnEveryPage(t *testing.T) {
	entries, err := fs.ReadDir(assets.Templates, "templates")
	if err != nil {
		t.Fatal(err)
	}
	pages := 0
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".html") || strings.HasPrefix(name, "partial_") {
			continue
		}
		b, err := fs.ReadFile(assets.Templates, "templates/"+name)
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if !strings.Contains(src, `{{ template "header_tools" . }}`) {
			continue
		}
		pages++
		if !strings.Contains(src, `{{ template "popover_pin_assets" . }}`) {
			t.Errorf("%s has the header, and with it the reload notice, but not the popover assets its help tip opens and pins with", name)
		}
	}
	if pages < 10 {
		t.Fatalf("%d page templates carry the header; the scan is looking at the wrong thing", pages)
	}
}

// TestNoReloadNoticeWithoutEvidence: no access-log lines (no log feed, or no
// traffic yet) and no render watch at all both mean no
// notice -- silence is not a claim that nginx is behind.
func TestNoReloadNoticeWithoutEvidence(t *testing.T) {
	h, _, _ := reloadHandler(t)
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "rlnote") {
			t.Errorf("%s: a reload notice with no access-log line seen", path)
		}
	}
	h.RenderWatch = nil
	if body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en"); strings.Contains(body, "rlnote") {
		t.Error("a reload notice with no render watch")
	}
}

// While an nginx is being built the configuration on disk is the one for its
// test, without the module (nginxconf.FailsafeBuilding): the pages do not ask
// for the reload that would put it into effect.  Once the build is over they
// ask again, when nginx is still behind.
func TestReloadNoticeWaitsForABuild(t *testing.T) {
	h, _, written := reloadHandler(t)
	h.RenderWatch.Saw("", written.Add(2*time.Minute))
	if h.reloadNotice("en") == nil {
		t.Fatal("no notice although nginx logs an older configuration")
	}
	marker := filepath.Join(h.cfg().Nginx.OutputDir, nginxconf.FailsafeMarker)
	if err := os.WriteFile(marker, []byte("reason: x\ninert: x\nbuilding: /opt/nginx/src\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := h.reloadNotice("en"); n != nil {
		t.Errorf("a reload is asked for during a build: %+v", n)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if h.reloadNotice("en") == nil {
		t.Error("no notice after the build, with nginx still behind")
	}
}

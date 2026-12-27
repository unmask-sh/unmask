package handlers

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// The notice says why the waiting configuration was written -- an automatic
// update, a save on a named tab -- and, behind the tip, what moved.
func TestReloadNoticeNamesTheCause(t *testing.T) {
	h, id, _ := reloadHandler(t)
	s := *h.cfg()
	dir := s.Nginx.OutputDir
	notice := func() string {
		t.Helper()
		for path, fn := range pagesWithTheHeader(h) {
			body := renderAs(t, fn, path, user.RoleViewer, "en")
			at := strings.Index(body, `id="rlnote"`)
			if at < 0 {
				t.Fatalf("%s: no notice", path)
			}
			n := body[at:]
			if end := strings.Index(n, "</script>"); end >= 0 {
				n = n[:end]
			}
			return n
		}
		return ""
	}
	rule := func(cidr string) {
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Label: "x", Enabled: true, Action: "captcha_only",
			Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{cidr}}}}}
		h.SetSettings(s)
	}

	// The relay list's sync re-rendered: the notice says so, and what moved.
	rule("203.0.113.0/24")
	if err := nginxconf.RenderFor(s, dir, "test", nginxconf.RenderCause{Kind: nginxconf.RenderByIPRange, Detail: "relay"}); err != nil {
		t.Fatal(err)
	}
	id2, written := nginxconf.RenderIDOnDisk(dir)
	h.RenderWatch = renderwatch.New(func() string { return dir }) // reads the new render now (the watch re-stats every few seconds)
	h.RenderWatch.Saw(id, written.Add(2*time.Minute))             // nginx still logs the first render
	n := notice()
	for _, want := range []string{"The automatic update at", "IP range sync: the relay egress list", "What changed", "custom rules:"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notice lacks %q:\n%s", want, n)
		}
	}
	if strings.Contains(n, "reload_notice.") || strings.Contains(n, "%s") {
		t.Errorf("the notice shows a raw key or verb:\n%s", n)
	}

	// A save names its tab.
	rule("198.51.100.0/24")
	if err := nginxconf.RenderFor(s, dir, "test", nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: "custom-rules-add"}); err != nil {
		t.Fatal(err)
	}
	_, written = nginxconf.RenderIDOnDisk(dir)
	h.RenderWatch = renderwatch.New(func() string { return dir })
	h.RenderWatch.Saw(id2, written.Add(2*time.Minute))
	n = notice()
	tab := i18n.T("en", "settings.tab.custom_rules")
	for _, want := range []string{"the settings saved at", "(" + tab + ")", "custom rules:"} {
		if !strings.Contains(n, want) {
			t.Errorf("the notice lacks %q:\n%s", want, n)
		}
	}
}

// A rule saved and not reloaded, then the relay list's nightly sync: the
// notice goes on naming the save.  It named the sync alone, whose words ask
// for nothing urgent, and the rule waited unseen.
func TestReloadNoticeNamesEveryWaitingChange(t *testing.T) {
	h, _, _ := reloadHandler(t)
	s := *h.cfg()
	s.NginxLog.Enabled, s.NginxLog.SocketPath = true, "/run/unmask/log.sock"
	h.SetSettings(s)
	dir := s.Nginx.OutputDir
	n := 0
	render := func(cause nginxconf.RenderCause) (string, time.Time) {
		t.Helper()
		n++
		s.Nginx.CustomRules = append(s.Nginx.CustomRules, settings.CustomRule{ID: fmt.Sprintf("cr%d", n), Label: "x", Enabled: true,
			Action: "captcha_only", Conditions: []settings.CustomCondition{{Kind: "ip", Values: []string{fmt.Sprintf("203.0.113.%d", n)}}}})
		h.SetSettings(s)
		if err := nginxconf.RenderFor(s, dir, "test", cause); err != nil {
			t.Fatal(err)
		}
		return nginxconf.RenderIDOnDisk(dir)
	}
	saved := nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: "custom-rules-add"}
	synced := nginxconf.RenderCause{Kind: nginxconf.RenderByIPRange, Detail: "relay"}
	notice := func(running string, written time.Time, lang string) (bar, tip string) {
		t.Helper()
		h.RenderWatch = renderwatch.New(func() string { return dir })
		h.RenderWatch.Saw(running, written.Add(2*time.Minute))
		body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, lang)
		at := strings.Index(body, `id="rlnote"`)
		if at < 0 {
			t.Fatal("no notice")
		}
		body = body[at:]
		body = body[:strings.Index(body, "</div>")]
		if strings.Contains(body, "reload_notice.") || strings.Contains(body, "%!") || strings.Contains(body, "%s") || strings.Contains(body, "%d") {
			t.Errorf("%s: the notice shows a raw key or verb:\n%s", lang, body)
		}
		bar, tip, _ = strings.Cut(body, `class="info-popup"`)
		return bar, tip
	}

	running, _ := render(nginxconf.RenderCause{Kind: nginxconf.RenderByCLI})
	nginxconf.ClearReloadNeeded(dir, "") // nginx loaded it
	save, _ := render(saved)
	_, written := render(synced)
	tab := i18n.T("en", "settings.tab.custom_rules")

	bar, tip := notice(running, written, "en")
	for _, want := range []string{"the settings saved at", "(" + tab + ")", "1 more change"} {
		if !strings.Contains(bar, want) {
			t.Errorf("the line lacks %q:\n%s", want, bar)
		}
	}
	if strings.Contains(bar, "automatic update") {
		t.Errorf("the line names the sync in place of the save:\n%s", bar)
	}
	// Behind the "?": both, the newest first, each with its time and lines.
	atSync, atSave := strings.Index(tip, "IP range sync: the relay egress list"), strings.Index(tip, tab)
	if atSync < 0 || atSave < 0 || atSave < atSync {
		t.Errorf("the help does not list both, the newest first (sync at %d, save at %d):\n%s", atSync, atSave, tip)
	}
	if got := strings.Count(tip, `class="js-datetime"`); got != 2 {
		t.Errorf("the help names %d times, want one for each change:\n%s", got, tip)
	}
	if got := strings.Count(tip, "custom rules:"); got != 2 {
		t.Errorf("the help says %d times what moved, want one for each change:\n%s", got, tip)
	}
	// The log format carries the render's id, which every render moves.
	if strings.Contains(tip, "access log format") {
		t.Errorf("the help names the access log's format as changed:\n%s", tip)
	}
	bar, tip = notice(running, written, "ja")
	if !strings.Contains(bar, "に保存した設定 (") || !strings.Contains(bar, "ほかに 1 件") || !strings.Contains(tip, "中継の出口一覧") {
		t.Errorf("ja:\n%s\n%s", bar, tip)
	}

	// An nginx that runs the save's render waits for the sync alone.
	bar, tip = notice(save, written, "en")
	if !strings.Contains(bar, "The automatic update at") || strings.Contains(bar, "more change") || strings.Contains(tip, tab) {
		t.Errorf("with the save loaded, the notice still names it:\n%s\n%s", bar, tip)
	}

	// The same tab saved twice is one change that waits, not two.
	nginxconf.ClearReloadNeeded(dir, "")
	render(saved)
	_, written = render(nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: "custom-rules"})
	if bar, _ = notice(running, written, "en"); !strings.Contains(bar, "the settings saved at") || strings.Contains(bar, "more change") {
		t.Errorf("two saves of one tab:\n%s", bar)
	}
}

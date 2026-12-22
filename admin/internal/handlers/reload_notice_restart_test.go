package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// moduleBehind: a module file placed three minutes ago whose id nginx has
// not logged -- what a plugin upgrade leaves until nginx restarts.  Returns
// the file's own id, for the line that ends it.
func moduleBehind(t *testing.T, h *Handler) string {
	t.Helper()
	so := filepath.Join(t.TempDir(), "ngx_http_unmask_module.so")
	if err := os.WriteFile(so, []byte("a module nginx has not loaded"), 0o755); err != nil {
		t.Fatal(err)
	}
	placed := time.Now().Add(-3 * time.Minute)
	if err := os.Chtimes(so, placed, placed); err != nil {
		t.Fatal(err)
	}
	onDisk, _ := renderwatch.ModuleIDOnDisk(so)
	h.RenderWatch.SetModulePath(func() string { return so })
	h.RenderWatch.SawModule("0123456789abcdef", "", placed.Add(2*time.Minute))
	return onDisk
}

// restartsNginxWith stands in for the host's init system; "" is a host with no
// command to name.
func restartsNginxWith(t *testing.T, cmd string) {
	t.Helper()
	old := nginxRestartCommand
	nginxRestartCommand = func() string { return cmd }
	t.Cleanup(func() { nginxRestartCommand = old })
}

// TestRestartNoticeWithoutACommandToName: where no init system runs the host
// (a container), the notice asks for the restart in words and hands over no
// command that is not there.
func TestRestartNoticeWithoutACommandToName(t *testing.T) {
	restartsNginxWith(t, "")
	h, id, written := reloadHandler(t)
	h.RenderWatch.Saw(id, written.Add(2*time.Second))
	moduleBehind(t, h)
	for _, lang := range []string{"ja", "en"} {
		notice := noticeOf(renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, lang))
		if !strings.Contains(notice, i18n.T(i18n.Lang(lang), "reload_notice.sub_restart_words")) {
			t.Errorf("%s: the help does not ask for the restart in words: %q", lang, notice)
		}
		for _, no := range []string{"nginx -t", "systemctl", "service nginx", "<code class=\"cmd\">", "%!", "%s"} {
			if strings.Contains(notice, no) {
				t.Errorf("%s: the help carries %q", lang, no)
			}
		}
	}
}

// TestRestartNoticeWhenTheModuleIsBehind: a module file newer than the one
// nginx logs is a notice on every page that asks for a restart, not a
// reload -- on its own when the configuration is current, and in place of
// the reload command when a render waits too -- and once nginx logs the
// file's id, no page says so.
func TestRestartNoticeWhenTheModuleIsBehind(t *testing.T) {
	const restart = "sudo rc-service nginx restart"
	restartsNginxWith(t, restart)

	// The configuration is current (nginx logs its id), the module is not.
	h, id, written := reloadHandler(t)
	h.RenderWatch.Saw(id, written.Add(2*time.Second))
	onDisk := moduleBehind(t, h)
	for path, fn := range pagesWithTheHeader(h) {
		for _, lang := range []string{"ja", "en"} {
			notice := noticeOf(renderAs(t, fn, path, user.RoleSuperadmin, lang))
			if notice == "" {
				t.Errorf("%s (%s): no notice while the module on disk is newer than the one nginx runs", path, lang)
				continue
			}
			if !strings.Contains(notice, restart) {
				t.Errorf("%s (%s): the help does not name the restart (%s)", path, lang, restart)
			}
			if strings.Contains(notice, "nginx -s reload") {
				t.Errorf("%s (%s): the help still offers a reload, which keeps the old module", path, lang)
			}
			// The bar itself, which is what is read without opening the help:
			// a reload is what it must not wait for.
			if !barSays(notice, lang, "reload_notice.msg_module") || barSays(notice, lang, "reload_notice.msg") {
				t.Errorf("%s (%s): with the configuration current, the bar must say that the module alone is behind and waits for a restart; it says %q", path, lang, barOf(notice))
			}
		}
	}
	// nginx restarted: it logs the file on disk, and the notice goes.
	h.RenderWatch.SawModule(onDisk, "", time.Now())
	if body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en"); strings.Contains(body, "rlnote") {
		t.Error("nginx logs the module on disk, yet a notice remains")
	}

	// A render waiting as well: the configuration's own message, with the
	// restart in place of the reload it would otherwise offer.
	h2, _, written2 := reloadHandler(t)
	h2.RenderWatch.Saw("ffffffffffff", written2.Add(2*time.Minute))
	moduleBehind(t, h2)
	notice := noticeOf(renderAs(t, h2.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja"))
	if !strings.Contains(notice, "前の設定で動いています") || !strings.Contains(notice, restart) || strings.Contains(notice, "nginx -s reload") {
		t.Error("a waiting render with the module behind must keep the configuration's message and ask for a restart, not a reload")
	}
	// The render alone (the module current) keeps asking for the reload.
	h3, _, written3 := reloadHandler(t)
	h3.RenderWatch.Saw("ffffffffffff", written3.Add(2*time.Minute))
	notice = noticeOf(renderAs(t, h3.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en"))
	if !strings.Contains(notice, "nginx -s reload") || strings.Contains(notice, restart) {
		t.Error("a waiting render with no module behind must ask for the reload, as before")
	}
	if bar := barOf(notice); !strings.Contains(bar, "previous configuration") || barSays(notice, "en", "reload_notice.msg_module") {
		t.Errorf("a waiting render with no module behind must be what the bar is about; it says %q", bar)
	}
}

// barOf: the sentence the notice shows on the page itself -- not the help
// behind its "?", nor the title that help is pinned under.
func barOf(notice string) string {
	_, rest, ok := strings.Cut(notice, `<span class="rlnote-msg">`)
	if !ok {
		return ""
	}
	bar, _, _ := strings.Cut(rest, "</span>")
	return bar
}

// barSays reports whether that sentence is the one of key: its words before
// and after the time it names.
func barSays(notice, lang, key string) bool {
	before, after, ok := strings.Cut(i18n.T(i18n.Lang(lang), key), "%s")
	bar := barOf(notice)
	return ok && bar != "" && strings.HasPrefix(bar, before) && strings.HasSuffix(bar, after)
}

// noticeOf: the reload notice's own markup in a page, "" when the page has
// none -- a page may name a reload elsewhere (the hunt page does), so the
// commands are checked inside the notice alone.
func noticeOf(body string) string {
	i := strings.Index(body, `<div id="rlnote"`)
	if i < 0 {
		return ""
	}
	rest := body[i:]
	if j := strings.Index(rest, "</div>"); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

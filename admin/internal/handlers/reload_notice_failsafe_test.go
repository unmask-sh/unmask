package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// moduleOut puts the plugin's fail-safe marker where h renders to, written at
// at: the module is out of the configuration on disk since then.
func moduleOut(t *testing.T, h *Handler, at time.Time) {
	t.Helper()
	marker := filepath.Join(h.cfg().Nginx.OutputDir, nginxconf.FailsafeMarker)
	if err := os.WriteFile(marker, []byte("reason: nginx -t failed\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(marker, at, at); err != nil {
		t.Fatal(err)
	}
}

// Under the fail-safe the configuration on disk is the one without the
// module.  An nginx that was running before has it loaded still, and the
// reload every page asked for would have ended the protection it gives: the
// pages ask not to reload.  Where nginx's lines say it runs without the
// module already, the ordinary notice is back; where they say nothing yet,
// there is none.
func TestReloadNoticeUnderTheFailsafe(t *testing.T) {
	const restart = "sudo rc-service nginx restart"
	restartsNginxWith(t, restart)
	h, _, written := reloadHandler(t)
	// nginx is behind the render, which is what the notice is about.
	h.RenderWatch.Saw("ffffffffffff", written.Add(2*time.Minute))
	since := written.Add(3 * time.Minute)
	h.RenderWatch.SawModule("0123456789abcdef", "", written.Add(2*time.Minute))
	moduleOut(t, h, since)

	overview := func(lang string) string {
		t.Helper()
		return noticeOf(renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, lang))
	}
	if notice := overview("en"); notice != "" {
		t.Errorf("before nginx has logged a line since: %s", notice)
	}

	// nginx goes on, with the module: every page asks to leave it running.
	h.RenderWatch.Saw("ffffffffffff", since.Add(time.Minute))
	h.RenderWatch.SawModule("0123456789abcdef", "", since.Add(time.Minute))
	for path, fn := range pagesWithTheHeader(h) {
		for lang, want := range map[string]string{
			"en": "Do not reload or restart nginx",
			"ja": "nginx を reload・restart しないでください",
		} {
			notice := noticeOf(renderAs(t, fn, path, user.RoleSuperadmin, lang))
			if !strings.Contains(notice, "<strong>"+want) || !strings.Contains(notice, `data-pin-title="`+want) {
				t.Errorf("%s (%s): the notice does not ask to leave nginx running: %q", path, lang, notice)
				continue
			}
			for _, w := range []string{fmt.Sprintf(`data-ts="%d"`, since.Unix()), "sudo unmask doctor", "sudo sh /usr/share/unmask/plugin/place-module.sh"} {
				if !strings.Contains(notice, w) {
					t.Errorf("%s (%s): the notice lacks %q", path, lang, w)
				}
			}
			for _, no := range []string{"nginx -s reload", restart, "reload_notice.", "%!", "%s"} {
				if strings.Contains(notice, no) {
					t.Errorf("%s (%s): the notice has %q in it", path, lang, no)
				}
			}
		}
	}

	// Somebody reloaded: its lines name no module any more.  There is
	// nothing left to lose, and the notice is the ordinary one.
	h.RenderWatch.Saw("ffffffffffff", since.Add(2*time.Minute))
	h.RenderWatch.SawModule("", "", since.Add(2*time.Minute))
	if notice := overview("en"); !strings.Contains(notice, "nginx -s reload") || strings.Contains(notice, "Do not reload") {
		t.Errorf("nginx runs without the module: %q", notice)
	}

	// The cause is fixed and the module back in the configuration: a reload
	// is what applies it.
	if err := os.Remove(filepath.Join(h.cfg().Nginx.OutputDir, nginxconf.FailsafeMarker)); err != nil {
		t.Fatal(err)
	}
	if notice := overview("en"); !strings.Contains(notice, "nginx -s reload") {
		t.Errorf("after the fail-safe: %q", notice)
	}
}

// The banners after a save hand over the reload command, too: not while the
// module is out of what the reload would load.  Every page that has such a
// banner, against the same page in the ordinary state.
func TestSavedBannersUnderTheFailsafe(t *testing.T) {
	h, _, written := reloadHandler(t)
	pagesWithTheHeader(h) // the ban manager the bans pages list from
	pages := []struct {
		name, target, tab string
		serve             http.HandlerFunc
	}{
		{"settings", "/unmask/admin/settings/ai-advisor/?saved=1&reload=1", "ai-advisor", h.AdminSettingsIndex},
		{"settings, a restart of the daemon as well", "/unmask/admin/settings/ai-advisor/?saved=1&reload=1&restart=1", "ai-advisor", h.AdminSettingsIndex},
		{"bans", "/unmask/admin/bans/?saved=1&reload=1", "", h.AdminBansIndex},
		{"shared bans", "/unmask/admin/community-bans/?saved=1&reload=1", "", h.AdminCommunityBansIndex},
		{"hunt", "/unmask/admin/hunt/?saved=1&reload=1", "", h.AdminHuntIndex},
		{"overview, the upgrade review", "/unmask/admin/?upgrade_applied=1&reload=1", "", h.AdminTopOverview},
		{"ask, the rule dialog", "/unmask/admin/ask/", "", h.AdminAsk},
		{"the setup wizard's last page", "/unmask/admin/setup/done?reload=1", "", h.AdminSetupDone},
	}
	// Each banner by the words it has in the ordinary state and nowhere
	// else on the page: the reload commands below it are the page's own
	// help, which is about how a rule applies and not about now.
	applies := map[string]string{
		"settings": `✓ Saved.  Run <code class="cmd">sudo nginx -t`,
		"settings, a restart of the daemon as well": `<strong>it also needs <code class="cmd">sudo nginx -t`,
		"bans":                         `<strong>it also needs <code class="cmd">sudo nginx -t`,
		"shared bans":                  `<strong>it also needs <code class="cmd">sudo nginx -t`,
		"hunt":                         `<strong>It takes effect on <code class="cmd">sudo nginx -t`,
		"overview, the upgrade review": `Run <code class="cmd">sudo nginx -t &amp;&amp; sudo nginx -s reload</code> to apply them`,
		"ask, the rule dialog":         `<strong>It takes effect on <code class="cmd">sudo nginx -t`,
		"the setup wizard's last page": `<strong>One step left: reload nginx.</strong>`,
	}
	const hold = "<strong>do not reload or restart nginx now</strong>"
	check := func(state string, held bool) {
		t.Helper()
		for _, p := range pages {
			b := renderAs(t, func(w http.ResponseWriter, r *http.Request) {
				if p.tab != "" {
					r.SetPathValue("tab", p.tab)
				}
				p.serve(w, r)
			}, p.target, user.RoleSuperadmin, "en")
			if got := strings.Contains(b, applies[p.name]); got == held {
				t.Errorf("%s, %s: the banner with the reload command: %v", state, p.name, got)
			}
			if got := strings.Contains(b, hold); got != held {
				t.Errorf("%s, %s: the banner against a reload: %v", state, p.name, got)
			}
			if strings.Contains(b, "reload_notice.hold_saved") {
				t.Errorf("%s, %s: a raw key", state, p.name)
			}
		}
	}
	check("ordinary", false)
	since := written.Add(time.Minute)
	moduleOut(t, h, since)
	check("the module out, nothing heard from nginx", true)
	h.RenderWatch.SawModule("0123456789abcdef", "", since.Add(time.Minute))
	check("the module out, nginx has it still", true)
	h.RenderWatch.SawModule("", "", since.Add(2*time.Minute))
	check("the module out, nginx runs without it", false)
}

package handlers

import (
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// A preset the UA policy derived stays on when its address data ages past
// the ceiling: the addresses still pass, and only the check of the name
// against them stands down (nginxconf/autobypass.go).  The row has to say
// so.  Unchecked, it would show as off a list nginx is passing; under the
// badge of a fresh row, it would promise that a sender wearing the name from
// elsewhere is challenged, and that sender passes.  And saving the page as it
// stands must leave the row the rule's: neither the operator's own choice,
// which would hold the name to the old addresses again, nor an opt-out.
func TestAutoPresetRowPastTheCeiling(t *testing.T) {
	const id = "openai-adsbot"
	h := ruleTestHandler(t)
	// The version an install has seen: a preset newer than it is a row
	// waiting for review, which is another test's subject.
	h.Version = "9.9.9"
	s := h.snapshotSettings()
	s.Nginx.SeenVersion = "v9.9.9"
	// An install that saved its presets before this one shipped.
	s.Nginx.BypassIPEnabledPresets = []string{"openai-gptbot"}
	s.Nginx.BypassIPAutoExcluded = nil
	if err := settings.Save(s, h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)

	pin := func(age time.Duration) {
		t.Cleanup(nginxconf.SetSnapshotDataAtForTests(func() time.Time { return time.Now().Add(-age) }))
	}
	row := func(body string) string {
		t.Helper()
		i := strings.Index(body, `name="bypass_preset_enabled" aria-label=`)
		for i >= 0 {
			end := strings.Index(body[i:], "</tr>")
			if end < 0 {
				break
			}
			if r := body[i : i+end]; strings.Contains(r[:strings.Index(r, ">")], `value="`+id+`"`) {
				return r
			}
			next := strings.Index(body[i+end:], `name="bypass_preset_enabled" aria-label=`)
			if next < 0 {
				break
			}
			i += end + next
		}
		t.Fatalf("no row for the %s preset", id)
		return ""
	}
	const (
		box    = `value="` + id + `" checked>`
		marker = `<input type="hidden" name="bypass_preset_auto" value="` + id + `">`
	)
	verified := i18n.T(i18n.LangEN, "settings.bypass.preset.auto_badge")
	paused := i18n.T(i18n.LangEN, "settings.bypass.preset.auto_paused_badge")

	pin(time.Hour)
	fresh := row(renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "en"))
	if !strings.Contains(fresh, box) || !strings.Contains(fresh, marker) || !strings.Contains(fresh, ">"+verified+"<") || strings.Contains(fresh, paused) {
		t.Fatalf("fresh address data: the row is not a derived one under the badge of the check:\n%s", fresh)
	}

	pin(nginxconf.AutoBypassMaxSnapshotAge + time.Hour)
	page := renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "en")
	stale := row(page)
	if !strings.Contains(stale, box) || !strings.Contains(stale, marker) {
		t.Errorf("address data past the ceiling: the row is not checked as a derived one, and its addresses pass:\n%s", stale)
	}
	if !strings.Contains(stale, ">"+paused+"<") || strings.Contains(stale, ">"+verified+"<") {
		t.Errorf("address data past the ceiling: the row does not say the check is paused, or still says it is made:\n%s", stale)
	}
	if !strings.Contains(stale, "more than 30 days old") || !strings.Contains(stale, "OAI-AdsBot") {
		t.Errorf("address data past the ceiling: the row's hint lacks the age the check stops at, or the crawler it covers:\n%s", stale)
	}
	ja := row(renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "ja"))
	if !strings.Contains(ja, ">"+i18n.T(i18n.LangJA, "settings.bypass.preset.auto_paused_badge")+"<") || !strings.Contains(ja, "30 日より古い") {
		t.Errorf("address data past the ceiling: the Japanese row does not say the check is paused:\n%s", ja)
	}

	// The save of what the page shows.
	var form *htmlForm
	for _, f := range parseForms(page) {
		if sectionOf(f.action) == "bypass-ips" {
			form = &f
			break
		}
	}
	if form == nil {
		t.Fatal("no bypass-ips form on the page")
	}
	if res := settingsSave(t, h, "bypass-ips", form.values()); res.StatusCode != http.StatusFound {
		t.Fatalf("save: status %d", res.StatusCode)
	}
	saved, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(saved.Nginx.BypassIPEnabledPresets, ","); got != "openai-gptbot" {
		t.Errorf("the save made the operator's own of derived rows: explicit presets = %q, want openai-gptbot alone", got)
	}
	if len(saved.Nginx.BypassIPAutoExcluded) != 0 {
		t.Errorf("the save recorded opt-outs nobody made: %v", saved.Nginx.BypassIPAutoExcluded)
	}
	for i := range nginxconf.BypassIPGroups {
		g := &nginxconf.BypassIPGroups[i]
		if g.ID != id {
			continue
		}
		for _, p := range g.Prefixes() {
			pfx, err := netip.ParsePrefix(p)
			if err != nil {
				t.Fatalf("the %s list carries %q: %v", id, p, err)
			}
			if !nginxconf.NewChallengeBypassMatcher(saved.Nginx).Match(pfx.Addr().String()) {
				t.Errorf("after the save, %s of the %s list no longer passes", p, id)
			}
		}
	}
}

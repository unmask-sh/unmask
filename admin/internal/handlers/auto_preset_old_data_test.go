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

// A preset the UA policy derived is the same row however old its address
// data: checked, the rule's, under the badge that says the names are checked
// against it -- and they are (nginxconf/autobypass.go).  Until 0.1.63 the
// rule stood down past 30 days, and the row went unchecked (to 0.1.62) or
// under a badge of its own (the 0.1.63 release candidates).  Saving the page
// as it stands leaves the row the rule's: neither the operator's own choice
// nor an opt-out.
func TestAutoPresetRowOnOldAddressData(t *testing.T) {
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

	pin(time.Hour)
	fresh := row(renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "en"))
	if !strings.Contains(fresh, box) || !strings.Contains(fresh, marker) || !strings.Contains(fresh, ">"+verified+"<") {
		t.Fatalf("fresh address data: the row is not a derived one under the badge of the check:\n%s", fresh)
	}

	pin(400 * 24 * time.Hour)
	page := renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "en")
	if old := row(page); old != fresh {
		t.Errorf("year-old address data: the row is not the one fresh data draws.\n got: %s\nwant: %s", old, fresh)
	}
	for _, lang := range []string{"en", "ja"} {
		if body := renderTab(t, h, "bypass-ips", user.RoleSuperadmin, lang); strings.Contains(body, "auto_paused") {
			t.Errorf("%s: the page names a translation key that is gone", lang)
		}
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
	// And the name is still held to those addresses.
	const ua = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-AdsBot/1.0; +https://openai.com/adsbot"
	if !nginxconf.RangeVerifiedUAMatch(saved.Nginx, ua) {
		t.Error("year-old address data: OAI-AdsBot is no longer a name checked by address")
	}
}

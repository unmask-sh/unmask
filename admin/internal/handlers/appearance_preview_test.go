package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The previews of the appearance tab are what a visitor gets once the form is
// saved as it stands.
func TestTheRefusedPagesPreviewIsTheOneSaved(t *testing.T) {
	h := installedHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Server.BasePath = "/unmask"
		s.Branding.Default.CopyPreset = settings.BrandingPresetMinimal
		s.Branding.Default.DenyRateColors = map[string]settings.ChallengeThemeColors{"light": {Bg: "#112233", Text: "#ddeeff"}}
		s.Branding.Default.DenyBanCopyPreset = settings.BrandingPresetNeutral
		s.Branding.Sites = map[string]settings.BrandingValues{
			"shop.example.com": {SiteName: "The shop", LogoPath: "/etc/unmask/branding/shop.png"},
		}
	})
	get := func(query string) string {
		t.Helper()
		rr := asSignedIn(t, h, h.PreviewRateDeny, "/unmask/admin/test/rate-deny?lang=en&"+query)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: %d", query, rr.Code)
		}
		return rr.Body.String()
	}
	tone := func(preset string, ban bool) string {
		if ban {
			return denyLine(banDenyMsgForPreset(preset, "en"))
		}
		return denyLine(denyMsgForPreset(preset, "en"))
	}

	// No tone picked: the page has its own, never the challenge's.
	if got := get("preset=inherit"); !strings.Contains(got, tone(settings.BrandingPresetFriendly, false)) {
		t.Error("no tone picked for the refused page: the preview is not the friendly one")
	}
	if got := get("kind=ban&preset=inherit"); !strings.Contains(got, tone(settings.BrandingPresetFriendly, true)) {
		t.Error("no tone picked for the ban's page: the preview is not the friendly one")
	}
	// A site's page without a tone takes Default's.
	if got := get("kind=ban&preset=inherit&site=shop.example.com"); !strings.Contains(got, tone(settings.BrandingPresetNeutral, true)) {
		t.Error("a site's page without a tone of its own: the preview is not in Default's")
	}
	// The site's own name and logo; the plain preview has neither.
	if got := get("site=shop.example.com"); !strings.Contains(got, "The shop") || !strings.Contains(got, `src="/unmask/branding/shop.example.com/logo"`) {
		t.Error("a site's preview has not its name and its logo")
	}
	if got := get(""); strings.Contains(got, "The shop") || strings.Contains(got, "/logo") {
		t.Error("the plain preview shows a site's name or logo")
	}
	// The colors: the saved pair, a pair being picked, the pair switched off.
	for _, c := range []struct {
		query      string
		has, lacks string
	}{
		{"", "#112233", "#445566"},
		{"_preview_custom_light_bg=%23445566&_preview_custom_light_text=%23ffffff", "#445566", "#112233"},
		{"_preview_custom_light_bg=none", "", "#112233"},
	} {
		if got := get(c.query); !strings.Contains(got, c.has) || strings.Contains(got, c.lacks) {
			t.Errorf("%q: want the color %q and not %q", c.query, c.has, c.lacks)
		}
	}
}

// The first choice of the two tone lists says what leaving it comes to: the
// built-in tone for Default, Default's for a site.
func TestAnUnsetToneIsNamedForItsScope(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Branding.Default.DenyRateCopyPreset = settings.BrandingPresetNeutral
		s.Branding.Default.DenyBanCopyPreset = settings.BrandingPresetMinimal
	})
	first := func(scope, id string) string {
		t.Helper()
		page := settingsPage(t, h, "theme", scope)
		_, list, found := strings.Cut(page, `<select id="`+id+`"`)
		if !found {
			t.Fatalf("scope %q: no list %s", scope, id)
		}
		opt, _, _ := strings.Cut(list, "</option>")
		return opt[strings.LastIndex(opt, ">")+1:]
	}
	for _, c := range []struct{ scope, id, want string }{
		{"", "rl-deny-copy-preset", settings.BrandingPresetFriendly},
		{"", "ban-deny-copy-preset", settings.BrandingPresetFriendly},
		{"shop.example.com", "rl-deny-copy-preset", settings.BrandingPresetNeutral},
		{"shop.example.com", "ban-deny-copy-preset", settings.BrandingPresetMinimal},
	} {
		if got := first(c.scope, c.id); !strings.Contains(got, c.want) {
			t.Errorf("scope %q, %s: the first choice is %q, want it to name %q", c.scope, c.id, got, c.want)
		}
	}
}

// denyLine is a piece of a refused page's own wording to look for in it.
func denyLine(m denyMsg) string { return htmlEscape(m.Title) }

func TestTheChallengesPreviewWithoutItsColors(t *testing.T) {
	h := newRebindTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Branding.Default.CustomColors = map[string]settings.ChallengeThemeColors{"dark": {Bg: "#112233", Text: "#ddeeff"}}
	})
	page := func(query string) string {
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, httptest.NewRequest(http.MethodGet, "https://example.com/unmask/challenge/?_test_ja4=0&_preview=1&theme=dark"+query, nil))
		return rr.Body.String()
	}
	if !strings.Contains(page(""), "#112233") {
		t.Error("the saved colors are not on the preview")
	}
	if strings.Contains(page("&_preview_custom_bg=none"), "#112233") {
		t.Error("the colors just switched off are still on the preview")
	}
}

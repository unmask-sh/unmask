package handlers

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// An outside CAPTCHA provider is saved with both of its keys or not at all.
// Without the secret key nobody passed and nothing said why; without the site
// key the built-in CAPTCHA stayed, with the provider ticked on the tab.
func TestAProviderIsSavedWithBothItsKeys(t *testing.T) {
	h := ruleTestHandler(t)
	save := func(site, secret string) (refusal string, stored settings.Captcha) {
		t.Helper()
		res := settingsSave(t, h, "captcha", url.Values{
			"provider": {"turnstile"}, "turnstile_site_key": {site}, "turnstile_secret_key": {secret},
		})
		if res.StatusCode != http.StatusFound {
			t.Fatalf("captcha save: %d", res.StatusCode)
		}
		for _, c := range res.Cookies() {
			if c.Name == flashCookiePrefix+"err" {
				refusal, _ = url.QueryUnescape(c.Value)
			}
		}
		s, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return refusal, s.Challenge.Default.CaptchaProvider
	}
	for _, tc := range []struct{ site, secret, missing string }{
		{"0x4AAA-site", "", "turnstile_secret_key"},
		{"", "0x4AAA-secret", "turnstile_site_key"},
	} {
		if said, got := save(tc.site, tc.secret); !strings.Contains(said, tc.missing) || got.Provider == "turnstile" {
			t.Errorf("without %s: the page says %q, stored %+v", tc.missing, said, got)
		}
	}
	required := func() int { return strings.Count(settingsPage(t, h, "captcha", ""), " data-captcha-key ") }
	if n := required(); n != 6 {
		t.Errorf("%d key fields asked for, want the two of each provider", n)
	}
	if said, got := save("0x4AAA-site", "0x4AAA-secret"); said != "" || got.TurnstileSecretKey != "0x4AAA-secret" {
		t.Fatalf("both keys: the page says %q, stored %+v", said, got)
	}
	// The secret key is stored: its field stays empty, and is not asked for.
	if n := required(); n != 5 {
		t.Errorf("%d key fields asked for with one secret stored, want 5", n)
	}
	if said, got := save("0x4AAA-other", ""); said != "" || got.TurnstileSiteKey != "0x4AAA-other" || got.TurnstileSecretKey != "0x4AAA-secret" {
		t.Errorf("the site key alone changed: the page says %q, stored %+v", said, got)
	}
	if page := settingsPage(t, h, "captcha", ""); strings.Contains(page, "challenge.default.captcha</code>") {
		t.Error("the tab reports a missing key with both stored")
	}
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Challenge.Default.CaptchaProvider.TurnstileSecretKey = "" })
	if page := settingsPage(t, h, "captcha", ""); !strings.Contains(page, "challenge.default.captcha</code>") || !strings.Contains(page, "turnstile_secret_key</code>") {
		t.Error("the tab does not say that the built-in CAPTCHA runs in the provider's place")
	}
}

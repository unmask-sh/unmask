package handlers

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

const theMask = "***REDACTED***"

// elsewhere is another host's settings: what this one has no value for among
// them is in use there.
func elsewhere(h *Handler) settings.Settings {
	s := h.snapshotSettings()
	s.SMTP = settings.SMTP{Host: "smtp.example.com", Port: 587, Username: "mailer", Password: "LEAK-smtp"}
	s.Notifications.URL = "https://hooks.example/LEAK-hook"
	s.Challenge.Sites = map[string]settings.ChallengeValues{"shop.example.com": {
		CaptchaProvider:         settings.Captcha{Provider: "turnstile", TurnstileSiteKey: "0xSITE", TurnstileSecretKey: "LEAK-shop"},
		PublicTestPages:         settings.BoolPtr(true),
		PublicTestPagesPassword: "LEAK-test-pages",
	}}
	s.RateLimit.Default.RequestsPerMin = 77
	return s
}

// putExportOf puts the settings export of s in place of h's config.yml, as
// another process does.
func putExportOf(t *testing.T, h *Handler, s settings.Settings) {
	t.Helper()
	body, err := settings.MarshalYAML(s.WithSecretsRedacted())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.ConfigPath, []byte(settings.ExportHeader+body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// leftMasked is what of elsewhere's settings this host has no value for.
var leftMasked = []string{
	"smtp.password", "notifications.url",
	"challenge.sites.shop.example.com.captcha.turnstile_secret_key", "challenge.sites.shop.example.com.public_test_pages_password",
}

func capturedLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	was := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(was) })
	return &buf
}

// Another host's settings file, put in place while the daemon runs: its
// settings are taken over, and what this host has no value for stays masked in
// the file -- it was written back as empty, like a field nobody ever set.
func TestAnotherHostsExportLeavesItsMasksInTheFile(t *testing.T) {
	h := watchedHandler(t)
	ctx := context.Background()
	var kept []settings.Settings
	h.KeepSecrets = func(s settings.Settings) { kept = append(kept, s) }
	own := h.cfg().Secret
	said := capturedLog(t)

	putExportOf(t, h, elsewhere(h))
	h.configWatchTick(ctx)
	h.configWatchTick(ctx)
	if h.cfg().RateLimit.Default.RequestsPerMin != 77 || h.cfg().Secret != own {
		t.Fatal("the file's settings, or this host's own keys, are not in force")
	}
	if h.cfg().SMTP.Password != "" || h.cfg().Notifications.URL != "" {
		t.Error("the mask is used as a value")
	}
	if got := settings.MaskedSecrets(h.ConfigPath); !slices.Equal(got, leftMasked) {
		t.Errorf("the file holds masks for %v\nwant %v", got, leftMasked)
	}
	for _, want := range append(leftMasked, "no mail is sent") {
		if !strings.Contains(said.String(), want) {
			t.Errorf("the log does not name %q:\n%s", want, said)
		}
	}
	if len(kept) != 1 || kept[0].Secret != own {
		t.Errorf("the host's own copy was brought up to date %d times", len(kept))
	}

	// Looked at again: the same file, adopted once and not written again.
	sig := settings.FileSignature(h.ConfigPath)
	for range 4 {
		h.configWatchTick(ctx)
	}
	if n, _ := fileAuditRows(t, h); n != 1 || settings.FileSignature(h.ConfigPath) != sig {
		t.Errorf("%d audit rows; the file was written again: %v", n, settings.FileSignature(h.ConfigPath) != sig)
	}

	// A save of anything keeps them, and an export has them as well.
	if _, err := h.mutateSettings(func(s *settings.Settings) error { s.RateLimit.Default.RequestsPerMin = 78; return nil }); err != nil {
		t.Fatal(err)
	}
	if got := settings.MaskedSecrets(h.ConfigPath); !slices.Equal(got, leftMasked) || len(kept) != 2 {
		t.Errorf("after a save the file holds masks for %v; copies %d", got, len(kept))
	}
	rr := httptest.NewRecorder()
	h.AdminSettingsExport(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/export", nil))
	if !strings.Contains(rr.Body.String(), "password: '"+theMask+"'") {
		t.Error("the next export says that no mail password is set")
	}
	// The daemon's next own save of a password is on disk and in the copy.
	if _, err := h.mutateSettings(func(s *settings.Settings) error { s.SMTP.Password = "LEAK-entered"; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(kept) != 3 || kept[2].SMTP.Password != "LEAK-entered" || slices.Contains(settings.MaskedSecrets(h.ConfigPath), "smtp.password") {
		t.Error("the entered password did not take the mask's place")
	}
}

// handlerWithMasksLeft is a daemon on such a file.
func handlerWithMasksLeft(t *testing.T) *Handler {
	t.Helper()
	h := watchedHandler(t)
	putExportOf(t, h, elsewhere(h))
	h.configWatchTick(context.Background())
	h.configWatchTick(context.Background())
	if len(h.cfg().MaskedLeft()) != len(leftMasked) {
		t.Fatalf("left masked: %+v", h.cfg().MaskedLeft())
	}
	return h
}

var tagRE = regexp.MustCompile(`<[^>]*>`)

// Every signed-in page says which of them are missing and what is off, with
// the way to the tab for those who can enter one.
func TestMaskedSecretsAreOnEveryPage(t *testing.T) {
	h := watchedHandler(t)
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "msnote") {
			t.Fatalf("%s: carries the notice with nothing masked", path)
		}
	}
	h = handlerWithMasksLeft(t)
	notice := func(body string) string {
		_, rest, ok := strings.Cut(body, `<div id="msnote"`)
		if !ok {
			return ""
		}
		out, _, _ := strings.Cut(rest, "<script")
		return out
	}
	for path, fn := range pagesWithTheHeader(h) {
		n := notice(renderAs(t, fn, path, user.RoleSuperadmin, "en"))
		text := strings.Join(strings.Fields(tagRE.ReplaceAllString(n, "")), " ")
		for _, want := range []string{
			"mail server password (no mail is sent)", "notification webhook URL (no alert reaches this webhook)",
			"Turnstile secret key [shop.example.com] (the built-in CAPTCHA is shown instead)",
			"public test pages&#39; password [shop.example.com] (the public test pages are closed)",
		} {
			if !strings.Contains(text, want) && !strings.Contains(text, strings.ReplaceAll(want, "&#39;", "'")) {
				t.Errorf("%s: the notice lacks %q:\n%s", path, want, text)
			}
		}
		for _, link := range []string{
			`href="/unmask/admin/settings/notifications/"`, `href="/unmask/admin/settings/captcha/?scope=shop.example.com"`, `href="/unmask/admin/settings/challenge/?scope=shop.example.com"`,
		} {
			if !strings.Contains(n, link) {
				t.Errorf("%s: the notice lacks %s", path, link)
			}
		}
		if strings.Contains(n, "masked_secrets.") || strings.Contains(n, "LEAK") {
			t.Errorf("%s: a raw key or a value in the notice", path)
		}
	}
	viewer := notice(renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "ja"))
	if !strings.Contains(viewer, "メールサーバーのパスワード (メールを送れない)") || strings.Contains(viewer, "href=") {
		t.Errorf("a viewer reads:\n%s", viewer)
	}

	// Entered, or with nothing left that needs one: gone.
	if _, err := h.mutateSettings(func(s *settings.Settings) error {
		s.SMTP.Password, s.Notifications.Disabled, s.Challenge.Sites = "LEAK-entered", true, nil
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if n := notice(renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")); n != "" {
		t.Errorf("still there:\n%s", n)
	}
}

// The webhook's URL is edited in place: the tab shows the mask, and a save of
// something else gives it back.  An empty field there was the save that lost
// it.
func TestTheNotificationsTabKeepsAMaskedURL(t *testing.T) {
	h := handlerWithMasksLeft(t)
	page := settingsPage(t, h, "notifications", "")
	if !regexp.MustCompile(`<input id="f-url" type="text" name="url" value="\*\*\*REDACTED\*\*\*"`).MatchString(page) {
		t.Errorf("the field does not show what the file has: %s", regexp.MustCompile(`<input id="f-url"[^>]*>`).FindString(page))
	}
	form := func(webhook string) url.Values {
		return url.Values{"url": {webhook}, "critical_url": {""}, "format": {"slack"}, "ban_events": {"1"},
			"host": {"smtp.example.com"}, "port": {"587"}, "username": {"mailer"}, "password": {""}}
	}
	if code := postSection(t, h, "notifications", form(theMask)); code != http.StatusFound {
		t.Fatalf("save: %d", code)
	}
	if !h.cfg().Notifications.BanEvents || h.cfg().Notifications.URL != "" {
		t.Errorf("after a save of something else: %+v", h.cfg().Notifications)
	}
	if got := settings.MaskedSecrets(h.ConfigPath); !slices.Equal(got, leftMasked) {
		t.Errorf("the save left masks for %v, want %v", got, leftMasked)
	}

	// The test button asks for the value instead of posting to the mask.
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/api/notify/test", strings.NewReader(url.Values{"url": {theMask}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminNotifyTest(rr, req)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "enter it again") {
		t.Errorf("a test with the mask: %d %s", rr.Code, rr.Body)
	}

	// Emptied, it is empty: no alert is wanted there.
	if code := postSection(t, h, "notifications", form("")); code != http.StatusFound {
		t.Fatalf("save: %d", code)
	}
	if got := settings.MaskedSecrets(h.ConfigPath); slices.Contains(got, "notifications.url") || !slices.Contains(got, "smtp.password") {
		t.Errorf("after the field was emptied the file holds masks for %v", got)
	}
}

// Typed into a field, the mask is no value either.  Saved as one, it was in
// config.yml, and the next start put the secret from before in its place, out
// of the host's own copy: beside the address the same form had set.
func TestAMaskTypedIntoAFieldIsNoValue(t *testing.T) {
	t.Cleanup(settings.SetKeptSecretsDirForTests(t.TempDir()))
	h := watchedHandler(t)
	h.KeepSecrets = func(s settings.Settings) {
		if err := settings.KeepSecrets(h.ConfigPath, s); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.mutateSettings(func(s *settings.Settings) error {
		s.AIAdvisor.Enabled, s.AIAdvisor.Provider, s.AIAdvisor.APIKey = true, "openai", "own-ai"
		s.SMTP = settings.SMTP{Host: "smtp.example.com", Port: 587, Username: "mailer", Password: "own-smtp"}
		s.Notifications.URL, s.Notifications.CriticalURL = "https://hooks.example/own", "https://hooks.example/own-crit"
		s.Challenge.Default.CaptchaProvider = settings.Captcha{Provider: "turnstile", TurnstileSiteKey: "0xSITE", TurnstileSecretKey: "own-turnstile"}
		s.Challenge.Default.PublicTestPages, s.Challenge.Default.PublicTestPagesPassword = settings.BoolPtr(true), "own-test-pages"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	post := func(section string, form url.Values) {
		t.Helper()
		if code := postSection(t, h, section, form); code != http.StatusFound {
			t.Fatalf("%s: %d", section, code)
		}
	}
	// What the daemon runs on, and what the next start reads.
	both := func(what string, get func(settings.Settings) string, want string) {
		t.Helper()
		next, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		if now := get(*h.cfg()); now != want {
			t.Errorf("%s: %q, want %q", what, now, want)
		}
		if then := get(next); then != want {
			t.Errorf("%s after a restart: %q, want %q", what, then, want)
		}
	}
	aiKey := func(s settings.Settings) string { return s.AIAdvisor.APIKey }
	mailPassword := func(s settings.Settings) string { return s.SMTP.Password }
	ai := func(endpoint string) url.Values {
		return url.Values{"ai_enabled": {"1"}, "ai_provider": {"openai"}, "ai_endpoint": {endpoint}, "ai_api_key": {theMask}}
	}
	mail := func(host string) url.Values {
		return url.Values{"url": {theMask}, "critical_url": {theMask}, "format": {"slack"},
			"host": {host}, "port": {"587"}, "username": {"mailer"}, "password": {theMask}}
	}

	// Beside everything else as it was, it changes nothing.
	post("ai-advisor", ai(""))
	both("the AI key", aiKey, "own-ai")
	post("notifications", mail("smtp.example.com"))
	both("the mail password", mailPassword, "own-smtp")
	both("the webhook", func(s settings.Settings) string { return s.Notifications.URL }, "https://hooks.example/own")
	both("the critical one", func(s settings.Settings) string { return s.Notifications.CriticalURL }, "https://hooks.example/own-crit")
	post("captcha", url.Values{"provider": {"turnstile"}, "turnstile_site_key": {"0xSITE"}, "turnstile_secret_key": {theMask}})
	both("the CAPTCHA's key", func(s settings.Settings) string { return s.Challenge.Default.CaptchaProvider.TurnstileSecretKey }, "own-turnstile")
	post("challenge", url.Values{"public_test_pages_present": {"1"}, "public_test_pages": {"1"}, "public_test_pages_password": {theMask}})
	both("the test pages' password", func(s settings.Settings) string { return s.Challenge.Default.PublicTestPagesPassword }, "own-test-pages")
	if left := settings.MaskedSecrets(h.ConfigPath); left != nil {
		t.Errorf("config.yml has masks for %v", left)
	}

	// With the address changed it is a field left empty: the secret was given
	// for the old one, and goes nowhere else.
	post("ai-advisor", ai("https://elsewhere.example/v1"))
	both("the AI key, the endpoint changed", aiKey, "")
	post("notifications", mail("smtp.elsewhere.example"))
	both("the mail password, the server changed", mailPassword, "")
}

func postSection(t *testing.T, h *Handler, section string, form url.Values) int {
	t.Helper()
	req := asRole(httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section="+section, strings.NewReader(form.Encode())), user.RoleSuperadmin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminSettingsSave(rr, req)
	return rr.Code
}

// A daemon whose config.yml has the mask in place of the database's password
// says so on the page that stands for the whole admin.
func TestTheWaitingPageNamesTheMaskedDatabasePassword(t *testing.T) {
	h := waitingHandler(t)
	page := func(lang string) string {
		r := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
		r.RemoteAddr = "192.0.2.10:5555"
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
		rr := httptest.NewRecorder()
		h.AuthMiddleware(func(http.ResponseWriter, *http.Request) {})(rr, r)
		return rr.Body.String()
	}
	if strings.Contains(page("en"), theMask) {
		t.Fatal("named with nothing masked")
	}
	s := h.snapshotSettings()
	s.DB.Driver, s.DB.MariaDB.Password = "mariadb", "LEAK-db"
	h.SetSettings(s.WithSecretsRedacted().WithSecretsFrom(h.snapshotSettings()))
	if got := page("en"); !strings.Contains(got, "<code>db.mariadb.password</code> in config.yml is still masked") {
		t.Errorf("the page does not say what is missing:\n%s", got)
	}
	if got := page("ja"); !strings.Contains(got, "<code>db.mariadb.password</code> が、伏せたまま") {
		t.Errorf("ja:\n%s", got)
	}
}

// Every secret has its name, what is off without it and its tab, in both
// languages.
func TestEveryMaskedSecretHasItsLine(t *testing.T) {
	var s settings.Settings
	keys := map[string]bool{}
	s = s.WithSecretsFrom(settings.Settings{})
	full := elsewhere(watchedHandler(t))
	full.DB.MariaDB.Password, full.CommunityBans.Token, full.AIAdvisor.APIKey = "x", "x", "x"
	full.Notifications.CriticalURL = "x"
	full.Challenge.Default = settings.ChallengeValues{PublicTestPagesPassword: "x",
		CaptchaProvider: settings.Captcha{TurnstileSecretKey: "x", HCaptchaSecretKey: "x", RecaptchaSecretKey: "x"}}
	for _, m := range full.WithSecretsRedacted().WithSecretsFrom(s).MaskedLeft() {
		if strings.HasPrefix(m.Key, "secret.") || m.Key == "community_bans.token" {
			continue // made anew where they are needed
		}
		keys[m.Key] = true
	}
	if len(keys) != 9 {
		t.Errorf("%d secrets, want 9: %v", len(keys), keys)
	}
	for key := range keys {
		for _, k := range []string{"masked_secrets.name." + key, "masked_secrets.off." + key} {
			for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
				if got := i18n.T(lang, k); got == "" || got == k {
					t.Errorf("%s has no text in %s", k, lang)
				}
			}
		}
		if tab := maskedSecretTab[key]; tab == "" && key != "db.mariadb.password" {
			t.Errorf("%s names no tab", key)
		}
	}
}

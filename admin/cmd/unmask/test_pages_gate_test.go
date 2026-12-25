package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// testPagesEnv: a host that answers with a provider's CAPTCHA, and a site
// beside it with the built-in one, a theme and a logo of its own.
type testPagesEnv struct {
	t   *testing.T
	s   settings.Settings
	h   *handlers.Handler
	mux *http.ServeMux
}

const (
	testPagesHost  = "www.example.test"
	testPagesOther = "staging.example.test"
	testPagesPW    = "made-up-password"
)

func newTestPagesEnv(t *testing.T) *testPagesEnv {
	s, h, mux := routeFixture(t)
	logo := filepath.Join(t.TempDir(), "logo.png")
	if err := os.WriteFile(logo, []byte("the other site's logo"), 0o600); err != nil {
		t.Fatal(err)
	}
	s.Challenge.Default.CaptchaProvider = settings.Captcha{Provider: "turnstile", TurnstileSiteKey: "made-up-site-key", TurnstileSecretKey: "made-up-secret"}
	s.Challenge.Sites = map[string]settings.ChallengeValues{testPagesOther: {CaptchaProvider: settings.Captcha{Provider: "builtin"}}}
	s.Branding.Sites = map[string]settings.BrandingValues{testPagesOther: {Theme: "terminal", LogoPath: logo}}
	h.SetSettings(s)
	return &testPagesEnv{t, s, h, mux}
}

// publish sets the public test pages of the host.
func (e *testPagesEnv) publish(on bool, password string, choice bool) {
	e.s.Challenge.Default.PublicTestPages = settings.BoolPtr(on)
	e.s.Challenge.Default.PublicTestPagesPassword = password
	e.s.Challenge.Default.PublicTestPagesSitePicker = settings.BoolPtr(choice)
	e.h.SetSettings(e.s)
}

type asked func(*http.Request)

func withPassword(pw string) asked { return func(r *http.Request) { r.SetBasicAuth("anyone", pw) } }
func withCookies(cs []*http.Cookie) asked {
	return func(r *http.Request) {
		for _, c := range cs {
			r.AddCookie(c)
		}
	}
}
func atHost(host string) asked { return func(r *http.Request) { r.Host = host } }

func (e *testPagesEnv) get(path string, with ...asked) *httptest.ResponseRecorder {
	return e.ask(http.MethodGet, path, "", with)
}

func (e *testPagesEnv) ask(method, path, body string, with []asked) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Host = testPagesHost
	req.Header.Set("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")
	req.Header.Set("Accept", "text/html")
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	for _, f := range with {
		f(req)
	}
	return serve(e.mux, req)
}

// judgedByOther reports whether an answer sent to the other site's address is
// judged by that site's CAPTCHA, the weaker one, and not by the provider's the
// host asks for.
func (e *testPagesEnv) judgedByOther(with ...asked) bool {
	e.t.Helper()
	body := e.ask(http.MethodPost, "/unmask/api/"+testPagesOther+"/verify", `{}`, with).Body.String()
	if !strings.Contains(body, `"ok":0`) {
		e.t.Fatalf("an empty answer: %s", body)
	}
	return !strings.Contains(body, `"provider_required"`)
}

const otherPage = "/unmask/test/site/" + testPagesOther + "/?_force=captcha"

// showsOther reports whether a page is the challenge with the other site's
// settings.  (A challenge page is a 403 to nginx, whatever address it is at.)
func showsOther(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusForbidden && strings.Contains(rec.Body.String(), `/*__THEME__*/"terminal"`)
}

func testPassOf(rec *httptest.ResponseRecorder) []*http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == "unmask_test_pages" {
			return []*http.Cookie{c}
		}
	}
	return nil
}

// The test page of a chosen site shows that site's settings, and what it calls
// is judged by them.  It is behind the gate of /unmask/test/: off, it is a 404
// like the rest (it was the challenge page), and with a password it asks for it
// (it was open).
func TestThePageOfAChosenSiteIsBehindTheTestPagesGate(t *testing.T) {
	e := newTestPagesEnv(t)
	logo := "/unmask/branding/" + testPagesOther + "/logo"
	refused := func(name string, code int, with ...asked) {
		t.Helper()
		if rec := e.get(otherPage, with...); rec.Code != code || showsOther(rec) || len(testPassOf(rec)) != 0 {
			t.Errorf("%s: the page answers %d, want %d (the other site's: %v; a pass: %v)", name, rec.Code, code, showsOther(rec), testPassOf(rec))
		}
		if e.judgedByOther(with...) {
			t.Errorf("%s: an answer is judged by the other site's CAPTCHA", name)
		}
		if rec := e.get(logo, with...); rec.Code != http.StatusNotFound {
			t.Errorf("%s: the other site's logo answers %d", name, rec.Code)
		}
	}

	refused("nothing published", http.StatusNotFound)
	e.publish(false, testPagesPW, true)
	refused("off, with the password", http.StatusNotFound, withPassword(testPagesPW))

	e.publish(true, testPagesPW, true)
	refused("no password", http.StatusUnauthorized)
	refused("a wrong one", http.StatusUnauthorized, withPassword("something else"))
	if rec := e.get(otherPage); !strings.HasPrefix(rec.Header().Get("WWW-Authenticate"), "Basic ") {
		t.Error("the page does not ask for the password")
	}

	// With it: the page, and a pass for its own calls, which a browser sends no
	// password with.
	rec := e.get(otherPage, withPassword(testPagesPW))
	pass := testPassOf(rec)
	if !showsOther(rec) || len(pass) != 1 {
		t.Fatalf("with the password: %d, the other site's %v, passes %v", rec.Code, showsOther(rec), pass)
	}
	if c := pass[0]; !c.HttpOnly || c.Path != "/unmask" || c.SameSite != http.SameSiteStrictMode || c.MaxAge <= 0 || strings.Contains(c.Value, testPagesPW) {
		t.Errorf("the pass: %+v", c)
	}
	if !e.judgedByOther(withCookies(pass)) {
		t.Error("the page's own call is not judged by the site it shows")
	}
	if rec := e.get(logo, withCookies(pass)); rec.Code != http.StatusOK || rec.Body.String() != "the other site's logo" {
		t.Errorf("the page's logo: %d", rec.Code)
	}
	// The pass opens no page.
	for _, p := range []string{otherPage, "/unmask/test/", "/unmask/test/force-captcha"} {
		if rec := e.get(p, withCookies(pass)); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s with the pass alone: %d", p, rec.Code)
		}
	}
	// Nor is it good on another host, made up, after its hour, or for another
	// password.
	exp, sig, _ := strings.Cut(pass[0].Value, ".")
	at, _ := strconv.ParseInt(exp, 10, 64)
	if left := time.Until(time.Unix(at, 0)); left <= 0 || left > time.Hour+time.Minute {
		t.Errorf("the pass is good for %v", left)
	}
	changed := func(v string) []*http.Cookie { return []*http.Cookie{{Name: pass[0].Name, Value: v}} }
	for name, v := range map[string]string{"later": strconv.FormatInt(at+3600, 10) + "." + sig, "earlier": strconv.FormatInt(time.Now().Unix()-10, 10) + "." + sig,
		"no signature": exp + ".", "nothing": "", "no expiry": "." + sig} {
		if e.judgedByOther(withCookies(changed(v))) {
			t.Errorf("a pass with %s is taken", name)
		}
	}
	if e.judgedByOther(withCookies(pass), atHost("shop.example.test")) {
		t.Error("the pass of one host is taken on another")
	}
	e.publish(true, "another-made-up-one", true)
	if e.judgedByOther(withCookies(pass)) {
		t.Error("the pass outlives the password")
	}

	// Without the choice of a site there is no page of one, and nobody is judged
	// by another.
	e.publish(true, testPagesPW, false)
	refused("no choice of a site", http.StatusNotFound, withPassword(testPagesPW), withCookies(pass))
	e.publish(true, "", false)
	refused("no choice of a site, no password", http.StatusNotFound)

	// Published without a password: as open as the operator made it.
	e.publish(true, "", true)
	if rec := e.get(otherPage); !showsOther(rec) || len(testPassOf(rec)) != 0 || !e.judgedByOther() {
		t.Errorf("open to everyone: %d, the other site's %v, judged by it %v", rec.Code, showsOther(rec), e.judgedByOther())
	}
}

// A password this host has only the mask of closes the pages: the mask is no
// password, and everybody knows it.
func TestTheTestPagesAreClosedBehindAMaskedPassword(t *testing.T) {
	const mask = "***REDACTED***"
	e := newTestPagesEnv(t)
	e.publish(true, mask, true)
	for _, p := range []string{"/unmask/test/", "/unmask/test/force-captcha", otherPage} {
		if rec := e.get(p, withPassword(mask)); rec.Code != http.StatusNotFound {
			t.Errorf("%s with the mask as the password: %d", p, rec.Code)
		}
	}
	if e.judgedByOther(withPassword(mask)) {
		t.Error("an answer with the mask as the password is judged by another site")
	}
}

// An admin session opens the page of any site, whatever is published: the
// admin's own test page and the settings previews are made of it.
func TestAnAdminOpensThePageOfAnySite(t *testing.T) {
	e := newTestPagesEnv(t)
	if _, err := e.h.UserRepo.Create(t.Context(), "boss", "boss-pass-2026", user.RoleAdmin); err != nil {
		t.Fatal(err)
	}
	session := loginAs(t, e.mux, "/unmask", "boss", "boss-pass-2026")
	for _, set := range []func(){func() {}, func() { e.publish(true, testPagesPW, false) }} {
		set()
		if rec := e.get(otherPage, withCookies(session)); !showsOther(rec) || len(testPassOf(rec)) != 0 {
			t.Errorf("the page: %d, the other site's %v", rec.Code, showsOther(rec))
		}
		if !e.judgedByOther(withCookies(session)) {
			t.Error("the page's call is not judged by the site it shows")
		}
	}
}

// Nothing of this is asked of the site's own visitors: the challenge page of
// the host they are on comes without a password, and so do its calls.
func TestVisitorsAreNotAskedForTheTestPagesPassword(t *testing.T) {
	e := newTestPagesEnv(t)
	answers := func() string {
		var b strings.Builder
		for _, c := range []struct{ method, path, body string }{
			{http.MethodGet, "/unmask/challenge/", ""},
			{http.MethodPost, "/unmask/api/verify", `{}`},
			{http.MethodPost, "/unmask/api/" + testPagesHost + "/verify", `{}`},
			{http.MethodGet, "/unmask/api/captcha/new", ""},
			{http.MethodGet, "/unmask/branding/logo", ""},
		} {
			rec := e.ask(c.method, c.path, c.body, nil)
			b.WriteString(c.path + " " + strconv.Itoa(rec.Code) + " " + rec.Header().Get("WWW-Authenticate") + "\n")
			if len(testPassOf(rec)) != 0 {
				t.Errorf("%s hands out a pass", c.path)
			}
		}
		return b.String()
	}
	before := answers()
	if !strings.HasPrefix(before, "/unmask/challenge/ 403 \n/unmask/api/verify 403 \n") {
		t.Fatalf("the host's own page: %s", before)
	}
	for _, choice := range []bool{true, false} {
		e.publish(true, testPagesPW, choice)
		if got := answers(); got != before {
			t.Errorf("with the test pages behind a password:\n%s\nwas\n%s", got, before)
		}
	}
}

// With the choice of a site off, the test page names no other site, neither in
// the picker nor in its source; with it on, those it offers.
func TestTheTestPageNamesOnlyTheSitesItOffers(t *testing.T) {
	e := newTestPagesEnv(t)
	off := settings.BrandingValues{Theme: "paper", Disabled: true}
	e.s.Branding.Sites["switched-off.example.test"] = off
	e.s.Branding.Sites[testPagesHost] = settings.BrandingValues{Theme: "cat"}
	e.publish(true, "", false)
	page := e.get("/unmask/test/").Body.String()
	if strings.Contains(page, testPagesOther) || strings.Contains(page, "switched-off.example.test") {
		t.Error("the page names a site it does not offer")
	}
	if !strings.Contains(page, `var SITE_CFG = {"":{"preset":"friendly","theme":"cat"}};`) {
		t.Error("the page does not say what the host it is on has set")
	}
	e.publish(true, "", true)
	page = e.get("/unmask/test/").Body.String()
	if !strings.Contains(page, `data-site="`+testPagesOther+`"`) || !strings.Contains(page, `"`+testPagesOther+`":{`) {
		t.Error("the page does not offer the site")
	}
	if strings.Contains(page, "switched-off.example.test") {
		t.Error("the page names a site whose settings are switched off, which it does not offer")
	}
}

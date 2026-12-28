package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// breakerHandler: a handler whose over-block breaker is tripped with
// auto_passthrough on -- the one state in which ServeChallenge hands out a pass
// cookie instead of a challenge.
func breakerHandler(t *testing.T) *Handler {
	t.Helper()
	h := newTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = true })
	h.overBlockTripped.Store(true)
	return h
}

// The breaker's pass-through must issue a PROPERLY-SIGNED _bv.  The native C
// plugin (and the Go /api/check verifier) check the HMAC and reject an unsigned
// sentinel, so the old "passthrough.0.c" placeholder re-challenged forever in
// native mode -- the web1-jp production loop where pass-through could not
// recover the site.
func TestServeChallenge_BreakerPassthroughIssuesVerifiableBV(t *testing.T) {
	h := breakerHandler(t)

	req := httptest.NewRequest("GET", "/unmask/challenge/", nil)
	req.Header.Set("X-Real-IP", "203.0.113.5")
	req.Header.Set("X-Original-Host", "shop.example.com")
	w := httptest.NewRecorder()

	h.ServeChallenge(w, req)

	res := w.Result()
	if res.StatusCode != http.StatusFound {
		t.Fatalf("breaker passthrough: want 302 redirect, got %d", res.StatusCode)
	}
	var bv string
	for _, c := range res.Cookies() {
		if c.Name == "_bv" {
			bv = c.Value
		}
	}
	if bv == "" {
		t.Fatal("breaker passthrough: no _bv cookie issued")
	}
	if bv == "passthrough.0.c" {
		t.Fatal("passthrough _bv is still the unsigned sentinel -> native plugin rejects -> loop")
	}
	// Must verify against the SAME ip+host the plugin folds into its HMAC, or
	// the cookie is rejected on the next request and the visitor loops.
	if !cookies.Verify(bv, h.cfg().Secret.BVSecret, "203.0.113.5", "shop.example.com", 604800, 1209600, 18) {
		t.Errorf("passthrough _bv %q does not verify (native plugin would reject -> loop)", bv)
	}
}

// The visitor the breaker lets through goes back to the page they asked for.
// Every dispatcher carries it as _orig (protect.inc's rewrite, the apache
// snippet); this branch read "orig" and sent everyone to /.
func TestServeChallenge_BreakerPassthroughReturnsToOrig(t *testing.T) {
	h := breakerHandler(t)

	for _, tc := range []struct{ orig, want string }{
		// read from the query string, so the value arrives decoded
		{"/wp-login.php?redirect_to=%2Fwp-admin%2F", "/wp-login.php?redirect_to=/wp-admin/"},
		{"/docs/", "/docs/"},
		// A client-supplied off-site target is never echoed into Location.
		{"//evil.example/", "/"},
		{"https://evil.example/x", "/"},
	} {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig="+tc.orig, nil)
		req.Header.Set("X-Real-IP", "203.0.113.6")
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		if got := w.Result().Header.Get("Location"); got != tc.want {
			t.Errorf("_orig=%q: Location = %q, want %q", tc.orig, got, tc.want)
		}
	}
}

// A form of this host the breaker lets through is sent again, as the form it
// is (307).  The 302 a page gets has the browser come back with a GET, and
// what was sent is lost.  A form from another site keeps the 302: the pass set
// here does not come along on it, and it would go round and round.
func TestServeChallenge_BreakerPassthroughSendsAFormAgain(t *testing.T) {
	h := breakerHandler(t)
	for _, tc := range []struct {
		name, method, referer string
		want                  int
	}{
		{"a form of this host", http.MethodPost, "https://shop.example.com/contact", http.StatusTemporaryRedirect},
		{"a form of another site", http.MethodPost, "https://pay.example.net/", http.StatusFound},
		{"a page", http.MethodGet, "https://shop.example.com/contact", http.StatusFound},
	} {
		req := httptest.NewRequest(tc.method, "/unmask/challenge/?_orig=%2Forder%3Fx%3D1", nil)
		req.Header.Set("X-Real-IP", "203.0.113.8")
		req.Header.Set("X-Original-Host", "shop.example.com")
		req.Header.Set("Referer", tc.referer)
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, req)
		if w.Code != tc.want || w.Header().Get("Location") != "/order?x=1" {
			t.Errorf("%s: status %d to %q, want %d to /order?x=1", tc.name, w.Code, w.Header().Get("Location"), tc.want)
		}
		if bv := setCookieNamed(w, "_bv"); !cookies.Verify(bv, h.cfg().Secret.BVSecret, "203.0.113.8", "shop.example.com", 604800, 1209600, 18) {
			t.Errorf("%s: no pass that verifies (%q)", tc.name, bv)
		}
	}
}

// Where nothing but a CAPTCHA lets the visitor in, the page is what they get
// while others are let through: nginx does not take the breaker's cookie there,
// and sent the browser back until it gave up.
func TestServeChallenge_BreakerPassthroughIsNoCaptcha(t *testing.T) {
	h := breakerHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Global.HeaderIntegrity, s.Global.HeaderIntegrityAction = true, settings.RateChallengeCaptchaOnly
	})
	for _, tc := range []struct {
		name     string
		mismatch string // the header check's word on the browser
		needs    string // whether the gate asks for a CAPTCHA
		want     int
	}{
		{"a page that a proof of work opens", "0", "0", http.StatusFound},
		{"a trap", "0", "1", http.StatusForbidden},
		{"the header check", "1", "0", http.StatusForbidden},
	} {
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?_orig=%2Fitem%3Fid%3D1", nil)
		req.Header.Set("X-Real-IP", "203.0.113.9")
		req.Header.Set("X-Original-Host", "shop.example.com")
		req.Header.Set("X-Original-URI", "/item?id=1")
		req.Header.Set("X-Header-Mismatch", tc.mismatch)
		req.Header.Set("X-Unmask-Needs-Captcha", tc.needs)
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		if w.Code != tc.want {
			t.Errorf("%s: status %d to %q, want %d", tc.name, w.Code, w.Header().Get("Location"), tc.want)
		} else if tc.want == http.StatusForbidden && !chainEndsInCaptcha(injectedString(t, w.Body.String(), "/*__CHMODE__*/")) {
			t.Errorf("%s: the page ends in no CAPTCHA", tc.name)
		}
	}
}

// Without the breaker nothing hands out a free cookie: the operator-facing
// pass-through switch is gone, so a plain challenge-route request is served the
// challenge.
func TestServeChallenge_NoFreeCookieWithoutTheBreaker(t *testing.T) {
	h := newTestHandler(t)
	req := httptest.NewRequest("GET", "/unmask/challenge/?_orig=/", nil)
	req.Header.Set("X-Real-IP", "203.0.113.7")
	w := httptest.NewRecorder()
	h.ServeChallenge(w, req)
	if w.Result().StatusCode == http.StatusFound {
		t.Fatal("the challenge route redirected without the breaker being tripped")
	}
	for _, c := range w.Result().Cookies() {
		if c.Name == "_bv" {
			t.Fatalf("a _bv was handed out without a solve: %q", c.Value)
		}
	}
}

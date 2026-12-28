package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// breakerHandler: a handler whose over-block breaker lets visitors through --
// the one state in which ServeChallenge hands out a pass cookie instead of a
// challenge.
func breakerHandler(t *testing.T) *Handler {
	t.Helper()
	return openBreaker(newTestHandler(t))
}

// openBreaker has h's breaker tripped, with auto_passthrough on, by visitors
// stuck at a proof of work.
func openBreaker(h *Handler) *Handler {
	h.updateSettingsInMemory(func(s *settings.Settings) { s.OverBlock.AutoPassthrough = true })
	h.overBlockTripped.Store(true)
	h.overBlockPassing.Store(true)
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

// A page that ends in a CAPTCHA is shown as ever while the breaker lets
// visitors through, whatever asks for the CAPTCHA.  Where the settings ask
// every visitor for one, nginx does not take the breaker's pass, and the
// browser went round until it gave up; elsewhere it does, and the pass was a
// way past the CAPTCHA.
func TestServeChallenge_BreakerLeavesACaptchaPageAsItIs(t *testing.T) {
	const (
		pow, captcha = settings.RateChallengePoWOnly, settings.RateChallengeCaptchaOnly
		both         = settings.RateChallengePoWThenCaptcha
		visitor      = "198.51.100.7"
	)
	members := func(s *settings.Settings) {
		s.Nginx.ProtectedPaths.Paths = []settings.ProtectedPath{{Path: "/members/", Mode: nginxconf.ProtectedModeCaptcha}}
	}
	refused := "/unmask/challenge/?_orig=%2Fmembers%2Fapi&_return=%2Fapp%2F"
	for _, c := range []struct {
		name   string
		set    func(*settings.Settings)
		visit  herdVisit
		status int
		chain  string // "" = let in
	}{
		{name: "a proof of work", status: http.StatusFound},
		{name: "a proof of work under a protected path", status: http.StatusFound,
			visit: herdVisit{header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModePoW}}},
		{name: "a rate limit's proof of work", visit: herdVisit{target: "/unmask/_rl/item/1"}, status: http.StatusFound,
			set: func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = pow }},
		{name: "the operating mode", visit: herdVisit{header: map[string]string{"X-Unmask-Needs-Captcha": "1"}}, status: http.StatusForbidden, chain: both},
		{name: "a protected path", visit: herdVisit{uri: "/members/", header: map[string]string{"X-Protected-Mode": nginxconf.ProtectedModeCaptcha}},
			status: http.StatusForbidden, chain: captcha, set: members},
		{name: "the page a refused call names, opened at its own address", visit: herdVisit{target: refused, uri: refused},
			status: http.StatusForbidden, chain: captcha, set: members},
		{name: "a rate limit", visit: herdVisit{target: "/unmask/_rl/item/1"}, status: http.StatusTooManyRequests, chain: both,
			set: func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = both }},
		{name: "a trap", visit: herdVisit{header: map[string]string{"X-Honeypot-Hit": "1"}}, status: http.StatusForbidden, chain: captcha,
			set: func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = captcha }},
		{name: "the header check", visit: herdVisit{header: map[string]string{"X-Header-Mismatch": "1"}}, status: http.StatusForbidden, chain: captcha,
			set: func(s *settings.Settings) {
				s.Global.HeaderIntegrity, s.Global.HeaderIntegrityAction = true, captcha
			}},
		{name: "a herd from a cloud", visit: herdVisit{ip: herdIP(100)}, status: http.StatusForbidden, chain: both},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := openBreaker(herdHandler(t, c.set))
			counted(h.CloudHerds, herdUA, 1, 60)
			if c.visit.ip == "" {
				c.visit.ip = visitor
			}
			w := c.visit.ask(h)
			chain := ""
			if strings.Contains(w.Body.String(), challengeMarker) {
				chain = injectedString(t, w.Body.String(), "/*__CHMODE__*/")
			}
			if w.Code != c.status || chain != c.chain || (setCookieNamed(w, "_bv") != "") != (c.chain == "") {
				t.Errorf("status %d, chain %q, a pass: %v; want %d, %q, %v", w.Code, chain, setCookieNamed(w, "_bv") != "", c.status, c.chain, c.chain == "")
			}
		})
	}
}

// Who brings the breaker's pass and is here all the same gets the page: nginx
// took this one for nothing and would not take the next.  It handed out another
// each time, and the browser went round.  So does who opened the page at its
// own address, as a script does whose call was refused.  A pass for another
// address is none here.
func TestServeChallenge_BreakerPassthroughInVainEndsInThePage(t *testing.T) {
	h := breakerHandler(t)
	ask := func(ip, uri, target, bv string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("X-Real-IP", ip)
		req.Header.Set("X-Original-Host", "shop.example.com")
		req.Header.Set("X-Original-URI", uri)
		if bv != "" {
			req.AddCookie(&http.Cookie{Name: "_bv", Value: bv})
		}
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		return w
	}
	const page, route, own = "/list?page=2", "/unmask/challenge/", "/unmask/challenge/?_orig=%2Fapi%2Flist&_return=%2Flist"
	w := ask("203.0.113.9", page, route, "")
	bv := setCookieNamed(w, "_bv")
	if w.Code != http.StatusFound || w.Header().Get("Location") != page || bv == "" {
		t.Fatalf("the first request: status %d to %q, pass %q; want 302 to %s with one", w.Code, w.Header().Get("Location"), bv, page)
	}
	for _, c := range []struct{ name, ip, uri, target string }{
		{"back at the page", "203.0.113.9", page, route},
		{"at the challenge's own address", "203.0.113.9", own, own},
	} {
		if w := ask(c.ip, c.uri, c.target, bv); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), challengeMarker) || setCookieNamed(w, "_bv") != "" {
			t.Errorf("%s with the pass: status %d to %q, another pass %q; want the challenge page", c.name, w.Code, w.Header().Get("Location"), setCookieNamed(w, "_bv"))
		}
	}
	if w := ask("203.0.113.10", page, route, bv); w.Code != http.StatusFound || setCookieNamed(w, "_bv") == "" {
		t.Errorf("from another address: status %d, want 302 with a pass of its own", w.Code)
	}

	// Behind a web filter each request leaves by another exit, and every pass
	// is for the last one.  The ninth gets the page, or the one after the
	// cookie is full.
	for _, c := range []struct{ keeps, tries int }{{0, passThroughTries}, {2, 2}} {
		h.updateSettingsInMemory(func(s *settings.Settings) { s.Rebind.MaxEntries = c.keeps })
		jar := ""
		for i := 0; i < c.tries+2; i++ {
			want := http.StatusFound
			if i >= c.tries {
				want = http.StatusForbidden
			}
			w := ask(fmt.Sprintf("198.51.100.%d", 20+i), page, route, jar)
			if w.Code != want {
				t.Errorf("a cookie of %d passes, request %d, each by another exit: status %d, want %d", c.keeps, i+1, w.Code, want)
			}
			if bv := setCookieNamed(w, "_bv"); bv != "" {
				jar = bv
			}
		}
	}
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Rebind.MaxEntries = 0 })
	// Passes from before that, and those of another kind, are of the addresses
	// of a visitor on the move.
	for _, c := range []struct {
		kind      string
		age, want int
	}{{"passthrough", 0, http.StatusForbidden}, {"passthrough", 60, http.StatusFound}, {"rebind", 0, http.StatusFound}} {
		old := make([]string, passThroughTries)
		for i := range old {
			old[i] = fmt.Sprintf("%d.%016x.%s", time.Now().Unix()-int64(c.age), i+1, c.kind)
		}
		if w := ask("198.51.100.40", page, route, strings.Join(old, "~")); w.Code != c.want {
			t.Errorf("%d passes (%s) for other addresses, %d s old: status %d, want %d", len(old), c.kind, c.age, w.Code, c.want)
		}
	}
}

// The breaker's pass is good at the address it was handed to.  Nobody solved
// anything for it, and it earns no credential that would carry it to others.
func TestIssueBVJ_NoneForTheBreakersPass(t *testing.T) {
	h := breakerHandler(t)
	const ip, host = "203.0.113.9", "shop.example.com"
	for _, c := range []struct {
		kind string
		want bool
	}{{"passthrough", false}, {"rebind", false}, {"pow", true}, {"captcha", true}} {
		req := httptest.NewRequest(http.MethodPost, "https://"+host+"/unmask/api/bvj", nil)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", ip)
		req.Header.Set("X-Original-Host", host)
		req.AddCookie(&http.Cookie{Name: "_bv", Value: cookies.IssueValueH(h.sigHash(), h.cfg().Secret.BVSecret, ip, host, c.kind)})
		w := httptest.NewRecorder()
		h.IssueBVJ(w, req)
		if got := setCookieNamed(w, "_bvj") != ""; w.Code != http.StatusOK || got != c.want {
			t.Errorf("a pass of kind %s: status %d, a credential %v; want 200, %v (%s)", c.kind, w.Code, got, c.want, w.Body.String())
		}
	}
}

// The operator looks at the page's design by ?_preview=1, or tries a test page,
// and gets it while the breaker lets visitors through.
func TestServeChallenge_BreakerPassthroughLeavesThePreview(t *testing.T) {
	h := breakerHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	for target, serve := range map[string]http.HandlerFunc{
		"/unmask/challenge/?_preview=1": h.ServeChallenge,
		"/unmask/test/force-pow":        h.ForcePoW,
	} {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		req.Header.Set("X-Real-IP", "203.0.113.11")
		w := httptest.NewRecorder()
		serve(w, req)
		if w.Code == http.StatusFound || !strings.Contains(w.Body.String(), challengeMarker) {
			t.Errorf("%s: status %d to %q, want the page", target, w.Code, w.Header().Get("Location"))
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

package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

var (
	pageThemeRe    = regexp.MustCompile(`theme: /\*__THEME__\*/"([^"]*)"`)
	bounceTargetRe = regexp.MustCompile(`var o=("(?:[^"\\]|\\.)*")`)
)

// bounceTargetOf is where the hand-over sends the visitor: the address its
// redirect names, or its page.
func bounceTargetOf(t *testing.T, w *httptest.ResponseRecorder) (to string) {
	t.Helper()
	if w.Code == http.StatusTemporaryRedirect {
		return w.Header().Get("Location")
	}
	m := bounceTargetRe.FindStringSubmatch(w.Body.String())
	if m == nil || json.Unmarshal([]byte(m[1]), &to) != nil {
		t.Fatalf("no hand-over page (%d): %.300s", w.Code, w.Body.String())
	}
	return to
}

// asked is a request as nginx's challenge route has it: target is what the
// daemon is asked for, original the address the visitor asked for.
func asked(method, target, original, dest string) *http.Request {
	r := httptest.NewRequest(method, "https://example.com"+target, nil)
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "https://example.com"+target, strings.NewReader("a=1"))
	}
	r.Host = "example.com"
	r.Header.Set("X-Real-IP", "203.0.113.5")
	r.Header.Set("User-Agent", hdrTestUA)
	r.Header.Set("X-Client-JA4", hdrTestJA4)
	r.Header.Set("X-Original-Host", "example.com")
	r.Header.Set("X-Original-URI", original)
	r.Header.Set("Sec-Fetch-Dest", dest)
	r.Header.Set("Accept", map[string]string{"document": "text/html"}[dest])
	return r
}

// withRoamingPass gives r the cookies of a visitor whose address has changed:
// the pass of the old one, and the hand-over's token.
func withRoamingPass(r *http.Request, lineage string) *http.Request {
	r.AddCookie(&http.Cookie{Name: "_bv", Value: "stale"})
	r.AddCookie(&http.Cookie{Name: "_bvj", Value: cookies.IssueJValue("test-secret", cookies.FingerprintHash(hdrTestJA4),
		cookies.FingerprintHash(hdrTestUA), lineage, 0, "example.com", "pow")})
	return r
}

func passHandler(t *testing.T) *Handler {
	h := newRebindTestHandler(t)
	h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret"}, Server: settings.Server{BasePath: "/unmask"}})
	return h
}

// The visitor's own query is on the challenge route behind _orig (nginx
// appends the page's arguments to the rewrite), and on the rate route as it
// was sent.  A page of the site that has an argument named like one of the
// challenge's switches is an ordinary page: its form is handed over in place
// and its challenge is the site's own, in the site's theme.
func TestAPagesOwnQueryIsNoSwitchOfTheChallenges(t *testing.T) {
	h := passHandler(t)
	for _, q := range []string{"_preview=1", "_test_ja4=1", "_force=x"} {
		page := "/cart?" + q
		if r := asked(http.MethodPost, "/unmask/challenge/?_orig="+url.QueryEscape("/cart"), "/cart", "document"); !h.rebindInPlaceEligible(r, "example.com") {
			t.Fatal("a plain page's form is not eligible; the test's premise is gone")
		}
		if r := asked(http.MethodPost, "/unmask/challenge/?_orig="+url.QueryEscape(page)+"&"+q, page, "document"); !h.rebindInPlaceEligible(r, "example.com") {
			t.Errorf("a form posted to %s is not handed over in place: the page's own argument was read as the challenge's", page)
		}
		if r := asked(http.MethodPost, "/unmask/challenge/?"+q, "/unmask/challenge/?"+q, "document"); h.rebindInPlaceEligible(r, "example.com") {
			t.Errorf("?%s said to the challenge page itself is not its switch any more", q)
		}
	}

	serve := func(target, original string) string {
		w := httptest.NewRecorder()
		h.ServeChallenge(w, asked(http.MethodGet, target, original, "document"))
		return w.Body.String()
	}
	theme := func(page string) string {
		m := pageThemeRe.FindStringSubmatch(page)
		if m == nil {
			t.Fatal("the page names no theme")
		}
		return m[1]
	}
	plain := theme(serve("/unmask/challenge/?_orig=%2Flist", "/list"))
	other := "dark"
	if plain == other {
		other = "light"
	}
	if got := theme(serve("/unmask/challenge/?theme="+other, "/unmask/challenge/?theme="+other)); got != other {
		t.Fatalf("the preview's ?theme=%s shows %q; the test's premise is gone", other, got)
	}
	for target, original := range map[string]string{
		"/unmask/challenge/?_orig=" + url.QueryEscape("/list?theme="+other) + "&theme=" + other: "/list?theme=" + other,
		"/unmask/_rl/list?theme=" + other: "/list?theme=" + other,
	} {
		if got := theme(serve(target, original)); got != plain {
			t.Errorf("%s: the challenge is in the theme %q its page's own argument names, want the site's %q", original, got, plain)
		}
	}
}

// The JSON answer says "redirect the visitor to challenge_url".  The way back
// from there is the page the call was made from: it named the call's address
// only, which challenge.js does not take for a page (everyone ended on the
// top page) and the hand-over of a visitor whose address had changed did (the
// call's answer filled the tab).
func TestTheChallengeURLLeadsBackToThePage(t *testing.T) {
	h := passHandler(t)
	const page = "/orders?tab=new&q=a%26b"
	challengeURL := func(referer string) *url.URL {
		r := asked(http.MethodGet, "/unmask/challenge/", "/api/items?page=2", "empty")
		r.Header.Set("Referer", referer)
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		var out struct {
			ChallengeURL string `json:"challenge_url"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("a fetch got no JSON (%d): %.200s", w.Code, w.Body.String())
		}
		u, err := url.Parse(out.ChallengeURL)
		if err != nil || u.Path != "/unmask/challenge/" {
			t.Fatalf("challenge_url %q: %v", out.ChallengeURL, err)
		}
		return u
	}
	u := challengeURL("https://example.com" + page)
	if got := u.Query().Get("_return"); got != page {
		t.Errorf("challenge_url leads back to %q, the call was made from %q", got, page)
	}
	if got := u.Query().Get("_orig"); got != "/api/items?page=2" {
		t.Errorf("challenge_url names %q as what was refused", got)
	}
	if got := challengeURL("https://elsewhere.example/x").Query(); got.Has("_return") {
		t.Errorf("a page of another site is where challenge_url leads back to: %v", got)
	}

	// Opened by a visitor whose address has changed: handed over at once.
	for i, c := range []struct{ ret, want string }{
		{"&_return=" + url.QueryEscape(page), page},
		{"", "/"},
		{"&_return=" + url.QueryEscape("//elsewhere.example/x"), "/"},
		{"&_return=" + url.QueryEscape("/unmask/challenge/?_orig=%2F"), "/"},
	} {
		target := "/unmask/challenge/?_orig=" + url.QueryEscape("/api/items?page=2") + c.ret
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, withRoamingPass(asked(http.MethodGet, target, target, "document"), "linchurl"+string(rune('a'+i))+"00000000000000"))
		if mode := w.Header().Get("X-Unmask-Mode"); mode != "rebind" {
			t.Fatalf("%s was not handed over (mode %q, status %d)", target, mode, w.Code)
		}
		if to := bounceTargetOf(t, w); to != c.want {
			t.Errorf("%s hands the visitor over to %q, want %q", target, to, c.want)
		}
	}

	// A page asked for is handed over to itself, as before.
	w := httptest.NewRecorder()
	h.ServeChallengeOrJSON(w, withRoamingPass(asked(http.MethodGet, "/unmask/challenge/?_orig="+url.QueryEscape(page), page, "document"), "linpage00000000000000000"))
	if to := bounceTargetOf(t, w); to != page {
		t.Errorf("a page asked for at its own address is handed over to %q, want %q", to, page)
	}
}

// A call that nothing but a CAPTCHA lets in names a page that ends in one.
// nginx asks for the CAPTCHA by the call's own address, a trap's or one of a
// custom rule's.  The page behind challenge_url is asked for at another and ran
// the site's proof of work: the visitor solved it, the page called again and
// was refused again, for good.
func TestTheChallengeURLAsksForWhatTheCallNeeds(t *testing.T) {
	h := passHandler(t)
	s := h.snapshotSettings()
	s.Global.KnownBrowserAction, s.Global.UnknownUAAction = settings.RateChallengePoWOnly, settings.RateChallengePoWOnly
	s.Global.HeaderIntegrity, s.Global.HeaderIntegrityAction = true, settings.RateChallengeCaptchaOnly
	s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/api/export", Action: settings.RateChallengeCaptchaOnly}}
	h.SetSettings(s)
	// open is the chain of the page at an address of the challenge's own, or of
	// one it is served in place of ("" where the visitor was handed on).
	open := func(target, original string, roaming bool) string {
		t.Helper()
		r := asked(http.MethodGet, target, original, "document")
		r.Header.Set("X-Unmask-Needs-Captcha", "0")
		if roaming {
			withRoamingPass(r, "linneed00000000000000000")
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		if w.Header().Get("X-Unmask-Mode") == "rebind" {
			return ""
		}
		return injectedString(t, w.Body.String(), "/*__CHMODE__*/")
	}
	trap := map[string]string{"X-Honeypot-Hit": "1", "X-Unmask-Needs-Captcha": "1"}
	var needs string
	for _, c := range []struct {
		what, call string
		nginx      map[string]string // what it says of the call
		captcha    bool
	}{
		{"a trap", "/api/export", trap, true},
		{"a trap whose match is behind the cut", "/api/items?q=" + strings.Repeat("a", 250) + "&id=1+union+select+1", trap, true},
		{"a path of a custom rule", "/api/items", map[string]string{"X-Unmask-Rule-Action": "captcha_only", "X-Unmask-Needs-Captcha": "1"}, true},
		{"a check of the browser", "/api/items", map[string]string{"X-Header-Mismatch": "1", "X-Unmask-Needs-Captcha": "0"}, true},
		{"a call that a proof of work lets in", "/api/items", map[string]string{"X-Unmask-Needs-Captcha": "0"}, false},
	} {
		r := asked(http.MethodGet, "/unmask/challenge/", c.call, "empty")
		for k, v := range c.nginx {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		var out struct {
			ChallengeURL string `json:"challenge_url"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || out.ChallengeURL == "" {
			t.Fatalf("%s: a fetch got no JSON (%d, %v): %.200s", c.what, w.Code, err, w.Body.String())
		}
		if chain := open(out.ChallengeURL, out.ChallengeURL, false); chainEndsInCaptcha(chain) != c.captcha {
			t.Errorf("%s: %s runs %q, want a CAPTCHA at the end: %v", c.what, out.ChallengeURL, chain, c.captcha)
		}
		if c.captcha {
			needs = out.ChallengeURL
		}
	}

	// Nor is a pass of another address handed over there: the call takes none
	// that was.
	if chain := open(needs, needs, true); !chainEndsInCaptcha(chain) {
		t.Errorf("%s, opened from a new address: %q, want the CAPTCHA (\"\": handed over)", needs, chain)
	}
	// A page with an argument of that name is a page like any other.
	const page = "/list?_need=captcha"
	if chain := open("/unmask/challenge/?_orig="+url.QueryEscape(page)+"&_need=captcha", page, false); chain != settings.RateChallengePoWOnly {
		t.Errorf("%s: the challenge runs %q, as its own argument says, want %q", page, chain, settings.RateChallengePoWOnly)
	}
}

// Chromium sends a WebSocket handshake with no Sec-Fetch-* header and no
// Accept, and nginx does not pass its Upgrade on.  It was answered as a page:
// a hand-over spent on an answer whose cookies the browser drops, and with no
// pass one challenge "served" for every time the page connected again.
func TestAWebSocketHandshakeIsNoPage(t *testing.T) {
	for _, roaming := range []bool{true, false} {
		h := passHandler(t)
		r := asked(http.MethodGet, "/unmask/challenge/?_orig=%2Flive", "/live", "")
		r.Header.Del("Sec-Fetch-Dest")
		r.Header.Del("Accept")
		r.Header.Set("Sec-WebSocket-Version", "13")
		r.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
		if roaming {
			withRoamingPass(r, "linsocket00000000000000")
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		if w.Header().Get("X-Unmask-Mode") == "rebind" || strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") {
			t.Errorf("roaming pass %v: the handshake got %d, %q, mode %q: a page, for a client that shows none",
				roaming, w.Code, w.Header().Get("Content-Type"), w.Header().Get("X-Unmask-Mode"))
		}
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A country default that ends in a CAPTCHA, and a visitor the country
// database does not place.  nginx's geo block lists only the ranges of the
// countries a rule names, so that visitor takes the default and the gate asks
// for a CAPTCHA-grade pass.  The daemon resolved no country, asked nothing,
// and served the posture's proof of work: the gate refused the pass it minted
// and sent the visitor back to the same page, for good.  server.inc now hands
// over the gate's own answer (X-Unmask-Needs-Captcha), and the page ends in a
// CAPTCHA when it says so.
func TestServeMeetsTheGatesGradeForAnUnplacedAddress(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "198.51.100.20:JP,192.0.2.5:US")
	h := newTestHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Global.KnownBrowserAction = settings.RateChallengePoWOnly
	cur.Global.UnknownUAAction = settings.RateChallengePoWOnly
	// Japan passes, every other country gets a CAPTCHA.
	cur.Nginx.Geo = settings.GeoConfig{
		DefaultAction: settings.RateChallengeCaptchaOnly,
		Rules:         []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}},
	}
	h.SetSettings(cur)

	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	serve := func(visitor, gate string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?u=%2F", nil)
		req.Header.Set("User-Agent", ua)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Real-IP", visitor)
		if gate != "" {
			req.Header.Set("X-Unmask-Needs-Captcha", gate)
		}
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, req)
		return injectedString(t, rr.Body.String(), "/*__CHMODE__*/")
	}

	// The address the database does not place, with the gate asking.
	if got := serve("203.0.113.77", "1"); !chainEndsInCaptcha(got) {
		t.Errorf("an unplaced address the gate asks a CAPTCHA of was served %q -- a pass the gate refuses", got)
	}
	// A placed country no rule names: the daemon finds the default itself.
	if got := serve("192.0.2.5", ""); !chainEndsInCaptcha(got) {
		t.Errorf("a country under the default was served %q", got)
	}
	// The gate's answer raises a chain only: Japan keeps the posture's
	// proof of work when the gate asks for nothing more.
	if got := serve("198.51.100.20", "0"); got != settings.RateChallengePoWOnly {
		t.Errorf("a country set to pass, the gate asking nothing: served %q, want %q", got, settings.RateChallengePoWOnly)
	}
}

// The re-bind half of the same disagreement: carrying a solve onto a new
// address for a request the gate asks a CAPTCHA of mints a pass the gate
// refuses, and the challenge route re-binds it again.  That holds of a solve
// that was a CAPTCHA as well: $bv_pass_ok takes the kind "captcha" there and
// no other, and a visitor who had solved one went round ten times -- the
// hour's budget -- before the CAPTCHA was shown.  When the gate says it asks
// for one, nobody is re-bound.
func TestRebindHonoursTheGatesGrade(t *testing.T) {
	now := time.Now().Unix()
	rebind := func(grade, gate string) bool {
		t.Helper()
		h := expiryHandler(t, settings.ChallengeValues{})
		req := httptest.NewRequest(http.MethodGet, "https://example.com/unmask/challenge/", nil)
		req.Host = expiryHost
		req.Header.Set("X-Real-IP", expiryAddr)
		req.Header.Set("User-Agent", expiryUA)
		req.Header.Set("X-Client-JA4", expiryJA4)
		if gate != "" {
			req.Header.Set("X-Unmask-Needs-Captcha", gate)
		}
		req.AddCookie(&http.Cookie{Name: "_bvj", Value: expiryBVJ(now-day, grade, expiryUA)})
		return h.tryRebind(httptest.NewRecorder(), req, "default", "bt-test")
	}
	if !rebind("pow", "") {
		t.Fatal("precondition: a proof-of-work lineage should roam where nothing asks for a CAPTCHA")
	}
	if rebind("pow", "1") {
		t.Error("a proof-of-work lineage was re-bound for a request the gate asks a CAPTCHA of")
	}
	if rebind("captcha", "1") {
		t.Error("a CAPTCHA lineage was re-bound for a request whose gate takes no re-bound pass")
	}
	if !rebind("captcha", "") {
		t.Error("a CAPTCHA lineage no longer roams where nothing asks for a CAPTCHA")
	}
}

// The tiers that judge the browser ask for their CAPTCHA by themselves, and
// the gate's answer does not say so.  A visitor who had solved one was handed
// a pass there, sent back, and shown the CAPTCHA on the second try: the
// budget was one less, and the log said they had been let on.
func TestRebindHonoursTheTiersGrade(t *testing.T) {
	const oldUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/100.0.0.0 Safari/537.36"
	for name, tier := range map[string]struct {
		ua     string
		hdr    string // what nginx says of the request
		value  string
		config func(g *settings.GlobalConfig, action string)
	}{
		"a stale browser": {ua: oldUA, config: func(g *settings.GlobalConfig, action string) {
			g.StaleBrowserChallenge, g.CurrentChromeMajor, g.StaleBrowserAction = true, 150, action
		}},
		"the header check": {ua: expiryUA, hdr: "X-Header-Mismatch", value: "1", config: func(g *settings.GlobalConfig, action string) {
			g.HeaderIntegrity, g.HeaderIntegrityAction = true, action
		}},
		"the UA-TLS check": {ua: expiryUA, hdr: "X-UA-TLS-Mismatch", value: "family", config: func(g *settings.GlobalConfig, action string) {
			g.UATLSConsistencyAction = action
		}},
	} {
		roams := func(action string, fires bool) bool {
			h := newRebindTestHandler(t)
			s := settings.Settings{Secret: settings.Secret{BVSecret: expirySecret}}
			tier.config(&s.Global, action)
			h.SetSettings(s)
			ua := tier.ua
			if !fires && tier.hdr == "" {
				ua = strings.Replace(ua, "Chrome/100.", "Chrome/150.", 1)
			}
			req := httptest.NewRequest(http.MethodGet, "https://example.com/unmask/challenge/", nil)
			req.Host = expiryHost
			req.Header.Set("X-Real-IP", expiryAddr)
			req.Header.Set("User-Agent", ua)
			req.Header.Set("X-Client-JA4", expiryJA4)
			if fires && tier.hdr != "" {
				req.Header.Set(tier.hdr, tier.value)
			}
			req.AddCookie(&http.Cookie{Name: "_bvj", Value: expiryBVJ(time.Now().Unix()-day, "captcha", ua)})
			return h.tryRebind(httptest.NewRecorder(), req, "default", "bt-test")
		}
		for _, action := range []string{settings.RateChallengeCaptchaOnly, settings.RateChallengePoWThenCaptcha} {
			if roams(action, true) {
				t.Errorf("%s, %s: handed a pass the tier does not take", name, action)
			}
		}
		if !roams(settings.RateChallengePoWOnly, true) {
			t.Errorf("%s with the proof of work alone: no longer handed the pass it takes", name)
		}
		if !roams(settings.RateChallengeCaptchaOnly, false) {
			t.Errorf("%s says nothing of the request: no longer handed a pass", name)
		}
	}
}

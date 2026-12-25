package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// "deny" as the action of the Operating mode, of a trap or of the
// stale-browser tier refuses, whichever nginx configuration sends the request:
// the present one names the refusal itself (/unmask/_deny), and one from before
// the setting sends the request to the challenge.  The page had no answer to
// "deny" but the proof of work, and whoever solved that was let in.
func TestADenyOfTheGateIsNoChallenge(t *testing.T) {
	pinBrowserBaselines(t)
	h := newTestHandler(t)
	browser, old := chromeUA(strconv.Itoa(testCurChrome)), chromeUA("120")
	const deny = settings.RateChallengeDeny
	posture := func(s *settings.Settings) {
		s.Global.KnownBrowserAction, s.Global.UnknownUAAction = deny, deny
	}
	traps := func(s *settings.Settings) {
		s.Nginx.Honeypot.URLs = []settings.HoneypotURL{
			{Path: `^/trap-no`, Title: "the one that denies", Action: deny},
			{Path: `^/trap-yes`, Title: "the one that asks", Action: settings.RateChallengeCaptchaOnly},
		}
	}
	stale := func(s *settings.Settings) {
		s.Global.StaleBrowserChallenge, s.Global.StaleBrowserAction = true, deny
	}
	prints := func(tab string) func(*settings.Settings) {
		return func(s *settings.Settings) {
			s.RateLimit.Default.ChallengeMode = deny
			s.Nginx.JA4Verdicts.DefaultAction = tab
			s.Nginx.JA4Verdicts.Extra = []settings.JA4VerdictExtraRule{{Pattern: "t13d9999h2_", Verdict: "bot_mine", Action: "bot"}}
		}
	}
	bot := map[string]string{"X-JA4-Action": "bot", "X-Client-JA4": "t13d9999h2_0000"}
	watched := func(set func(*settings.Settings)) func(*settings.Settings) {
		return func(s *settings.Settings) {
			set(s)
			s.Challenge.Sites = map[string]settings.ChallengeValues{"shop.example.com": {ObserveOnly: settings.BoolPtr(true)}}
		}
	}
	listed := func(s *settings.Settings) {
		s.Nginx.ChallengeTargets.Extra, s.Nginx.ChallengeTargets.ExtraAction = []string{"acme-fetcher"}, []string{deny}
	}
	// An install that reviews what an upgrade tightens, and has not yet.
	waiting := func(set func(*settings.Settings)) func(*settings.Settings) {
		return func(s *settings.Settings) {
			set(s)
			s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
		}
	}
	hit := map[string]string{"X-Honeypot-Hit": "1"}
	for i, c := range []struct {
		what    string
		set     func(*settings.Settings)
		uri, ua string
		headers map[string]string
		reason  string // of the refusal, or of the challenge
		rule    string // behind the refusal; "" with a challenge
	}{
		{"nothing denies", nil, "/list?page=3", browser, nil, "none", ""},
		{"the operating mode does: a browser", posture, "/list?page=3", browser, nil, "posture_deny", "known_browser"},
		{"another client", posture, "/list", "acme-monitor/1.0", nil, "posture_deny", "unknown_ua"},
		{"a bot's fingerprint is no way out of it", posture, "/list", browser, map[string]string{"X-JA4-Action": "bot"}, "posture_deny", "known_browser"},
		{"a protected path decides for itself", posture, "/office/", browser, map[string]string{"X-Protected-Mode": "captcha"}, "protected", ""},
		{"a custom rule", posture, "/list", browser, map[string]string{"X-Unmask-Rule-Action": "captcha_only"}, "custom_rule", ""},
		{"a row of the User-Agent list", func(s *settings.Settings) {
			posture(s)
			s.Nginx.ChallengeTargets.Extra = []string{"acme-fetcher"}
		}, "/list", "acme-fetcher/1.0", nil, "ua_target", ""},
		{"a crawler's name is exempt", posture, "/list", "acme-monitor/1.0", map[string]string{"X-Unmask-Named-Rescue": "1"}, "none", ""},
		{"nginx has judged the request and let it come", posture, "/list", browser, map[string]string{"X-Unmask-Refusal": "no"}, "none", ""},
		{"a trap that denies", traps, "/trap-no.php", browser, hit, "honeypot_deny", "the one that denies"},
		{"and one that asks", traps, "/trap-yes.php", browser, hit, "honeypot", ""},
		{"the one that denies, on a protected path", traps, "/trap-no.php", browser, map[string]string{"X-Honeypot-Hit": "1", "X-Protected-Mode": "captcha"}, "protected", ""},
		{"a crawler's name does not get through a trap", traps, "/trap-no.php", browser, map[string]string{"X-Honeypot-Hit": "1", "X-Unmask-Named-Rescue": "1"}, "honeypot_deny", "the one that denies"},
		{"an old browser", stale, "/list", old, nil, "stale_deny", "chrome 120"},
		{"on a protected path too", stale, "/office/", old, map[string]string{"X-Protected-Mode": "captcha"}, "stale_deny", "chrome 120"},
		{"and a current one", stale, "/list", browser, nil, "none", ""},
		{"a denied row of the User-Agent list", listed, "/list", "acme-fetcher/1.0", nil, "ua_deny", ""},
		{"a bot's fingerprint that inherits a deny, where it would be challenged", prints(""), "/list", browser, bot, "ja4_deny", "bot_mine"},
		{"and one whose tab asks", prints(settings.RateChallengeCaptchaOnly), "/list", browser, bot, "ja4_bot", ""},
		// nginx still challenges, not having been told of the monitor mode.
		{"the operating mode, on a site in monitor mode", watched(posture), "/list", browser, nil, "none", ""},
		{"a trap there", watched(traps), "/trap-no.php", browser, hit, "honeypot", ""},
		{"an old browser there", watched(stale), "/list", old, nil, "stale", ""},
		{"a denied row there", watched(listed), "/list", "acme-fetcher/1.0", nil, "ua_target", ""},
		{"a fingerprint there", watched(prints("")), "/list", browser, bot, "ja4_bot", ""},
		// As before the upgrade, until it is reviewed.
		{"the operating mode, waiting for the review", waiting(posture), "/list", browser, nil, "none", ""},
		{"a trap that waits", waiting(traps), "/trap-no.php", browser, hit, "honeypot", ""},
		{"an old browser, waiting", waiting(stale), "/list", old, nil, "stale", ""},
		{"a fingerprint that inherits, waiting", waiting(prints("")), "/list", browser, bot, "ja4_bot", ""},
		{"a fingerprint of its own deny waits for nothing", waiting(prints(deny)), "/list", browser, bot, "ja4_deny", "bot_mine"},
		{"nor does a denied row of the User-Agent list", waiting(listed), "/list", "acme-fetcher/1.0", nil, "ua_deny", ""},
	} {
		var s settings.Settings
		s.Server.BasePath = "/unmask"
		s.Global.KnownBrowserAction, s.Global.UnknownUAAction = "pow_only", "pow_only"
		if c.set != nil {
			c.set(&s)
		}
		h.SetSettings(s)
		refused := strings.HasSuffix(c.reason, "_deny")
		for j, dest := range []string{"document", "empty"} {
			ip := "203.0.113." + strconv.Itoa(1+2*i+j)
			r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/challenge/", nil)
			r.RemoteAddr = "127.0.0.1:1234"
			r.Header.Set("X-Real-IP", ip)
			r.Header.Set("X-Original-Host", "shop.example.com")
			r.Header.Set("X-Original-URI", c.uri)
			r.Header.Set("User-Agent", c.ua)
			r.Header.Set("Sec-Fetch-Dest", dest)
			r.Header.Set("Accept", map[string]string{"document": "text/html", "empty": "*/*"}[dest])
			for k, v := range c.headers {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeChallengeOrJSON(w, r)
			if w.Code != http.StatusForbidden {
				t.Errorf("%s (%s): status %d", c.what, dest, w.Code)
			}
			if dest == "document" {
				page := pageReasonRe.FindStringSubmatch(w.Body.String())
				if refused != (page == nil) || page != nil && page[1] != c.reason {
					t.Errorf("%s: the page says %q, want refused=%v %q", c.what, page, refused, c.reason)
				}
			} else {
				var out struct{ Error, Reason string }
				if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
					t.Fatalf("%s: no JSON: %.200s", c.what, w.Body.String())
				}
				if want := map[bool]string{true: "blocked", false: "challenge_required"}[refused]; out.Error != want || out.Reason != c.reason {
					t.Errorf("%s: a fetch is told %q %q, want %q %q", c.what, out.Error, out.Reason, want, c.reason)
				}
			}
			if !refused {
				continue
			}
			var got struct {
				Reason string `json:"force_reason"`
				Rule   string `json:"deny_rule"`
				Path   string `json:"orig_path"`
				Deny   int    `json:"deny"`
			}
			waitFor(t, "the record", 5*time.Second, func() bool {
				var raw string
				err := h.DB.QueryRowContext(context.Background(), `SELECT payload_json FROM unmask_event WHERE phase = 'serve' AND ip_address = ?`, events.PackIP(ip)).Scan(&raw)
				return err == nil && json.Unmarshal([]byte(raw), &got) == nil
			})
			if got.Reason != c.reason || got.Rule != c.rule || got.Path != c.uri || got.Deny != 1 {
				t.Errorf("%s (%s): recorded %+v, want %s by %q for %s", c.what, dest, got, c.reason, c.rule, c.uri)
			}
		}
	}
}

// The gate refuses with the address the visitor asked for, not the one a
// site's try_files had made of it by then, and the record says so.
func TestARefusalOfTheGateIsRecordedWithWhatWasAskedFor(t *testing.T) {
	h := newTestHandler(t)
	r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/_deny/list?q=/list&page=3", nil)
	r.RemoteAddr = "127.0.0.1:1234"
	r.Header.Set("X-Real-IP", "203.0.113.7")
	r.Header.Set("X-Original-URI", "/list?page=3")
	r.Header.Set("X-Unmask-Refusal", "posture")
	r.Header.Set("User-Agent", pageTestUA)
	r.Header.Set("Sec-Fetch-Dest", "document")
	w := httptest.NewRecorder()
	h.ServeAxisDeny(w, r)
	if w.Code != http.StatusForbidden || pageReasonRe.MatchString(w.Body.String()) {
		t.Fatalf("status %d, and a challenge page: %v", w.Code, pageReasonRe.MatchString(w.Body.String()))
	}
	var got map[string]any
	waitFor(t, "the record", 5*time.Second, func() bool {
		var raw string
		err := h.DB.QueryRowContext(context.Background(), `SELECT payload_json FROM unmask_event WHERE phase = 'serve' AND ip_address = ?`, events.PackIP("203.0.113.7")).Scan(&raw)
		return err == nil && json.Unmarshal([]byte(raw), &got) == nil
	})
	if got["orig_path"] != "/list?page=3" || got["force_reason"] != "posture_deny" || got["deny_rule"] != "known_browser" {
		t.Errorf("recorded %v", got)
	}
}

// The operator's own looks at the challenge -- a theme's preview, the forced
// chains of the test links -- show it with a deny in force.
func TestAPreviewShowsTheChallengeUnderADeny(t *testing.T) {
	h := newTestHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Global.KnownBrowserAction = settings.RateChallengeDeny
	h.SetSettings(s)
	for _, query := range []string{"?_preview=1", "?_test_ja4=1"} {
		r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/challenge/"+query, nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Real-IP", "203.0.113.7")
		r.Header.Set("User-Agent", pageTestUA)
		r.Header.Set("Sec-Fetch-Dest", "document")
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		if !pageReasonRe.MatchString(w.Body.String()) {
			t.Errorf("%s: no challenge page (status %d)", query, w.Code)
		}
	}
}

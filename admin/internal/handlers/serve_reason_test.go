package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const pageTestUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"

var pageReasonRe = regexp.MustCompile(`force_reason: /\*__CAPTCHA_FORCE__\*/"([^"]*)"`)

// A fetch refused is told the reason the page would be served under.  The JSON
// answer had its own, shorter list: a protected path in two of its three modes,
// a custom rule, a UA rule and each of the header, stale-browser and country
// axes read "none" there, and in the record of it.
func TestTheJSONAnswerNamesThePagesReason(t *testing.T) {
	for _, c := range []struct {
		name, uri string
		set       func(*settings.Settings)
		header    [2]string
		ua        string
		want      string
	}{
		{name: "nothing named itself", uri: "/list", want: "none"},
		{name: "protected, its own mode", uri: "/admin/save", header: [2]string{"X-Protected-Mode", nginxconf.ProtectedModePoWThenCaptcha}, want: "protected"},
		{name: "protected, CAPTCHA", uri: "/admin/save", header: [2]string{"X-Protected-Mode", nginxconf.ProtectedModeCaptcha}, want: "protected"},
		{name: "protected, not said by nginx", uri: "/office/save", want: "protected", set: func(s *settings.Settings) {
			s.Nginx.ProtectedPaths.Paths = []settings.ProtectedPath{{Path: "^/office/"}}
		}},
		{name: "a custom rule", uri: "/list", header: [2]string{"X-Unmask-Rule-Action", settings.RateChallengeCaptchaOnly}, want: "custom_rule"},
		{name: "a UA rule", uri: "/list", ua: "acme-fetcher/1.0", want: "ua_target", set: func(s *settings.Settings) {
			s.Nginx.ChallengeTargets.Extra = []string{"acme-fetcher"}
		}},
		{name: "the rate path", uri: "/unmask/_rl/list", want: "rate_limit"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newTestHandler(t)
			s := *h.cfg()
			s.Server.BasePath = "/unmask"
			if c.set != nil {
				c.set(&s)
			}
			h.SetSettings(s)
			ask := func(dest, accept string) *httptest.ResponseRecorder {
				target := "/unmask/challenge/"
				if strings.HasPrefix(c.uri, "/unmask/_rl/") {
					target = c.uri
				}
				r := httptest.NewRequest(http.MethodGet, "http://shop.example.com"+target, nil)
				r.RemoteAddr = "127.0.0.1:1234"
				r.Header.Set("X-Real-IP", "203.0.113.7")
				r.Header.Set("X-Original-Host", "shop.example.com")
				r.Header.Set("X-Original-URI", strings.TrimPrefix(c.uri, "/unmask/_rl"))
				r.Header.Set("Sec-Fetch-Dest", dest)
				r.Header.Set("Accept", accept)
				r.Header.Set("User-Agent", pageTestUA)
				if c.ua != "" {
					r.Header.Set("User-Agent", c.ua)
				}
				if c.header[0] != "" {
					r.Header.Set(c.header[0], c.header[1])
				}
				w := httptest.NewRecorder()
				h.ServeChallengeOrJSON(w, r)
				return w
			}
			var out struct {
				Reason string `json:"reason"`
			}
			w := ask("empty", "*/*")
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatalf("a fetch got no JSON (%d): %.200s", w.Code, w.Body.String())
			}
			page := pageReasonRe.FindStringSubmatch(ask("document", "text/html").Body.String())
			if page == nil {
				t.Fatal("a navigation got no challenge page")
			}
			if out.Reason != c.want || page[1] != c.want {
				t.Errorf("the JSON answer says %q and the page %q, want %q from both", out.Reason, page[1], c.want)
			}
		})
	}
}

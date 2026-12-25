package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// nginx sends a request over a limit to the rate route and does not say which
// limit, so the daemon works out which could have counted it.  A country's or
// a network's rate does not count a request on the filter's exempt paths, nor
// does it have one of a row that lets its visitors pass, unless the row names
// it.  Answered with that rule's action all the same, a feed reader that was
// over the ordinary limit was denied by the rule its feed is exempt from.
func TestOverTheLimitOnAPathTheFilterLetsPass(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "203.0.113.10:BR:16509,198.51.100.20:JP:64501")
	const host, cloud, home = "shop.example.com", "203.0.113.10", "198.51.100.20"
	sixty := 60
	feeds := []settings.BypassPath{{Path: "^/feed/"}, {Path: "^/news/", Site: "blog.example.com"}, {Path: "^/old$", Disabled: true}}
	deny := settings.GeoConfig{ExemptPaths: feeds, Rules: []settings.GeoRule{
		{Country: "BR", Action: settings.GeoActionDeny, RatePerMin: &sixty, Enabled: true}}}
	denyNet := settings.AsnConfig{ExemptPaths: feeds, Rules: []settings.AsnRule{
		{ASN: 16509, Action: settings.GeoActionDeny, RatePerMin: &sixty, Enabled: true}}}
	skipping := settings.GeoConfig{DefaultRatePerMin: 60, Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}}}
	skippingNet := settings.AsnConfig{DefaultRatePerMin: 60, DefaultRuleAction: settings.GeoActionSkip, Rules: []settings.AsnRule{{ASN: 64501, Enabled: true}}}

	for _, c := range []struct {
		what       string
		geo        settings.GeoConfig
		asn        settings.AsnConfig
		from, path string // the path on the rate route, as nginx routes the request by
		sent       string // the request line's; "" = the same
		error      string // no pass: whose answer
		reason     string // with a pass: whose limit it was
	}{
		{"a country's rule", deny, settings.AsnConfig{}, cloud, "/shop/", "", "rate_limited", "rate_limit"},
		{"a country's rule, an exempt path", deny, settings.AsnConfig{}, cloud, "/feed/all.xml", "", "challenge_required", "reuse_limit"},
		{"the same, asked with a query", deny, settings.AsnConfig{}, cloud, "/feed/all.xml", "/feed/all.xml?page=2", "challenge_required", "reuse_limit"},
		{"the same, a character as an escape", deny, settings.AsnConfig{}, cloud, "/feed/all.xml", "/%66eed//all.xml", "challenge_required", "reuse_limit"},
		{"the same, handed to a script", deny, settings.AsnConfig{}, cloud, "/index.php", "/feed/all.xml", "challenge_required", "reuse_limit"},
		{"a page a site's rewrite moved there", deny, settings.AsnConfig{}, cloud, "/feed/all.xml", "/rss.php", "rate_limited", "rate_limit"},
		{"a path exempt on another site", deny, settings.AsnConfig{}, cloud, "/news/today", "", "rate_limited", "rate_limit"},
		{"a path whose row is off", deny, settings.AsnConfig{}, cloud, "/old", "", "rate_limited", "rate_limit"},
		{"a network's rule", settings.GeoConfig{}, denyNet, cloud, "/shop/", "", "rate_limited", "rate_limit"},
		{"a network's rule, an exempt path", settings.GeoConfig{}, denyNet, cloud, "/feed/all.xml", "", "challenge_required", "reuse_limit"},
		{"both rules, exempt from the network's alone", settings.GeoConfig{Rules: deny.Rules}, denyNet, cloud, "/feed/all.xml", "", "rate_limited", "rate_limit"},
		{"both rules, exempt from the country's alone", deny, settings.AsnConfig{Rules: denyNet.Rules}, cloud, "/feed/all.xml", "", "rate_limited", "rate_limit"},
		{"a country that is let pass, with a default rate", skipping, settings.AsnConfig{}, home, "/shop/", "", "challenge_required", "reuse_limit"},
		// The tab's default skip gives its row the tab's default rate as well.
		{"a network that inherits skip, with a default rate", settings.GeoConfig{}, skippingNet, home, "/shop/", "", "challenge_required", "rate_limit"},
	} {
		t.Run(c.what, func(t *testing.T) {
			h := newTestHandler(t)
			h.IPGeo = ipgeo.Open("", "")
			cfg := h.snapshotSettings()
			cfg.Server.BasePath = "/unmask"
			cfg.Secret.BVSecret = "test-secret-for-the-exempt-paths"
			cfg.Nginx.Geo, cfg.Nginx.Asn = c.geo, c.asn
			h.SetSettings(cfg)
			answer := func(bv string) (string, string) {
				t.Helper()
				r := httptest.NewRequest(http.MethodGet, "https://"+host+"/unmask/_rl"+c.path, nil)
				r.Host = host
				r.Header.Set("X-Original-Host", host)
				r.Header.Set("X-Real-IP", c.from)
				sent := c.sent
				if sent == "" {
					sent = c.path
				}
				r.Header.Set("X-Original-URI", sent)
				if _, q, ok := strings.Cut(sent, "?"); ok {
					r.URL.RawQuery = q
				}
				r.Header.Set("Sec-Fetch-Dest", "empty")
				r.Header.Set("Sec-Fetch-Mode", "cors")
				if bv != "" {
					r.AddCookie(&http.Cookie{Name: "_bv", Value: bv})
				}
				rr := httptest.NewRecorder()
				h.ServeChallengeOrJSON(rr, r)
				var b struct{ Error, Reason string }
				if err := json.Unmarshal(rr.Body.Bytes(), &b); err != nil {
					t.Fatalf("status %d, no JSON: %v\n%s", rr.Code, err, rr.Body.String())
				}
				return b.Error, b.Reason
			}
			if got, _ := answer(""); got != c.error {
				t.Errorf("over a limit without a pass: %q, want %q", got, c.error)
			}
			// A holder of a pass is counted by the reuse cap and by a rule's
			// rate; under one of those the answer is the rule's.
			if _, got := answer(cookies.IssueValue(cfg.Secret.BVSecret, c.from, host, "pow")); got != c.reason {
				t.Errorf("over a limit with a pass: recorded as %q, want %q", got, c.reason)
			}
		})
	}
}

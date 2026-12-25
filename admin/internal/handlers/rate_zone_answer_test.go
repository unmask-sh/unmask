package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Every zone of the rate-limit tab has an answer of its own for a client over
// its limit.  The page looked the zones up for a deny alone and gave everyone
// else the default row's: a sign-in page set to a CAPTCHA answered with the
// default's proof of work, and the pass that buys is seven days of the zone
// not counting its holder.
func TestARateZoneAnswersWithItsOwnMode(t *testing.T) {
	const pow, captcha, both, deny = settings.RateChallengePoWOnly, settings.RateChallengeCaptchaOnly, settings.RateChallengePoWThenCaptcha, settings.RateChallengeDeny
	zone := func(name, mode, site string, paths ...string) settings.RateZone {
		return settings.RateZone{Name: name, RequestsPerMin: 30, Burst: 5, PathPatterns: paths, Site: site, ChallengeMode: mode}
	}
	for name, c := range map[string]struct {
		def, ja4 string // the default card's IP row, and its JA4 row when on
		zones    []settings.RateZone
		path     string // as nginx routes it
		sent     string // the request line's, "" = path
		of       string // the site nginx counted it for, where it is not the host
		want     string
	}{
		"no zone":                                {def: pow, path: "/list", want: pow},
		"a stricter zone":                        {def: pow, zones: []settings.RateZone{zone("a", captcha, "", "^/login")}, path: "/login", want: captcha},
		"off its paths":                          {def: pow, zones: []settings.RateZone{zone("a", captcha, "", "^/login")}, path: "/list", want: pow},
		"a milder zone":                          {def: both, zones: []settings.RateZone{zone("a", pow, "", "^/api/")}, path: "/api/list", want: pow},
		"two zones, the strongest":               {def: pow, zones: []settings.RateZone{zone("a", pow, "", "^/api/"), zone("b", both, "", "^/api/pay"), zone("c", captcha, "", "/pay")}, path: "/api/pay", want: both},
		"a zone without a mode":                  {def: captcha, zones: []settings.RateZone{zone("a", "", "", "^/api/")}, path: "/api/list", want: captcha},
		"another site's zone":                    {def: pow, zones: []settings.RateZone{zone("a", captcha, "other.example", "^/login")}, path: "/login", want: pow},
		"a site's own zone":                      {def: both, zones: []settings.RateZone{zone("a", pow, "shop.example.com")}, path: "/list", want: pow},
		"the zone of the site it is an alias of": {def: pow, zones: []settings.RateZone{zone("a", captcha, "main.example", "^/login")}, path: "/login", of: "main.example", want: captcha},
		"... that refuses":                       {def: pow, zones: []settings.RateZone{zone("a", deny, "main.example", "^/login")}, path: "/login", of: "main.example", want: deny},
		"... beside its own":                     {def: pow, zones: []settings.RateZone{zone("a", pow, "main.example"), zone("b", captcha, "shop.example.com")}, path: "/login", of: "main.example", want: captcha},
		"a second default row":                   {def: pow, ja4: captcha, path: "/list", want: captcha},
		"a zone for everything":                  {def: both, zones: []settings.RateZone{zone("a", pow, "")}, path: "/list", want: both},
		"by the URI as it was sent":              {def: pow, zones: []settings.RateZone{zone("a", captcha, "", "^/pretty")}, path: "/index.php", sent: "/pretty/1", want: captcha},
		"a switched-off zone":                    {def: pow, zones: []settings.RateZone{{Name: "a", RequestsPerMin: 5, PathPatterns: []string{"^/login"}, ChallengeMode: captcha, Disabled: true}}, path: "/login", want: pow},
		"the query, too":                         {def: pow, zones: []settings.RateZone{zone("a", captcha, "", "action=login")}, path: "/x?action=login", want: captcha},
	} {
		h := newTestHandler(t)
		s := *h.cfg()
		s.RateLimit.Default.ChallengeMode = c.def
		s.RateLimit.JA4Limit = settings.AxisLimitConfig{Enabled: c.ja4 != "", ChallengeMode: c.ja4}
		s.RateLimit.Zones = c.zones
		h.SetSettings(s)
		r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/_rl"+c.path, nil)
		if c.sent == "" {
			c.sent = c.path
		}
		for k, v := range map[string]string{
			"X-Original-Host": "shop.example.com", "X-Original-URI": c.sent, "X-Real-IP": "203.0.113.7",
			"Accept": "text/html", "User-Agent": uaCurrentChrome, "X-Unmask-Rate-Site": c.of,
		} {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		if c.want == deny {
			if w.Code != http.StatusTooManyRequests {
				t.Errorf("%s: status %d, want 429", name, w.Code)
			}
			continue
		}
		m := chModeMarkerRE.FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatalf("%s: no challenge page (status %d)", name, w.Code)
		}
		if m[1] != c.want {
			t.Errorf("%s: the page runs %s, want %s", name, m[1], c.want)
		}
	}
}

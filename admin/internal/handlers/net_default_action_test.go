package handlers

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// nginx gives a network no ASN rule names the ASN tab's default action, and an
// address no database places the default of the country tab as well.  The
// daemon knew no rule for either and said that no setting had forced the
// challenge ("none"), and the page ran the operating mode's chain in the place
// of the default's.
func TestNetworkDefaultsNameTheChallenge(t *testing.T) {
	// 203.0.113.10: AS132203, in SG.  192.0.2.5: AS64500, in US.
	// 198.51.100.20: US, of no known network.  198.51.100.99: nothing known.
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "203.0.113.10:SG:132203,192.0.2.5:US:64500,198.51.100.20:US")
	h := &Handler{IPGeo: ipgeo.Open("", "")}
	const captcha, both, pow = settings.RateChallengeCaptchaOnly, settings.RateChallengePoWThenCaptcha, settings.RateChallengePoWOnly
	rate := 60
	asn := func(def string, rules ...settings.AsnRule) settings.AsnConfig {
		return settings.AsnConfig{DefaultAction: def, Rules: rules}
	}
	geo := func(def string, rules ...settings.GeoRule) settings.GeoConfig {
		return settings.GeoConfig{DefaultAction: def, Rules: rules}
	}
	for _, c := range []struct {
		name, ip                 string
		asn                      settings.AsnConfig
		geo                      settings.GeoConfig
		asnExempt, geoExempt     bool
		reason, chain, wantEntry string
	}{
		{"a network no rule names", "192.0.2.5", asn(captcha), geo(""), false, false, "asn", captcha, netDefaultEntry},
		{"an address of no known network", "198.51.100.20", asn(captcha), geo(""), false, false, "asn", captcha, netDefaultEntry},
		{"a network a rule names keeps its rule", "203.0.113.10", asn(captcha, settings.AsnRule{ASN: 132203, Action: pow, Enabled: true}), geo(""), false, false, "asn", pow, "AS132203"},
		{"a network a rule spares", "203.0.113.10", asn(captcha, settings.AsnRule{ASN: 132203, Action: settings.GeoActionSkip, Enabled: true}), geo(""), false, false, "", "", ""},
		{"a network a rule only throttles", "203.0.113.10", asn(captcha, settings.AsnRule{ASN: 132203, Action: captcha, RatePerMin: &rate, Enabled: true}), geo(""), false, false, "", "", ""},
		{"a country rule is about more than the default", "192.0.2.5", asn(captcha), geo("", settings.GeoRule{Country: "US", Action: both, Enabled: true}), false, false, "geo", both, "US"},
		{"a country rule under an ASN rule", "203.0.113.10", asn("", settings.AsnRule{ASN: 132203, Action: pow, Enabled: true}), geo("", settings.GeoRule{Country: "SG", Action: both, Enabled: true}), false, false, "asn", pow, "AS132203"},
		{"a country the default is for", "192.0.2.5", asn(""), geo(captcha), false, false, "geo", captcha, "US"},
		{"an address of no known country", "198.51.100.99", asn(""), geo(captcha), false, false, "geo", captcha, netDefaultEntry},
		{"a local address, which has no country in nginx", "192.168.1.20", asn(""), geo(captcha), false, false, "geo", captcha, netDefaultEntry},
		{"two defaults, the networks' the stronger", "192.0.2.5", asn(captcha), geo(pow), false, false, "asn", captcha, netDefaultEntry},
		{"two defaults, the countries' the stronger", "192.0.2.5", asn(pow), geo(captcha), false, false, "geo", captcha, "US"},
		{"two defaults alike", "192.0.2.5", asn(captcha), geo(captcha), false, false, "geo", captcha, "US"},
		{"a country rule milder than the networks' default", "192.0.2.5", asn(captcha), geo("", settings.GeoRule{Country: "US", Action: pow, Enabled: true}), false, false, "geo", pow, "US"},
		{"a default nginx would have refused by", "192.0.2.5", asn(settings.RateChallengeDeny), geo(settings.RateChallengeDeny), false, false, "", "", ""},
		{"a deny beside a challenge", "192.0.2.5", asn(captcha), geo("", settings.GeoRule{Country: "US", Action: settings.RateChallengeDeny, Enabled: true}), false, false, "asn", captcha, netDefaultEntry},
		{"no default, no rule", "198.51.100.99", asn(""), geo(""), false, false, "", "", ""},
		{"a path kept out of the ASN filter", "192.0.2.5", asn(captcha), geo(""), true, false, "", "", ""},
		{"a path kept out of the country filter", "198.51.100.99", asn(""), geo(captcha), false, true, "", "", ""},
	} {
		var cfg settings.Settings
		cfg.Nginx.Asn, cfg.Nginx.Geo = c.asn, c.geo
		hit := h.netChallengeReason(c.ip, cfg, c.asnExempt, c.geoExempt)
		if hit.axis != c.reason || hit.chMode != c.chain || hit.entry != c.wantEntry {
			t.Errorf("%s: %+v, want %q %q %q", c.name, hit, c.reason, c.chain, c.wantEntry)
		}
	}
}

// The page of a visitor under a tab's default, and what the statistics are
// told of it: the default is for whoever no rule names, so a rule of the
// User-Agent tab or a custom rule that names the visitor comes first.
func TestADefaultServesWhomNoRuleNames(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "192.0.2.5:US:64500")
	h := newTestHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	base := h.snapshotSettings()
	base.Server.BasePath = "/unmask"
	base.Global.KnownBrowserAction = settings.RateChallengePoWOnly
	base.Global.UnknownUAAction = settings.RateChallengePoWOnly
	base.Nginx.ChallengeTargets.Extra = []string{"ScraperX", "LighterX"}
	base.Nginx.ChallengeTargets.ExtraAction = []string{"", settings.RateChallengePoWOnly}
	base.Nginx.ChallengeTargets.DefaultAction = settings.RateChallengeCaptchaOnly
	base.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Label: "prices", Enabled: true, Action: settings.RateChallengeCaptchaOnly}}
	const both, captcha = settings.RateChallengePoWThenCaptcha, settings.RateChallengeCaptchaOnly
	const browser = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"
	rule := map[string]string{"X-Unmask-Rule": "cr1", "X-Unmask-Rule-Action": captcha}
	for _, c := range []struct {
		name, ua             string
		asn                  settings.AsnConfig
		geo                  settings.GeoConfig
		header               map[string]string
		reason, entry, chain string
	}{
		{"the ASN default", browser, settings.AsnConfig{DefaultAction: both}, settings.GeoConfig{}, nil, "asn", netDefaultEntry, both},
		{"the country default", browser, settings.AsnConfig{}, settings.GeoConfig{DefaultAction: both}, nil, "geo", "US", both},
		{"a listed User-Agent under the ASN default", "ScraperX/1.0", settings.AsnConfig{DefaultAction: both}, settings.GeoConfig{}, nil, "ua_target", "own:ScraperX", captcha},
		{"a listed User-Agent under the country default", "ScraperX/1.0", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: both}, nil, "ua_target", "own:ScraperX", captcha},
		{"one listed for less than the default asks for", "LighterX/1.0", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: captcha}, nil, "ua_target", "own:LighterX", both},
		{"a custom rule under the ASN default", browser, settings.AsnConfig{DefaultAction: both}, settings.GeoConfig{}, rule, "custom_rule", "cr1", captcha},
		{"a custom rule under the country default", browser, settings.AsnConfig{}, settings.GeoConfig{DefaultAction: both}, rule, "custom_rule", "cr1", captcha},
		{"a listed User-Agent from a network with a rule", "ScraperX/1.0", settings.AsnConfig{Rules: []settings.AsnRule{{ASN: 64500, Action: both, Enabled: true}}}, settings.GeoConfig{}, nil, "asn", "AS64500", both},
		{"a listed User-Agent from a country with a rule", "ScraperX/1.0", settings.AsnConfig{}, settings.GeoConfig{Rules: []settings.GeoRule{{Country: "US", Action: both, Enabled: true}}}, nil, "geo", "US", both},
	} {
		cur := base
		cur.Nginx.Asn, cur.Nginx.Geo = c.asn, c.geo
		h.SetSettings(cur)
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?u=%2F", nil)
		req.Header.Set("User-Agent", c.ua)
		req.Header.Set("X-Unmask-Needs-Captcha", "1") // what the gate asks for under each of them
		for k, v := range c.header {
			req.Header.Set(k, v)
		}
		req.RemoteAddr = "192.0.2.5:40000"
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, req)
		page := rr.Body.String()
		for marker, want := range map[string]string{
			"/*__CAPTCHA_FORCE__*/": c.reason, "/*__FORCE_RULE__*/": c.entry, "/*__CHMODE__*/": c.chain,
		} {
			if got := injectedString(t, page, marker); got != want {
				t.Errorf("%s: %s %q, want %q", c.name, marker, got, want)
			}
		}
	}
}

// defaultsHandler: a site under the default action of a tab.  192.0.2.5 is of
// a network and a country no rule names, 203.0.113.10 of a network with a rule.
func defaultsHandler(t *testing.T, asn settings.AsnConfig, geo settings.GeoConfig) *Handler {
	t.Helper()
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "192.0.2.5:US:64500,203.0.113.10:SG:132203")
	h := newTestHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Global.KnownBrowserAction = settings.RateChallengePoWOnly
	cur.Nginx.Asn, cur.Nginx.Geo = asn, geo
	h.SetSettings(cur)
	return h
}

const defaultsUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/149.0.0.0 Safari/537.36"

// lastPayloadFrom is the payload of the one event the last request of ip left,
// and takes it out of the log.
func lastPayloadFrom(t *testing.T, h *Handler, ip string) map[string]any {
	t.Helper()
	var raw string
	waitFor(t, "the event", 5*time.Second, func() bool {
		return h.DB.QueryRow(`SELECT payload_json FROM unmask_event WHERE ip_address = ? ORDER BY id DESC LIMIT 1`, events.PackIP(ip)).Scan(&raw) == nil
	})
	if _, err := h.DB.Exec(`DELETE FROM unmask_event`); err != nil {
		t.Fatal(err)
	}
	var p map[string]any
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		t.Fatalf("payload %q: %v", raw, err)
	}
	return p
}

// An event says that a tab's default action raised the challenge: the visitor
// is one no rule names, whom the breaker, the abandon rate and the advisor
// count with those under the Operating mode.  The page's own word for it goes,
// as for every mark of the daemon's.
func TestTheEventsSayThatADefaultRaisedTheChallenge(t *testing.T) {
	const captcha = settings.RateChallengeCaptchaOnly
	rule := []settings.AsnRule{{ASN: 132203, Action: captcha, Enabled: true}}
	for _, c := range []struct {
		name, ip      string
		asn           settings.AsnConfig
		geo           settings.GeoConfig
		reason, entry string
		byDefault     bool
	}{
		{"the ASN default", "192.0.2.5", settings.AsnConfig{DefaultAction: captcha, Rules: rule}, settings.GeoConfig{}, "asn", netDefaultEntry, true},
		{"an ASN rule", "203.0.113.10", settings.AsnConfig{DefaultAction: captcha, Rules: rule}, settings.GeoConfig{}, "asn", "AS132203", false},
		{"the country default", "192.0.2.5", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: captcha}, "geo", "US", true},
		{"a country rule", "192.0.2.5", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: captcha, Rules: []settings.GeoRule{{Country: "US", Action: captcha, Enabled: true}}}, "geo", "US", false},
		{"neither tab", "192.0.2.5", settings.AsnConfig{}, settings.GeoConfig{}, "none", "", false},
	} {
		h := defaultsHandler(t, c.asn, c.geo)
		check := func(what string, p map[string]any, entry any, byDefault bool) {
			t.Helper()
			var mark any
			if byDefault {
				mark = float64(1)
			}
			if p["force_reason"] != c.reason || p["force_rule"] != entry || p["force_default"] != mark {
				t.Errorf("%s, %s: reason %v, entry %v, default %v; want %s, %v, %v", c.name, what, p["force_reason"], p["force_rule"], p["force_default"], c.reason, entry, mark)
			}
		}
		var entry any
		if c.entry != "" {
			entry = c.entry
		}
		for _, dest := range []string{"document", "empty"} {
			r := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?_orig=/page", nil)
			r.RemoteAddr = c.ip + ":40000"
			r.Header.Set("User-Agent", defaultsUA)
			r.Header.Set("X-Original-URI", "/page")
			r.Header.Set("Sec-Fetch-Dest", dest)
			h.ServeChallengeOrJSON(httptest.NewRecorder(), r)
			check("asked for as "+dest, lastPayloadFrom(t, h, c.ip), entry, c.byDefault)
		}
		beacon := func(more string) map[string]any {
			t.Helper()
			body := `{"phase":"load","bt":"` + issueBeaconToken(h.cfg().Secret.CaptchaSecretBase) + `","orig_path":"/page","force_reason":"` + c.reason + `"` + more + `}`
			r := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(body))
			r.RemoteAddr = c.ip + ":40000"
			r.Header.Set("Content-Type", "application/json")
			rr := httptest.NewRecorder()
			if h.DebugBeacon(rr, r); rr.Code != http.StatusOK {
				t.Fatalf("%s: beacon %d %s", c.name, rr.Code, rr.Body.String())
			}
			return lastPayloadFrom(t, h, c.ip)
		}
		check("the page's beacon", beacon(`,"force_rule":"`+c.entry+`"`), entry, c.byDefault)
		check("a page that says a default raised it, and names no entry", beacon(`,"force_default":1`), nil, c.byDefault)
		check("a page that says so, and names another entry", beacon(`,"force_default":1,"force_rule":"AS1"`), nil, false)
	}
}

// The paths a tab leaves out are held against the path as nginx's maps hold
// it.  The daemon held them against the address as it was sent, query and
// escapes and all, and cut to 200 bytes: nginx asked the visitor of such a
// path for no more than the Operating mode does, and the page ran the chain of
// the tab's default.
func TestTheExemptPathsAreThePathsNginxReads(t *testing.T) {
	const captcha, pow = settings.RateChallengeCaptchaOnly, settings.RateChallengePoWOnly
	exempt := []settings.BypassPath{{Path: "exact:/rss.xml"}, {Path: `\.atom$`}}
	long := "/" + strings.Repeat("a", 250) + ".atom"
	for _, tab := range []string{"asn", "geo"} {
		var asn settings.AsnConfig
		var geo settings.GeoConfig
		if tab == "asn" {
			asn = settings.AsnConfig{DefaultAction: captcha, ExemptPaths: exempt}
		} else {
			geo = settings.GeoConfig{DefaultAction: captcha, ExemptPaths: exempt}
		}
		h := defaultsHandler(t, asn, geo)
		for _, c := range []struct{ uri, reason, chain string }{
			{"/rss.xml", "none", pow},
			{"/rss.xml?page=2", "none", pow},
			{"/%72ss.xml", "none", pow},
			{"//rss.xml", "none", pow},
			{"/news/../rss.xml", "none", pow},
			{long, "none", pow},
			{"/page?next=/rss.xml", tab, captcha},
			{"/page?file=x.atom", tab, captcha},
			{"/rss.xml.html", tab, captcha},
		} {
			r := httptest.NewRequest(http.MethodGet, "/unmask/challenge/", nil)
			r.RemoteAddr = "192.0.2.5:40000"
			r.Header.Set("User-Agent", defaultsUA)
			r.Header.Set("X-Original-URI", c.uri)
			rr := httptest.NewRecorder()
			h.ServeChallenge(rr, r)
			page := rr.Body.String()
			if reason, chain := injectedString(t, page, "/*__CAPTCHA_FORCE__*/"), injectedString(t, page, "/*__CHMODE__*/"); reason != c.reason || chain != c.chain {
				t.Errorf("%s, %.40s: %s %s, want %s %s", tab, c.uri, reason, chain, c.reason, c.chain)
			}
		}

		// And who refused, where the default is to refuse.
		asn.DefaultAction, geo.DefaultAction = strings.Replace(asn.DefaultAction, captcha, settings.GeoActionDeny, 1), strings.Replace(geo.DefaultAction, captcha, settings.GeoActionDeny, 1)
		h = defaultsHandler(t, asn, geo)
		for uri, want := range map[string]string{"/rss.xml?page=2": "posture_deny", "/%72ss.xml": "posture_deny", long: "posture_deny", "/page?file=x.atom": tab + "_deny"} {
			r := httptest.NewRequest(http.MethodGet, "/unmask/_deny/page", nil)
			r.RemoteAddr = "192.0.2.5:40000"
			r.Header.Set("User-Agent", defaultsUA)
			r.Header.Set("X-Original-URI", uri)
			r.Header.Set("X-Unmask-Refusal", refusalPosture)
			if reason, _ := h.axisDenyReason(r, "", ""); reason != want {
				t.Errorf("%s, %.40s refused: %s, want %s", tab, uri, reason, want)
			}
		}
	}
}

// A path one of the two tabs leaves out is the other's.  The page's beacons
// are recorded as the page is, also where the path they bring back is no
// longer the one it was served for: cut, or read once already.
func TestABeaconIsNamedAsItsPage(t *testing.T) {
	h := defaultsHandler(t,
		settings.AsnConfig{DefaultAction: settings.RateChallengeCaptchaOnly, ExemptPaths: []settings.BypassPath{
			{Path: "^/feed/"}, {Path: `\.atom$`}, {Path: `^/c\+\+/`}, {Path: `^/what\?/`}, {Path: "^/a%20b/"},
		}},
		settings.GeoConfig{DefaultAction: settings.RateChallengePoWOnly})
	for _, c := range []struct{ name, sent, reason, entry string }{
		{"a page on an exempt path", "/feed/a?x=1", "geo", "US"},
		{"on one longer than what the page is told of it", "/" + strings.Repeat("a", 250) + ".atom", "geo", "US"},
		{"on one with a plus sign", "/c++/x", "geo", "US"},
		{"on one with an escaped question mark", "/what%3F/x", "geo", "US"},
		{"on one with an escaped escape", "/a%2520b/x", "geo", "US"},
		{"a page on another path", "/page", "asn", netDefaultEntry},
		{"the challenge opened at its own address", "/unmask/challenge/?_orig=%2Ffeed%2Fa", "asn", netDefaultEntry},
	} {
		r := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?_orig=%2Ffeed%2Fa", nil)
		r.RemoteAddr = "192.0.2.5:40000"
		r.Header.Set("User-Agent", defaultsUA)
		r.Header.Set("X-Original-URI", c.sent)
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, r)
		page := rr.Body.String()
		reason, entry, path := injectedString(t, page, "/*__CAPTCHA_FORCE__*/"), injectedString(t, page, "/*__FORCE_RULE__*/"), injectedString(t, page, "/*__ORIG_PATH__*/")
		if p := lastPayloadFrom(t, h, "192.0.2.5"); reason != c.reason || entry != c.entry || p["force_rule"] != c.entry || p["force_default"] != float64(1) {
			t.Errorf("%s: %s %s, recorded %v; want %s %s", c.name, reason, entry, p, c.reason, c.entry)
		}
		body, err := json.Marshal(map[string]any{"phase": "load", "bt": issueBeaconToken(h.cfg().Secret.CaptchaSecretBase), "orig_path": path, "force_reason": reason, "force_rule": entry})
		if err != nil {
			t.Fatal(err)
		}
		r = httptest.NewRequest(http.MethodPost, "/unmask/api/debug", bytes.NewReader(body))
		r.RemoteAddr = "192.0.2.5:40000"
		r.Header.Set("Content-Type", "application/json")
		h.DebugBeacon(httptest.NewRecorder(), r)
		if p := lastPayloadFrom(t, h, "192.0.2.5"); p["force_rule"] != c.entry || p["force_default"] != float64(1) {
			t.Errorf("%s: the beacon is recorded with %v and default %v, want %s and 1", c.name, p["force_rule"], p["force_default"], c.entry)
		}
	}
}

// A database of the wrong kind opens like any other and places no address:
// nginx's configuration is written without the filter then, and the daemon
// must not put the filter's default action on everyone who is challenged for
// something else.  Nor one whose file is gone, which it still has open.
func TestADefaultOfAFilterAtRestIsNamedForNobody(t *testing.T) {
	l := newAxisRestLook(t)
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
	st := *l.h.cfg()
	st.Nginx.Geo = settings.GeoConfig{DefaultAction: settings.RateChallengeCaptchaOnly, Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}}}
	st.Nginx.Asn = settings.AsnConfig{DefaultAction: settings.RateChallengeCaptchaOnly}
	l.h.SetSettings(st)
	now := time.Unix(1_800_000_000, 0)
	look := func(what, wantVisitor, wantStranger string) {
		t.Helper()
		if err := nginxconf.Render(*l.h.cfg(), l.h.cfg().Nginx.OutputDir, "test"); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
		l.at(now)
		for ip, want := range map[string]string{"203.0.113.9": wantVisitor, "198.51.100.9": wantStranger} {
			hit := l.h.netChallengeReason(ip, *l.h.cfg(), false, false)
			if got := hit.axis + " " + hit.entry; got != want {
				t.Errorf("%s, %s: %q, want %q", what, ip, got, want)
			}
		}
	}

	put(t, country, l.country)
	put(t, asn, l.asn)
	l.h.IPGeo = ipgeo.Open(l.country, l.asn)
	defer func() { l.h.IPGeo.Close() }()
	look("each database in its place", "asn "+netDefaultEntry, "geo "+netDefaultEntry)

	// The country's file is gone; the daemon has it open.
	if err := os.Remove(l.country); err != nil {
		t.Fatal(err)
	}
	look("the country database gone", "asn "+netDefaultEntry, "asn "+netDefaultEntry)

	// Each where the other belongs.
	put(t, asn, l.country)
	put(t, country, l.asn)
	l.h.IPGeo.Close()
	l.h.IPGeo = ipgeo.Open(l.country, l.asn)
	if !l.h.IPGeo.Loaded() || !l.h.IPGeo.ASNLoaded() {
		t.Fatal("the databases do not open")
	}
	look("the two mixed up", " ", " ")
}

// A deny by a default is told by its filter too, but for a visitor whom a rule
// refuses as well; a rule that only throttles denies nobody at the gate, and
// is not named for what something else denied.
func TestAxisDenyNamesTheDefaults(t *testing.T) {
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "203.0.113.10:SG:132203,192.0.2.5:US:64500")
	h := newTestHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	base := h.snapshotSettings()
	const deny = settings.RateChallengeDeny
	rate := 60
	for _, c := range []struct {
		name, ip     string
		asn          settings.AsnConfig
		geo          settings.GeoConfig
		reason, rule string
	}{
		{"asn default", "192.0.2.5", settings.AsnConfig{DefaultAction: deny}, settings.GeoConfig{}, "asn_deny", netDefaultEntry},
		{"asn rule", "203.0.113.10", settings.AsnConfig{DefaultAction: deny, Rules: []settings.AsnRule{{ASN: 132203, Action: deny, Enabled: true}}}, settings.GeoConfig{}, "asn_deny", "AS132203"},
		{"geo default, a known country", "192.0.2.5", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: deny}, "geo_deny", "US"},
		{"geo default, no known country", "198.51.100.99", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: deny}, "geo_deny", netDefaultEntry},
		{"asn rule with a rate", "203.0.113.10", settings.AsnConfig{Rules: []settings.AsnRule{{ASN: 132203, Action: deny, RatePerMin: &rate, Enabled: true}}}, settings.GeoConfig{}, "axis_deny", ""},
		{"geo rule with a rate", "192.0.2.5", settings.AsnConfig{}, settings.GeoConfig{Rules: []settings.GeoRule{{Country: "US", Action: deny, RatePerMin: &rate, Enabled: true}}}, "axis_deny", ""},
	} {
		s := base
		s.Nginx.Asn, s.Nginx.Geo = c.asn, c.geo
		h.SetSettings(s)
		r := httptest.NewRequest(http.MethodGet, "/unmask/_deny/articles/", nil)
		r.RemoteAddr = c.ip + ":5000"
		if reason, rule := h.axisDenyReason(r, "", ""); reason != c.reason || rule != c.rule {
			t.Errorf("%s: %q %q, want %q %q", c.name, reason, rule, c.reason, c.rule)
		}
	}

	// A User-Agent the operator refuses, and a custom rule that refuses, in
	// front of either default.
	for _, c := range []struct {
		name string
		asn  settings.AsnConfig
		geo  settings.GeoConfig
	}{
		{"asn default", settings.AsnConfig{DefaultAction: deny}, settings.GeoConfig{}},
		{"geo default", settings.AsnConfig{}, settings.GeoConfig{DefaultAction: deny}},
	} {
		s := base
		s.Nginx.Asn, s.Nginx.Geo = c.asn, c.geo
		s.Nginx.ChallengeTargets.Extra, s.Nginx.ChallengeTargets.ExtraAction = []string{"ScraperX"}, []string{deny}
		h.SetSettings(s)
		r := httptest.NewRequest(http.MethodGet, "/unmask/_deny/articles/", nil)
		r.RemoteAddr = "192.0.2.5:5000"
		r.Header.Set("User-Agent", "ScraperX/1.0")
		if reason, _ := h.axisDenyReason(r, "", ""); reason != "ua_deny" {
			t.Errorf("%s, a User-Agent that is refused: %q", c.name, reason)
		}
		r.Header.Set("User-Agent", "Other/1.0")
		r.Header.Set("X-Unmask-Rule", "cr1")
		r.Header.Set("X-Unmask-Rule-Action", deny)
		if reason, rule := h.axisDenyReason(r, "", ""); reason != "custom_rule" || rule != "cr1" {
			t.Errorf("%s, a custom rule that refuses: %q %q", c.name, reason, rule)
		}
	}
}

// The word for a default reads as one wherever an entry is shown.
func TestNetworkDefaultsHaveNames(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	h.SetSettings(cur)
	for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangJA} {
		for _, reason := range []string{"asn", "geo"} {
			name := h.forceEntryName(lang, reason, netDefaultEntry)
			if name != i18n.T(lang, "force_entry.default."+reason) || name != h.forceEntryName(lang, reason+"_deny", netDefaultEntry) || strings.Contains(name, "force_entry") {
				t.Errorf("%s %s: the default is called %q", lang, reason, name)
			}
			note := string(h.forceEntryNote(lang, reason, netDefaultEntry))
			if !strings.Contains(note, `<a href="/unmask/admin/settings/`+reason+`/"><b>`+name+`</b></a>`) || strings.Contains(note, "%s") ||
				note == string(h.forceEntryNote(lang, reason, "AS64500")) {
				t.Errorf("%s %s: the note reads %q", lang, reason, note)
			}
		}
	}
}

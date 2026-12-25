package nginxconf

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// The rates of the country filter, the ASN filter and the custom rules count
// what these judge.  A request on a path the filter lets pass, or on a path
// that passes every check, used to use the allowance up all the same, and met
// the limit once it was gone: a feed that the exempt paths were made for was
// refused to the networks they were made for.

// countryDB: the networks of asnNets, in two countries.
func countryDB(t *testing.T) string {
	t.Helper()
	return testutil.CountryDB(t, "127.1.0.0/16", "JP", "127.2.0.0/16", "US", "127.3.0.0/16", "US")
}

// ratedAxes is a configuration with a rate on each of the three and a path of
// every kind that is exempt.
func ratedAxes(t *testing.T, perMin int, more string) string {
	t.Helper()
	return fmt.Sprintf(`ipgeo: {mmdb_path: %s, mmdb_asn_path: %s}
nginx:
  geo:
    rules: [{country: JP, action: captcha_only, rate_per_min: %d, enabled: true}]
    exempt_paths: [{path: '^/feed/'}, {path: '^/news/', site: test.local}]
  asn:
    rules: [{org: 'example cloud', action: captcha_only, rate_per_min: %d, enabled: true}]
    exempt_paths: [{path: '^/atom/'}, {path: '^/news/', site: shop.example.com}]
  bypass_paths:
    paths: [{path: '^/open/'}]
  bypass_ips: ["127.1.0.9"]
  custom_rules:
    - {id: cr1, enabled: true, action: monitor, rate_per_min: %d, conditions: [{kind: ip, values: ["127.1.0.0/16"]}]}
%s`, countryDB(t), asnNets(t), perMin, perMin, perMin, more)
}

// TestNginxCountsNoRequestTheAxisLetsPass asks a real nginx what each rate
// counts a request by, "" for not at all.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxCountsNoRequestTheAxisLetsPass(t *testing.T) {
	if os.Getenv("UNMASK_TEST_NGINX") == "" || os.Getenv("UNMASK_TEST_NGINX_MODULE") == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const (
		visitor, trusted, elsewhere = "127.1.0.1", "127.1.0.9", "127.4.0.1"

		answer = "        location / { return 200 \"$georate_0_key:$asnrate_0_key:$crrate_1_key\"; }\n"
		client = "\x7f\x01\x00\x01"
	)
	ask := startSite(t, ratedAxes(t, 30, ""), "", answer)
	for _, c := range []struct{ from, target, want, why string }{
		{visitor, "/", "JP:64500:" + client, "a page"},
		{visitor, "/feed/all.xml", ":64500:" + client, "a path the country filter lets pass"},
		{visitor, "/atom/all.xml", "JP::" + client, "a path the ASN filter lets pass"},
		{visitor, "/%66eed/all.xml", ":64500:" + client, "the same path, one character as an escape"},
		{visitor, "/news/today", ":64500:" + client, "a path the country filter lets pass on this site"},
		{visitor, "http://shop.example.com/news/today", "JP::" + client, "a path the ASN filter lets pass on another"},
		{visitor, "/open/file", "::", "a path that passes every check"},
		{trusted, "/", "::", "an address that passes every check"},
		{elsewhere, "/", "::", "a visitor on none of the lists"},
	} {
		if _, got := ask(c.from, c.target); got != c.want {
			t.Errorf("%s from %s (%s): counted by %q, want %q", c.target, c.from, c.why, got, c.want)
		}
	}
	// Watching only, nothing is counted.
	ask = startSite(t, ratedAxes(t, 30, "challenge: {default: {observe_only: true}}\n"), "", answer)
	for _, target := range []string{"/", "/feed/all.xml", "/open/file"} {
		if _, got := ask(visitor, target); got != "::" {
			t.Errorf("watching only: %s counted by %q", target, got)
		}
	}
}

// TestNginxCountsANetworkForTheRowThatDecides: the rate of an organisation or
// a provider is not that of a network with a row of its own, as the action is
// not.  Its zone counted them all, and a number the operator lets pass, or
// gives a wider rate, was held to the rate of the provider around it.
func TestNginxCountsANetworkForTheRowThatDecides(t *testing.T) {
	const org = "\n      - {org: 'example cloud', action: captcha_only, rate_per_min: 30, enabled: true}"
	keys := func(n int) string {
		var out []string
		for i := range n {
			out = append(out, fmt.Sprintf("$asnrate_%d_key", i))
		}
		return "        location / { return 200 \"" + strings.Join(out, ":") + "\"; }\n"
	}
	for _, c := range []struct {
		what, rules string
		zones       int
		own, others string // 127.1 (AS64500) and 127.2 (AS64501), both of Example Cloud
	}{
		{"a row that lets pass", "\n      - {asn: 64500, action: skip, enabled: true}" + org, 1, "", "64501"},
		{"behind the organisation's", org + "\n      - {asn: 64500, action: skip, enabled: true}", 1, "", "64501"},
		{"a row with a rate of its own", org + "\n      - {asn: 64500, action: captcha_only, rate_per_min: 600, enabled: true}", 2, "64500:", ":64501"},
		{"a row that acts at once", "\n      - {asn: 64500, action: captcha_only, rate_per_min: 0, enabled: true}" + org, 1, "", "64501"},
		{"no row of its own", org, 1, "64500", "64501"},
	} {
		t.Run(c.what, func(t *testing.T) {
			ask := startSite(t, "ipgeo: {mmdb_asn_path: "+asnNets(t)+"}\nnginx:\n  asn:\n    rules:"+c.rules+"\n", "", keys(c.zones))
			for from, want := range map[string]string{"127.1.0.1": c.own, "127.2.0.1": c.others, "127.4.0.1": strings.Repeat(":", c.zones-1)} {
				if _, got := ask(from, "/"); got != want {
					t.Errorf("a visitor from %s is counted by %q, want %q", from, got, want)
				}
			}
		})
	}
}

// TestNginxCountsWhatARuleOfAPathNames: a custom rule with a path among its
// conditions is about that path, bypassed or not.  A bypassed API has no
// challenge, and the rule's rate is the only limit there is to give it.
func TestNginxCountsWhatARuleOfAPathNames(t *testing.T) {
	const rules = `nginx:
  bypass_paths: {paths: [{path: '^/api/'}, {path: '^/open/'}]}
  bypass_ips: ["127.0.0.9"]
  custom_rules:
    - {id: cr1, enabled: true, action: monitor, rate_per_min: 30, conditions: [{kind: path, values: ['^/api/']}]}
    - {id: cr2, enabled: true, action: monitor, rate_per_min: 30, conditions: [{kind: ip, values: ['127.0.0.0/16']}]}
`
	const client = "\x7f\x00\x00\x01"
	for _, c := range []struct {
		what, more               string
		api, open, page, trusted string
	}{
		{"", "", client + ":", ":", ":" + client, ":"},
		{"watching only", "challenge: {default: {observe_only: true}}\n", ":", ":", ":", ":"},
	} {
		ask := startSite(t, rules+c.more, "", "        location / { return 200 \"$crrate_1_key:$crrate_2_key\"; }\n")
		for _, r := range []struct{ from, target, want string }{
			{siteVisitor, "/api/v1", c.api}, {siteVisitor, "/open/file", c.open}, {siteVisitor, "/", c.page}, {"127.0.0.9", "/api/v1", c.trusted},
		} {
			if _, got := ask(r.from, r.target); got != r.want {
				t.Errorf("%s: %s from %s: counted by %q, want %q", c.what, r.target, r.from, got, r.want)
			}
		}
	}
}

// TestNginxLimitsNoPathTheAxisLetsPass goes over the limits: the exempt paths
// neither use the allowance up nor meet the limit, and the rest does.
func TestNginxLimitsNoPathTheAxisLetsPass(t *testing.T) {
	const calm = "global: {known_browser_action: pass, unknown_ua_action: pass, header_integrity: false, stale_browser_challenge: false}\n"
	const page = "        location / { include DIR/protect.inc; try_files /__none__ @site; }\n        location @site { return 200 SITE; }\n"
	for _, c := range []struct{ what, rules, exempt string }{
		{"a country's rate", "  geo: {rules: [{country: JP, action: captcha_only, rate_per_min: 2, enabled: true}], exempt_paths: [{path: '^/feed/'}]}\n", "/feed/all.xml"},
		{"a network's rate", "  asn: {rules: [{asn: 64500, action: captcha_only, rate_per_min: 2, enabled: true}], exempt_paths: [{path: '^/feed/'}]}\n", "/feed/all.xml"},
		{"a country's rate on a bypassed path", "  geo: {rules: [{country: JP, action: captcha_only, rate_per_min: 2, enabled: true}]}\n  bypass_paths: {paths: [{path: '^/open/'}]}\n", "/open/file"},
		{"a network's rate on a bypassed path", "  asn: {rules: [{asn: 64500, action: captcha_only, rate_per_min: 2, enabled: true}]}\n  bypass_paths: {paths: [{path: '^/open/'}]}\n", "/open/file"},
		{"a custom rule's rate on a bypassed path", "  custom_rules: [{id: cr1, enabled: true, action: monitor, rate_per_min: 2, conditions: [{kind: ip, values: ['127.1.0.0/16']}]}]\n  bypass_paths: {paths: [{path: '^/open/'}]}\n", "/open/file"},
	} {
		t.Run(c.what, func(t *testing.T) {
			ask := startSite(t, calm+"ipgeo: {mmdb_path: "+countryDB(t)+", mmdb_asn_path: "+asnNets(t)+"}\nnginx:\n"+c.rules, "", page)
			send := func(target string, n int) string {
				var got []string
				for range n {
					_, body := ask("127.1.0.1", target)
					got = append(got, body)
				}
				return strings.Join(got, " ")
			}
			if got := send(c.exempt, 6); got != "SITE SITE SITE SITE SITE SITE" {
				t.Errorf("the path that is let pass got %s", got)
			}
			if got := send("/", 5); got != "SITE SITE SITE DAEMON DAEMON" {
				t.Errorf("the other pages got %s, want three let through (one and a burst of two)", got)
			}
			if got := send(c.exempt, 1); got != "SITE" {
				t.Errorf("the path that is let pass got %s once the limit was used up", got)
			}
		})
	}
}

// TestASkipRowTakesNoDefaultRate: a row that says skip lets its country or
// network pass, and the default rate is not its own.  It took it, and the
// visitors the row was made for met a limit.  A rate written on the row itself
// stays, and so does the default on rows that skip by the tab's default: with
// it, the filter only throttles.
func TestASkipRowTakesNoDefaultRate(t *testing.T) {
	ten := 10
	country, asn := countryDB(t), asnNets(t)
	zones := func(rule string, rate *int) (geo, nets int) {
		inc := renderHTTPInc(t, func(s *settings.Settings) {
			s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = country, asn
			s.Nginx.Geo = settings.GeoConfig{DefaultRuleAction: rule, DefaultRatePerMin: 30, Rules: []settings.GeoRule{
				{Country: "JP", Action: "", RatePerMin: rate, Enabled: true},
			}}
			s.Nginx.Asn = settings.AsnConfig{DefaultRuleAction: rule, DefaultRatePerMin: 30,
				Rules:     []settings.AsnRule{{Org: "Example Cloud", RatePerMin: rate, Enabled: true}},
				Providers: []settings.AsnProviderSel{{ID: "amazon", RatePerMin: rate, Enabled: true}},
			}
			if rule == "" {
				s.Nginx.Geo.Rules[0].Action = settings.GeoActionSkip
				s.Nginx.Asn.Rules[0].Action = settings.GeoActionSkip
				s.Nginx.Asn.Providers[0].Action = settings.GeoActionSkip
			}
		})
		return strings.Count(inc, "limit_req_zone $georate_"), strings.Count(inc, "limit_req_zone $asnrate_")
	}
	for _, c := range []struct {
		what, rule string
		rate       *int
		geo, nets  int
	}{
		{"rows that say skip", "", nil, 0, 0},
		{"rows that inherit skip", settings.GeoActionSkip, nil, 1, 2},
		{"rows that say skip with a rate of their own", "", &ten, 1, 2},
		{"rows that inherit an action", settings.GeoActionCaptchaOnly, nil, 1, 2},
	} {
		if geo, nets := zones(c.rule, c.rate); geo != c.geo || nets != c.nets {
			t.Errorf("%s: %d country and %d network rates rendered, want %d and %d", c.what, geo, nets, c.geo, c.nets)
		}
	}
}

// TestNginxReloadsIntoTheExemptPaths: the upgrade.  What a rate counts is the
// value of its variable, which a reload may change; the variable and the size
// of the zone, which it may not, stay.
func TestNginxReloadsIntoTheExemptPaths(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	dbs := "ipgeo: {mmdb_path: " + testutil.CountryDB(t, "127.0.0.0/16", "JP", "127.2.0.0/16", "US") + ", mmdb_asn_path: " +
		testutil.ASNDB(t, testutil.ASNet{Prefix: "127.0.0.0/16", ASN: 64500, Org: "Example Cloud"}, testutil.ASNet{Prefix: "127.2.0.0/16", ASN: 64501, Org: "Another Cloud"}) + "}\n"
	const client = "\x7f\x00\x00\x01"
	// A row that acts and one that skips, in either order: the skip row had
	// a zone of its own, and the zones of the rows behind it move up by one.
	for _, c := range []struct {
		what      string
		skipFirst bool
		before    string
	}{
		{what: "the skip row behind", before: "JP:64500:" + client},
		{what: "the skip row in front", skipFirst: true, before: "::" + client},
	} {
		t.Run(c.what, func(t *testing.T) {
			list := func(acts, skips string) string {
				if c.skipFirst {
					acts, skips = skips, acts
				}
				return "[" + acts + ", " + skips + "]"
			}
			rows := func(skipRate, exempt string) string {
				return dbs + "nginx:\n  geo:\n    default_rate_per_min: 30\n" + exempt + "    rules: " +
					list("{country: JP, action: captcha_only, enabled: true}", "{country: US, action: skip"+skipRate+", enabled: true}") +
					"\n  asn:\n    default_rate_per_min: 30\n" + exempt + "    rules: " +
					list("{org: 'example cloud', action: captcha_only, enabled: true}", "{org: 'another cloud', action: skip"+skipRate+", enabled: true}") +
					"\n  custom_rules:\n    - {id: cr1, enabled: true, action: monitor, rate_per_min: 30, conditions: [{kind: asn, values: ['64500']}]}\n"
			}
			const everyPath = "    exempt_paths: [{path: '^/'}]\n"
			ask, dir := startNginxToReload(t, bin, mod, rows(", rate_per_min: 30", everyPath), "$georate_0_key:$asnrate_0_key:$crrate_1_key")
			r := newReloader(t, dir)
			expect := func(step, want string) {
				t.Helper()
				if said := r.reload(); strings.Contains(said, "[emerg]") {
					t.Fatalf("%s: nginx refused the reload:\n%s", step, said)
				}
				if got := ask(false, nil); got != want {
					t.Errorf("%s: counted by %q, want %q", step, got, want)
				}
			}
			// The maps as 0.1.63 and the 0.1.64 candidates wrote them.
			r.rewrite("http.inc", func(body string) string {
				countries := []string{"JP", "US"}
				if c.skipFirst {
					countries = []string{"US", "JP"}
				}
				for i, cc := range countries {
					geo, nets := fmt.Sprintf("$georate_%d_key", i), fmt.Sprintf("$asnrate_%d", i)
					body = replaceBlock(t, body, geo, "map \"$is_bypass_ip:$unmask_country\" "+geo+" {\n    default    \"\";\n    \"0:"+cc+"\" \""+cc+"\";\n}")
					body = replaceBlock(t, body, nets+"_key", "map \"$is_bypass_ip:"+nets+"_raw\" "+nets+"_key {\n    default  "+nets+"_raw;\n    \"~^1:\"   \"\";\n}")
				}
				return replaceBlock(t, body, "$crrate_1_key", "map \"$is_bypass_ip:$unmask_cr_1\" $crrate_1_key {\n    default \"\";\n    \"0:1\" $unmask_client_net;\n}")
			})
			expect("the release before", c.before)
			r.render(rows("", everyPath))
			expect("the upgrade", "::"+client)
			r.render(rows("", ""))
			expect("without the exempt path", "JP:64500:"+client)
		})
	}
}

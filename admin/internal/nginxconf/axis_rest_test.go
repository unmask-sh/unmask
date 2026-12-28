package nginxconf

import (
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// The country filter and the ASN filter each go by a database.  Without one
// that can be read nobody's country or network is known, and an axis that
// knows nothing decides nothing: its default action applied to every visitor
// there was, and a denying one shut the site -- while its tab said the axis
// was inactive.

// unusable are the ways a database's path leads to none.
func unusable(t *testing.T) map[string]string {
	t.Helper()
	dir := t.TempDir()
	garbage, empty := filepath.Join(dir, "garbage.mmdb"), filepath.Join(dir, "empty.mmdb")
	if err := os.WriteFile(garbage, []byte("<html>404 Not Found</html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return map[string]string{
		"none configured":                 "",
		"a file that is not there":        filepath.Join(dir, "missing.mmdb"),
		"a file that is no database":      garbage,
		"an empty file":                   empty,
		"a directory in the file's place": dir,
	}
}

// withDatabases gives a configuration both databases, for a test of what a
// country's or a network's rule does.  They place documentation addresses.
func withDatabases(t testing.TB, s *settings.Settings) {
	t.Helper()
	s.IPGeo.MMDBPath = testutil.CountryDB(t, "203.0.113.0/24", "CN", "198.51.100.0/24", "JP")
	s.IPGeo.MMDBASNPath = testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"},
		testutil.ASNet{Prefix: "198.51.100.0/24", ASN: 64501, Org: "Another Network"})
}

// denyEveryoneElse sets both axes as allow lists with a rate beside a row.
func denyEveryoneElse(s *settings.Settings) {
	n := 30
	s.Nginx.Geo = settings.GeoConfig{DefaultAction: settings.GeoActionDeny, Rules: []settings.GeoRule{
		{Country: "JP", Action: settings.GeoActionSkip, Enabled: true},
		{Country: "US", Action: settings.GeoActionCaptchaOnly, RatePerMin: &n, Enabled: true},
	}}
	s.Nginx.Asn = settings.AsnConfig{DefaultAction: settings.GeoActionDeny, Rules: []settings.AsnRule{
		{ASN: 64500, Action: settings.GeoActionSkip, Enabled: true},
		{Org: "Another Network", Action: settings.GeoActionCaptchaOnly, RatePerMin: &n, Enabled: true},
	}}
}

func TestAnAxisWithoutItsDatabaseRests(t *testing.T) {
	country := testutil.CountryDB(t, "127.1.0.0/16", "JP", "127.4.0.0/16", "US")
	asn := asnNets(t)
	// rests: whether the action map says skip and nothing else.
	rests := func(inc, axis string) bool {
		return strings.Contains(inc, "map $unmask_"+axis+" $unmask_"+map[string]string{"country": "geo", "asn": "asn"}[axis]+"_action {\n    default \"skip\";\n}")
	}
	for what, path := range unusable(t) {
		t.Run(what, func(t *testing.T) {
			// The two are independent: the one without its file rests, the
			// other goes on.
			for _, c := range []struct {
				name             string
				country, asn     string
				geoRests, asRest bool
			}{
				{"neither", path, path, true, true},
				{"no country database", path, asn, true, false},
				{"no ASN database", country, path, false, true},
			} {
				inc := renderHTTPInc(t, func(s *settings.Settings) {
					denyEveryoneElse(s)
					s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.country, c.asn
				})
				if got := rests(inc, "country"); got != c.geoRests {
					t.Errorf("%s: the country axis rests: %v, want %v", c.name, got, c.geoRests)
				}
				if got := rests(inc, "asn"); got != c.asRest {
					t.Errorf("%s: the ASN axis rests: %v, want %v", c.name, got, c.asRest)
				}
				if got := !strings.Contains(inc, "zone=georate_"); got != c.geoRests {
					t.Errorf("%s: the country rates rest: %v, want %v", c.name, got, c.geoRests)
				}
				if got := !strings.Contains(inc, "zone=asnrate_"); got != c.asRest {
					t.Errorf("%s: the ASN rates rest: %v, want %v", c.name, got, c.asRest)
				}
			}
		})
	}
	// With both files the axes are what they were.
	inc := renderHTTPInc(t, func(s *settings.Settings) {
		denyEveryoneElse(s)
		s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = country, asn
	})
	for _, want := range []string{
		"map $unmask_country $unmask_geo_action {\n    default \"deny\";\n    \"JP\" \"skip\";\n    \"US\" \"skip\";\n}",
		"map $unmask_asn $unmask_asn_action {\n    default \"deny\";\n    \"AS64500\" \"skip\";\n",
		"zone=georate_0:10m rate=30r/m;",
		"zone=asnrate_0:10m rate=30r/m;",
	} {
		if !strings.Contains(inc, want) {
			t.Errorf("with both databases http.inc lacks\n%s", want)
		}
	}
}

// TestTheConfigurationSaysWhatItWasWrittenWithout: the head of http.inc names a
// filter that was left out, and why.  The files alone do not say: a database
// may be back since, or break off where only the render gets to.
func TestTheConfigurationSaysWhatItWasWrittenWithout(t *testing.T) {
	country := testutil.CountryDB(t, "10.0.0.0/16", "JP", "200.0.0.0/16", "US")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "10.0.0.0/16", ASN: 64500, Org: "Example Cloud"}, testutil.ASNet{Prefix: "200.0.0.0/16", ASN: 64501, Org: "Another Network"})
	brokenCountry := testutil.CountryDB(t, "10.0.0.0/16", "JP", "200.0.0.0/16", "US")
	brokenASN := testutil.ASNDB(t, testutil.ASNet{Prefix: "10.0.0.0/16", ASN: 64500, Org: "Example Cloud"}, testutil.ASNet{Prefix: "200.0.0.0/16", ASN: 64501, Org: "Another Network"})
	testutil.BreakMMDB(t, brokenCountry)
	testutil.BreakMMDB(t, brokenASN)
	if err := ipgeo.CountryDBUsable(brokenCountry); err != nil {
		t.Fatalf("the damaged database does not even look like one, and this test shows less than it says: %v", err)
	}
	gone := filepath.Join(t.TempDir(), "gone.mmdb")
	// A path that would end the line, or make it longer than nginx takes.
	odd := filepath.Join(t.TempDir(), "two\nlines: "+strings.Repeat("日本", 40))
	for _, c := range []struct {
		what, country, asn         string
		countryWhy, asnWhy         string // in the reason; "" for a filter that is there
		countryLeft, unusedCountry bool
	}{
		{what: "both databases", country: country, asn: asn},
		{what: "neither", country: gone, asn: "", countryWhy: "open " + gone, asnWhy: "no database is configured"},
		{what: "damaged", country: brokenCountry, asn: brokenASN, countryWhy: "invalid", asnWhy: "invalid"},
		{what: "one of them", country: country, asn: gone, asnWhy: "open " + gone},
		{what: "an odd path", country: odd, asn: asn, countryWhy: "two lines: 日本"},
	} {
		s := settings.Settings{}
		denyEveryoneElse(&s)
		s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.country, c.asn
		dir := t.TempDir()
		if _, known := LeftOut(dir); known {
			t.Errorf("%s: a directory without a configuration has one", c.what)
		}
		if err := Render(s, dir, "test"); err != nil {
			t.Fatal(err)
		}
		left, known := LeftOut(dir)
		if !known {
			t.Errorf("%s: the configuration is not read", c.what)
		}
		for _, f := range []struct {
			name string
			why  error
			want string
		}{{"country", left.Country, c.countryWhy}, {"ASN", left.ASN, c.asnWhy}} {
			if (f.why != nil) != (f.want != "") || f.why != nil && !strings.Contains(f.why.Error(), f.want) {
				t.Errorf("%s: the %s filter was left out because %v, want %q", c.what, f.name, f.why, f.want)
			}
		}
	}
	long := restNote(restCountry, errors.New(strings.Repeat("ながい", 300)))
	if len(long) > restWhyMax+40 || !utf8.ValidString(long) {
		t.Errorf("a reason of %d bytes is written, or cut within a letter", len(long))
	}
}

// TestNginxLetsEveryoneInWithoutADatabase has a real nginx answer visitors
// under two denying default actions, with the databases and without.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLetsEveryoneInWithoutADatabase(t *testing.T) {
	if os.Getenv("UNMASK_TEST_NGINX") == "" || os.Getenv("UNMASK_TEST_NGINX_MODULE") == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	country := testutil.CountryDB(t, "127.1.0.0/16", "JP", "127.4.0.0/16", "US")
	asn := asnNets(t)
	const (
		calm = "global: {known_browser_action: pass, unknown_ua_action: pass, header_integrity: false, stale_browser_challenge: false}\n"
		page = "        location / { include DIR/protect.inc; try_files /__none__ @site; }\n        location @site { return 200 SITE; }\n"
		geo  = "  geo: {default_action: deny, rules: [{country: JP, action: skip, enabled: true}]}\n"
		nets = "  asn: {default_action: deny, rules: [{asn: 64500, action: skip, enabled: true}]}\n"

		listed, unlisted, unknown = "127.1.0.1", "127.4.0.1", "127.0.0.1"
	)
	missing := filepath.Join(t.TempDir(), "missing.mmdb")
	for _, c := range []struct {
		what, countryDB, asnDB, rules string
		want                          map[string]string
	}{
		{"both databases", country, asn, geo + nets, map[string]string{listed: "200", unlisted: "403", unknown: "403"}},
		{"neither", missing, missing, geo + nets, map[string]string{listed: "200", unlisted: "200", unknown: "200"}},
		{"none configured", `""`, `""`, geo + nets, map[string]string{listed: "200", unlisted: "200", unknown: "200"}},
		{"no country database under a country rule", missing, asn, geo, map[string]string{listed: "200", unlisted: "200", unknown: "200"}},
		{"no ASN database under an ASN rule", country, missing, nets, map[string]string{listed: "200", unlisted: "200", unknown: "200"}},
		{"no ASN database, the country axis goes on", country, missing, geo + nets, map[string]string{listed: "200", unlisted: "403", unknown: "403"}},
		{"no country database, the ASN axis goes on", missing, asn, geo + nets, map[string]string{listed: "200", unlisted: "403", unknown: "403"}},
	} {
		t.Run(c.what, func(t *testing.T) {
			ask := startSite(t, calm+"ipgeo: {mmdb_path: "+c.countryDB+", mmdb_asn_path: "+c.asnDB+"}\nnginx:\n"+c.rules, "", page)
			for from, want := range c.want {
				if got, _ := ask(from, "/"); got != want {
					t.Errorf("a visitor from %s got %s, want %s", from, got, want)
				}
			}
		})
	}
}

// The render says in the log which filter it left out and why; what only
// compares two renders (a save does, before and after) says nothing.
func TestTheRenderNamesAFilterAtRest(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	var s settings.Settings
	denyEveryoneElse(&s)
	s.IPGeo.MMDBASNPath = testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
	dir := t.TempDir()
	if _, err := RenderSignature(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logged.String(), "at rest") {
		t.Errorf("a comparison logged: %s", logged.String())
	}
	if err := Render(s, dir, "test"); err != nil {
		t.Fatal(err)
	}
	if got := logged.String(); strings.Count(got, "WARNING: the country filter is at rest, its rules and default action apply to nobody: no database is configured") != 1 ||
		strings.Contains(got, "the ASN filter") {
		t.Errorf("the render logged: %s", got)
	}
}

// A custom rule with a condition on the country or on the network goes by the
// same databases.  Without one it stays, holds for nobody, and the head of
// http.inc and the log say why; the filters beside it are their own matter.
func TestACustomRuleWithoutItsDatabase(t *testing.T) {
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 16509, Org: "Amazon.com, Inc."})
	broken := testutil.ASNDB(t, testutil.ASNet{Prefix: "10.0.0.0/16", ASN: 16509, Org: "Amazon.com, Inc."}, testutil.ASNet{Prefix: "200.0.0.0/16", ASN: 7684, Org: "SAKURA Internet Inc."})
	testutil.BreakMMDB(t, broken)
	gone := filepath.Join(t.TempDir(), "gone.mmdb")
	rule := func(id, kind, value string) settings.CustomRule {
		return settings.CustomRule{ID: id, Enabled: true, Action: settings.GeoActionDeny, Conditions: []settings.CustomCondition{{Kind: kind, Values: []string{value}}}}
	}
	byCountry, byNumber, byCompany := rule("crcountry", "country", "JP"), rule("crnumber", "asn", "16509"), rule("crcompany", "hosting", "amazon")
	for _, c := range []struct {
		what                   string
		rules                  []settings.CustomRule
		country, asn           string
		countryWhy, networkWhy string // in the reason; "" for none
		networks               int    // the lines of the rules' own networks
	}{
		{"both databases", []settings.CustomRule{byCountry, byNumber, byCompany}, country, asn, "", "", 3},
		{"neither", []settings.CustomRule{byCountry, byNumber, byCompany}, gone, "", "open " + gone, "no database is configured", 0},
		{"no ASN database", []settings.CustomRule{byCountry, byCompany}, country, gone, "", "open " + gone, 1},
		{"a damaged one", []settings.CustomRule{byNumber, byCompany}, country, broken, "", "invalid", 0},
		{"no rule that needs one", []settings.CustomRule{rule("crip", "ip", "203.0.113.5")}, "", "", "", "", 0},
	} {
		var logged strings.Builder
		log.SetOutput(&logged)
		var s settings.Settings
		s.Nginx.CustomRules, s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.rules, c.country, c.asn
		dir := t.TempDir()
		err := Render(s, dir, "test")
		log.SetOutput(os.Stderr)
		if err != nil {
			t.Fatal(err)
		}
		left, _ := LeftOut(dir)
		if left.Country != nil || left.ASN != nil {
			t.Errorf("%s: a filter that is not in use was left out: %+v", c.what, left)
		}
		for _, f := range []struct {
			by   string
			why  error
			want string
		}{{"the country", left.RulesCountry, c.countryWhy}, {"the network", left.RulesASN, c.networkWhy}} {
			if (f.why != nil) != (f.want != "") || f.why != nil && !strings.Contains(f.why.Error(), f.want) {
				t.Errorf("%s: the rules by %s hold for nobody because %v, want %q", c.what, f.by, f.why, f.want)
			}
			if got := strings.Count(logged.String(), "WARNING: the custom rules with a condition on "+f.by+" hold for nobody: "); (got == 1) != (f.want != "") {
				t.Errorf("%s: the log names the rules by %s %d time(s): %s", c.what, f.by, got, logged.String())
			}
		}
		b, err := os.ReadFile(filepath.Join(dir, "http.inc"))
		if err != nil {
			t.Fatal(err)
		}
		inc, networks := string(b), 0
		for _, line := range []string{"203.0.113.0/24 JP;", "203.0.113.0/24 \"AS16509\";", "203.0.113.0/24 \"amazon\";"} {
			networks += strings.Count(inc, line)
		}
		if networks != c.networks {
			t.Errorf("%s: %d line(s) of networks, want %d", c.what, networks, c.networks)
		}
		for _, r := range c.rules {
			if !strings.Contains(inc, `"1"     "`+r.ID+`";`) {
				t.Errorf("%s: the rule %s is not in the configuration", c.what, r.ID)
			}
		}
	}
}

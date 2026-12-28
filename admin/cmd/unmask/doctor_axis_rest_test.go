package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// Doctor names a filter that is set to do something and has no database, and
// takes one that rests for what it is: a filter that stops nobody.
func TestDoctorNamesAFilterAtRest(t *testing.T) {
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
	gone := filepath.Join(t.TempDir(), "gone.mmdb")
	deny := settings.Nginx{
		Geo: settings.GeoConfig{Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionDeny, Enabled: true}}},
		Asn: settings.AsnConfig{DefaultAction: settings.GeoActionDeny},
	}
	// The crawlers as a new install passes them.
	config := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(config, []byte("server: {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fresh, err := settings.Load(config)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what         string
		nginx        settings.Nginx
		country, asn string
		ok, warn     []string // what a line of each kind says
		none         []string // in no line
	}{
		{"both databases there", deny, country, asn,
			[]string{"country filter | has a database", "ASN filter | has a database", "verified by name and calling network"}, nil, []string{"at rest"}},
		{"neither", deny, "", "",
			// Nobody is stopped, the link-preview fetchers included.
			[]string{"Twitterbot (AS13414) pass on their name; no country or ASN rule is in force"},
			[]string{"country filter | at rest: the country rules", "ASN filter | at rest: the ASN presets"},
			[]string{"cannot be verified"}},
		{"a file that is gone", deny, gone, asn,
			[]string{"ASN filter | has a database"}, []string{"country filter | at rest"}, []string{"ASN filter | at rest"}},
		{"no ASN database", deny, country, "",
			[]string{"country filter | has a database"},
			[]string{"ASN filter | at rest", "Twitterbot (AS13414) cannot be verified by their network: the ASN mmdb (ipgeo.mmdb_asn_path) cannot be used (no database is configured)"},
			[]string{"country filter | at rest"}},
		{"the ASN database in the country one's place", deny, asn, asn,
			nil, []string{"country filter | at rest"}, []string{"ASN filter | at rest"}},
		{"no rule and no default action", settings.Nginx{}, "", "",
			nil, nil, []string{"country filter", "ASN filter"}},
	} {
		t.Run(c.what, func(t *testing.T) {
			s := settings.Settings{Nginx: c.nginx}
			s.Nginx.SearchBots = fresh.Nginx.SearchBots
			s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.country, c.asn
			s.Nginx.OutputDir = t.TempDir()
			got, addOK, addWarn, _ := newCaptures()
			checkRestingAxes(s, addOK, addWarn)
			checkPreviewVerify(s, addOK, addWarn)
			for _, w := range c.ok {
				if !strings.Contains(strings.Join(got.ok, "\n"), w) {
					t.Errorf("no OK line %q in %q", w, got.ok)
				}
			}
			for _, w := range c.warn {
				if !strings.Contains(strings.Join(got.warn, "\n"), w) {
					t.Errorf("no WARN line %q in %q", w, got.warn)
				}
			}
			all := strings.Join(append(append([]string(nil), got.ok...), got.warn...), "\n")
			for _, n := range c.none {
				if strings.Contains(all, n) {
					t.Errorf("says %q:\n%s", n, all)
				}
			}
			if c.country == gone && !strings.Contains(all, gone) {
				t.Errorf("does not name the file that is gone:\n%s", all)
			}
		})
	}
}

// The configuration nginx is given is looked at as well: written without a
// filter whose database looks fine, or with the rules of one that went since.
func TestDoctorReadsWhatTheConfigurationWasWrittenWithout(t *testing.T) {
	country := testutil.CountryDB(t, "10.0.0.0/16", "JP", "200.0.0.0/16", "US")
	s := settings.Settings{}
	s.Nginx.OutputDir = t.TempDir()
	s.IPGeo.MMDBPath = country
	s.Nginx.Geo = settings.GeoConfig{DefaultAction: settings.GeoActionDeny, Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}}}
	render := func() {
		t.Helper()
		if err := nginxconf.Render(s, s.Nginx.OutputDir, "test"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when, warns string) {
		t.Helper()
		got, addOK, addWarn, _ := newCaptures()
		checkRestingAxes(s, addOK, addWarn)
		if warns == "" {
			if len(got.warn) != 0 || len(got.ok) != 1 || !strings.Contains(got.ok[0], "country filter | has a database") {
				t.Errorf("%s: %q, %q", when, got.ok, got.warn)
			}
			return
		}
		if len(got.warn) != 1 || !strings.Contains(got.warn[0], warns) {
			t.Errorf("%s: %q, want a warning with %q", when, got.warn, warns)
		}
	}
	render()
	check("the database is there", "")
	if err := os.Rename(country, country+".away"); err != nil {
		t.Fatal(err)
	}
	check("gone since", "country filter | about to rest: the database it goes by cannot be used (open "+country)
	render()
	check("written without it", "country filter | at rest: the country rules")
	if err := os.Rename(country+".away", country); err != nil {
		t.Fatal(err)
	}
	check("back, and not written again", "country filter | at rest: nginx's configuration was written without the country rules")
	render()
	check("written again", "")
	testutil.BreakMMDB(t, country)
	render()
	check("damaged", "if this stays, the file is damaged")
}

// The custom rules that go by a database have a line of their own, whether the
// filters are in use or not; the ones that need none have no line.
func TestDoctorNamesTheCustomRulesAtRest(t *testing.T) {
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 16509, Org: "Amazon.com, Inc."})
	gone := filepath.Join(t.TempDir(), "gone.mmdb")
	rule := func(id, kind, value string) settings.CustomRule {
		return settings.CustomRule{ID: id, Enabled: true, Action: settings.GeoActionDeny, Conditions: []settings.CustomCondition{{Kind: kind, Values: []string{value}}}}
	}
	both := []settings.CustomRule{rule("crjp", settings.CustomCondCountry, "JP"), rule("crcloud", settings.CustomCondHosting, "sakura")}
	for _, c := range []struct {
		what                 string
		rules                []settings.CustomRule
		country, asn         string // at the look
		renderedBy, renderAS string // the ones the configuration on disk was written with; "-" for no configuration
		ok, warn             []string
	}{
		{"both databases", both, country, asn, "-", "",
			[]string{"custom rules | the ones with a condition on the country have a database to go by", "custom rules | the ones with a condition on the network (an AS number, a hosting company) have a database to go by"}, nil},
		{"neither", both, gone, "", "-", "", nil,
			[]string{"custom rules | the ones with a condition on the country hold for nobody, because the database they go by cannot be used (open " + gone, "set ipgeo.mmdb_path to a database",
				"custom rules | the ones with a condition on the network (an AS number, a hosting company) hold for nobody, because", "set ipgeo.mmdb_asn_path to a database"}},
		{"gone since the last render", both[1:], country, gone, country, asn, nil,
			[]string{"custom rules | the ones with a condition on the network (an AS number, a hosting company) are about to hold for nobody"}},
		{"back since the last render", both[:1], country, asn, gone, asn, nil,
			[]string{"custom rules | the ones with a condition on the country hold for nobody: nginx's configuration was written without their networks (open " + gone}},
		{"rules that need none", []settings.CustomRule{rule("crip", settings.CustomCondIP, "203.0.113.5")}, "", "", "-", "", nil, nil},
	} {
		s := settings.Settings{Nginx: settings.Nginx{CustomRules: c.rules, OutputDir: t.TempDir()}}
		if c.renderedBy != "-" {
			s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.renderedBy, c.renderAS
			if err := nginxconf.Render(s, s.Nginx.OutputDir, "test"); err != nil {
				t.Fatal(err)
			}
		}
		s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = c.country, c.asn
		got, addOK, addWarn, _ := newCaptures()
		checkRestingAxes(s, addOK, addWarn)
		for _, k := range []struct{ got, want []string }{{got.ok, c.ok}, {got.warn, c.warn}} {
			all := strings.Join(k.got, "\n")
			for _, w := range k.want {
				if !strings.Contains(all, w) {
					t.Errorf("%s: no line %q in %q", c.what, w, k.got)
				}
			}
			if len(k.want) == 0 && len(k.got) != 0 {
				t.Errorf("%s: says %q", c.what, k.got)
			}
		}
	}
}

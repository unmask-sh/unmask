package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// settingsTab is a tab of the settings as the browser gets it.
func settingsTab(t *testing.T, h *Handler, tab, lang string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/"+tab+"/", nil)
	req.SetPathValue("tab", tab)
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
	rr := httptest.NewRecorder()
	h.AdminSettingsIndex(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("%s tab: %d", tab, rr.Code)
	}
	return rr.Body.String()
}

var axisRestsBand = regexp.MustCompile(`(?s)<div class="axis-rests" data-axis="(\w+)" role="alert">(.*?)</div>`)

// band is the warning that a filter is at rest, as it reads; "" without one.
func band(t *testing.T, page, axis string) string {
	t.Helper()
	m := axisRestsBand.FindAllStringSubmatch(page, -1)
	if len(m) == 0 {
		return ""
	}
	if len(m) > 1 || m[0][1] != axis {
		t.Errorf("the %s tab carries %d warning(s), the first of the %s filter", axis, len(m), m[0][1])
	}
	return html.UnescapeString(htmlTag.ReplaceAllString(m[0][2], ""))
}

// The country tab and the ASN tab say when the filter is set to do something
// and its database is not there to go by; a filter that has nothing to do is
// told that rules need one.
func TestTheTabSaysItsFilterIsAtRest(t *testing.T) {
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
	// A path is the operator's text, not markup.
	gone := filepath.Join(t.TempDir(), "<b>gone</b>.mmdb")
	inUse := settings.Nginx{
		Geo: settings.GeoConfig{DefaultAction: settings.GeoActionDeny},
		Asn: settings.AsnConfig{Providers: []settings.AsnProviderSel{{ID: "microsoft", Action: settings.GeoActionDeny, Enabled: true}}},
	}
	for _, c := range []struct {
		what         string
		nginx        settings.Nginx
		country, asn string
		tab, lang    string
		says         []string // the warning; none: there is no warning
		card         string   // the card in its place, and "" when it is the warning
	}{
		{"countries, a database", inUse, country, "", "geo", "en", nil, "mmdb loaded."},
		{"countries, none configured", inUse, "", asn, "geo", "en",
			[]string{"The country filter is at rest.", "(no path is set)", "they apply to nobody"}, ""},
		{"countries, the file is gone", inUse, gone, asn, "geo", "ja",
			[]string{"国別フィルタは休んでいます", "ファイルがありません: " + gone, "誰にも掛かりません"}, ""},
		{"countries, a database of something else", inUse, asn, asn, "geo", "en", []string{"the file cannot be read: " + asn + " names no country"}, ""},
		{"countries, nothing set and no database", settings.Nginx{}, "", asn, "geo", "en", nil, "The country database (mmdb) cannot be used (no path is set). Without it the country filter stays inactive"},
		{"networks, a database", inUse, "", asn, "asn", "en", nil, "ASN database loaded."},
		{"networks, none configured", inUse, country, "", "asn", "en",
			[]string{"The ASN filter is at rest.", "(no path is set)", "they apply to nobody"}, ""},
		{"networks, the file is gone", inUse, country, gone, "asn", "ja",
			[]string{"ASN フィルタは休んでいます", "ファイルがありません: " + gone, "誰にも掛かりません"}, ""},
		{"networks, nothing set and no database", settings.Nginx{}, country, gone, "asn", "ja", nil, "ASN データベース (mmdb) を使えません (ファイルがありません: " + gone},
	} {
		t.Run(c.what, func(t *testing.T) {
			h := newTestHandler(t)
			st := h.snapshotSettings()
			st.Nginx.Geo, st.Nginx.Asn = c.nginx.Geo, c.nginx.Asn
			st.IPGeo.MMDBPath, st.IPGeo.MMDBASNPath = c.country, c.asn
			h.SetSettings(st)
			page := settingsTab(t, h, c.tab, c.lang)
			got := band(t, page, c.tab)
			if len(c.says) == 0 && got != "" {
				t.Errorf("warns of a filter that is not at rest: %q", got)
			}
			for _, w := range c.says {
				if !strings.Contains(got, w) {
					t.Errorf("the warning lacks %q: %q", w, got)
				}
			}
			text := html.UnescapeString(htmlTag.ReplaceAllString(page, ""))
			if c.card != "" && !strings.Contains(text, c.card) {
				t.Errorf("the tab lacks %q", c.card)
			}
			if strings.Contains(page, "<b>gone</b>") {
				t.Error("the path of the database got into the page as markup")
			}
			// The link-preview fetchers' check goes by the ASN database.
			if off := c.asn != asn; strings.Contains(page, i18n.T(i18n.Lang(c.lang), "settings.geo.preview_asn_missing")) != off {
				t.Errorf("the fetchers' check is said to be off: want %v", off)
			}
			if strings.Contains(text, "settings.axis_db.") || strings.Contains(text, ".resting") || strings.Contains(text, "%!") {
				t.Error("a raw key or a stray argument in the page")
			}
		})
	}
}

// What nginx's configuration was written with is the tab's to say as well: a
// database that went after the last render leaves the rules in it until the
// next, and one that only the render finds damaged looks fine to a look at the
// file.
func TestTheTabGoesByTheConfigurationToo(t *testing.T) {
	country := testutil.CountryDB(t, "10.0.0.0/16", "JP", "200.0.0.0/16", "US")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "10.0.0.0/16", ASN: 64500, Org: "Example Cloud"}, testutil.ASNet{Prefix: "200.0.0.0/16", ASN: 64501, Org: "Another Network"})
	h := newTestHandler(t)
	st := h.snapshotSettings()
	st.Nginx.OutputDir = t.TempDir()
	st.IPGeo.MMDBPath, st.IPGeo.MMDBASNPath = country, asn
	st.Nginx.Geo = settings.GeoConfig{DefaultAction: settings.GeoActionDeny, Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}}}
	st.Nginx.Asn = settings.AsnConfig{Rules: []settings.AsnRule{{ASN: 64500, Action: settings.GeoActionDeny, Enabled: true}}}
	h.SetSettings(st)
	render := func() {
		t.Helper()
		if err := nginxconf.Render(*h.cfg(), st.Nginx.OutputDir, "test"); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want map[string][]string) {
		t.Helper()
		for axis, says := range want {
			got := band(t, settingsTab(t, h, axis, "en"), axis)
			if len(says) == 0 && got != "" {
				t.Errorf("%s: the %s tab warns: %q", when, axis, got)
			}
			for _, w := range says {
				if !strings.Contains(got, w) {
					t.Errorf("%s: the %s tab says %q, want %q in it", when, axis, got, w)
				}
			}
		}
	}
	render()
	check("both databases there", map[string][]string{"geo": nil, "asn": nil})
	for _, path := range []string{country, asn} {
		if err := os.Rename(path, path+".away"); err != nil {
			t.Fatal(err)
		}
	}
	check("both gone since", map[string][]string{
		"geo": {"The country database (mmdb) can no longer be used (there is no file at " + country, "still has the rules below", "the next time it is written"},
		"asn": {"The ASN database (mmdb) can no longer be used (there is no file at " + asn, "still has the rules below", "the next time it is written"},
	})
	render()
	check("written without them", map[string][]string{"geo": {"The country filter is at rest."}, "asn": {"The ASN filter is at rest."}})
	for _, path := range []string{country, asn} {
		if err := os.Rename(path+".away", path); err != nil {
			t.Fatal(err)
		}
		testutil.BreakMMDB(t, path)
	}
	render()
	check("both damaged", map[string][]string{
		"geo": {"The country filter is at rest.", "the file cannot be read: ", country},
		"asn": {"The ASN filter is at rest.", "the file cannot be read: ", asn},
	})
}

// The daemon keeps a database open whose file is gone, and still answers with
// it; what nginx is written without is what the tab has to say.
func TestTheTabGoesByTheFileNotTheOpenDatabase(t *testing.T) {
	h := newTestHandler(t)
	path := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	h.IPGeo = ipgeo.Open(path, "")
	t.Cleanup(h.IPGeo.Close)
	st := h.snapshotSettings()
	st.IPGeo.MMDBPath = path
	st.Nginx.Geo = settings.GeoConfig{Rules: []settings.GeoRule{{Country: "JP", Action: settings.GeoActionDeny, Enabled: true}}}
	h.SetSettings(st)
	if got := band(t, settingsTab(t, h, "geo", "en"), "geo"); got != "" {
		t.Errorf("the database is there: %q", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if !h.IPGeo.Loaded() {
		t.Fatal("the reader let go of the file: this test shows nothing")
	}
	if got := band(t, settingsTab(t, h, "geo", "en"), "geo"); !strings.Contains(got, "there is no file at "+path) {
		t.Errorf("the file is gone and the tab says %q", got)
	}
}

// What an empty rate field says it takes is what the row takes: the default
// rate, and none where the row lets its visitors pass.
func TestASkipRowSaysItTakesNoDefaultRate(t *testing.T) {
	h := newTestHandler(t)
	st := h.snapshotSettings()
	n := 5
	st.Nginx.Geo = settings.GeoConfig{DefaultRatePerMin: 30, Rules: []settings.GeoRule{
		{Country: "JP", Label: "skips", Action: settings.GeoActionSkip, Enabled: true},
		{Country: "US", Label: "acts", Action: settings.GeoActionDeny, Enabled: true},
		{Country: "DE", Label: "inherits", Enabled: true},
		{Country: "FR", Label: "own", Action: settings.GeoActionSkip, RatePerMin: &n, Enabled: true},
	}}
	st.Nginx.Asn = settings.AsnConfig{DefaultRatePerMin: 40,
		Providers: []settings.AsnProviderSel{{ID: "microsoft", Action: settings.GeoActionSkip, Enabled: true}, {ID: "amazon", Action: settings.GeoActionDeny, Enabled: true}},
		Rules: []settings.AsnRule{
			{ASN: 64500, Label: "skips", Action: settings.GeoActionSkip, Enabled: true},
			{ASN: 64501, Label: "acts", Action: settings.GeoActionDeny, Enabled: true},
			{Org: "Example", Label: "inherits", Enabled: true},
		}}
	h.SetSettings(st)
	placeholder := func(page, field string, nth int) string {
		m := regexp.MustCompile(`<input type="number" name="`+field+`"[^>]*placeholder="([^"]*)"`).FindAllStringSubmatch(page, -1)
		if nth >= len(m) {
			t.Fatalf("%d fields %s, want more than %d", len(m), field, nth)
		}
		return html.UnescapeString(m[nth][1])
	}
	pill := func(page, label string) string {
		at := strings.Index(page, `<div class="ttl">`+label+`</div>`)
		if at < 0 {
			t.Fatalf("no row %q", label)
		}
		m := regexp.MustCompile(`asn-rate-pill[^>]*>([^<]*)<`).FindStringSubmatch(page[at:])
		if m == nil {
			t.Fatalf("the row %q shows no rate", label)
		}
		return html.UnescapeString(m[1])
	}
	none := "inherit (" + i18n.T("en", "settings.asn.rate_ph") + ")"
	geo, asn := settingsTab(t, h, "geo", "en"), settingsTab(t, h, "asn", "en")
	for _, c := range []struct{ what, got, want string }{
		{"country, skips", placeholder(geo, "geo_rate", 0), none},
		{"country, acts", placeholder(geo, "geo_rate", 1), "inherit (30)"},
		{"country, inherits a challenge", placeholder(geo, "geo_rate", 2), "inherit (30)"},
		{"country, a new row", placeholder(geo, "geo_rate", 4), "inherit (30)"},
		{"country, skips, folded", pill(geo, "skips"), none},
		{"country, acts, folded", pill(geo, "acts"), "inherit (30) req/min"},
		{"country, a rate of its own", pill(geo, "own"), "5 req/min"},
		{"network, skips", placeholder(asn, "asn_rate", 0), none},
		{"network, acts", placeholder(asn, "asn_rate", 1), "inherit (40)"},
		{"network, inherits a challenge", placeholder(asn, "asn_rate", 2), "inherit (40)"},
		{"network, a new row", placeholder(asn, "asn_rate", 3), "inherit (40)"},
		{"network, skips, folded", pill(asn, "skips"), none},
		{"network, acts, folded", pill(asn, "acts"), "inherit (40) req/min"},
		{"preset, skips", placeholder(asn, "asn_provider_rate_microsoft", 0), none},
		{"preset, acts", placeholder(asn, "asn_provider_rate_amazon", 0), "inherit (40)"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %q, want %q", c.what, c.got, c.want)
		}
	}

	// A tab whose rules skip by default only throttles: a row that names no
	// action has the default rate.
	st.Nginx.Geo.DefaultRuleAction, st.Nginx.Asn.DefaultRuleAction = settings.GeoActionSkip, settings.GeoActionSkip
	h.SetSettings(st)
	geo, asn = settingsTab(t, h, "geo", "en"), settingsTab(t, h, "asn", "en")
	for _, c := range []struct{ what, got, want string }{
		{"country, skips", placeholder(geo, "geo_rate", 0), none},
		{"country, inherits a skip", placeholder(geo, "geo_rate", 2), "inherit (30)"},
		{"country, a new row", placeholder(geo, "geo_rate", 4), "inherit (30)"},
		{"country, acts", placeholder(geo, "geo_rate", 1), "inherit (30)"},
		{"network, skips", placeholder(asn, "asn_rate", 0), none},
		{"network, inherits a skip", placeholder(asn, "asn_rate", 2), "inherit (40)"},
		{"network, a new row", placeholder(asn, "asn_rate", 3), "inherit (40)"},
		{"network, acts", placeholder(asn, "asn_rate", 1), "inherit (40)"},
	} {
		if c.got != c.want {
			t.Errorf("rules skip by default: %s: %q, want %q", c.what, c.got, c.want)
		}
	}
}

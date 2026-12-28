package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// The field of a hosting line as the save takes it apart: a company's name can
// have a blank in it, and a list may be typed with blanks alone.
func TestTheFieldOfAHostingLine(t *testing.T) {
	for field, want := range map[string][]string{
		"sakura, xserver":                 {"sakura", "xserver"},
		"sakura xserver":                  {"sakura", "xserver"},
		"Alibaba Cloud, Google Cloud,":    {"Alibaba Cloud", "Google Cloud"},
		" SAKURA internet 、 gmo ovh ":     {"SAKURA internet", "gmo", "ovh"},
		"any":                             {"any"},
		"Example Cloud, sakura":           {"Example", "Cloud", "sakura"},
		"":                                nil,
		" , ":                             nil,
		"Linode / Akamai Cloud, hetzner,": {"Linode / Akamai Cloud", "hetzner"},
	} {
		if got := condValues(settings.CustomCondHosting, field); !reflect.DeepEqual(got, want) {
			t.Errorf("%q is taken as %q, want %q", field, got, want)
		}
	}
}

// hostingRule is a rule on the companies named.
func hostingRule(id string, values ...string) settings.CustomRule {
	return settings.CustomRule{ID: id, Label: id, Enabled: true, Action: settings.GeoActionCaptchaOnly,
		Conditions: []settings.CustomCondition{{Kind: settings.CustomCondHosting, Values: values}}}
}

// The tab names the companies in the row, posts their ids, and has a list to
// tick them from.
func TestTheTabNamesTheHostingCompanies(t *testing.T) {
	h := newTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{hostingRule("crjp", "sakura", "xserver"), hostingRule("crall", settings.CustomHostingAny)}
	})
	for lang, want := range map[string][]string{
		"en": {"<b>Hosting</b> SAKURA internet, Xserver<", "<b>Hosting</b> every company on the list<", ">Hosting company (cloud, VPS)<", ">Pick from the list<"},
		"ja": {"<b>ホスティング</b> SAKURA internet, Xserver<", "<b>ホスティング</b> 一覧のすべての業者<", ">ホスティング業者 (クラウド・VPS)<", ">一覧から選ぶ<"},
	} {
		page := settingsTab(t, h, "custom-rules", lang)
		for _, w := range append(want, `name="cc_crjp_values" value="sakura, xserver"`, `name="cc_crall_values" value="any"`, `<option value="hosting"`) {
			if !strings.Contains(page, w) {
				t.Errorf("the tab (%s) lacks %q", lang, w)
			}
		}
		_, list, ok := strings.Cut(page, `<template id="cc-hosting">`)
		list, _, _ = strings.Cut(list, "</template>")
		if !ok || strings.Count(list, `type="checkbox"`) != len(settings.HostingProviders)+1 || strings.Contains(list, "name=") {
			t.Errorf("the list to tick (%s) is not every company and the word for all, or is posted:\n%s", lang, list)
		}
		for _, hp := range settings.HostingProviders {
			if !strings.Contains(list, `value="`+hp.ID+`"`) || !strings.Contains(html.UnescapeString(list), "<span>"+hp.Label+"</span>") {
				t.Errorf("the list to tick (%s) lacks %s", lang, hp.ID)
			}
		}
		if strings.Contains(page, "settings.cr.") {
			t.Errorf("the tab (%s) shows a key", lang)
		}
		// The button is there on a hosting line alone.
		if got, want := strings.Count(page, `class="cc-pick" aria-expanded="false">`), 2; got != want {
			t.Errorf("the tab (%s) offers the list on %d lines, want %d", lang, got, want)
		}
	}
}

// A company is saved by its id whatever it was typed as, and a name of none
// is refused with the ones there are.
func TestTheSaveKeepsAHostingCompanysID(t *testing.T) {
	h := newTestHandler(t)
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yml")
	s := h.snapshotSettings()
	s.Nginx.OutputDir, s.CommunityBans.MapDir = dir, dir
	if err := settings.Save(s, cfg); err != nil {
		t.Fatal(err)
	}
	h.ConfigPath = cfg
	loaded, _ := settings.Load(cfg)
	h.SetSettings(loaded)
	save := func(field string) string {
		form := url.Values{"cr_id": {""}, "cr_key": {"new1"}, "cr_label": {"vps"}, "cr_enabled": {"1"}, "cr_action": {"captcha_only"},
			"cc_new1_kind": {"hosting"}, "cc_new1_values": {field}, "cc_new1_memo": {""}}
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=custom-rules", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminSettingsSave(rr, req)
		for _, c := range rr.Result().Cookies() {
			if strings.Contains(c.Name, "err") && c.Value != "" && c.MaxAge >= 0 {
				v, _ := url.QueryUnescape(c.Value)
				return v
			}
		}
		return ""
	}
	if refused := save("Alibaba Cloud, ConoHa, gmo, AWS"); refused != "" {
		t.Fatalf("refused: %s", refused)
	}
	got, _ := settings.Load(cfg)
	if rules := got.Nginx.CustomRules; len(rules) != 1 || !reflect.DeepEqual(rules[0].Conditions[0].Values, []string{"alibaba", "gmo", "amazon"}) {
		t.Fatalf("saved: %+v", rules)
	}
	inc, err := os.ReadFile(filepath.Join(dir, "http.inc"))
	if err != nil || !strings.Contains(string(inc), "map $unmask_cr_hosting $unmask_cr_1_c1 {\n    default 0;\n    \"amazon\" 1;\n    \"alibaba\" 1;\n    \"gmo\" 1;\n}") {
		t.Errorf("nginx's configuration does not have the three: %v", err)
	}
	if refused := save("sakura, nobody"); !strings.Contains(refused, `rule 1 (vps): condition 1 (hosting): "nobody" is not a hosting company on the list: amazon, `) {
		t.Errorf("a name of none: %q", refused)
	}
}

// A rule that goes by a database says on its card that it holds for nobody
// while that cannot be used, on the tab and as a draft; one that needs none
// says nothing.
func TestARuleSaysItsDatabaseCannotBeUsed(t *testing.T) {
	country := testutil.CountryDB(t, "203.0.113.0/24", "JP")
	asn := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 16509, Org: "Amazon.com, Inc."})
	gone := filepath.Join(t.TempDir(), "<b>gone</b>.mmdb")
	h := newTestHandler(t)
	dir := t.TempDir()
	byCountry := settings.CustomRule{ID: "crjp", Enabled: true, Action: settings.GeoActionPoWOnly,
		Conditions: []settings.CustomCondition{{Kind: settings.CustomCondCountry, Values: []string{"JP"}}, {Kind: settings.CustomCondASN, Values: []string{"64500"}}}}
	byPath := settings.CustomRule{ID: "crpath", Enabled: true, Action: settings.GeoActionDeny, Conditions: []settings.CustomCondition{{Kind: settings.CustomCondPath, Values: []string{"^/x"}}}}
	set := func(countryDB, asnDB string) {
		h.updateSettingsInMemory(func(s *settings.Settings) {
			s.Nginx.OutputDir, s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = dir, countryDB, asnDB
			s.Nginx.CustomRules = []settings.CustomRule{byCountry, hostingRule("crcloud", settings.CustomHostingAny), byPath}
		})
	}
	// notes are the notes of a card, as they read.
	notes := func(page, id string) (out []string) {
		_, card, ok := strings.Cut(page, id)
		if !ok {
			t.Fatalf("no card %q", id)
		}
		card, _, _ = strings.Cut(card, `<div class="cr-head">`)
		for _, p := range strings.Split(card, "data-rests>")[1:] {
			p, _, _ = strings.Cut(p, "</p>")
			out = append(out, html.UnescapeString(p))
		}
		return out
	}
	for _, c := range []struct {
		what, country, asn string
		byCountry, byASN   string // the cause in the note; "" for no note
	}{
		{"both databases", country, asn, "", ""},
		{"none configured", "", "", "no path is set", "no path is set"},
		{"no country database", gone, asn, "there is no file at " + gone, ""},
		{"no ASN database", country, gone, "", "there is no file at " + gone},
	} {
		set(c.country, c.asn)
		page := settingsTab(t, h, "custom-rules", "en")
		check := func(card string, got []string, causes ...string) {
			t.Helper()
			var want []string
			for _, cause := range causes {
				if cause != "" {
					want = append(want, cause)
				}
			}
			if len(got) != len(want) {
				t.Errorf("%s: %s has the notes %q, want %q", c.what, card, got, want)
				return
			}
			for i := range want {
				if !strings.Contains(got[i], "database cannot be used ("+want[i]+"). In an nginx configuration written while it cannot, this rule holds for nobody.") {
					t.Errorf("%s: %s says %q, want the cause %q", c.what, card, got[i], want[i])
				}
			}
		}
		check("the rule by country and number", notes(page, `id="rule-crjp"`), c.byCountry, c.byASN)
		check("the rule by company", notes(page, `id="rule-crcloud"`), c.byASN)
		check("the rule by path", notes(page, `id="rule-crpath"`))

		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/custom-rules/draft?c=hosting%3Asakura&action=deny", nil)
		req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminCustomRuleDraftCard(rr, req)
		check("a draft", notes(rr.Body.String(), `id="cr-draft"`), c.byASN)
	}

	// The database is back, and nginx's configuration is the one written
	// without it.
	set(country, gone)
	if err := nginxconf.Render(*h.cfg(), dir, "test"); err != nil {
		t.Fatal(err)
	}
	set(country, asn)
	if got := notes(settingsTab(t, h, "custom-rules", "ja"), `id="rule-crcloud"`); len(got) != 1 || !strings.Contains(got[0], "ASN データベースを使えません") || !strings.Contains(got[0], "gone") {
		t.Errorf("written without the database that is back: %q", got)
	}
}

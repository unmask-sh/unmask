package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// What an upgrade makes a setting of the operator's own refuse waits for the
// review where the install asks for one, and the pages say so: the tab it is
// set on that it does not act yet, the dashboard what it is going to do.
func TestThePagesSayWhatWaitsForTheReview(t *testing.T) {
	const deny = settings.RateChallengeDeny
	h := stoppedInstall(t)
	h.Version = "0.1.64"
	base := h.snapshotSettings()
	base.Nginx.Asn.CloudHerdDisabled = true // the one preset of v0.1.64, which would wait as well
	install := func(reviewed string, set func(*settings.Settings)) {
		s := base
		s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, reviewed
		set(&s)
		h.SetSettings(s)
	}
	dashboard := func(lang string) string {
		t.Helper()
		r := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil), user.RoleSuperadmin)
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
		rr := httptest.NewRecorder()
		if h.AdminTopOverview(rr, r); rr.Code != http.StatusOK {
			t.Fatalf("the dashboard: status %d", rr.Code)
		}
		return html.UnescapeString(rr.Body.String())
	}
	const denyNote, listNote = `id="deny-waits"`, `data-gw-list-waits`
	tabs := []string{"global", "honeypot", "ua-filter", "ja4-verdicts", "rate-limit", "gateway"}
	for _, c := range []struct {
		what  string
		set   func(*settings.Settings)
		on    []string            // the tabs that say so
		note  string              // in these words
		id    string              // of the banner's line
		names map[string][]string // in it, by language
	}{
		{"the operating mode", func(s *settings.Settings) { s.Global.UnknownUAAction = deny },
			[]string{"global"}, denyNote, "deny_refuses", map[string][]string{"ja": {"PoW を解いた相手も拒否", "動作モード"}, "en": {"solved the proof of work", "Operating mode"}}},
		{"a trap", func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap", Action: deny}}
		}, []string{"honeypot"}, denyNote, "deny_refuses", map[string][]string{"ja": {"honeypot"}, "en": {"Honeypot"}}},
		{"old browsers", func(s *settings.Settings) { s.Global.StaleBrowserChallenge, s.Global.StaleBrowserAction = true, deny },
			[]string{"ua-filter"}, denyNote, "deny_refuses", map[string][]string{"ja": {"UA フィルタ"}, "en": {"UA filter"}}},
		{"the rate limit's default, which the traps and the verdicts inherit", func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = deny },
			[]string{"honeypot", "ja4-verdicts"}, denyNote, "deny_refuses", map[string][]string{"ja": {"honeypot, JA4 verdict"}, "en": {"Honeypot, JA4 verdict"}}},
		{"a gateway's list", func(s *settings.Settings) {
			s.Gateway = settings.GatewayConfig{Listen: []string{"http"}, Hostnames: settings.GatewayHostnames{Mode: settings.GatewayHostsCustom, Names: "a.test b.test c.test d.test e.test f.test g.test"}}
		}, []string{"gateway"}, listNote, "gateway_hostnames", map[string][]string{"ja": {"a.test, b.test, c.test, d.test ほか 3 件"}, "en": {"a.test, b.test, c.test, d.test and 3 more"}}},
		{"nothing of the kind", func(*settings.Settings) {}, nil, "", "", nil},
	} {
		install("v0.1.63", c.set)
		for _, lang := range []string{"ja", "en"} {
			for _, tab := range tabs {
				page, want := renderTab(t, h, tab, user.RoleSuperadmin, lang), slices.Contains(c.on, tab)
				if got := strings.Contains(page, denyNote) || strings.Contains(page, listNote); got != want || want && !strings.Contains(page, c.note) {
					t.Errorf("%s, %s: the %s tab says that something waits: %v, want %v", c.what, lang, tab, got, want)
				}
				if strings.Contains(page, "settings.deny_waits") || strings.Contains(page, "settings.gateway.list_waits") || strings.Contains(page, "%!") {
					t.Errorf("%s, %s: the %s tab shows a raw text", c.what, lang, tab)
				}
			}
			page := dashboard(lang)
			i := strings.Index(page, "<code>"+c.id+"</code>")
			if c.id == "" {
				if strings.Contains(page, "/admin/upgrade-review/apply") {
					t.Errorf("%s, %s: the dashboard asks for a review", c.what, lang)
				}
				continue
			}
			if i < 0 {
				t.Errorf("%s, %s: the dashboard's banner has no %s", c.what, lang, c.id)
				continue
			}
			line, _, _ := strings.Cut(page[i:], "</li>")
			for _, w := range c.names[lang] {
				if !strings.Contains(line, w) {
					t.Errorf("%s, %s: the dashboard says %q, want %q in it", c.what, lang, line, w)
				}
			}
			if strings.Contains(line, "overview.upgrade_review") || strings.Contains(line, "%!") {
				t.Errorf("%s, %s: a raw text: %q", c.what, lang, line)
			}
		}
		install("v0.1.64", c.set)
		for _, tab := range c.on {
			if page := renderTab(t, h, tab, user.RoleSuperadmin, "en"); strings.Contains(page, denyNote) || strings.Contains(page, listNote) {
				t.Errorf("%s: reviewed, and the %s tab says that it waits", c.what, tab)
			}
		}
	}
}

// The first "deny" picked on a page that says what it does waits for nothing;
// one picked beside another that waits is no review of that one.
func TestADenyPickedAfterTheUpgradeWaitsForNothing(t *testing.T) {
	const deny, note = settings.RateChallengeDeny, `id="deny-waits"`
	h := stoppedInstall(t)
	h.Version = "0.1.64"
	onDisk := func() settings.Settings {
		t.Helper()
		s, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	install := func(set func(*settings.Settings)) {
		t.Helper()
		s := onDisk()
		s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
		s.Nginx.Asn.CloudHerdDisabled = true // the one preset of v0.1.64, which would wait as well
		s.Global.UnknownUAAction, s.Global.StaleBrowserAction = "", ""
		set(&s)
		if err := settings.Save(s, h.ConfigPath); err != nil {
			t.Fatal(err)
		}
		h.SetSettings(onDisk())
	}
	pick := func() {
		t.Helper()
		forms := parseForms(renderTab(t, h, "global", user.RoleSuperadmin, "en"))
		i := slices.IndexFunc(forms, func(f htmlForm) bool { return sectionOf(f.action) == "global" })
		if i < 0 {
			t.Fatal("no form of the operating mode")
		}
		v := forms[i].values()
		v.Set("global_unknown_ua_action", deny)
		if res := settingsSave(t, h, "global", v); res.StatusCode != http.StatusFound || !strings.Contains(res.Header.Get("Location"), "saved=1") {
			t.Fatalf("save: status %d to %s", res.StatusCode, res.Header.Get("Location"))
		}
		if got := onDisk().Global.UnknownUAAction; got != deny {
			t.Fatalf("saved as %q", got)
		}
	}

	install(func(*settings.Settings) {})
	pick()
	if v := onDisk().Nginx.EnforcementReviewedVersion; v != "v0.1.64" || strings.Contains(renderTab(t, h, "global", user.RoleSuperadmin, "en"), note) {
		t.Errorf("the first deny: reviewed up to %s, want v0.1.64 and no note", v)
	}

	install(func(s *settings.Settings) { s.Global.StaleBrowserChallenge, s.Global.StaleBrowserAction = true, deny })
	pick()
	if v := onDisk().Nginx.EnforcementReviewedVersion; v != "v0.1.63" || !strings.Contains(renderTab(t, h, "global", user.RoleSuperadmin, "en"), note) {
		t.Errorf("beside one from before the upgrade: reviewed up to %s, and nobody has", v)
	}
}

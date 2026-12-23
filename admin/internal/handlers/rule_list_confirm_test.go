package handlers

import (
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

func networkForm(pairs url.Values) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=network",
		strings.NewReader(pairs.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r.ParseForm()
	return r
}

// A row switched off stays in the config (one-click re-enable) but stops
// counting: the gate, the allow-all detection and the lockout guard all judge
// the enabled subset only.
func TestApplyNetworkFormDisabledRows(t *testing.T) {
	var n settings.Nginx
	r := networkForm(url.Values{
		"admin_allowed_ips":         {"10.0.0.0/8", "203.0.113.7"},
		"admin_allowed_ips_title":   {"office", "old vpn"},
		"admin_allowed_ips_enabled": {"1", "0"},
	})
	if err := applyNetworkForm(&n, r, "en", "10.1.2.3", "admin.example.com"); err != nil {
		t.Fatalf("save: %v", err)
	}
	if len(n.AdminAllowedIPs) != 2 || len(n.AdminAllowedIPsDisabled) != 2 {
		t.Fatalf("rows/flags = %v / %v", n.AdminAllowedIPs, n.AdminAllowedIPsDisabled)
	}
	if n.AdminAllowedIPsDisabled[0] || !n.AdminAllowedIPsDisabled[1] {
		t.Errorf("disabled flags misaligned: %v", n.AdminAllowedIPsDisabled)
	}

	// The operator's own IP is admitted only by the row being switched OFF:
	// that save is a lockout and must be rejected.
	r = networkForm(url.Values{
		"admin_allowed_ips":         {"203.0.113.7", "10.0.0.0/8"},
		"admin_allowed_ips_enabled": {"0", "1"},
	})
	if err := applyNetworkForm(&n, r, "en", "203.0.113.7", "admin.example.com"); err == nil {
		t.Error("disabling the row that admits the operator must be rejected as a lockout")
	}

	// Every row off = effectively empty = "no restriction", same as an empty
	// list; not a lockout.
	r = networkForm(url.Values{
		"admin_allowed_ips":         {"10.0.0.0/8"},
		"admin_allowed_ips_enabled": {"0"},
	})
	if err := applyNetworkForm(&n, r, "en", "203.0.113.7", "admin.example.com"); err != nil {
		t.Errorf("all-off list means open, not lockout: %v", err)
	}
	if n.AdminAllowedIPsDisabled == nil || !n.AdminAllowedIPsDisabled[0] {
		t.Errorf("all-off flags lost: %v", n.AdminAllowedIPsDisabled)
	}

	// A dropped duplicate value must drop its flag too, or every later toggle
	// slides onto the wrong row.
	r = networkForm(url.Values{
		"admin_allowed_ips":         {"10.0.0.0/8", "10.0.0.0/8", "192.0.2.0/24"},
		"admin_allowed_ips_enabled": {"1", "1", "0"},
	})
	if err := applyNetworkForm(&n, r, "en", "10.1.2.3", "admin.example.com"); err != nil {
		t.Fatalf("save: %v", err)
	}
	if len(n.AdminAllowedIPs) != 2 || len(n.AdminAllowedIPsDisabled) != 2 ||
		n.AdminAllowedIPsDisabled[0] || !n.AdminAllowedIPsDisabled[1] {
		t.Errorf("dedup slid the flags: %v / %v", n.AdminAllowedIPs, n.AdminAllowedIPsDisabled)
	}
}

// All-enabled rows keep the legacy shape: no *_disabled key lands in the yml.
func TestApplyNetworkFormAllEnabledKeepsLegacyShape(t *testing.T) {
	var n settings.Nginx
	r := networkForm(url.Values{
		"admin_allowed_ips":         {"10.0.0.0/8"},
		"admin_allowed_ips_enabled": {"1"},
	})
	if err := applyNetworkForm(&n, r, "en", "10.1.2.3", ""); err != nil {
		t.Fatalf("save: %v", err)
	}
	if n.AdminAllowedIPsDisabled != nil {
		t.Errorf("all-enabled list should store no flags, got %v", n.AdminAllowedIPsDisabled)
	}
}

func TestEnabledValues(t *testing.T) {
	vals := []string{"a", "b", "c"}
	if got := settings.EnabledValues(vals, nil); len(got) != 3 {
		t.Errorf("nil flags: %v", got)
	}
	if got := settings.EnabledValues(vals, []bool{false, true}); len(got) != 2 || got[1] != "c" {
		t.Errorf("short flags: %v", got)
	}
	if got := settings.EnabledValues(nil, nil); len(got) != 0 {
		t.Errorf("empty: %v", got)
	}
}

// The /admin/* IP gate must treat a disabled row as absent -- otherwise
// "switched off" would still admit the address, which is the exact accident
// the confirm-style rows exist to prevent.
func TestAdminGateSkipsDisabledRows(t *testing.T) {
	h := newTestHandler(t)
	// SetupNeeded bypasses the gate while no admin user exists -- give the
	// install a completed shape so the gate actually runs.
	if _, err := h.DB.Exec(`CREATE TABLE unmask_user (id INTEGER PRIMARY KEY, username TEXT)`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.DB.Exec(`INSERT INTO unmask_user (username) VALUES ('op')`); err != nil {
		t.Fatal(err)
	}
	s := h.snapshotSettings()
	s.Server.BasePath = "/unmask"
	s.Nginx.AdminAllowedIPs = []string{"10.0.0.0/8", "192.0.2.1"}
	s.Nginx.AdminAllowedIPsDisabled = []bool{false, true}
	h.SetSettings(s)

	gate := h.AdminIPAllowMiddleware(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/?range=1h", nil)
	req.RemoteAddr = "192.0.2.1:44321"
	rr := httptest.NewRecorder()
	gate(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Errorf("disabled allowlist row still admits its IP: %d", rr.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/?range=1h", nil)
	req.RemoteAddr = "10.9.9.9:44321"
	rr = httptest.NewRecorder()
	gate(rr, req)
	if rr.Code == http.StatusForbidden {
		t.Errorf("enabled row stopped admitting its range: %d", rr.Code)
	}
}

// Defined-site rows honour their toggle across every consumer: ghost
// detection and the sites form round-trip.
func TestSiteDefinedDisabledRows(t *testing.T) {
	c := settings.SiteAcceptanceConfig{
		Mode:            settings.SiteModeDefined,
		Defined:         []string{"a.example.com", "b.example.com"},
		DefinedDisabled: []bool{false, true},
	}
	if c.IsGhost("a.example.com") {
		t.Error("enabled definition must not be a ghost")
	}
	if !c.IsGhost("b.example.com") {
		t.Error("a disabled definition reverts the site to ghost handling")
	}
	if got := c.ActiveDefined(); len(got) != 1 || got[0] != "a.example.com" {
		t.Errorf("ActiveDefined = %v", got)
	}

	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=sites",
		strings.NewReader(url.Values{
			"site_mode":            {"defined"},
			"site_defined":         {"A.example.com", "b.example.com"},
			"site_defined_title":   {"main", ""},
			"site_defined_enabled": {"1", "0"},
		}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r.ParseForm()
	var got settings.SiteAcceptanceConfig
	applySitesForm(&got, r)
	if len(got.Defined) != 2 || got.Defined[0] != "a.example.com" {
		t.Fatalf("Defined = %v", got.Defined)
	}
	if len(got.DefinedDisabled) != 2 || got.DefinedDisabled[0] || !got.DefinedDisabled[1] {
		t.Errorf("DefinedDisabled = %v", got.DefinedDisabled)
	}
	if len(got.DefinedTitle) != 2 || got.DefinedTitle[0] != "main" {
		t.Errorf("DefinedTitle = %v", got.DefinedTitle)
	}
}

// A disabled trusted-LB extra is out of the trusted set entirely.
func TestTrustedLBExtraDisabled(t *testing.T) {
	var n settings.Nginx
	n.TrustedLBExtra = []settings.TrustedLBExtra{
		{ID: "mylb", CIDRs: []string{"198.51.100.0/24"}, Disabled: true},
	}
	if trusted, _ := nginxconf.IsTrustedLBIP("198.51.100.9", n); trusted {
		t.Error("a disabled LB extra must not be trusted")
	}
	n.TrustedLBExtra[0].Disabled = false
	if trusted, vendor := nginxconf.IsTrustedLBIP("198.51.100.9", n); !trusted || vendor != "mylb" {
		t.Error("the same row enabled must be trusted again")
	}
}

// networkTabHandler is a handler whose network tab can be saved as it stands,
// on the settings change makes.
func networkTabHandler(t *testing.T, change func(*settings.Settings)) *Handler {
	t.Helper()
	h := ruleTestHandler(t)
	s := h.snapshotSettings()
	s.Server.Bind, s.Server.Port = "127.0.0.1", 9477
	change(&s)
	if err := settings.Save(s, h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	// As the daemon has them: read back, with what an unset field stands for.
	s, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	return h
}

// networkTabForm is the network tab's own form, as a browser would post it.
func networkTabForm(t *testing.T, page string) url.Values {
	t.Helper()
	for _, f := range parseForms(page) {
		if sectionOf(f.action) == "network" {
			return f.values()
		}
	}
	t.Fatal("the network tab has no form")
	return nil
}

// Every preset that can be trusted has its box on the network tab, with the
// ranges it trusts now -- also one that takes them from the CDN list, as
// CloudFront does.  Where two are for the same CDN, the page says which is
// for whom, in the reader's language and without the renderer's own names.
func TestNetworkTabShowsEveryLBPreset(t *testing.T) {
	h := ruleTestHandler(t)
	rows := map[string]LBPresetView{}
	for _, p := range buildLBPresetView(h.cfg().Nginx) {
		rows[p.ID] = p
	}
	for _, p := range nginxconf.LBIPRanges {
		on := nginxconf.EffectiveLBs(settings.Nginx{TrustedLBPresets: []string{p.ID}})
		row, shown := rows[p.ID]
		if shown != (len(on) == 1) {
			t.Errorf("%s: on the page: %v, trusted when it is on: %v", p.ID, shown, len(on) == 1)
		}
		if shown && (fmt.Sprint(row.CIDRs) != fmt.Sprint(on[0].CIDRs) || row.CIDRCount != len(on[0].CIDRs)) {
			t.Errorf("%s: the page shows %d ranges, nginx is given %d", p.ID, row.CIDRCount, len(on[0].CIDRs))
		}
		if u, err := url.Parse(row.Source); shown && (err != nil || u.Host == "" || strings.Contains(row.Source, " ")) {
			t.Errorf("%s: the page links to %q for the vendor's own list", p.ID, row.Source)
		}
	}
	for _, lang := range []string{"ja", "en"} {
		page := renderAs(t, func(w http.ResponseWriter, r *http.Request) {
			r.SetPathValue("tab", "network")
			h.AdminSettingsIndex(w, r)
		}, "/unmask/admin/settings/network/", user.RoleSuperadmin, lang)
		for _, id := range []string{"cloudfront", "aws_cloudfront"} {
			_, row, found := strings.Cut(page, `name="trusted_lb_preset" value="`+id+`"`)
			row, _, _ = strings.Cut(row, "</label>")
			if note := html.EscapeString(i18n.T(i18n.Lang(lang), "settings.network.lb_note_"+id)); !found || !strings.Contains(row, note) {
				t.Errorf("%s: %s is not on the page with the word on who it is for:\n%s", lang, id, row)
			}
		}
		if strings.Contains(page, nginxconf.NoJA4HeaderVar) {
			t.Errorf("%s: the page shows %s, a name of the rendered configuration", lang, nginxconf.NoJA4HeaderVar)
		}
	}
}

// Saving the network tab changes the presets whose boxes it has, and no other:
// an id of a newer release, or of a preset without a range, is not on the page
// to be ticked, so its absence from the form says nothing.
func TestNetworkTabKeepsThePresetsItDoesNotShow(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.TrustedLBPresets = []string{"cloudfront", "aws_alb", "gcp", "of_a_newer_release"}
	})
	stored := func() []string {
		t.Helper()
		cur, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return slices.Sorted(slices.Values(cur.Nginx.TrustedLBPresets))
	}
	save := func(form url.Values) {
		t.Helper()
		if loc := settingsSave(t, h, "network", form).Header.Get("Location"); !strings.Contains(loc, "saved=1") {
			t.Fatalf("the save was refused: %s", loc)
		}
	}
	form := networkTabForm(t, draftPage(t, h, "network", nil))
	save(form)
	if got := fmt.Sprint(stored()); got != "[aws_alb cloudfront gcp of_a_newer_release]" {
		t.Errorf("after a save of the untouched tab: %s", got)
	}
	form["trusted_lb_preset"] = []string{"cloudflare", "gcp"}
	save(form)
	if got := fmt.Sprint(stored()); got != "[aws_alb cloudflare gcp of_a_newer_release]" {
		t.Errorf("after ticking one box and clearing another: %s", got)
	}
}

// The trusted-LB form round-trips label + enabled through the rule-row shape.
func TestApplyTrustedLBFormLabelAndEnabled(t *testing.T) {
	var n settings.Nginx
	r := networkForm(url.Values{
		"lb_extra_id":      {"lb1", "lb2"},
		"lb_extra_label":   {"front LB", ""},
		"lb_extra_cidrs":   {"198.51.100.0/24", "203.0.113.0/24"},
		"lb_extra_header":  {"X-Client-JA4", "X-Client-JA4"},
		"lb_extra_enabled": {"1", "0"},
	})
	if err := applyTrustedLBForm(&n, r, "en"); err != nil {
		t.Fatal(err)
	}
	if len(n.TrustedLBExtra) != 2 {
		t.Fatalf("extras = %+v", n.TrustedLBExtra)
	}
	if n.TrustedLBExtra[0].Label != "front LB" || n.TrustedLBExtra[0].Disabled {
		t.Errorf("row1 = %+v", n.TrustedLBExtra[0])
	}
	if !n.TrustedLBExtra[1].Disabled {
		t.Errorf("row2 lost its off flag: %+v", n.TrustedLBExtra[1])
	}
}

// A custom LB row that cannot be used as it is typed is refused by name.
// Nothing is saved, and the page the save comes back to has every row as
// typed, the bad one open with the reason under it: corrected there, it saves.
func TestUnusableLBRowIsNamedAndKept(t *testing.T) {
	type row struct{ label, id, cidrs, header, on string }
	set := func(form url.Values, rows ...row) {
		for _, f := range []string{"lb_extra_label", "lb_extra_id", "lb_extra_cidrs", "lb_extra_header", "lb_extra_enabled"} {
			form.Del(f)
		}
		for _, r := range rows {
			form.Add("lb_extra_label", r.label)
			form.Add("lb_extra_id", r.id)
			form.Add("lb_extra_cidrs", r.cidrs)
			form.Add("lb_extra_header", r.header)
			form.Add("lb_extra_enabled", r.on)
		}
	}
	front := row{"front", "front-lb", "198.51.100.0/24", "X-Client-JA4", "1"}
	lang := i18n.Resolve(httptest.NewRequest(http.MethodGet, "/", nil))
	for _, c := range []struct {
		name string
		typo row
		msg  string // the message's key, and what it names
		args []any
	}{
		{"no id", row{"office", "", "203.0.113.0/24", "", "1"}, "err.lb_extra_no_id", []any{"office"}},
		{"nothing but the ranges", row{"", "", "203.0.113.0/24", "", "1"}, "err.lb_extra_no_id", []any{"203.0.113.0/24"}},
		{"nothing but a title", row{"office", "", "", "", "1"}, "err.lb_extra_no_id", []any{"office"}},
		{"a dot in the id", row{"office", "my.lb", "203.0.113.0/24", "", "1"}, "err.lb_extra_id_invalid", []any{"my.lb"}},
		{"a space in the id", row{"", "my lb", "203.0.113.0/24", "", "1"}, "err.lb_extra_id_invalid", []any{"my lb"}},
		{"the id of the row before", row{"office", "front-lb", "203.0.113.0/24", "", "1"}, "err.lb_extra_id_twice", []any{"front-lb"}},
		{"a typo in the only range", row{"office", "office-lb", "203.0.113.0/244", "", "1"}, "err.lb_extra_cidr_invalid", []any{"office", "203.0.113.0/244"}},
		{"a typo in one range of two", row{"", "office-lb", "203.0.113.0/24, 198.51.100.300", "", "1"}, "err.lb_extra_cidr_invalid", []any{"office-lb", "198.51.100.300"}},
		{"a typo in a row that is off", row{"office", "office-lb", "203.0.113.0/244", "", "0"}, "err.lb_extra_cidr_invalid", []any{"office", "203.0.113.0/244"}},
		{"no range", row{"office", "office-lb", "", "", "1"}, "err.lb_extra_no_cidr", []any{"office"}},
		{"a header name that is none", row{"office", "office-lb", "203.0.113.0/24", "X Client JA4", "1"}, "err.lb_extra_header_invalid", []any{"office", "X Client JA4"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := networkTabHandler(t, func(s *settings.Settings) {
				s.Nginx.TrustedLBExtra = []settings.TrustedLBExtra{{ID: front.id, Label: front.label, CIDRs: []string{front.cidrs}, Header: "$http_x_client_ja4"}}
			})
			stored := func() []settings.TrustedLBExtra {
				t.Helper()
				cur, err := settings.Load(h.ConfigPath)
				if err != nil {
					t.Fatal(err)
				}
				return cur.Nginx.TrustedLBExtra
			}
			form := networkTabForm(t, draftPage(t, h, "network", nil))
			set(form, front, c.typo)
			res := settingsSave(t, h, "network", form)
			if loc := res.Header.Get("Location"); strings.Contains(loc, "saved=1") {
				t.Errorf("saved, as %+v", stored())
			}
			if got := stored(); len(got) != 1 || got[0].ID != front.id {
				t.Errorf("a refused save changed the stored rows: %+v", got)
			}

			block, _ := listBlock(t, draftPage(t, h, "network", res.Cookies()), "lb_extra")
			rows := strings.Split(block, `<div class="rule-row`)[1:]
			if len(rows) != 2 {
				t.Fatalf("the page has %d rows, want the two that were posted", len(rows))
			}
			got := row{}
			for name, to := range map[string]*string{"lb_extra_label": &got.label, "lb_extra_id": &got.id, "lb_extra_cidrs": &got.cidrs, "lb_extra_header": &got.header, "lb_extra_enabled": &got.on} {
				if v := fieldValues(rows[1], name); len(v) == 1 {
					*to = html.UnescapeString(v[0])
				}
			}
			if got != c.typo {
				t.Errorf("the page has the row as %+v, typed was %+v", got, c.typo)
			}
			msg := `<div class="rule-err">` + html.EscapeString(i18n.Tf(lang, c.msg, c.args...)) + `</div>`
			if class, _, _ := strings.Cut(rows[1], `"`); !strings.Contains(class, "editing") || !strings.Contains(rows[1], msg) {
				t.Errorf("the row is not open with the reason under it: class %q, want %s", class, msg)
			}
			if class, _, _ := strings.Cut(rows[0], `"`); strings.Contains(class, "editing") || strings.Contains(rows[0], "rule-err") {
				t.Errorf("the row beside it is marked too: class %q", class)
			}

			set(form, front, row{"office", "office-lb", "203.0.113.0/24, 2001:db8::1", "", "1"})
			if loc := settingsSave(t, h, "network", form).Header.Get("Location"); !strings.Contains(loc, "saved=1") || len(stored()) != 2 {
				t.Errorf("the corrected row: %s, stored %+v", loc, stored())
			}
		})
	}
}

// What a row may be besides the plain case: blank rows are passed over, a
// range may be one address, separators are free, a header may be left out or
// be nginx's own name for it, and a row that is off may keep an id in use.
func TestUsableLBRowsAreStoredAsTyped(t *testing.T) {
	var n settings.Nginx
	if err := applyTrustedLBForm(&n, networkForm(url.Values{
		"lb_extra_id":      {"lb-1", "", "LB_2", "lb-1"},
		"lb_extra_label":   {"", " ", "", "the old one"},
		"lb_extra_cidrs":   {"198.51.100.0/24; 203.0.113.7,2001:db8::/32", "", " 192.0.2.1 ", "192.0.2.0/24"},
		"lb_extra_header":  {"", "", "$http_cf_ja4", "Cf-JA4"},
		"lb_extra_enabled": {"1", "1", "1", "0"},
	}), "en"); err != nil {
		t.Fatal(err)
	}
	want := []settings.TrustedLBExtra{
		{ID: "lb-1", CIDRs: []string{"198.51.100.0/24", "203.0.113.7", "2001:db8::/32"}},
		{ID: "LB_2", CIDRs: []string{"192.0.2.1"}, Header: "$http_cf_ja4"},
		{ID: "lb-1", Label: "the old one", CIDRs: []string{"192.0.2.0/24"}, Header: "$http_cf_ja4", Disabled: true},
	}
	if !reflect.DeepEqual(n.TrustedLBExtra, want) {
		t.Errorf("stored %+v\nwant %+v", n.TrustedLBExtra, want)
	}
}

// The network tab renders the lists as CONFIRMED rows: view mode by default,
// with the toggle / arrows present and the off row marked.  Only the
// clone-template row may carry the editing class.
func TestNetworkTabRendersConfirmedRows(t *testing.T) {
	h := newTestHandler(t)
	s := h.snapshotSettings()
	s.Server.BasePath = "/unmask"
	s.Nginx.AdminAllowedIPs = []string{"10.0.0.0/8", "192.0.2.1"}
	s.Nginx.AdminAllowedIPsTitle = []string{"office", "retired"}
	s.Nginx.AdminAllowedIPsDisabled = []bool{false, true}
	h.SetSettings(s)

	r := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/?tab=network", nil)
	r.SetPathValue("tab", "network")
	rr := httptest.NewRecorder()
	h.AdminSettingsIndex(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("network tab: %d", rr.Code)
	}
	body := rr.Body.String()

	// Server-rendered rows are confirmed (not editing).  Editing rows are
	// legitimate only inside <template> clone sources.
	stripped := regexp.MustCompile(`(?s)<template.*?</template>`).ReplaceAllString(body, "")
	if strings.Contains(stripped, `"rule-row editing"`) {
		t.Error("a server-rendered list row starts in editing mode; rows must render confirmed")
	}
	if !strings.Contains(body, `name="admin_allowed_ips_enabled" value="0"`) {
		t.Error("the disabled row does not carry its off flag")
	}
	if !strings.Contains(stripped, "disabled-row") {
		t.Error("the disabled row is not visually marked")
	}
	for _, frag := range []string{"rule-toggle", "rule-up", "rule-down", "rule-edit"} {
		if !strings.Contains(body, frag) {
			t.Errorf("missing %s in the rendered rows", frag)
		}
	}
	// The state line counts enabled rows only (1 of the 2).
	if !strings.Contains(body, ">office<") && !strings.Contains(body, "office") {
		t.Error("note text lost")
	}
}

// "-" as the JA4 header of an own load balancer is stored, and is what the
// page shows in the field again.
func TestNetworkTabTakesALoadBalancerThatSendsNoJA4(t *testing.T) {
	h := networkTabHandler(t, func(*settings.Settings) {})
	form := networkTabForm(t, draftPage(t, h, "network", nil))
	form.Add("lb_extra_id", "quiet")
	form.Add("lb_extra_cidrs", "192.0.2.0/24")
	form.Add("lb_extra_header", settings.LBSendsNoJA4)
	form.Add("lb_extra_label", "")
	form.Add("lb_extra_enabled", "1")
	if loc := settingsSave(t, h, "network", form).Header.Get("Location"); !strings.Contains(loc, "saved=1") {
		t.Fatalf("the save was refused: %s", loc)
	}
	cur, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if e := cur.Nginx.TrustedLBExtra; len(e) != 1 || e[0].Header != settings.LBSendsNoJA4 {
		t.Fatalf("stored: %+v", e)
	}
	if again := networkTabForm(t, draftPage(t, h, "network", nil)); !slices.Contains(again["lb_extra_header"], settings.LBSendsNoJA4) {
		t.Errorf("the page shows %q for the header", again["lb_extra_header"])
	}
}

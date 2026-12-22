package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// noBans is a ban list that takes everything, refuses one address and has a
// ban standing on another.
type noBans struct{ placed int }

func (b *noBans) AutoBanRefused(ip, _ string) string {
	if ip == "203.0.113.99" {
		return "relay:Example Relay"
	}
	return ""
}

func (b *noBans) IsBanned(_ context.Context, ip, _ string) bool { return ip == "203.0.113.98" }

func (b *noBans) IsAddressBanned(_ context.Context, ip string) bool { return ip == "203.0.113.98" }

func (b *noBans) AddAutoNet(context.Context, string, string, string, string, string, string, int64) {
	b.placed++
}

// autoBanPage is a handler with settings on disk and the engine over them,
// as the daemon wires it.
func autoBanPage(t *testing.T) (*Handler, *noBans) {
	t.Helper()
	cfg := filepath.Join(t.TempDir(), "config.yml")
	var s settings.Settings
	s.Server.BasePath = "/unmask"
	if err := settings.Save(s, cfg); err != nil {
		t.Fatal(err)
	}
	// A database for the page's frame (the site picker reads the hosts seen).
	h := &Handler{DB: migratedDB(t), ConfigPath: cfg}
	h.SetSettings(s)
	bans := &noBans{}
	h.AutoBan = autoban.New(bans,
		autoban.NewProbe4xx(h.AutoBanProbe4xx),
		autoban.NewProbeAPI(h.AutoBanProbeAPI),
		autoban.NewPassNoPage(h.AutoBanPassNoPage),
		autoban.NewPassRate(h.AutoBanPassRate))
	h.AutoBanLog = true
	return h, bans
}

func autoBanGet(t *testing.T, h *Handler) string {
	t.Helper()
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/auto-ban/", nil), "admin")
	req.Header.Set("Accept-Language", "en")
	rr := httptest.NewRecorder()
	h.AdminAutoBanIndex(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET the page: %d %s", rr.Code, rr.Body.String())
	}
	return rr.Body.String()
}

// autoBanPost posts a rule's form and returns where it was sent and the
// error the page would show.
func autoBanPost(t *testing.T, h *Handler, form url.Values) (location, flash string) {
	t.Helper()
	req := asRole(httptest.NewRequest(http.MethodPost, "/unmask/admin/auto-ban/save", strings.NewReader(form.Encode())), "admin")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminAutoBanSave(rr, req)
	if rr.Code != http.StatusFound {
		t.Fatalf("POST %v: %d %s", form, rr.Code, rr.Body.String())
	}
	for _, c := range rr.Result().Cookies() {
		if strings.Contains(c.Name, "flash") || strings.Contains(c.Name, "err") {
			if v, err := url.QueryUnescape(c.Value); err == nil {
				flash = v
			} else {
				flash = c.Value
			}
		}
	}
	return rr.Header().Get("Location"), flash
}

// scan sends n different missing paths from ip through the engine.
func scan(h *Handler, ip string, n int) {
	for i := 0; i < n; i++ {
		h.AutoBan.Request(nginxlog.Request{IP: ip, JA4: "t13d1516h2_8daaf6152771_d8a2da3f94cd", Site: "shop.example.com",
			Status: 404, Path: fmt.Sprintf("/wp-content/plugins/p%d/readme.txt", i), Why: nginxlog.LetCookie, UA: "scanner/1.0 <b>"})
	}
}

// The page as an install first sees it: the rule is there, off, with its
// seeds as the fields' hints -- and nothing is counted.
func TestAutoBanPageShowsTheRuleOff(t *testing.T) {
	h, bans := autoBanPage(t)
	scan(h, "203.0.113.5", 40)
	body := autoBanGet(t, h)
	for _, want := range []string{
		`id="ab-probe_4xx"`, `data-mode="off"`,
		`<input type="radio" name="mode" value="off" checked>`,
		`name="paths" min="3" max="500" value="" placeholder="10"`,
		`name="window_minutes" min="1" max="60" value="" placeholder="5"`,
		`name="ban_minutes" min="1" max="43200" value="" placeholder="10"`,
		`<option value="deny" selected>`,
		`action="/unmask/admin/auto-ban/save"`,
		`class="active" aria-current="page">Auto ban</a>`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	for _, not := range []string{`id="ab-trips-probe_4xx"`, `id="ab-stats-probe_4xx"`, `id="ab-no-status"`, `id="ab-no-log"`, "203.0.113.5"} {
		if strings.Contains(body, not) {
			t.Errorf("the page of a rule that is off shows %q", not)
		}
	}
	if bans.placed != 0 || len(h.AutoBan.Trips("", 0)) != 0 {
		t.Errorf("a rule that is off counted: %d bans, %d findings", bans.placed, len(h.AutoBan.Trips("", 0)))
	}
}

// Saved as "observe", the rule lists what it would have banned and bans
// nobody; saved as "ban", it bans.  The form's values are stored, an empty
// number keeps its seed, and the page shows what was saved.
func TestAutoBanSaveSwitchesTheRule(t *testing.T) {
	h, bans := autoBanPage(t)
	loc, flash := autoBanPost(t, h, url.Values{"rule": {"probe_4xx"}, "mode": {"observe"}, "paths": {"12"},
		"window_minutes": {""}, "ban_minutes": {"30"}, "action": {"deny"}})
	if loc != "/unmask/admin/auto-ban/?saved=1" || flash != "" {
		t.Fatalf("saved to %q with %q", loc, flash)
	}
	got := h.SnapshotSettings().AutoBan.Probe4xx
	want := settings.AutoBanProbe4xxConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve, BanMinutes: 30}, Paths: 12}
	if got != want {
		t.Fatalf("stored %+v, want %+v", got, want)
	}
	// ... on disk too: the daemon reads it back after a restart.
	if disk, err := settings.Load(h.ConfigPath); err != nil || disk.AutoBan.Probe4xx != want {
		t.Fatalf("on disk: %+v (%v)", disk.AutoBan.Probe4xx, err)
	}

	scan(h, "203.0.113.5", 12)
	scan(h, "203.0.113.99", 12) // a relay's exit: no automatic ban goes on it
	scan(h, "203.0.113.98", 12) // a ban already stands on it
	body := autoBanGet(t, h)
	for _, want := range []string{
		`data-mode="observe"`, `value="observe" checked`, `name="paths" min="3" max="500" value="12"`,
		`name="ban_minutes" min="1" max="43200" value="30"`,
		`id="ab-trips-probe_4xx"`, `data-ip="203.0.113.5" data-outcome="observed"`, "Would have been banned",
		`data-ip="203.0.113.99" data-outcome="refused"`, "Not banned: a relay&#39;s shared exit (Example Relay)",
		`data-ip="203.0.113.98" data-outcome="refused"`, "Nothing placed: already banned",
		"12 paths / 5 min", "/wp-content/plugins/p0/readme.txt",
		// The client's own text is text on the page.
		"scanner/1.0 &lt;b&gt;",
		"<b>36</b> requests looked at / <b>0</b> banned / <b>1</b> would have been banned / <b>2</b> not banned",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the observing rule lacks %q", want)
		}
	}
	if strings.Contains(body, "scanner/1.0 <b>") {
		t.Error("the client's User-Agent is on the page as markup")
	}
	if bans.placed != 0 {
		t.Fatalf("observing, %d ban(s) were placed", bans.placed)
	}

	loc, flash = autoBanPost(t, h, url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "paths": {"12"}, "key": {"ip"},
		"ban_minutes": {"30"}, "action": {"captcha_only"}, "count_named_crawlers": {"1"}})
	if loc != "/unmask/admin/auto-ban/?saved=1" || flash != "" {
		t.Fatalf("saved to %q with %q", loc, flash)
	}
	got = h.SnapshotSettings().AutoBan.Probe4xx
	if got.Mode != settings.AutoBanBan || got.Key != settings.AutoBanKeyIP || got.Action != settings.RateChallengeCaptchaOnly || !got.CountNamedCrawlers || got.WindowMinutes != 0 {
		t.Fatalf("stored %+v", got)
	}
	scan(h, "203.0.113.6", 12)
	if bans.placed != 1 {
		t.Fatalf("banning, %d ban(s) were placed, want 1", bans.placed)
	}
	body = autoBanGet(t, h)
	for _, want := range []string{`data-mode="ban"`, `data-ip="203.0.113.6" data-outcome="banned"`, "Banned for 30 min",
		`<option value="captcha_only" selected>`, `name="count_named_crawlers" value="1" checked`,
		`<option value="ip" selected>`, `<option value="ip&#43;ja4">`} {
		if !strings.Contains(body, want) {
			t.Errorf("the page of the banning rule lacks %q", want)
		}
	}

	// Back to off: the form's "off" is stored as no mode, and an untouched
	// rule writes no key.
	autoBanPost(t, h, url.Values{"rule": {"probe_4xx"}, "mode": {"off"}})
	if got := h.SnapshotSettings().AutoBan; got != (settings.AutoBanConfig{}) {
		t.Errorf("switched off with nothing else set: %+v", got)
	}
}

// A value the form cannot mean is refused by name and nothing is stored: a
// number is not cut to fit.
func TestAutoBanSaveRefusesWhatItCannotMean(t *testing.T) {
	h, _ := autoBanPage(t)
	autoBanPost(t, h, url.Values{"rule": {"probe_4xx"}, "mode": {"observe"}, "paths": {"12"}})
	before := h.SnapshotSettings().AutoBan
	for _, c := range []struct {
		form url.Values
		says string
	}{
		{url.Values{"rule": {"probe_4xx"}, "mode": {"always"}}, "mode must be off, observe or ban"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "paths": {"2"}}, "paths must be a whole number from 3 to 500"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "paths": {"501"}}, "paths must be"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "paths": {"ten"}}, "paths must be"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "window_minutes": {"0"}}, "window_minutes must be a whole number from 1 to 60"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "window_minutes": {"61"}}, "window_minutes must be"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "ban_minutes": {"0"}}, "ban_minutes must be a whole number from 1 to 43200"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "ban_minutes": {"43201"}}, "ban_minutes must be"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "action": {"pow_only"}}, "action must be deny or captcha_only"},
		{url.Values{"rule": {"probe_4xx"}, "mode": {"ban"}, "key": {"ja4"}}, "key must be ip+ja4 or ip"},
		{url.Values{"rule": {"another"}, "mode": {"ban"}}, `unknown rule "another"`},
		{url.Values{"mode": {"ban"}}, "unknown rule"},
	} {
		loc, flash := autoBanPost(t, h, c.form)
		if loc != "/unmask/admin/auto-ban/" {
			t.Errorf("%v: sent to %q, want the page without its saved banner", c.form, loc)
		}
		if !strings.Contains(flash, c.says) {
			t.Errorf("%v: the page says %q, want it to say %q", c.form, flash, c.says)
		}
		if got := h.SnapshotSettings().AutoBan; got != before {
			t.Fatalf("%v: a refused form changed the settings to %+v", c.form, got)
		}
	}
	// What the message repeats of a value is short whatever was sent: it
	// goes back in a cookie, and a response header the client sets the
	// length of is one nginx may not be able to read.
	long := strings.Repeat("9", 6000)
	for _, form := range []url.Values{
		{"rule": {"probe_4xx"}, "mode": {"ban"}, "paths": {long}},
		{"rule": {"probe_4xx"}, "mode": {long}},
		{"rule": {"probe_4xx"}, "mode": {"ban"}, "action": {long}},
		{"rule": {"probe_4xx"}, "mode": {"ban"}, "key": {long}},
		{"rule": {long}},
	} {
		if _, flash := autoBanPost(t, h, form); len(flash) == 0 || len(flash) > 200 {
			t.Errorf("a value of %d characters is answered with a message of %d", len(long), len(flash))
		}
	}
}

// Without an access-log reader the rules have nothing to read, and the page
// says so; with lines arriving that carry no status, it says nginx has not
// loaded the configuration that logs it.
func TestAutoBanPageSaysWhyNothingIsCounted(t *testing.T) {
	h, _ := autoBanPage(t)
	// The engine is there with or without a reader (the rules the daemon
	// feeds need none); it is the reader the page speaks of.
	h.AutoBanLog = false
	if body := autoBanGet(t, h); !strings.Contains(body, `id="ab-no-log"`) {
		t.Error("with no log reader, the page does not say so")
	}
	h.AutoBanLog = true
	engine := h.AutoBan
	h.AutoBan = nil
	if body := autoBanGet(t, h); !strings.Contains(body, `id="ab-no-log"`) {
		t.Error("with no engine at all, the page does not say that nothing is counted")
	}
	h.AutoBan = engine
	autoBanPost(t, h, url.Values{"rule": {"probe_4xx"}, "mode": {"observe"}})
	// Lines of a configuration rendered before the field.
	for i := 0; i < 5; i++ {
		h.AutoBan.Request(nginxlog.Request{IP: "203.0.113.5", Site: "shop.example.com", Path: "/x", Why: nginxlog.LetCookie})
	}
	if body := autoBanGet(t, h); !strings.Contains(body, `id="ab-no-status"`) {
		t.Error("with lines that carry no status, the page does not say nginx is to be reloaded")
	}
	h.AutoBan.Request(nginxlog.Request{IP: "203.0.113.5", Site: "shop.example.com", Status: 200, Path: "/x", Why: nginxlog.LetCookie})
	if body := autoBanGet(t, h); strings.Contains(body, `id="ab-no-status"`) {
		t.Error("with a status on the lines, the page still asks for a reload")
	}
}

// A save from the page is a settings save in the audit log, like every other
// change the admin makes to config.yml: the row carries what changed, with
// no credential in it, and the state before can be put back from it.  A save
// that changes nothing writes no row.
func TestAutoBanSaveIsAuditedAsASettingsSave(t *testing.T) {
	h, _, uid := auditHandler(t)
	post := func(form url.Values) {
		t.Helper()
		req := asAdmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/auto-ban/save", strings.NewReader(form.Encode())), uid)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminAutoBanSave(rr, req)
		if loc := rr.Header().Get("Location"); rr.Code != http.StatusFound || !strings.HasSuffix(loc, "?saved=1") {
			t.Fatalf("POST %v: %d to %q", form, rr.Code, loc)
		}
	}
	rows := func() int {
		t.Helper()
		all, err := h.UserRepo.ListAudit(context.Background(), 50, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range all {
			if e.Action == "settings_save" {
				n++
			}
		}
		return n
	}
	form := url.Values{"rule": {"probe_4xx"}, "mode": {"observe"}, "paths": {"12"}}
	post(form)
	e, d := latestAudit(t, h, "settings_save")
	if d.Section != "auto_ban@probe_4xx" || e.Username != "auditor" {
		t.Errorf("the row: section %q by %q", d.Section, e.Username)
	}
	if !strings.Contains(d.Diff, "+ auto_ban:") || !strings.Contains(d.Diff, "mode: observe") || !strings.Contains(d.Diff, "paths: 12") {
		t.Errorf("the row's diff does not show the change:\n%s", d.Diff)
	}
	if strings.Contains(d.Before, "auto_ban") || !strings.Contains(d.After, "auto_ban") {
		t.Error("the row's snapshots are not the settings before and after the save")
	}
	for what, body := range map[string]string{"before": d.Before, "after": d.After, "diff": d.Diff} {
		mustHaveNoSecret(t, "the audit row's "+what, body)
	}
	// The same form again: nothing changed, nothing is written.
	before := rows()
	post(form)
	if after := rows(); after != before {
		t.Errorf("a save that changed nothing wrote %d audit row(s)", after-before)
	}
}

// autoBanForms is the page's forms as a browser would post each, by the
// rule the form is for.
func autoBanForms(t *testing.T, h *Handler) map[string]url.Values {
	t.Helper()
	out := map[string]url.Values{}
	for _, f := range parseFormsWhere(autoBanGet(t, h), func(action string) bool {
		return strings.Contains(action, "/admin/auto-ban/save")
	}) {
		v := f.values()
		out[v.Get("rule")] = v
	}
	return out
}

// The rules the daemon feeds are blocks of the same page.  On an install
// that set nothing each is off, with its own seeds as the fields' hints, and
// a block saved as the page shows it changes nothing.  Saved with values,
// each is stored under its own section and shown again; a number outside
// the rule's own range is refused by name.  And every word of every block
// is the catalog's, in both languages: the words are looked up by the
// rule's name, which no check of the templates reads.
func TestAutoBanPageHasABlockPerRule(t *testing.T) {
	h, _ := autoBanPage(t)
	bounds := map[string]settings.AutoBanCountBounds{
		autoban.ProbeAPIID: settings.AutoBanProbeAPIBounds, autoban.PassNoPageID: settings.AutoBanPassNoPageBounds,
		autoban.PassRateID: settings.AutoBanPassRateBounds,
	}
	body := autoBanGet(t, h)
	for id, b := range bounds {
		for _, want := range []string{
			fmt.Sprintf(`id="ab-%s" data-rule="%s" data-mode="off"`, id, id),
			fmt.Sprintf(`id="ab-%s-count" name="count" min="%d" max="%d" value="" placeholder="%d"`, id, b.MinCount, b.MaxCount, b.SeedCount),
			fmt.Sprintf(`id="ab-%s-window" name="window_minutes" min="1" max="%d" value="" placeholder="%d"`, id, b.MaxWindow, b.SeedWindow),
			fmt.Sprintf(`id="ab-%s-ban-minutes" name="ban_minutes" min="1" max="43200" value="" placeholder="10"`, id),
		} {
			if !strings.Contains(body, want) {
				t.Errorf("the page lacks %q", want)
			}
		}
		for _, not := range []string{`id="ab-stats-` + id + `"`, `id="ab-trips-` + id + `"`} {
			if strings.Contains(body, not) {
				t.Errorf("the block of a rule that is off shows %q", not)
			}
		}
	}
	if strings.Contains(body, `id="ab-no-mark"`) {
		t.Error("with the rule off, the page speaks of the Origin header")
	}
	// The probe rule's own fields are its block's alone.
	if n := strings.Count(body, `name="paths"`); n != 1 {
		t.Errorf("%d fields for the probe rule's paths, want 1", n)
	}
	if n := strings.Count(body, `name="count_named_crawlers"`); n != 1 {
		t.Errorf("%d fields for the probe rule's crawlers, want 1", n)
	}

	forms := autoBanForms(t, h)
	if len(forms) != 4 {
		t.Fatalf("the page has forms for %d rules, want 4", len(forms))
	}
	for id, v := range forms {
		if loc, flash := autoBanPost(t, h, v); loc != "/unmask/admin/auto-ban/?saved=1" || flash != "" {
			t.Fatalf("%s saved as shown: sent to %q with %q", id, loc, flash)
		}
	}
	if got := h.SnapshotSettings().AutoBan; got != (settings.AutoBanConfig{}) {
		t.Fatalf("every block saved as the page shows it left %+v", got)
	}

	want := settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve, Key: settings.AutoBanKeyIP,
		Action: settings.RateChallengeCaptchaOnly, BanMinutes: 45}, Count: 7, WindowMinutes: 9}
	for id := range bounds {
		v := forms[id]
		for k, val := range map[string]string{"mode": "observe", "count": "7", "window_minutes": "9", "key": "ip", "ban_minutes": "45", "action": "captcha_only"} {
			v.Set(k, val)
		}
		if loc, flash := autoBanPost(t, h, v); loc != "/unmask/admin/auto-ban/?saved=1" || flash != "" {
			t.Fatalf("%s: saved to %q with %q", id, loc, flash)
		}
	}
	got := h.SnapshotSettings().AutoBan
	if got.ProbeAPI != want || got.PassNoPage != want || got.PassRate != want || got.Probe4xx != (settings.AutoBanProbe4xxConfig{}) {
		t.Fatalf("stored %+v", got)
	}
	if disk, err := settings.Load(h.ConfigPath); err != nil || disk.AutoBan != got {
		t.Fatalf("on disk: %+v (%v)", disk.AutoBan, err)
	}
	body = autoBanGet(t, h)
	for id := range bounds {
		for _, want := range []string{
			fmt.Sprintf(`id="ab-%s" data-rule="%s" data-mode="observe"`, id, id),
			fmt.Sprintf(`id="ab-%s-count" name="count"`, id), `value="7" placeholder=`, `value="9" placeholder=`, `value="45" placeholder="10"`,
			`id="ab-stats-` + id + `"`, `id="ab-none-` + id + `"`,
		} {
			if !strings.Contains(body, want) {
				t.Errorf("the page of the saved rule %s lacks %q", id, want)
			}
		}
	}
	// The page rule runs and no request has carried an Origin: it says so.
	if !strings.Contains(body, `id="ab-no-mark"`) {
		t.Error("the page does not say that the rule is waiting for an Origin header")
	}
	// Shown and saved again, nothing moves.
	for _, v := range autoBanForms(t, h) {
		autoBanPost(t, h, v)
	}
	if again := h.SnapshotSettings().AutoBan; again != got {
		t.Fatalf("saved as shown, the rules moved from %+v to %+v", got, again)
	}

	// A number outside the rule's own range: refused by name, nothing stored.
	for id, b := range bounds {
		for field, bad := range map[string][]string{
			"count":          {fmt.Sprint(b.MinCount - 1), fmt.Sprint(b.MaxCount + 1), "many"},
			"window_minutes": {"0", fmt.Sprint(b.MaxWindow + 1)},
		} {
			for _, val := range bad {
				v := autoBanForms(t, h)[id]
				v.Set(field, val)
				loc, flash := autoBanPost(t, h, v)
				if loc != "/unmask/admin/auto-ban/" || !strings.Contains(flash, field+" must be a whole number from ") {
					t.Errorf("%s with %s=%s: sent to %q saying %q", id, field, val, loc, flash)
				}
			}
		}
	}
	if again := h.SnapshotSettings().AutoBan; again != got {
		t.Fatalf("a refused form changed the rules to %+v", again)
	}

	// Off again with the numbers emptied: an untouched rule writes no key.
	for id := range bounds {
		autoBanPost(t, h, url.Values{"rule": {id}, "mode": {"off"}})
	}
	if got := h.SnapshotSettings().AutoBan; got != (settings.AutoBanConfig{}) {
		t.Errorf("switched off with nothing else set: %+v", got)
	}
}

// Every word of the page is in the catalog in both languages, with a
// finding listed under each rule: the blocks look their words up by the
// rule's name ("autoban.rule.<id>.…"), and a key that is missing is drawn
// as itself.
func TestAutoBanPageShowsNoCatalogKey(t *testing.T) {
	h, _ := autoBanPage(t)
	for _, id := range []string{autoban.Probe4xxID, autoban.ProbeAPIID, autoban.PassNoPageID, autoban.PassRateID} {
		autoBanPost(t, h, url.Values{"rule": {id}, "mode": {"observe"}})
	}
	scan(h, "203.0.113.5", 12)
	c := autoban.Client{IP: "203.0.113.6", JA4: signJA4, Site: "shop.example.com", UA: "script/1.0"}
	for i := 0; i < 40; i++ {
		h.AutoBan.Count(autoban.ProbeAPIID, c, "", "verify:invalid_json")
		h.AutoBan.Count(autoban.PassNoPageID, c, fmt.Sprintf("pass-%d", i), passBareBVJ)
		h.AutoBan.Count(autoban.PassRateID, c, fmt.Sprintf("pass-%d", i), "pow")
	}
	key := regexp.MustCompile(`autoban\.[a-z0-9_.]+`)
	for _, lang := range []string{"en", "ja"} {
		req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/auto-ban/", nil), "admin")
		req.Header.Set("Accept-Language", lang)
		req.AddCookie(&http.Cookie{Name: "unmask_lang", Value: lang})
		rr := httptest.NewRecorder()
		h.AdminAutoBanIndex(rr, req)
		body := rr.Body.String()
		if lang == "ja" && !strings.Contains(body, "自動 BAN") {
			t.Fatal("the page was not drawn in Japanese")
		}
		for _, id := range []string{autoban.Probe4xxID, autoban.ProbeAPIID, autoban.PassNoPageID, autoban.PassRateID} {
			if !strings.Contains(body, `id="ab-trips-`+id+`"`) {
				t.Errorf("%s: no finding listed under %s", lang, id)
			}
		}
		if found := key.FindAllString(body, -1); len(found) != 0 {
			t.Errorf("%s: the page shows catalog keys in place of words: %v", lang, found)
		}
	}
}

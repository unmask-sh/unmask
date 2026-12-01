package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// noBans is a ban list that takes everything, refuses one address and has a
// ban standing on another.
type noBans struct{ placed int }

func (b *noBans) AutoBanRefused(ip string) string {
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
	h.AutoBan = autoban.New(bans, autoban.NewProbe4xx(h.AutoBanProbe4xx))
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
	engine := h.AutoBan
	h.AutoBan = nil
	if body := autoBanGet(t, h); !strings.Contains(body, `id="ab-no-log"`) {
		t.Error("with no log reader, the page does not say so")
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

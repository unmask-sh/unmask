package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// presetRow: the row of a published list on the whitelist-IP tab.
func presetRow(t *testing.T, page, id string) string {
	t.Helper()
	for _, row := range strings.Split(page, "<tr>") {
		if box, _, ok := strings.Cut(row, `value="`+id+`"`); ok && strings.HasSuffix(box, `" `) && strings.Contains(box, `name="bypass_preset_enabled"`) {
			row, _, _ = strings.Cut(row, "</tr>")
			return row
		}
	}
	t.Fatalf("no row for the %s list", id)
	return ""
}

// stoppedInstall: a handler over an install of its own with GPTBot's and
// Google's lists turned on by the operator, the rest by the UA filter.
func stoppedInstall(t *testing.T) *Handler {
	t.Helper()
	t.Cleanup(nginxconf.SetSnapshotDataAtForTests(func() time.Time { return time.Now().Add(-time.Hour) }))
	h := ruleTestHandler(t)
	h.Version = "9.9.9" // nothing waits for a review
	s := h.snapshotSettings()
	s.Nginx.SeenVersion = "v9.9.9"
	s.Secret.BVSecret = "0123456789abcdef0123456789abcdef"
	s.Nginx.Honeypot.BanFilePath = filepath.Join(t.TempDir(), "ban", "banned.txt")
	s.Nginx.BypassIPEnabledPresets = []string{"google-common", "google-special", "google-user-triggered", "openai-gptbot"}
	s.Nginx.BypassIPAutoExcluded = nil
	h.SetSettings(s)
	if err := settings.Save(s, h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	return h
}

// change applies a change to the install and renders it, as a save does.
func change(t *testing.T, h *Handler, f func(*settings.Nginx)) {
	t.Helper()
	s := h.snapshotSettings()
	f(&s.Nginx)
	h.SetSettings(s)
	if err := settings.Save(s, h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	if err := nginxconf.Render(s, "", h.Version); err != nil {
		t.Fatal(err)
	}
}

const (
	claudeBotPattern = "[cC]laude[bB]ot"
	adsBotPattern    = "AdsBot-Google([^-]|$)"
)

func stopThree(n *settings.Nginx) {
	n.SearchBots.UpstreamPatternMode = map[string]string{
		"GPTBot": classify.GroupModeBlack, claudeBotPattern: classify.GroupModeBlack, adsBotPattern: classify.GroupModeBlack,
	}
}

// The whitelist-IP tab says beside a list what stopping a crawler on the
// UA-filter tab did to it, and that one turned off still passes until nginx is
// reloaded.  The tick is the operator's, or the rule's, as before.
func TestPresetRowsOfStoppedCrawlers(t *testing.T) {
	h := stoppedInstall(t)
	text := func(key string) string { return ">" + i18n.T(i18n.LangEN, "settings.bypass.preset."+key) + "<" }
	page := func() string { return renderTab(t, h, "bypass-ips", user.RoleSuperadmin, "en") }
	state := func(row string) (out []string) {
		for _, b := range []string{"auto_badge", "rests_badge", "except_badge", "kept_badge"} {
			if strings.Contains(row, text(b)) {
				out = append(out, b)
			}
		}
		return out
	}
	want := func(when, page, id string, badges ...string) string {
		t.Helper()
		row := presetRow(t, page, id)
		if got := state(row); !slices.Equal(got, badges) {
			t.Errorf("%s: the %s row says %v, want %v:\n%s", when, id, got, badges, row)
		}
		return row
	}

	change(t, h, func(*settings.Nginx) {})
	before := page()
	want("nothing stopped", before, "openai-gptbot")
	want("nothing stopped", before, "claude", "auto_badge")
	want("nothing stopped", before, "google-common")

	change(t, h, stopThree)
	// nginx has not been reloaded: what rests is still in the module's list.
	stopped := page()
	gpt := want("stopped", stopped, "openai-gptbot", "rests_badge", "kept_badge")
	claude := want("stopped", stopped, "claude", "rests_badge", "kept_badge")
	google := want("stopped", stopped, "google-common", "except_badge")
	want("stopped", stopped, "bing", "auto_badge")
	for _, c := range []struct{ row, has string }{
		{gpt, `value="openai-gptbot" checked>`},
		{gpt, "Stopped: GPTBot."},
		{claude, `value="claude" checked><input type="hidden" name="bypass_preset_auto" value="claude">`},
		{claude, "Stopped: ClaudeBot. Passing where name and address both fit: "},
		{claude, "Claude-User"},
		{google, `value="google-common" checked>`},
		{google, "are not let through from these addresses: AdsBot-Google."},
	} {
		if !strings.Contains(c.row, c.has) {
			t.Errorf("the row lacks %q:\n%s", c.has, c.row)
		}
	}
	if strings.Contains(gpt, "both fit") {
		t.Errorf("GPTBot's list has no other crawler, and the row speaks of them:\n%s", gpt)
	}

	// Saving the page as it stands decides nothing.
	i := slices.IndexFunc(parseForms(stopped), func(f htmlForm) bool { return sectionOf(f.action) == "bypass-ips" })
	if i < 0 {
		t.Fatal("no bypass-ips form on the page")
	}
	if res := settingsSave(t, h, "bypass-ips", parseForms(stopped)[i].values()); res.StatusCode != http.StatusFound {
		t.Fatalf("save: status %d", res.StatusCode)
	}
	saved, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Nginx.BypassIPEnabledPresets; !slices.Equal(slices.Sorted(slices.Values(got)), []string{"google-common", "google-special", "google-user-triggered", "openai-gptbot"}) {
		t.Errorf("after a save of the page as it stood the operator's lists are %v", got)
	}
	if got := saved.Nginx.BypassIPAutoExcluded; len(got) != 0 {
		t.Errorf("a save of the page as it stood recorded opt-outs: %v", got)
	}

	// A list the operator turns off: no tick, and what it still does.
	change(t, h, func(n *settings.Nginx) {
		n.SearchBots.UpstreamPatternMode = nil
		n.BypassIPEnabledPresets = []string{"openai-gptbot"}
		n.BypassIPAutoExcluded = []string{"google-common", "google-special", "google-user-triggered"}
	})
	off := page()
	if row := want("turned off", off, "google-common", "kept_badge"); strings.Contains(row, "checked") {
		t.Errorf("Google's list is off and its box is ticked:\n%s", row)
	}
	want("turned off", off, "openai-gptbot")
	want("turned off", off, "claude", "auto_badge")
}

// On the UA-filter tab a crawler whose list rests for another carries the badge
// of a name checked with its address, and the stopped one a grey range badge.
func TestUARowsOfAListThatRests(t *testing.T) {
	h := stoppedInstall(t)
	change(t, h, stopThree)
	body := renderTab(t, h, "ua-filter", user.RoleSuperadmin, "en")
	for _, c := range []struct {
		pat            string
		rb, ra, gv, ga any
	}{
		{"Claude-User", nil, nil, "Anthropic", true},
		{claudeBotPattern, true, nil, nil, nil},
		{"GPTBot", true, nil, nil, nil},
		// Google's list stays on, for the search engine and the stopped alike.
		{adsBotPattern, true, true, nil, nil},
		{`Googlebot\/`, true, true, nil, nil},
		{"DatadogSynthetics", nil, nil, "Datadog", true},
	} {
		row, _ := upstreamRow(t, body, c.pat)
		if row["rb"] != c.rb || row["ra"] != c.ra || row["gv"] != c.gv || row["ga"] != c.ga {
			t.Errorf("%s: rb %v ra %v gv %v ga %v, want %v %v %v %v", c.pat, row["rb"], row["ra"], row["gv"], row["ga"], c.rb, c.ra, c.gv, c.ga)
		}
	}
}

// The playground answers for a stopped crawler, and for the others of its list,
// what nginx does with them.
func TestPlaygroundOnStoppedCrawlers(t *testing.T) {
	h := stoppedInstall(t)
	change(t, h, func(n *settings.Nginx) {
		stopThree(n)
		// (Turned on by the operator: the UA filter does not turn on the list
		// of a crawler at normal checks.)
		n.BypassIPEnabledPresets = append(n.BypassIPEnabledPresets, "claude")
		n.SearchBots.UpstreamPatternMode["Claude-User"] = classify.GroupModeNone
	})
	home := func(id string) string {
		for i := range nginxconf.BypassIPGroups {
			if g := &nginxconf.BypassIPGroups[i]; g.ID == id {
				for _, p := range g.Prefixes() {
					if addr, _, _ := strings.Cut(p, "/"); !strings.Contains(addr, ":") {
						return addr
					}
				}
			}
		}
		t.Fatalf("no address in the shipped %s list", id)
		return ""
	}
	const (
		claudeBot = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
		user      = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
		search    = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-SearchBot/1.0; +claude-searchbot@anthropic.com)"
		ads       = "AdsBot-Google (+http://www.google.com/adsbot.html)"
		googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
		elsewhere = "203.0.113.9"
	)
	for _, c := range []struct {
		what, ua, ip     string
		mark, gate, text string
		bypass           bool
	}{
		{"stopped, from home", claudeBot, home("claude"), "block", "", "", false},
		{"stopped, borrowed", claudeBot, elsewhere, "block", "", "", false},
		{"passed, from home", search, home("claude"), "ok", "in", "crawler_in", false},
		{"passed, borrowed", search, elsewhere, "cond", "out", "crawler_out", false},
		{"at normal checks, from home", user, home("claude"), "ok", "in", "crawler_in", false},
		{"stopped, on a search engine's list", ads, home("google-common"), "block", "", "", false},
		{"the search engine", googlebot, home("google-common"), "ok", "", "bypass_ip", true},
	} {
		b, _ := json.Marshal(map[string]string{"ua": c.ua, "ip": c.ip})
		rr := httptest.NewRecorder()
		h.AdminPlaygroundEval(rr, jaRequest(http.MethodPost, "/unmask/admin/api/playground/eval", strings.NewReader(string(b))))
		var out map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &out); rr.Code != http.StatusOK || err != nil {
			t.Fatalf("playground: %d %s", rr.Code, rr.Body.String())
		}
		if out["mark"] != c.mark || out["name_gate"] != c.gate || out["bypass_ip"] != c.bypass {
			t.Errorf("%s: mark %v, name_gate %v, bypass_ip %v; want %s, %q, %v (%v)", c.what, out["mark"], out["name_gate"], out["bypass_ip"], c.mark, c.gate, c.bypass, out["summary"])
		}
		if c.text != "" && !strings.HasSuffix(out["summary"].(string), i18n.T(i18n.LangJA, "playground.sum."+c.text)) {
			t.Errorf("%s: %q, want the text %s", c.what, out["summary"], c.text)
		}
	}
}

// Every sentence about a list names what it is about, in both languages.
func TestPresetStateTexts(t *testing.T) {
	for _, lang := range i18n.SupportedLangs {
		for key, names := range map[string]int{
			"rests_badge": 0, "rests_tooltip": 1, "rests_held": 1, "except_badge": 0, "except_tooltip": 1, "kept_badge": 0, "kept_tooltip": 0,
		} {
			key = "settings.bypass.preset." + key
			if got := i18n.T(lang, key); got == "" || got == key || strings.Count(got, "%s") != names {
				t.Errorf("%s, %s: %q, want a text with %d names in it", lang, key, got, names)
			}
		}
	}
}

// While what "Stop" does at a vendor's own addresses waits for the review, the
// UA-filter tab says so and names the crawlers; the first one stopped on that
// tab after the upgrade waits for nothing.
func TestTheUATabSaysThatStopWaitsForTheReview(t *testing.T) {
	h := stoppedInstall(t)
	h.Version = "0.1.64"
	const note = `<p class="stops-held"`
	page := func() string { return renderTab(t, h, "ua-filter", user.RoleSuperadmin, "en") }
	onDisk := func() settings.Settings {
		t.Helper()
		s, err := settings.Load(h.ConfigPath)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	reviewed := func() string { return onDisk().Nginx.EnforcementReviewedVersion }
	install := func(f func(*settings.Nginx)) {
		change(t, h, func(n *settings.Nginx) {
			n.UpgradeReviewPolicy, n.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
			n.Asn.CloudHerdDisabled = true // the one preset of v0.1.64, which would wait as well
			n.SearchBots.UpstreamPatternMode = nil
			f(n)
		})
		h.SetSettings(onDisk()) // as a daemon has them: a page's form is held against the file
	}
	// save posts the tab's form with these crawlers on Stop, as its script does.
	save := func(stopped ...string) {
		t.Helper()
		html := page()
		i := slices.IndexFunc(parseForms(html), func(f htmlForm) bool { return sectionOf(f.action) == "ua-filter" })
		if i < 0 {
			t.Fatal("no ua-filter form on the page")
		}
		v := parseForms(html)[i].values()
		for _, pat := range stopped {
			v.Add("upstream_pattern_mode", classify.GroupModeBlack+":"+pat)
		}
		if res := settingsSave(t, h, "ua-filter", v); res.StatusCode != http.StatusFound || !strings.Contains(res.Header.Get("Location"), "saved=1") {
			t.Fatalf("save: status %d to %s, %.900v", res.StatusCode, res.Header.Get("Location"), res.Cookies())
		}
	}

	install(stopThree)
	got := page()
	i := strings.Index(got, note)
	if i < 0 {
		t.Fatal("three crawlers were on Stop before the upgrade, and the tab says nothing of the review")
	}
	line, _, _ := strings.Cut(got[i:], "</p>")
	for _, w := range []string{"GPTBot", "ClaudeBot", "AdsBot-Google", "still get in", `href="../../"`} {
		if !strings.Contains(line, w) {
			t.Errorf("the note lacks %q: %s", w, line)
		}
	}
	// A save, of another crawler too, is no review of what was set before.
	save("GPTBot", claudeBotPattern, adsBotPattern, "bingbot")
	if v := reviewed(); v != "v0.1.63" || !strings.Contains(page(), note) {
		t.Errorf("a save beside crawlers stopped before the upgrade: reviewed up to %s", v)
	}

	install(func(*settings.Nginx) {})
	if strings.Contains(page(), note) {
		t.Error("nothing is stopped, and the tab speaks of the review")
	}
	save("GPTBot")
	if v := reviewed(); v != "v0.1.64" || strings.Contains(page(), note) {
		t.Errorf("the first crawler stopped after the upgrade: reviewed up to %s, want v0.1.64 and no note", v)
	}
	if stops := nginxconf.BypassListStops(h.snapshotSettings().Nginx); len(stops) == 0 {
		t.Error("and its list passes on")
	}
}

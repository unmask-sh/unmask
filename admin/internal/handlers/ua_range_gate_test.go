package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

var upstreamLabelsRe = regexp.MustCompile(`(?s)<script[^>]*class="upstream-row-labels">(.*?)</script>`)

// The UA-filter row of a name held to its vendor's addresses
// (nginxconf/uagate.go) says whose addresses, and is green while the gate is
// in force: the policy on, the name passed.  It is not the range badge -- no
// preset passes these addresses.
func TestUAFilterRowSaysANameIsAddressChecked(t *testing.T) {
	uaTab := func(t *testing.T, age time.Duration, mutate func(*settings.Settings)) string {
		t.Helper()
		restore := nginxconf.SetSnapshotDataAtForTests(func() time.Time { return time.Now().Add(-age) })
		defer restore()
		h := newTestHandler(t)
		if mutate != nil {
			h.updateSettingsInMemory(mutate)
		}
		req := jaRequest(http.MethodGet, "/unmask/admin/settings/?tab=ua-filter", nil)
		req.SetPathValue("tab", "ua-filter")
		rr := httptest.NewRecorder()
		h.AdminSettingsIndex(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("want 200, got %d", rr.Code)
		}
		return rr.Body.String()
	}

	body := uaTab(t, time.Hour, nil)
	row, cat := upstreamRow(t, body, `DatadogSynthetics`)
	if row["gv"] != "Datadog" || row["ga"] != true {
		t.Errorf("the DatadogSynthetics row (group %s) must name the vendor, in force: %v", cat, row)
	}
	if row["rb"] != nil {
		t.Errorf("the row carries the range badge as well: no preset passes these addresses (%v)", row)
	}
	for _, g := range nginxconf.UARangeGates {
		if row, _ := upstreamRow(t, body, g.Pattern); row["gv"] != g.Vendor || row["ga"] != true || row["rb"] != nil {
			t.Errorf("the %s row must name %s, in force, with no range badge: %v", g.Pattern, g.Vendor, row)
		}
	}
	if other, _ := upstreamRow(t, body, `StatusCake`); other["gv"] != nil || other["ga"] != nil {
		t.Errorf("a name no gate knows carries the badge: %v", other)
	}

	// The page builds the badge from the row, with the text and the title
	// the dictionary has for it.
	if !strings.Contains(body, "if (r.gv) main.appendChild(badge('upstream-rv ' + (r.ga ? 'rv-on' : 'rv-off'), LABELS.gv || '', (LABELS.gvTitle || '').replace('%s', r.gv)));") {
		t.Error("the row builder does not draw the address-checked badge")
	}
	m := upstreamLabelsRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatal("the row labels are not embedded")
	}
	var labels map[string]string
	if err := json.Unmarshal([]byte(m[1]), &labels); err != nil {
		t.Fatalf("row labels: %v", err)
	}
	for key, i18nKey := range map[string]string{"gv": "settings.ua.upstream.gv_badge", "gvTitle": "settings.ua.upstream.gv_badge_title"} {
		want := i18n.T(i18n.LangJA, i18nKey)
		if want == "" || want == i18nKey || labels[key] != want {
			t.Errorf("label %q = %q, want the %s text %q", key, labels[key], i18nKey, want)
		}
	}
	// The title names the vendor: the page puts the row's into its one %s.
	for _, lang := range i18n.SupportedLangs {
		if n := strings.Count(i18n.T(lang, "settings.ua.upstream.gv_badge_title"), "%s"); n != 1 {
			t.Errorf("%s: the badge's title has %d %%s, want one for the vendor", lang, n)
		}
	}
	for _, lang := range i18n.SupportedLangs {
		for _, k := range []string{"settings.ua.upstream.gv_badge", "settings.ua.upstream.gv_badge_title"} {
			if got := i18n.T(lang, k); got == "" || got == k {
				t.Errorf("%s has no text for %s", lang, k)
			}
		}
	}

	// Year-old address data leaves the gate in force, and the badge green.
	if row, _ := upstreamRow(t, uaTab(t, 400*24*time.Hour, nil), `DatadogSynthetics`); row["gv"] != "Datadog" || row["ga"] != true {
		t.Errorf("year-old address data: the badge must stay green: %v", row)
	}

	// Out of force the badge stays, grey: the row is still one a gate knows.
	for name, c := range map[string]struct {
		age    time.Duration
		mutate func(*settings.Settings)
	}{
		"the policy off": {time.Hour, func(s *settings.Settings) {
			s.Nginx.SearchBots.RequireRangeVerification = settings.BoolPtr(false)
		}},
		"the name set to normal checks": {time.Hour, func(s *settings.Settings) {
			s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{`DatadogSynthetics`: "none"}
		}},
	} {
		row, _ := upstreamRow(t, uaTab(t, c.age, c.mutate), `DatadogSynthetics`)
		if row["gv"] != "Datadog" || row["ga"] != nil {
			t.Errorf("%s: the badge must stay and be grey: %v", name, row)
		}
	}
}

// The playground answers for a held name by the address it is given.
func TestPlaygroundAnswersAHeldNameByAddress(t *testing.T) {
	restore := nginxconf.SetSnapshotDataAtForTests(func() time.Time { return time.Now().Add(-time.Hour) })
	defer restore()
	h := newTestHandler(t)
	// The first IPv4 address of a list.
	on := func(id string) string {
		for i := range nginxconf.BypassIPGroups {
			if g := &nginxconf.BypassIPGroups[i]; g.ID == id {
				for _, p := range g.Prefixes() {
					if !strings.Contains(p, ":") {
						addr, _, _ := strings.Cut(p, "/")
						return addr
					}
				}
			}
		}
		t.Fatalf("no address in the shipped %s list", id)
		return ""
	}
	const (
		chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		ua     = chrome + " DatadogSynthetics"
		ahrefs = "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)"
		agent  = chrome + " (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)"
	)
	ask := func(ua, ip string) map[string]any {
		t.Helper()
		b, _ := json.Marshal(map[string]string{"ua": ua, "ip": ip})
		rr := httptest.NewRecorder()
		h.AdminPlaygroundEval(rr, jaRequest(http.MethodPost, "/unmask/admin/api/playground/eval", strings.NewReader(string(b))))
		if rr.Code != http.StatusOK {
			t.Fatalf("playground: %d %s", rr.Code, rr.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for _, c := range []struct {
		ua, ip, gate, mark, text string
	}{
		{ua, on("datadog-synthetics"), "in", "ok", "crawler_in"},
		{ua, "203.0.113.9", "out", "cond", "crawler_out"},
		{ua, "", "out", "cond", "crawler_out"},
		{ahrefs, on("ahrefs"), "in", "ok", "crawler_in"},
		{ahrefs, on("uptimerobot"), "out", "cond", "crawler_out"}, // another vendor's
		{agent, on("google-agent"), "in", "ok", "crawler_in"},
		{agent, "203.0.113.9", "out", "cond", "crawler_out"},
		{"Mozilla/5.0 (compatible; StatusCake)", "203.0.113.9", "", "ok", "crawler"},
	} {
		out := ask(c.ua, c.ip)
		if out["name_gate"] != c.gate || out["mark"] != c.mark || out["summary"] != "["+strings.ToUpper(c.mark)+"] "+i18n.T(i18n.LangJA, "playground.sum."+c.text) {
			t.Errorf("playground(%q from %q): name_gate %v, mark %v, summary %q; want %q, %q and the text %s", c.ua, c.ip, out["name_gate"], out["mark"], out["summary"], c.gate, c.mark, c.text)
		}
	}
}

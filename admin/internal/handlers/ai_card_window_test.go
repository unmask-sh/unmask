package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Every other figure on the overview states the period it covers.  The AI /
// crawler card did not, anywhere -- not in the heading, the tabs, or the
// popover -- so its counts were the only ones on the page an operator had to
// take on trust.  They follow the page's window: the day, or the week on the
// dashboard's week tab (WinSuffix "_7d"), each label naming its period.
func TestAICrawlerCardStatesItsWindow(t *testing.T) {
	b, err := os.ReadFile("../../assets/templates/partial_ai_traffic_card.html")
	if err != nil {
		t.Fatal(err)
	}
	tpl := string(b)
	if !strings.Contains(tpl, `{{ t .Lang (printf "ai_traffic.window%s" $.WinSuffix) }}`) {
		t.Error("the card heading no longer shows the period its counts cover")
	}
	for _, lang := range []i18n.Lang{i18n.LangJA, i18n.LangEN} {
		if w := i18n.T(lang, "ai_traffic.window"); !strings.Contains(w, "24") {
			t.Errorf("%s window label is %q, which does not name the 24h period the queries use by default", lang, w)
		}
		if w := i18n.T(lang, "ai_traffic.window_7d"); !strings.Contains(w, "7") {
			t.Errorf("%s week window label is %q, which does not name the seven days", lang, w)
		}
	}
}

// The statistics page reads the card over the range picked there, and the
// heading names that range: a preset as the range bar has it, a range picked by
// its dates by those dates, and the last day where the dates are not a range,
// which is what the page then reads.  The dashboard's card keeps the names of
// its two tabs.
func TestCrawlerCardNamesTheRangeOfItsPage(t *testing.T) {
	h := crawlerHandler(t)
	heading := regexp.MustCompile(`<span class="ai-window">([^<]*)</span>`)
	const stats, dash = "/unmask/admin/stats/default/", "/unmask/admin/"
	for _, c := range []struct{ target, ja, en string }{
		{stats, "直近 24h", "last 24h"},
		{stats + "?range=1h", "直近 1h", "last 1h"},
		{stats + "?range=24h", "直近 24h", "last 24h"},
		{stats + "?range=7d", "直近 7d", "last 7d"},
		{stats + "?range=30d", "直近 30d", "last 30d"},
		{stats + "?range=all", "全期間", "All"},
		{stats + "?range=custom&from=2026-06-01&to=2026-06-10", "2026-06-01 – 2026-06-10", "2026-06-01 – 2026-06-10"},
		{stats + "?range=custom&from=2026-06-01&to=2026-06-01", "2026-06-01", "2026-06-01"},
		{stats + "?range=custom&from=2026-06-10&to=2026-06-01", "直近 24h", "last 24h"}, // back to front
		{stats + "?range=custom&from=2026-06-01", "直近 24h", "last 24h"},               // half a range
		{dash, "直近 24h", "last 24h"},
		{dash + "?range=7d", "直近 7 日", "last 7 days"},
	} {
		for lang, want := range map[i18n.Lang]string{i18n.LangJA: c.ja, i18n.LangEN: c.en} {
			req := asRole(httptest.NewRequest(http.MethodGet, c.target, nil), user.RoleViewer)
			req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: string(lang)})
			serve := h.AdminTopOverview
			if strings.HasPrefix(c.target, stats) {
				req.SetPathValue("site", "default")
				serve = h.AdminStats
			}
			rr := httptest.NewRecorder()
			serve(rr, req)
			m := heading.FindStringSubmatch(rr.Body.String())
			if rr.Code != http.StatusOK || m == nil {
				t.Fatalf("%s: status %d, crawler card found: %v", c.target, rr.Code, m != nil)
			}
			if got := html.UnescapeString(m[1]); got != want {
				t.Errorf("%s (%s): the crawler card is headed %q, want %q", c.target, lang, got, want)
			}
		}
	}
}

// The statistics page's own heading names the period the same way: the two
// dates of a range picked by them, which say where it begins, and otherwise
// the preset with the time it reaches back to.  The key of the range bar's
// custom entry is not a period ("last custom").
func TestStatsPageNamesItsPeriod(t *testing.T) {
	h := crawlerHandler(t)
	heading := regexp.MustCompile(`(?s)<h1>.*?</h1>\s*<p class="meta">(.*?)</p>`)
	tag := regexp.MustCompile(`<[^>]*>`)
	const stats, list = "/unmask/admin/stats/default/", "/unmask/admin/stats/"
	for _, c := range []struct {
		target string
		ja, en string // the period's name
		since  bool   // followed by the time it begins at
	}{
		{stats, "直近 24h", "last 24h", true},
		{stats + "?range=7d", "直近 7d", "last 7d", true},
		{stats + "?range=all", "全期間", "All", true},
		{stats + "?range=custom&from=2026-06-01&to=2026-06-10", "2026-06-01 – 2026-06-10", "2026-06-01 – 2026-06-10", false},
		{stats + "?range=custom&from=2026-06-01&to=2026-06-01", "2026-06-01", "2026-06-01", false},
		{stats + "?range=custom&from=2026-06-10&to=2026-06-01", "直近 24h", "last 24h", true}, // back to front
		{list + "?list=1&range=30d", "直近 30d", "last 30d", true},
	} {
		for lang, want := range map[i18n.Lang]string{i18n.LangJA: c.ja, i18n.LangEN: c.en} {
			req := asRole(httptest.NewRequest(http.MethodGet, c.target, nil), user.RoleViewer)
			req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: string(lang)})
			serve := h.AdminSiteList
			if strings.HasPrefix(c.target, stats) {
				req.SetPathValue("site", "default")
				serve = h.AdminStats
			}
			rr := httptest.NewRecorder()
			serve(rr, req)
			m := heading.FindStringSubmatch(rr.Body.String())
			if rr.Code != http.StatusOK || m == nil {
				t.Fatalf("%s: status %d, heading found: %v", c.target, rr.Code, m != nil)
			}
			got := html.UnescapeString(tag.ReplaceAllString(m[1], ""))
			if c.since {
				since := map[i18n.Lang]string{i18n.LangJA: " (2", i18n.LangEN: " (since 2"}[lang]
				if !strings.HasPrefix(got, want+since) {
					t.Errorf("%s (%s): the page is headed %q, want %q and the time it begins at", c.target, lang, got, want)
				}
			} else if got != want {
				t.Errorf("%s (%s): the page is headed %q, want %q", c.target, lang, got, want)
			}
		}
	}
}

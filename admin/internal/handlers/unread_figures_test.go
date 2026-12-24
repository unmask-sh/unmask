package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// withAllTables gives the handler the tables of a running install.  In
// newTestHandler's short schema the access log's are missing, and a read that
// fails is not a feed that is off.
func withAllTables(t *testing.T, h *Handler) *Handler {
	t.Helper()
	if err := db.Migrate(h.DB); err != nil {
		t.Fatal(err)
	}
	return h
}

// putAway renames a table, which makes every read of it fail.
func putAway(t *testing.T, h *Handler, table string) {
	t.Helper()
	if _, err := h.DB.Exec(`ALTER TABLE ` + table + ` RENAME TO ` + table + `_away`); err != nil {
		t.Fatal(err)
	}
}

// kpiTile is a tile of the overview: its value and the lines under it.
func kpiTile(t *testing.T, body, name string) (value, sub string) {
	t.Helper()
	m := regexp.MustCompile(`(?s)data-kpi="` + name + `".*?<div class="value">(.*?)</div>(.*?)</div>\s*(?:<div class="kpi|</div>)`).FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no %s tile", name)
	}
	return strings.TrimSpace(m[1]), m[2]
}

// A figure that could not be read is a dash with a reason.  A 0 said that
// nothing came, and "the access-log feed is off" sent the operator to look at
// a feed that was on.
func TestOverviewCallsNoFailedReadAZero(t *testing.T) {
	banner, off, unread := i18n.T("ja", "overview.kpi.timeout_banner"), i18n.T("ja", "overview.kpi.nonhuman_nodata"), i18n.T("ja", "overview.kpi.nonhuman_nodata_unread")
	for _, c := range []struct {
		what, table string
		requests    bool // the access log's own tile still has its figure
	}{
		{"the events", "unmask_event", true},
		{"the access log's counters", "unmask_cookie_minute", false},
	} {
		h := pickedHostHandler(t)
		if body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", ""); strings.Contains(body, banner) || heroValue(body) != "7件" {
			t.Fatalf("before anything fails: %q blocked", heroValue(body))
		}
		putAway(t, h, c.table)
		body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", "")
		if got := heroValue(body); got != "—" {
			t.Errorf("%s could not be read: %q blocked, want a dash", c.what, got)
		}
		if !strings.Contains(body, banner) {
			t.Errorf("%s could not be read, and the page does not say so", c.what)
		}
		digit := regexp.MustCompile(`>[^<]*\d[^<]*<`)
		for _, name := range []string{"serve", "pow", "captcha", "abandon"} {
			v, sub := kpiTile(t, body, name)
			if v != "—" || digit.MatchString(sub) {
				t.Errorf("%s could not be read: the %s tile says %q and under it %q, want a dash and no figure", c.what, name, v, digit.FindString(sub))
			}
		}
		// The composition is made of both, so it is gone with either.
		if m := regexp.MustCompile(`(?s)<div class="comp-pct">(.*?)</div>.*?<div class="comp-of">(.*?)</div>`).FindStringSubmatch(body); m == nil || m[1] != "—" || m[2] != unread {
			t.Errorf("%s could not be read: the composition says %q", c.what, m)
		}
		v, sub := kpiTile(t, body, "requests")
		if known := v != "—"; known != c.requests {
			t.Errorf("%s could not be read: the requests tile says %q", c.what, v)
		}
		if strings.Contains(sub, off) || strings.Contains(sub, unread) == c.requests {
			t.Errorf("%s could not be read: under the requests stands %q", c.what, sub)
		}
	}
}

// The crawler card, on the overview and the statistics page: counters that
// could not be read are no row of zeros, "no crawler came".
func TestCrawlerCardSaysWhenItCouldNotBeRead(t *testing.T) {
	want := i18n.T("ja", "ai_traffic.unread")
	for _, page := range []struct{ name, url string }{
		{"overview", "/unmask/admin/"},
		{"statistics", "/unmask/admin/stats/default/?range=24h"},
	} {
		h := pickedHostHandler(t)
		serve := map[string]http.HandlerFunc{"overview": h.AdminTopOverview, "statistics": h.AdminStats}[page.name]
		if body := pickedHostPage(t, serve, page.url, ""); strings.Contains(body, want) {
			t.Errorf("%s: the counters were read, and the card says they were not", page.name)
		}
		putAway(t, h, "unmask_crawler_minute")
		body := pickedHostPage(t, serve, page.url, "")
		if n := strings.Count(body, want); n != 1 {
			t.Errorf("%s: %d places say that the crawler counts could not be read, want 1", page.name, n)
		}
	}
}

// The assistant is told that the counts are missing, not that there are none.
func TestAskCrawlersFailsWithItsCounters(t *testing.T) {
	h := pickedHostHandler(t)
	if _, err := h.askCrawlers(t.Context(), 24); err != nil {
		t.Fatal(err)
	}
	putAway(t, h, "unmask_crawler_minute")
	if got, err := h.askCrawlers(t.Context(), 24); err == nil {
		t.Errorf("the counters could not be read, and the answer is %+v", got)
	}
}

// "Stopped by day" takes a day's challenges from the access log.  On a day
// the log has nothing for they are counted from the events, and the card says
// how many days those are: a feed that was set up on the third day drew the
// first two as days on which nothing was stopped.
func TestBlockedByDayCountsTheServesOfADayWithoutALog(t *testing.T) {
	h := withAllTables(t, newTestHandler(t))
	now := time.Now().UTC()
	serves := func(daysAgo, n int) string {
		at := now.AddDate(0, 0, -daysAgo).Truncate(24 * time.Hour).Add(time.Minute)
		for i := 0; i < n; i++ {
			if err := events.Insert(t.Context(), h.DB, &events.Event{Site: "a.example", Host: "web1",
				IPPacked: events.PackIP("192.0.2.1"), Phase: "serve", OccurredAt: at}); err != nil {
				t.Fatal(err)
			}
		}
		return at.Format("2006-01-02")
	}
	logged := func(daysAgo, total, served int) {
		at := now.AddDate(0, 0, -daysAgo).Truncate(24 * time.Hour).Add(time.Minute)
		for kind, n := range map[string]int{"total": total, "challenge_served": served} {
			if _, err := h.DB.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', ?, ?)`, at.Unix()/60, kind, n); err != nil {
				t.Fatal(err)
			}
		}
	}
	without, with, quiet := serves(4, 12), serves(2, 3), serves(1, 2)
	logged(2, 90, 40)
	logged(1, 50, 0) // the log was there, and it saw no challenge: a 0 that is one
	page := func() string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.AdminStats(rr, asRole(jaRequest(http.MethodGet, "/unmask/admin/stats/default/?range=24h", nil), "admin"))
		if rr.Code != http.StatusOK {
			t.Fatalf("status %d", rr.Code)
		}
		return rr.Body.String()
	}
	fired := func(body, date string) string {
		t.Helper()
		m := regexp.MustCompile(`<tr><td>` + date + ` .*?<strong>[\d,]+</strong></td><td class="bcd-num">([\d,]+)</td>`).FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("no row for %s", date)
		}
		return m[1]
	}
	body := page()
	for _, c := range []struct{ what, date, want string }{
		{"a day without a log", without, "12"},
		{"a day with one", with, "40"},
		{"a day on which the log saw no challenge", quiet, "0"},
	} {
		if got := fired(body, c.date); got != c.want {
			t.Errorf("%s: %s challenges fired, want %s", c.what, got, c.want)
		}
	}
	note := i18n.T("ja", "chart.blocked_from_events_days")
	if !strings.Contains(body, fmt.Sprintf(note, "1")) {
		t.Error("nothing says that one day is counted from the events")
	}
	logged(4, 80, 20)
	if body := page(); fired(body, without) != "20" || strings.Contains(body, strings.SplitN(note, "%s", 2)[0]) {
		t.Errorf("every day has a log now: %s fired on the first, and the note is still there", fired(body, without))
	}
}

// The funnel's rows are shown when what could not be read is one beside them,
// and the page names the funnel among the cards it could not load.
func TestStatisticsShowTheFunnelRowsThatWereRead(t *testing.T) {
	h := pickedHostHandler(t)
	for i := 0; i < 3; i++ {
		if err := events.Insert(t.Context(), h.DB, &events.Event{Site: "a.example", Host: "web1", IPPacked: events.PackIP("192.0.2.9"),
			Phase: "serve", JA4Verdict: "bot_probe", Payload: map[string]any{"rl": 1}, OccurredAt: time.Now().UTC().Add(-2 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	cur := h.snapshotSettings()
	cur.Sites = settings.SiteAcceptanceConfig{Mode: settings.SiteModeDefined, Defined: []string{"a.example"}}
	h.SetSettings(cur)
	before := dashboard.DefinedSitesFn
	dashboard.DefinedSitesFn = func() map[string]bool { return map[string]bool{"a.example": true} }
	t.Cleanup(func() { dashboard.DefinedSitesFn = before; dashboard.ResetHourlyAggReadyForTest() })
	if err := dashboard.AggregateHourly(t.Context(), h.DB, nil); err != nil {
		t.Fatal(err)
	}
	// The rollup has the verdicts; the rate-limit row is read from the events.
	limited := `data-help-key="verdict.rate_limit"`
	failed := i18n.T("ja", "dashboard.cards_failed")
	page := func() string {
		return pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/?range=24h&site=a.example", "")
	}
	if body := page(); !strings.Contains(body, limited) || strings.Contains(body, failed) {
		t.Fatalf("the seed does not make the table: rate-limit row %v, banner %v", strings.Contains(body, limited), strings.Contains(body, failed))
	}
	putAway(t, h, "unmask_event")
	body := page()
	if m := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(failed) + `.*?</span>`).FindString(body); !strings.Contains(m, "funnel") {
		t.Errorf("the page does not name the funnel among what it could not load: %q", m)
	}
	if strings.Contains(body, limited) || !strings.Contains(body, "bot_probe") {
		t.Errorf("rate-limit row %v (it could not be read), the verdict's row %v (it was)", strings.Contains(body, limited), strings.Contains(body, "bot_probe"))
	}
}

// "Never checked" is said of an address only when the events that would show
// a check are still kept.
func TestLetThroughMarksWhatItCannotKnow(t *testing.T) {
	h := pickedHostHandler(t)
	now := time.Now().Unix()
	for _, a := range []struct {
		ip     string
		before int64 // hours
	}{{"203.0.113.41", 100}, {"203.0.113.41", 0}, {"203.0.113.42", 0}} {
		at := time.Unix(now-a.before*3600, 0).UTC().Format("2006-01-02 15:04:05.000")
		if _, err := h.DB.Exec(`INSERT INTO unmask_let_ip_hourly (bucket_hour, site, reason, detail, ip, cnt, first_seen, last_seen, ja4, ua, path)
			VALUES (?, 'a.example', 'name', 'ExampleBot', ?, 5, ?, ?, 't13d_x', 'ProbeUA/1.0', '/')`, now/3600-a.before, events.PackIP(a.ip), at, at); err != nil {
			t.Fatal(err)
		}
		if _, err := h.DB.Exec(`INSERT INTO unmask_let_hourly (bucket_hour, site, reason, detail, cnt, ips) VALUES (?, 'a.example', 'name', 'ExampleBot', 5, NULL)
			ON CONFLICT DO NOTHING`, now/3600-a.before); err != nil {
			t.Fatal(err)
		}
	}
	never := i18n.T("ja", "let.check.never")
	for _, c := range []struct{ days, want int }{{0, 2}, {7, 2}, {3, 1}} {
		cur := h.snapshotSettings()
		cur.EventsRetentionDays = c.days
		h.SetSettings(cur)
		body := pickedHostPage(t, h.AdminLetThroughIndex, "/unmask/admin/let-through/?window=168", "")
		if got := strings.Count(body, `<span class="let-mark never">`+never); got != c.want {
			t.Errorf("events kept for %d days: %d addresses never checked, want %d", c.days, got, c.want)
		}
	}
}

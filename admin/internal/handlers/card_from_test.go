package handlers

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

func TestCardFrom(t *testing.T) {
	now := time.Now()
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	const day = 24 * time.Hour
	for _, c := range []struct {
		name           string
		counted, event int64
		want           int64 // 0: the card says nothing
	}{
		{"a month's range over a week of events", ago(30 * day), ago(7 * day), ago(7 * day)},
		{"a week's range over a week of events, less the prune's hour", ago(7 * day), ago(7*day - time.Hour), 0},
		{"a week's range over six days of events", ago(7 * day), ago(6*day + time.Hour/2), ago(6*day + time.Hour/2)},
		{"a day's range", ago(day), ago(7 * day), 0},
		{"the events are all there ever were", ago(3*day + time.Hour/2), ago(3 * day), 0},
		{"no event left of a month's", ago(30 * day), 0, ago(7 * day)},
		{"no event counted in the range, and none left", 0, 0, 0},
		{"no event counted in the range", 0, ago(7 * day), 0},
	} {
		got := newCardFrom(c.counted, c.event, now.Add(-7*day), time.UTC)
		if (got != nil) != (c.want != 0) {
			t.Errorf("%s: %+v, want a note: %v", c.name, got, c.want != 0)
			continue
		}
		if got != nil && !strings.Contains(string(got.At), `data-ts="`+strconv.FormatInt(c.want, 10)+`"`) {
			t.Errorf("%s: the note names %s, want %d", c.name, got.At, c.want)
		}
	}
}

// The events go after a week, the hourly table keeps a month.  Over thirty
// days the cards made of the one stand beside the cards made of the other,
// under the same heading: those that count events say from when.
func TestStatsCardsSayWhereTheirEventsBegin(t *testing.T) {
	h := newTestHandler(t)
	if err := db.Migrate(h.DB); err != nil {
		t.Fatal(err)
	}
	h.UserRepo = &user.Repository{DB: h.DB}
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Sites = settings.SiteAcceptanceConfig{Mode: settings.SiteModeDefined, Defined: []string{"declared.example"}}
	h.SetSettings(cur)
	now := time.Now().UTC()
	for _, site := range []string{"declared.example", "other.example"} {
		for _, at := range []time.Time{now.AddDate(0, 0, -20), now.AddDate(0, 0, -2)} {
			for _, host := range []string{"web1", "web2"} {
				if err := events.Insert(t.Context(), h.DB, &events.Event{
					Site: site, Host: host, IPPacked: events.PackIP("192.0.2.7"), Phase: "serve",
					Payload: map[string]any{"rl": 1}, OccurredAt: at,
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	t.Cleanup(dashboard.ResetHourlyAggReadyForTest)
	if err := dashboard.AggregateHourly(t.Context(), h.DB, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := events.PruneOldEvents(t.Context(), h.DB, 7); err != nil {
		t.Fatal(err)
	}

	always := []string{
		"captcha_report", "captcha_fail", "stealth", "rate_limit", "js_error", "cookie_err", "reload_loops",
	}
	aggregated := []string{"flags", "verdict_dist", "captcha_force"}
	month := []string{"trend_blocked", "trend_serve"}
	cardRE := regexp.MustCompile(`(?s)<h2>\s*([^<]+?)\s*<.*?</h2>\s*(<p class="card-from")?`)
	for _, c := range []struct {
		query string
		cards []string
		reuse bool // the reuse tables' cap column, counted from events
	}{
		{"?range=30d", always, true},
		{"?range=30d&site=declared.example", slices.Concat(always, aggregated, month), true},
		{"?range=30d&site=other.example", slices.Concat(always, aggregated, month, []string{"funnel"}), true},
		{"?range=30d&host=web1", slices.Concat(always, aggregated, month, []string{"funnel"}), true},
		{"?range=24h", nil, false},
		{"?range=24h&site=other.example", month, false}, // the monthly charts, whatever the range
	} {
		rr := httptest.NewRecorder()
		h.AdminStats(rr, asRole(jaRequest(http.MethodGet, "/unmask/admin/stats/default/"+c.query, nil), "admin"))
		if rr.Code != http.StatusOK {
			t.Fatalf("%s: status %d", c.query, rr.Code)
		}
		want := map[string]bool{}
		for _, id := range c.cards {
			want[i18n.T("ja", "dashboard.card."+id)] = true
		}
		seen := map[string]bool{}
		for _, m := range cardRE.FindAllStringSubmatch(rr.Body.String(), -1) {
			seen[m[1]] = true
			if got := m[2] != ""; got != want[m[1]] {
				t.Errorf("%s: the card %q says where its events begin: %v, want %v", c.query, m[1], got, want[m[1]])
			}
		}
		for title := range want {
			if !seen[title] {
				t.Errorf("%s: no card %q on the page", c.query, title)
			}
		}
		note, _, _ := strings.Cut(i18n.T("ja", "pow_reuse.capped_from"), "%s")
		if got := strings.Contains(rr.Body.String(), note); got != c.reuse {
			t.Errorf("%s: the reuse tables say so of their cap column: %v, want %v", c.query, got, c.reuse)
		}
	}
}

// Nothing is gone where nothing was: an install in monitor mode writes no
// event, and its hourly table holds the access log's counts from the first day.
// Nor where the events began late, or were not there for the range's first
// hours, or lie outside the range: "past their retention and gone" sends the
// operator to a setting that has nothing to do with it.
func TestStatsCardsDoNotCallEventsGoneThatNeverWere(t *testing.T) {
	now := time.Now().UTC()
	// The start of the hour a week's range begins within: before the range,
	// and in the first hour the table has of it.
	justBefore := now.Sub(now.AddDate(0, 0, -7).Truncate(time.Hour))
	past := "?range=custom&from=" + now.AddDate(0, 0, -18).Format("2006-01-02") + "&to=" + now.AddDate(0, 0, -15).Format("2006-01-02")
	for _, c := range []struct {
		name    string
		events  []time.Duration // how long ago
		queries []string
	}{
		{"monitor mode since the first day", nil, []string{"?range=24h", "?range=7d", "?range=30d", "?range=30d&site=a.example"}},
		{"challenging since two days ago", []time.Duration{48 * time.Hour, time.Hour}, []string{"?range=24h", "?range=7d", "?range=30d", "?range=30d&site=a.example"}},
		{"a quiet site", []time.Duration{20 * 24 * time.Hour, 6 * 24 * time.Hour}, []string{"?range=24h", "?range=7d"}},
		{"an event just before the range, the next 20 hours into it", []time.Duration{justBefore, 6*24*time.Hour + 4*time.Hour}, []string{"?range=7d"}},
		{"a range before the first event", []time.Duration{12 * 24 * time.Hour, time.Hour}, []string{past}},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newTestHandler(t)
			if err := db.Migrate(h.DB); err != nil {
				t.Fatal(err)
			}
			h.UserRepo = &user.Repository{DB: h.DB}
			for d := range 20 {
				if _, err := h.DB.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', 'total', 100)`,
					now.AddDate(0, 0, -d).Add(-3*time.Hour).Unix()/60); err != nil {
					t.Fatal(err)
				}
			}
			for _, ago := range c.events {
				if err := events.Insert(t.Context(), h.DB, &events.Event{
					Site: "a.example", IPPacked: events.PackIP("192.0.2.7"), Phase: "serve", OccurredAt: now.Add(-ago),
				}); err != nil {
					t.Fatal(err)
				}
			}
			t.Cleanup(dashboard.ResetHourlyAggReadyForTest)
			if err := dashboard.AggregateHourly(t.Context(), h.DB, nil); err != nil {
				t.Fatal(err)
			}
			if err := dashboard.RollupInstallWideHourly(t.Context(), h.DB); err != nil {
				t.Fatal(err)
			}
			if first, err := dashboard.OldestAggregateTS(t.Context(), h.DB); err != nil || first > now.AddDate(0, 0, -19).Unix() {
				t.Fatalf("the hourly table begins at %d (%v), want nineteen days ago", first, err)
			}
			if _, err := events.PruneOldEvents(t.Context(), h.DB, 7); err != nil {
				t.Fatal(err)
			}
			note, _, _ := strings.Cut(i18n.T("ja", "pow_reuse.capped_from"), "%s")
			for _, query := range c.queries {
				body := pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/"+query, "")
				if n := strings.Count(body, `class="card-from"`); n > 0 || strings.Contains(body, note) {
					t.Errorf("%s: %d cards say that events are gone", query, n)
				}
			}
		})
	}
}

// The shared bans' figure is counted from the events too: it is headed with
// the days they are kept for, not with the thirty the query asks for.
func TestSharedBanFigureNamesTheDaysItCounts(t *testing.T) {
	now := time.Now()
	const day = 24 * time.Hour
	for _, c := range []struct {
		oldest time.Duration // 0: no event
		want   int
	}{
		{0, 30}, {2 * time.Hour, 1}, {3 * day, 3}, {7*day + time.Hour, 7}, {7*day - time.Hour, 7}, {29*day + 13*time.Hour, 30}, {90 * day, 30},
	} {
		ts := int64(0)
		if c.oldest > 0 {
			ts = now.Add(-c.oldest).Unix()
		}
		if got := communityHitsDays(ts, now); got != c.want {
			t.Errorf("oldest event %v ago: %d days, want %d", c.oldest, got, c.want)
		}
	}
	h := newTestHandler(t)
	if err := events.Insert(t.Context(), h.DB, &events.Event{
		Site: "a.example", IPPacked: events.PackIP("192.0.2.7"), Phase: "serve", OccurredAt: now.Add(-7 * day).UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.AdminCommunityBansIndex(rr, asRole(jaRequest(http.MethodGet, "/unmask/admin/community-bans/", nil), "admin"))
	if want := i18n.Tf("ja", "community_bans.hits_label", 7); rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), want) {
		t.Errorf("status %d, and the page lacks %q", rr.Code, want)
	}
}

// On a range of a few hours the figures made of hourly totals take in the
// hour that holds the start, up to twice what was picked: the page says from
// when they count.
func TestShortRangesSayWhereTheHourlyTotalsBegin(t *testing.T) {
	h := pickedHostHandler(t)
	note := regexp.MustCompile(`(?s)<p class="range-hours"[^>]*>[^<]*<time class="js-datetime" data-ts="(\d+)">`)
	for _, c := range []struct {
		page  http.HandlerFunc
		url   string
		hours int64 // 0: a range the hour is lost in
	}{
		{h.AdminStats, "/unmask/admin/stats/default/?range=1h", 1},
		{h.AdminStats, "/unmask/admin/stats/default/?range=12h", 12},
		{h.AdminStats, "/unmask/admin/stats/default/?range=24h", 0},
		{h.AdminStats, "/unmask/admin/stats/default/?range=custom&from=2026-01-05&to=2026-01-05", 0},
		{h.AdminLetThroughIndex, "/unmask/admin/let-through/?window=1", 1},
		{h.AdminLetThroughIndex, "/unmask/admin/let-through/?window=24", 0},
	} {
		before := time.Now().Unix()
		m := note.FindStringSubmatch(pickedHostPage(t, c.page, c.url, ""))
		after := time.Now().Unix()
		if c.hours == 0 {
			if m != nil {
				t.Errorf("%s: the page says the hourly totals begin at %s", c.url, m[1])
			}
			continue
		}
		lo, hi := (before-c.hours*3600)/3600*3600, (after-c.hours*3600)/3600*3600
		if m == nil || (m[1] != strconv.FormatInt(lo, 10) && m[1] != strconv.FormatInt(hi, 10)) {
			t.Errorf("%s: the page says %q, want the hour %d", c.url, m, lo)
		}
	}
}

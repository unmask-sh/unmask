package handlers

import (
	"context"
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
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// pickedHostHandler is two daemons' shared database.  web1 answered 30
// requests with a challenge and every one was solved; web2 answered 8 and one
// was solved.  The access log's counters hold the two together, as they do.
func pickedHostHandler(t *testing.T) *Handler {
	t.Helper()
	h := newTestHandler(t)
	if err := db.Migrate(h.DB); err != nil {
		t.Fatal(err)
	}
	h.UserRepo = &user.Repository{DB: h.DB}
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	h.SetSettings(cur)
	at := time.Now().UTC().Add(-30 * time.Minute)
	add := func(host, phase string, n int) {
		for i := 0; i < n; i++ {
			if err := events.Insert(context.Background(), h.DB, &events.Event{
				Site: "a.example", Host: host, IPPacked: []byte{192, 0, 2, byte(i + 1)}, Phase: phase,
				Payload: map[string]any{"chmode": "pow_only"}, OccurredAt: at,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("web1", "serve", 30)
	add("web1", "bv_pow_only", 30)
	add("web2", "serve", 8)
	add("web2", "bv_pow_only", 1)
	for kind, n := range map[string]int{"total": 60, "challenge_served": 38, "pow": 12, "observe_pass": 4} {
		if _, err := h.DB.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', ?, ?)`,
			at.Unix()/60, kind, n); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func pickedHostPage(t *testing.T, serve http.HandlerFunc, url, hosts string) string {
	t.Helper()
	r := asRole(jaRequest(http.MethodGet, url, nil), "admin")
	if hosts != "" {
		r.AddCookie(&http.Cookie{Name: "unmask_hosts", Value: hosts})
	}
	rr := httptest.NewRecorder()
	serve(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("%s, hosts %q: status %d", url, hosts, rr.Code)
	}
	return rr.Body.String()
}

// The dashboard's "blocked" is challenges fired less the ones answered.  With
// a host picked both are that host's: every host's challenges less one host's
// answers called the visitors who solved theirs on another host blocked bots.
func TestBlockedFigureIsThePickedHosts(t *testing.T) {
	h := pickedHostHandler(t)
	noFeed, solvesOnly := i18n.T("ja", "overview.kpi.nonhuman_nodata"), "access-log 連携 OFF で集計なし"
	perHost, allHosts := i18n.T("ja", "overview.kpi.nonhuman_nodata_host"), i18n.T("ja", "hunt.filter.all_hosts_note")
	for _, c := range []struct {
		hosts, blocked string
		narrowed       bool
	}{
		{"", "7件", false},
		{"web1", "0件", true},
		{"web2", "7件", true},
		{"web1,web2", "7件", false}, // every host there is: nothing left out
	} {
		body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", c.hosts)
		if got := heroValue(body); got != c.blocked {
			t.Errorf("hosts %q: %q blocked, want %q", c.hosts, got, c.blocked)
		}
		// The requests and the pass cookies are the access log's alone, which
		// is not kept per host: a figure without a pick, and with one a dash
		// that says so, not that the feed is off.
		if got := strings.Count(body, perHost); (got > 0) != c.narrowed {
			t.Errorf("hosts %q: %d places say the figure is not counted per host", c.hosts, got)
		}
		if strings.Contains(body, noFeed) || strings.Contains(body, solvesOnly) {
			t.Errorf("hosts %q: the page says the access-log feed is off", c.hosts)
		}
		if got := strings.Contains(body, allHosts); got != c.narrowed {
			t.Errorf("hosts %q: the crawler card says it covers every host: %v", c.hosts, got)
		}
	}
}

// disableHostThatStillServes adds a third daemon to pickedHostHandler's two and
// disables it: it answered 5 requests with a challenge, 4 were solved and one
// visitor left.  The access log's counters have the 5 with the others' 38.
func disableHostThatStillServes(t *testing.T, h *Handler) {
	t.Helper()
	at := time.Now().UTC().Add(-30 * time.Minute)
	for _, phase := range []string{"serve", "serve", "serve", "serve", "serve", "bv_pow_only", "bv_pow_only", "bv_pow_only", "bv_pow_only", "abandon"} {
		if err := events.Insert(t.Context(), h.DB, &events.Event{
			Site: "a.example", Host: "retired", IPPacked: []byte{192, 0, 2, 99}, Phase: phase,
			Payload: map[string]any{"chmode": "pow_only"}, OccurredAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.DB.Exec(`UPDATE unmask_cookie_minute SET cnt = cnt + 5 WHERE kind IN ('total', 'challenge_served')`); err != nil {
		t.Fatal(err)
	}
	cur := h.snapshotSettings()
	cur.Hosts.Disabled = []string{"retired"}
	h.SetSettings(cur)
	events.SetDisabledHosts(cur.Hosts.Disabled)
	t.Cleanup(func() { events.SetDisabledHosts(nil) })
}

// A disabled host is not in the picker, so a pick of every host that is there
// is a pick of all of them: the page is not narrowed.  The disabled host's
// events are in none of the figures, but its challenges are in the access
// log's, so whoever solved one there is still not a blocked bot.
func TestPickingEveryHostTheListOffersNarrowsNothing(t *testing.T) {
	h := pickedHostHandler(t)
	disableHostThatStillServes(t, h)
	for _, hosts := range []string{"", "web1,web2", "web1,web2,retired"} {
		body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", hosts)
		if got := heroValue(body); got != "7件" {
			t.Errorf("hosts %q: %q blocked, want 7件 (the 43 challenges less the 31 solved on the two hosts, the 4 on the disabled one and the visitor who left it)", hosts, got)
		}
		if strings.Contains(body, i18n.T("ja", "overview.kpi.nonhuman_nodata_host")) {
			t.Errorf("hosts %q: the page is narrowed", hosts)
		}
	}
}

// The two pages made of nothing but the access log's counters say so when
// hosts are picked.
func TestAccessLogPagesSayTheyHaveNoHost(t *testing.T) {
	h := pickedHostHandler(t)
	for url, page := range map[string]http.HandlerFunc{
		"/unmask/admin/ai-reads/":    h.AdminAIReadsIndex,
		"/unmask/admin/let-through/": h.AdminLetThroughIndex,
	} {
		for hosts, want := range map[string]int{"": 0, "web1": 1, "web1,web2": 0} {
			if got := strings.Count(pickedHostPage(t, page, url, hosts), i18n.T("ja", "hunt.filter.all_hosts_note")); got != want {
				t.Errorf("%s, hosts %q: the note is on the page %d times, want %d", url, hosts, got, want)
			}
		}
	}
}

// Monitor mode's number is the access log's too.
func TestMonitorModeSaysItsNumberHasNoHost(t *testing.T) {
	h := pickedHostHandler(t)
	cur := h.snapshotSettings()
	cur.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	h.SetSettings(cur)
	if got := heroValue(pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", "")); got != "4件" {
		t.Fatalf("no host picked: %q would have been stopped, want 4件", got)
	}
	body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/", "web1")
	if got := heroValue(body); got != "—" {
		t.Errorf("a host picked: %q would have been stopped, want a dash", got)
	}
	if !strings.Contains(body, i18n.T("ja", "overview.hero.observe_nodata_host")) {
		t.Error("the page does not say why there is no number")
	}
}

// The statistics page: the daily "blocked" chart by the same rule, and the
// cards made of the access log's counters say that a pick does not reach them.
func TestStatsPageFollowsThePickedHosts(t *testing.T) {
	h := pickedHostHandler(t)
	sum := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(i18n.T("ja", "kpi.blocked_30d")) + `</div>\s*<div[^>]*>([^<]*)</div>`)
	allHosts := i18n.T("ja", "hunt.filter.all_hosts_note")
	for _, c := range []struct {
		hosts, blocked string
		notes          int
		from           string
	}{
		{"", "7", 0, ""},
		{"web1", "0", 4, "chart.blocked_from_events_host"},
		{"web2", "7", 4, "chart.blocked_from_events_host"},
		{"web1,web2", "7", 0, ""},
	} {
		body := pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/?range=24h", c.hosts)
		m := sum.FindStringSubmatch(body)
		if m == nil {
			t.Fatalf("hosts %q: no blocked figure on the page", c.hosts)
		}
		if m[1] != c.blocked {
			t.Errorf("hosts %q: %s blocked in 30 days, want %s", c.hosts, m[1], c.blocked)
		}
		// The pass-cookie reuse, the cookie status, the daily requests and
		// the crawler card.
		if got := strings.Count(body, allHosts); got != c.notes {
			t.Errorf("hosts %q: %d cards say they cover every host, want %d", c.hosts, got, c.notes)
		}
		for _, key := range []string{"chart.blocked_from_events", "chart.blocked_from_events_host"} {
			if got := strings.Contains(body, i18n.T("ja", key)); got != (key == c.from) {
				t.Errorf("hosts %q: %s on the page: %v", c.hosts, key, got)
			}
		}
	}
}

// The same on every way the two sides are read: the landing page and the
// 30-day figure, with the hourly table and with a site picked, which reads the
// events.  The composition's parts take the disabled host's visitors for what
// they are as well.
func TestVisitorsWhoPassOnADisabledHostAreNoBlockedBots(t *testing.T) {
	h := pickedHostHandler(t)
	disableHostThatStillServes(t, h)
	sum := regexp.MustCompile(`(?s)` + regexp.QuoteMeta(i18n.T("ja", "kpi.blocked_30d")) + `</div>\s*<div[^>]*>([^<]*)</div>`)
	part := func(body, key string) string {
		m := regexp.MustCompile(`data-key="` + key + `" data-count="(\d+)"`).FindStringSubmatch(body)
		if m == nil {
			return "?"
		}
		return m[1]
	}
	check := func(when, query string) {
		t.Helper()
		body := pickedHostPage(t, h.AdminTopOverview, "/unmask/admin/"+query, "")
		if got := heroValue(body); got != "7件" {
			t.Errorf("%s: the landing page says %q were blocked, want 7件", when, got)
		}
		// Let in on a cookie, and the 35 who solved a challenge.
		if human, other := part(body, "human"), part(body, "other"); human != "47" || other != "11" {
			t.Errorf("%s: %s people and %s others, want 47 and 11", when, human, other)
		}
		body = pickedHostPage(t, h.AdminStats, "/unmask/admin/stats/default/"+query, "")
		if m := sum.FindStringSubmatch(body); m == nil || m[1] != "7" {
			t.Errorf("%s: the statistics say %q were blocked in 30 days, want 7", when, m)
		}
	}
	check("read from the events", "")
	check("a site picked", "?site=a.example")
	dashboard.ResetHourlyAggReadyForTest()
	t.Cleanup(dashboard.ResetHourlyAggReadyForTest)
	if err := dashboard.AggregateHourly(t.Context(), h.DB, nil); err != nil {
		t.Fatal(err)
	}
	if !dashboard.HourlyAggReady() {
		t.Fatal("the hourly table did not catch up")
	}
	check("read from the hourly table", "")
}

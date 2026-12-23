package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// A custom period of the bot hunt is its two dates.  The page's own ways to
// narrow the log -- a ranking's magnifier, the filter bar, the reset link --
// and the way back from a ban carried "custom" without them, which the page
// reads as the last 24 hours: an address counted a hundred times on the day
// under study then had no log at all.
func TestTheHuntKeepsItsPeriod(t *testing.T) {
	h := newTestHandler(t)
	h.DB = migratedDB(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
	day := time.Now().UTC().AddDate(0, 0, -5).Format("2006-01-02")
	if _, err := h.DB.Exec(
		`INSERT INTO unmask_event (ip_address, ja4, user_agent, host, phase, date_created) `+
			`VALUES (x'cb007107', 't13d1516h2_8daaf6152771_b186095e22b6', 'PeriodBot/1.0', 'example.com', 'serve', ?)`,
		day+" 12:00:00"); err != nil {
		t.Fatalf("seed event: %v", err)
	}
	get := func(qs string) string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.AdminHuntIndex(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/"+qs, nil), "admin"))
		if rr.Code != http.StatusOK {
			t.Fatalf("GET %s: %d", qs, rr.Code)
		}
		return rr.Body.String()
	}
	hidden := func(form string) url.Values {
		q := url.Values{}
		for _, m := range regexp.MustCompile(`<input type="hidden" name="([^"]*)"\s+value="([^"]*)"`).FindAllStringSubmatch(form, -1) {
			q.Set(m[1], html.UnescapeString(m[2]))
		}
		return q
	}
	period := url.Values{"range": {"custom"}, "from": {day}, "to": {day}}
	// keeps: qs is the period, and what want adds to it.
	keeps := func(what, qs string, want url.Values) {
		t.Helper()
		q, err := url.ParseQuery(strings.TrimPrefix(qs, "?"))
		if err != nil {
			t.Fatalf("%s: %q: %v", what, qs, err)
		}
		for _, v := range []url.Values{period, want} {
			for k := range v {
				if q.Get(k) != v.Get(k) {
					t.Errorf("%s leads to %q: %s is %q, want %q", what, qs, k, q.Get(k), v.Get(k))
				}
			}
		}
	}

	page := get("?" + period.Encode())
	if !strings.Contains(page, "PeriodBot/1.0") {
		t.Fatal("the period does not list its own event")
	}
	magnifiers := regexp.MustCompile(`class="req-search" href="([^"]*)"`).FindAllStringSubmatch(page, -1)
	if len(magnifiers) < 3 {
		t.Fatalf("%d magnifiers in the rankings, want one each for the address, the JA4 and the UA", len(magnifiers))
	}
	for _, m := range magnifiers {
		keeps("a ranking's magnifier", html.UnescapeString(m[1]), nil)
	}
	if got := get(html.UnescapeString(magnifiers[0][1])); !strings.Contains(got, "PeriodBot/1.0") {
		t.Error("the magnifier of a counted address opens an empty log")
	}
	bar := regexp.MustCompile(`(?s)<form method="GET" class="filter-bar">.*?</form>`).FindString(page)
	keeps("the filter bar", hidden(bar).Encode(), nil)

	// Filtered: the reset link clears the filters and nothing else.  By a Ref
	// ID alone there was no such link.
	reset := regexp.MustCompile(`href="([^"]*)" class="rank-act reset"`)
	for _, filter := range []url.Values{{"ip": {"203.0.113.7"}}, {"ref": {"0123456789abcdef"}}} {
		m := reset.FindStringSubmatch(get("?" + period.Encode() + "&" + filter.Encode()))
		if m == nil {
			t.Errorf("filtered by %v: no reset link", filter)
			continue
		}
		keeps("the reset link", html.UnescapeString(m[1]), url.Values{"ip": {""}, "ref": {""}})
	}

	// A ban from the log comes back to the log as it was: the period, the
	// filters and the page of it.
	narrowed := url.Values{"ip": {"203.0.113.7"}, "ua": {"PeriodBot/1.0"}, "n": {"200"}}
	page = get("?" + period.Encode() + "&" + narrowed.Encode())
	form := regexp.MustCompile(`(?s)<form method="POST" action="[^"]*/admin/hunt/action"[^>]*data-ip="203\.0\.113\.7".*?</form>`).FindString(page)
	if form == "" {
		t.Fatal("no ban button on the event's row")
	}
	post := func(form url.Values) string {
		t.Helper()
		req := asRole(httptest.NewRequest(http.MethodPost, "/unmask/admin/hunt/action", strings.NewReader(form.Encode())), "admin")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminHuntAction(rr, req)
		hunt := h.cfg().Server.BasePath + "/admin/hunt/"
		to := rr.Header().Get("Location")
		if rr.Code != http.StatusFound || !strings.HasPrefix(to, hunt+"?") {
			t.Fatalf("the ban answered %d, Location %q", rr.Code, to)
		}
		return strings.TrimPrefix(to, hunt)
	}
	ban := hidden(form)
	back := post(ban)
	keeps("the ban", back, narrowed)
	if !strings.Contains(back, "saved=1") {
		t.Errorf("the ban leads to %q, which does not say it was placed", back)
	}

	// Only what the page knows is carried on, and a form from a page opened
	// before the field was there comes back to its period.
	liftAll(t, h)
	ban.Set("back", "range=6h&offset=100&asof=42&evil=1&saved=0")
	if got := post(ban); got != "?range=6h&offset=100&asof=42&saved=1" {
		t.Errorf("a ban on the second page leads to %q", got)
	}
	liftAll(t, h)
	ban.Del("back")
	ban.Set("range", "24h")
	if got := post(ban); got != "?range=24h&saved=1" {
		t.Errorf("a ban from an older page leads to %q", got)
	}
}

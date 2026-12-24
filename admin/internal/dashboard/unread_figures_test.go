package dashboard

import (
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
)

// The funnel is several reads.  When one beside the verdicts fails -- the
// rate-limit row, the addresses of the whole window -- the rows that were read
// come back with the error, so that the page can show them and say that the
// table is short; a dropped row and a 0 looked like measurements.
func TestFunnelKeepsItsRowsAndSaysWhatIsMissing(t *testing.T) {
	t.Run("a row", func(t *testing.T) {
		d := openTestDB(t)
		at := time.Now().UTC().Add(-2 * time.Hour).Format("2006-01-02 15:04:05.000")
		for i := 0; i < 4; i++ {
			if _, err := d.Exec(`INSERT INTO unmask_event (site, host, ip_address, user_agent, ja4_verdict, phase, payload_json, date_created)
				VALUES ('a.example', 'h', ?, 'UA', 'bot_curl', 'serve', '{"rl":1}', ?)`, events.PackIP("203.0.113.5"), at); err != nil {
				t.Fatal(err)
			}
		}
		before := DefinedSitesFn
		DefinedSitesFn = func() map[string]bool { return map[string]bool{"a.example": true} }
		t.Cleanup(func() { DefinedSitesFn = before; ResetHourlyAggReadyForTest() })
		if err := AggregateHourly(t.Context(), d, nil); err != nil {
			t.Fatal(err)
		}
		whole, err := funnelAggSite(t.Context(), d, "a.example", 24, nil, nil, func(int, string) bool { return false })
		if err != nil {
			t.Fatal(err)
		}
		if whole[0].Verdict != "rate_limit" {
			t.Fatalf("the seed has no rate-limit row to lose, the first is %q", whole[0].Verdict)
		}
		// The rate-limit row is read from the events, the others from the rollup.
		if _, err := d.Exec(`ALTER TABLE unmask_event RENAME TO unmask_event_away`); err != nil {
			t.Fatal(err)
		}
		rows, err := funnelAggSite(t.Context(), d, "a.example", 24, nil, nil, func(int, string) bool { return false })
		if err == nil {
			t.Error("the rate-limit row could not be read, and nothing says so")
		}
		if len(rows) != len(whole)-1 {
			t.Errorf("%d rows, want the %d that were read", len(rows), len(whole)-1)
		}
	})
	t.Run("the addresses of the whole window", func(t *testing.T) {
		d := openTestDB(t)
		if _, err := d.Exec(`ALTER TABLE unmask_event RENAME TO unmask_event_away`); err != nil {
			t.Fatal(err)
		}
		since := windowOr(t.Context(), 24).HourTimestampClause("date_created")
		rows, err := buildFunnelRowsWithUniq(t.Context(), d, "", nil, since,
			map[funnelVP]int{{"bot_curl", "load"}: 9}, map[string]funnelLoad{"bot_curl": {uniq: 3}}, map[string]int{}, nil, nil, true)
		if err == nil {
			t.Error("the distinct addresses could not be read, and nothing says so")
		}
		if len(rows) == 0 {
			t.Fatal("no rows")
		}
		if total := rows[len(rows)-1]; total.Load != 9 || !total.LoadUniqUnknown {
			t.Errorf("the total has %d loads and calls its addresses known (%d): %v", total.Load, total.LoadUniq, !total.LoadUniqUnknown)
		}
		if rows[0].LoadUniqUnknown {
			t.Errorf("a verdict's own addresses were read: %+v", rows[0])
		}
	})
}

// A read that breaks off half way is an error, not the end of the rows: the
// addresses after the break were listed as never checked.
func TestLetThroughDoesNotTakeABrokenReadForTheEnd(t *testing.T) {
	d := openTestDB(t)
	now := time.Now().Unix()
	for _, ip := range []string{"203.0.113.3", "203.0.113.4"} {
		letSeedAddr(t, d, now/3600, "a.example", "name", "ExampleBot", ip, 5, "/")
		if _, err := d.Exec(`INSERT INTO unmask_pass_ip_day (bucket_day, site, ip, cookies, cnt) VALUES (?, 'a.example', ?, 1, 4)`,
			now/86400, events.PackIP(ip)); err != nil {
			t.Fatal(err)
		}
	}
	// A view of the passes on which the second address cannot be worked out.
	for _, stmt := range []string{
		`ALTER TABLE unmask_pass_ip_day RENAME TO kept`,
		`CREATE VIEW unmask_pass_ip_day AS SELECT bucket_day, site,
			CASE WHEN ip = X'CB007104' THEN abs(-9223372036854775807 - 1) ELSE ip END AS ip FROM kept`,
	} {
		if _, err := d.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := LetThroughAddresses(t.Context(), d, "", 24, "name", 50, 0)
	if err == nil {
		t.Errorf("the passes were read half way: %+v", rows)
	}
}

// An address with requests from before the events that are kept may have been
// challenged then, and the row of it is gone: having no event says nothing.
func TestLetThroughCallsNoAddressUncheckedWhoseEventsAreGone(t *testing.T) {
	d := openTestDB(t)
	now := time.Now().Unix()
	letSeedAddr(t, d, now/3600-100, "a.example", "name", "ExampleBot", "203.0.113.1", 5, "/then")
	letSeedAddr(t, d, now/3600, "a.example", "name", "ExampleBot", "203.0.113.1", 5, "/now")
	letSeedAddr(t, d, now/3600-1, "a.example", "name", "ExampleBot", "203.0.113.2", 5, "/")
	for _, c := range []struct {
		what       string
		eventsFrom int64
		unchecked  map[string]bool
	}{
		{"every event kept", 0, map[string]bool{"203.0.113.1": true, "203.0.113.2": true}},
		{"three days kept", now - 3*86400, map[string]bool{"203.0.113.1": false, "203.0.113.2": true}},
	} {
		rows, err := LetThroughAddresses(t.Context(), d, "", 168, "name", 50, c.eventsFrom)
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 2 {
			t.Fatalf("%s: %d rows", c.what, len(rows))
		}
		for _, r := range rows {
			if r.Unchecked() != c.unchecked[r.IP] {
				t.Errorf("%s: %s never checked: %v, want %v", c.what, r.IP, r.Unchecked(), c.unchecked[r.IP])
			}
		}
	}
}

// The day before the install began to count, and the hours of a day before
// it, are not hours without a request.
func TestHourlyRequestsKnowsWhereTheCountBegan(t *testing.T) {
	loc := time.FixedZone("JST", 9*3600)
	now := time.Date(2026, 10, 10, 15, 30, 0, 0, loc)
	count := func(d *db.DB, at time.Time) {
		if _, err := d.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a', 'total', 1)`, at.Unix()/60); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		what             string
		first            time.Time
		today, yesterday int
	}{
		{"since this morning", time.Date(2026, 10, 10, 9, 40, 0, 0, loc), 9, 24},
		{"since yesterday evening", time.Date(2026, 10, 9, 18, 0, 0, 0, loc), 0, 18},
		{"for two days", time.Date(2026, 10, 8, 23, 59, 0, 0, loc), 0, 0},
	} {
		d := openTestDB(t)
		count(d, c.first)
		count(d, now)
		hc, err := HourlyRequests(t.Context(), d, "", loc, now)
		if err != nil || !hc.OK {
			t.Fatalf("%s: %+v, %v", c.what, hc, err)
		}
		if hc.TodayFrom != c.today || hc.YesterdayFrom != c.yesterday {
			t.Errorf("counting %s: today from hour %d, yesterday from %d, want %d and %d", c.what, hc.TodayFrom, hc.YesterdayFrom, c.today, c.yesterday)
		}
	}
}

package dashboard

import (
	"context"
	"encoding/json"
	"regexp"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
)

// TestMariaDB_CardsReadAsOnSQLite: every card of the statistics page has the
// same figures on MariaDB as on SQLite, from the same events.  The two read a
// JSON value, a time and a mixed comparison each in its own way: the "cookie
// not saved" card, which read a field of the payload then, listed everyone who
// had passed on MariaDB, and the oldest event had no time there -- its column
// keeps milliseconds, and the answer did not fit the number it was read into
// -- so the retention page and doctor could not tell a prune that had stopped.
func TestMariaDB_CardsReadAsOnSQLite(t *testing.T) {
	maria, err := db.Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	t.Cleanup(func() { maria.Close() })
	if err := db.Migrate(maria); err != nil {
		t.Fatalf("migrate mariadb: %v", err)
	}
	// The server's database is shared by the TestMariaDB_* suite: start from
	// none of the rows the cards read, and leave none.
	clear := func() {
		for _, table := range []string{
			"unmask_event", "unmask_aggregate_hourly", "unmask_aggregate_hll", "unmask_aggregate_state",
			"unmask_cookie_minute", "unmask_cookie_ip_minute", "unmask_traffic_country_hourly", "unmask_traffic_hll",
		} {
			if _, err := maria.Exec("DELETE FROM " + table); err != nil {
				t.Fatalf("%s: %v", table, err)
			}
		}
	}
	clear()
	t.Cleanup(clear)
	lite := hiTestDB(t)

	at := time.Now().UTC().Add(-90 * time.Minute).Truncate(time.Second).Add(123 * time.Millisecond)
	for _, d := range []*db.DB{lite, maria} {
		seedCards(t, d, at)
	}

	ctx := context.Background()
	bots := []string{"bot_x"}
	for name, card := range map[string]func(d *db.DB) string{
		"oldest event":   func(d *db.DB) string { return cardText(OldestEventTS(ctx, d)) },
		"cookie errors":  func(d *db.DB) string { return cardText(CookieSetFails(ctx, d, "", nil, 24)) },
		"sites":          func(d *db.DB) string { return cardText(Sites(ctx, d, 24)) },
		"funnel":         func(d *db.DB) string { return cardText(Funnel(ctx, d, "", nil, 24, bots, nil, false)) },
		"site's funnel":  func(d *db.DB) string { return cardText(Funnel(ctx, d, "a.example", nil, 24, bots, nil, false)) },
		"verdicts":       func(d *db.DB) string { return cardText(VerdictDistribution(ctx, d, "", nil, 24)) },
		"cookie status":  func(d *db.DB) string { return cardText(CookieStatus(ctx, d, "", nil, 24)) },
		"flags":          func(d *db.DB) string { return cardText(FlagsDistribution(ctx, d, "", nil, 24)) },
		"force rules":    func(d *db.DB) string { return cardText(CaptchaForceRules(ctx, d, "", nil, 24)) },
		"force reasons":  func(d *db.DB) string { return cardText(CaptchaForceBreakdown(ctx, d, "", nil, 24)) },
		"reload loops":   func(d *db.DB) string { return cardText(ReloadLoops(ctx, d, "", nil, 24)) },
		"pass verdicts":  func(d *db.DB) string { return cardText(CaptchaPassVerdictCounts(ctx, d, "", nil, 24)) },
		"pass reasons":   func(d *db.DB) string { return cardText(CaptchaPassForceReasonCounts(ctx, d, "", nil, 24)) },
		"fail reasons":   func(d *db.DB) string { return cardText(CaptchaFailForceReasonCounts(ctx, d, "", nil, 24)) },
		"pass addresses": func(d *db.DB) string { return cardText(CaptchaPassTopIPs(ctx, d, "", nil, 24, 10)) },
		"recent passes":  func(d *db.DB) string { return cardText(CaptchaPassRecent(ctx, d, "", nil, 24, 10)) },
		"captcha fails":  func(d *db.DB) string { return cardText(VerifyNGRanking(ctx, d, "", nil, 24, 10)) },
		"stealth":        func(d *db.DB) string { return cardText(StealthPassed(ctx, d, "", nil, 24, bots)) },
		"js errors":      func(d *db.DB) string { return cardText(JSErrors(ctx, d, "", nil, 24)) },
		"foreign errors": func(d *db.DB) string { return cardText(JSForeignErrors(ctx, d, "", nil, 24)) },
		"hosts":          func(d *db.DB) string { return cardText(HostInventory(ctx, d)) },
		"passes by day": func(d *db.DB) string {
			a, b, err := DailyPassByDay(ctx, d, "", nil, 30, time.UTC)
			return cardText([]any{a, b}, err)
		},
		"serves by day": func(d *db.DB) string {
			a, b, err := DailyServeByKind(ctx, d, "", nil, 30, bots, time.UTC)
			return cardText([]any{a, b}, err)
		},
		"blocked by day": func(d *db.DB) string { return cardText(DailyBlockedByDay(ctx, d, "", nil, 30, time.UTC)) },
		"rate limit": func(d *db.DB) string {
			s, ips, paths, q, err := RateLimitAll(ctx, d, "", nil, 24, 10, 10, 10)
			return cardText([]any{s, ips, paths, q}, err)
		},
		"requests": func(d *db.DB) string { return cardText(TrafficRequests(ctx, d, 1440, "")) },
	} {
		if l, m := card(lite), card(maria); l != m {
			t.Errorf("%s:\n  sqlite  %s\n  mariadb %s", name, l, m)
		}
	}
	// Alike is not yet right: the two this began with, by their figures.
	for _, d := range []*db.DB{lite, maria} {
		if ts, err := OldestEventTS(ctx, d); err != nil || ts != at.Unix() {
			t.Errorf("%s: the oldest event is of %d, %v; want %d", d.Driver, ts, err, at.Unix())
		}
		rows, err := CookieSetFails(ctx, d, "", nil, 24)
		if err != nil || len(rows) != 2 || rows[0].IP != "192.0.2.11" || rows[0].Count != 2 || rows[1].IP != "192.0.2.3" || rows[1].Count != 1 {
			t.Errorf("%s: cookie errors %+v, %v; want the two addresses that ended on the screen that asks for cookies, two visits and one", d.Driver, rows, err)
		}
	}

	// What a disabled host's visitors did with their challenges, read from the
	// events and, once they are folded, from the hourly table.
	settleNothing(t)
	events.SetDisabledHosts([]string{"off"})
	t.Cleanup(func() { events.SetDisabledHosts(nil); hourlyReady.Store(false) })
	for _, d := range []*db.DB{lite, maria} {
		for _, e := range []struct {
			phase, reason string
			byDefault     int // a tab's default action, no rule: an ordinary visitor
		}{
			{"serve", "none", 0}, {"bv_pow_only", "none", 0}, {"bv_captcha_only", "geo", 0}, {"abandon", "none", 0}, {"abandon", "geo", 0}, {"abandon", "geo", 1},
		} {
			if err := events.Insert(ctx, d, &events.Event{
				Site: "a.example", Host: "off", Phase: e.phase, IPPacked: events.PackIP("192.0.2.20"),
				Payload: map[string]any{"force_reason": e.reason, "force_default": e.byDefault, "chmode": "pow_only"}, OccurredAt: at,
			}); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, folded := range []bool{false, true} {
		for _, d := range []*db.DB{lite, maria} {
			hourlyReady.Store(false)
			for i := 0; folded && i < 2; i++ {
				if err := AggregateHourly(ctx, d, nil); err != nil {
					t.Fatal(err)
				}
			}
			if HourlyAggReady() != folded {
				t.Fatalf("%s: the hourly table is ready: %v, want %v", d.Driver, HourlyAggReady(), folded)
			}
			if passed, left, err := DisabledHostAnswers(ctx, d, "", 24); err != nil || passed != 2 || left != 2 {
				t.Errorf("%s, folded %v: %d passed and %d left on the disabled host (%v), want 2 and 2", d.Driver, folded, passed, left, err)
			}
			days, err := DailyBlockedByDay(ctx, d, "", nil, 30, time.UTC)
			passed, left := 0, 0
			for _, day := range days {
				passed, left = passed+day.DisabledPassed, left+day.DisabledLeft
			}
			if err != nil || passed != 2 || left != 2 {
				t.Errorf("%s, folded %v: the days hold %d passed and %d left there (%v), want 2 and 2", d.Driver, folded, passed, left, err)
			}
			// The hour the events were counted in, which only the table has.
			hour := int64(0)
			if folded {
				hour = at.Truncate(time.Hour).Unix()
			}
			if first, err := FirstCountedHour(ctx, d, at.AddDate(0, 0, -7), at); err != nil || first != hour {
				t.Errorf("%s, folded %v: events were first counted at %d (%v), want %d", d.Driver, folded, first, err, hour)
			}
		}
	}
}

// seedCards writes one event of every sort a card counts, and the traffic
// rollup's rows of that hour.
func seedCards(t *testing.T, d *db.DB, at time.Time) {
	t.Helper()
	type p = map[string]any
	for i, e := range []struct {
		ip, phase, verdict string
		flags, reload      int
		payload            p
	}{
		{"192.0.2.1", "serve", "", 0, 0, p{"force_reason": "none", "orig_path": "/a?x=1"}},
		{"192.0.2.1", "load", "", 0, 0, p{"force_reason": "none"}},
		{"192.0.2.1", "bv_pow_only", "", 0, 0, p{"cookie_set_ok": true}},
		{"192.0.2.2", "bv_pow_only", "", 0, 0, p{"cookie_set_ok": true}},
		{"192.0.2.3", "bv_pow_only", "", 0, 0, p{"cookie_set_ok": false}},
		{"192.0.2.3", "cookie_err", "", 0, 0, p{"probe_at": "pass", "control_cookie_ok": true}},
		{"192.0.2.11", "cookie_err", "", 0, 0, p{"probe_at": "load"}},
		{"192.0.2.11", "cookie_err", "", 0, 0, p{"probe_at": "load"}},
		{"192.0.2.4", "serve", "bot_x", 0, 0, p{"rl": 1, "force_reason": "rate_limit", "orig_path": "/a?x=1&y=2"}},
		{"192.0.2.4", "serve", "bot_x", 0, 0, p{"rl": 1, "force_reason": "rate_limit", "orig_path": "/a?x=1&y=2"}},
		{"192.0.2.4", "serve", "bot_x", 0, 0, p{"rl": 1, "force_reason": "rate_limit", "orig_path": "/e?x=3"}},
		{"192.0.2.4", "load", "bot_x", 1, 3, p{"force_reason": "rate_limit"}},
		{"192.0.2.5", "serve", "bot_x", 0, 0, p{"force_reason": "banned", "deny": 1, "orig_path": "/b"}},
		{"192.0.2.6", "bv_pow_then_captcha", "bot_x", 0, 0, p{"force_reason": "asn", "force_rule": "AS64500", "orig_path": "/c", "ref": "ABCD1234"}},
		{"192.0.2.6", "bv_captcha_only", "bot_x", 0, 0, p{"force_reason": "none", "orig_path": "/d"}},
		{"192.0.2.7", "verify_ng", "", 0, 0, p{"method": "behavioral", "score": 0.25, "force_reason": "geo"}},
		{"192.0.2.7", "verify_ng", "", 0, 0, p{"method": "behavioral", "score": 0.5}},
		{"192.0.2.8", "error", "", 0, 0, p{"kind": "js_exception", "error_msg": "x is not defined", "error_filename": "https://a.example/unmask/challenge.js", "error_lineno": 12}},
		{"192.0.2.8", "error", "", 0, 0, p{"kind": "js_exception", "error_msg": "y is not defined", "error_filename": "https://a.example/", "error_lineno": 12}},
		{"192.0.2.8", "error", "", 0, 0, p{"kind": "js_foreign", "error_msg": "Script error."}},
		{"192.0.2.8", "error", "", 0, 0, p{"kind": "challenge_expired", "age_ms": 900000}},
		{"192.0.2.8", "error", "", 0, 0, p{"kind": "verify_bad_response", "http_status": 502, "error": ""}},
		{"192.0.2.9", "load", "", 2, 5, p{"force_reason": "custom_rule", "force_rule": "cr1"}},
		{"192.0.2.10", "part_refused", "", 0, 0, p{"force_reason": "geo", "force_rule": "XX", "non_html_client": 1, "orig_path": "/logo.png"}},
	} {
		if err := events.Insert(context.Background(), d, &events.Event{
			Site: "a.example", Scheme: "https", Port: 443, Phase: e.phase, IPPacked: events.PackIP(e.ip),
			UserAgent: "Mozilla/5.0 test", JA4: "t13d1516h2_8daaf6152771_02713d6af862", JA4Verdict: e.verdict,
			Flags: e.flags, ReloadCount: e.reload, Payload: e.payload, OccurredAt: at.Add(time.Duration(i) * time.Second),
		}); err != nil {
			t.Fatalf("event %d on %s: %v", i, d.Driver, err)
		}
	}
	for _, k := range []struct {
		kind string
		n    int
	}{{"total", 30}, {"pow", 5}, {"captcha", 2}, {"challenge_served", 9}, {"part_refused", 4}} {
		if _, err := d.Exec(`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', ?, ?)`, at.Unix()/60, k.kind, k.n); err != nil {
			t.Fatal(err)
		}
	}
}

// cardText is a card's answer to compare.  Left out: the times each driver
// spells its own way (the pages show the unix time beside them), and whether
// a row count is an estimate.
func cardText(v any, err error) string {
	if err != nil {
		return "ERROR " + err.Error()
	}
	b, _ := json.Marshal(v)
	return driversOwnText.ReplaceAllString(string(b), "")
}

var driversOwnText = regexp.MustCompile(`"(LastSeen|From|To|Date)":"[^"]*",?|"EventsApprox":(true|false),?`)

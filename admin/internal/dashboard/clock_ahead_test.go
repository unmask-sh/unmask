package dashboard

import (
	"context"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// A daemon that started before the machine's clock was put right (a hardware
// clock kept in local time is hours ahead until the time service corrects it)
// folded hours that had not come yet, and every later pass passed over them as
// done.  The pages took them from the rollup, where they are empty: the
// overview's headline fell to nothing for as long as the clock had been ahead,
// and the 30-day charts kept the hole for good.

// aheadRollups are the rollups whose cursor is an hour of the clock.
var aheadRollups = []struct {
	name string
	run  func(context.Context, *db.DB) error
}{
	{installWideState, RollupInstallWideHourly},
	{installWideCountryState, RollupInstallWideCountry},
	{installWideBlockedState, RollupInstallWideBlocked},
	{trafficIPState, RollupTrafficHLL},
	{rlfState, RollupRateLimitFunnel},
}

// leaveCursorsAhead puts every rollup where a pass on a clock seven hours
// ahead of nowHour leaves it.
func leaveCursorsAhead(t *testing.T, d *db.DB, nowHour int64) {
	t.Helper()
	for _, r := range aheadRollups {
		setRollupCursor(t, d, r.name, nowHour+7-trafficSettleHours)
	}
}

// waitForTheClock sets how long a cursor may stand past the hours a pass may
// fold, for one test.
func waitForTheClock(t *testing.T, wait time.Duration) {
	t.Helper()
	was := clockAheadWait
	clockAheadWait = wait
	cursorAhead.Clear()
	t.Cleanup(func() { clockAheadWait = was; cursorAhead.Clear() })
}

// A pass on the right clock takes its cursor back, so the hours folded before
// they came are folded again as they end.
func TestRollupsFoldAgainTheHoursAClockRanAheadOf(t *testing.T) {
	waitForTheClock(t, 0)
	d := iwTestDB(t)
	ctx := context.Background()
	before := time.Now().Unix() / 3600
	leaveCursorsAhead(t, d, before)
	for _, r := range aheadRollups {
		if err := r.run(ctx, d); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		after := time.Now().Unix() / 3600
		got, err := storedCursor(ctx, d, r.name)
		if err != nil {
			t.Fatal(err)
		}
		if got < before-trafficSettleHours || got > after-trafficSettleHours {
			t.Errorf("%s: the cursor stands %d hours from now after a pass on the right clock, want %d", r.name, got-after, -trafficSettleHours)
		}
		// Five hours on, the pass starts at the first hour that was not over
		// when the clock was put right.
		start, err := rollupFrom(ctx, d, r.name, after+5)
		if err != nil {
			t.Fatal(err)
		}
		if start != got+1 {
			t.Errorf("%s: five hours later a pass starts at hour %+d, want %+d: the hours between are never folded", r.name, start-after, got+1-after)
		}
	}
}

// A machine without a hardware clock starts days behind, and the cursors its
// last run left look the same.  They are right: the passes leave them, and once
// the clock is right they go on from there, with no month to fold again.
func TestRollupsKeepTheirCursorsWhileTheClockIsBehind(t *testing.T) {
	waitForTheClock(t, time.Minute)
	d := iwTestDB(t)
	ctx := context.Background()
	now := time.Now().Unix() / 3600
	for _, r := range aheadRollups {
		setRollupCursor(t, d, r.name, now-trafficSettleHours)
		for range 2 {
			behind := now - 48
			start, err := rollupFrom(ctx, d, r.name, behind)
			if err != nil {
				t.Fatal(err)
			}
			if start <= behind-trafficSettleHours {
				t.Errorf("%s: a pass on the clock that is behind folds from %d hours ago", r.name, now-start)
			}
		}
		start, err := rollupFrom(ctx, d, r.name, now+1)
		if err != nil {
			t.Fatal(err)
		}
		if want := now + 1 - trafficSettleHours; start != want {
			t.Errorf("%s: with the clock right a pass starts %d hours before the one it should", r.name, want-start)
		}
		// The wait is one of its own each time, not since the first of them.
		if _, waiting := cursorAhead.Load(r.name); waiting {
			t.Errorf("%s: still held to be ahead", r.name)
		}
	}
	// It does not last: a clock nobody puts right is the one there is.
	clockAheadWait = 0
	if start, err := rollupFrom(ctx, d, installWideState, now-48); err != nil || start != now-48-trafficSettleHours+1 {
		t.Errorf("after the wait a pass starts at hour %+d (%v), want %+d", start-now, err, -48-trafficSettleHours+1)
	}
}

// Between the correction and that pass the pages read those hours live.
func TestFiguresSurviveAClockThatRanAhead(t *testing.T) {
	waitForTheClock(t, 0)
	d := iwTestDB(t)
	ctx := context.Background()
	at := time.Now().Add(-10 * time.Minute).UTC()
	min := at.Unix() / 60
	leaveCursorsAhead(t, d, time.Now().Unix()/3600)
	var ips hll
	ips.add([]byte("a"))
	ips.add([]byte("b"))
	for _, q := range []struct {
		stmt string
		args []any
	}{
		{`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', 'total', 100)`, []any{min}},
		{`INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt) VALUES (?, 'a.example', 'challenge_served', 40)`, []any{min}},
		{`INSERT INTO unmask_traffic_country_hourly (bucket_hour, site, country, kind, cnt) VALUES (?, 'a.example', 'JP', 'total', 100)`, []any{min / 60}},
		{`INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch) VALUES (?, 'a.example', 'ip', ?)`, []any{min, ips[:]}},
		{`INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch) VALUES (?, 'a.example', 'ipc', ?)`, []any{min, ips[:]}},
		{`INSERT INTO unmask_event
			(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
			VALUES ('a.example','','',0,?,'UA','','ok',0,'serve',0,0,'','','{"rl":1}',?)`,
			[]any{[]byte{10, 0, 0, 1}, at.Format("2006-01-02 15:04:05")}},
	} {
		if _, err := d.ExecContext(ctx, q.stmt, q.args...); err != nil {
			t.Fatal(err)
		}
	}

	check := func(when string) {
		t.Helper()
		c, err := TrafficRequests(ctx, d, 24*60, "")
		if err != nil {
			t.Fatal(err)
		}
		if c.Total != 100 || c.Challenged != 40 {
			t.Errorf("%s the overview counts %d requests and %d challenges, want 100 and 40", when, c.Total, c.Challenged)
		}
		if total, blocked, _, err := TrafficUniqueAgg(ctx, d, 24*60); err != nil || total != 2 || blocked != 2 {
			t.Errorf("%s the overview estimates %d addresses, %d of them challenged (err %v), want 2 and 2", when, total, blocked, err)
		}
		_, days, err := DailyPassByDay(ctx, d, "", nil, 2, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		req := 0
		for _, r := range days {
			req += r.Req
		}
		if req != 100 {
			t.Errorf("%s the per-day chart counts %d requests, want 100", when, req)
		}
		countries, err := DailyPassByCountry(ctx, d, "", 2, time.UTC)
		if err != nil {
			t.Fatal(err)
		}
		req = 0
		for _, r := range countries {
			req += r.Req
		}
		if req != 100 {
			t.Errorf("%s the per-country chart counts %d requests, want 100", when, req)
		}
		for _, site := range []string{"", "a.example"} {
			rows, err := DailyUniqueIPs(ctx, d, site, 2, time.UTC)
			if err != nil {
				t.Fatal(err)
			}
			n := int64(0)
			for _, r := range rows {
				n += r.UniqIPs
			}
			if n != 2 {
				t.Errorf("%s the address counts of site %q come to %d, want 2", when, site, n)
			}
		}
		if row, _, err := rateLimitFunnelRowAgg(ctx, d, 24, nil); err != nil || row.Serve != 1 {
			t.Errorf("%s the funnel counts %d rate-limited checks (err %v), want 1", when, row.Serve, err)
		}
	}
	check("before a pass")
	for _, r := range aheadRollups {
		if err := r.run(ctx, d); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
	}
	check("after a pass")
}

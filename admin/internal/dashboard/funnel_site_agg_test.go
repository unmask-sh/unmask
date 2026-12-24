package dashboard

import (
	"context"
	"testing"
	"time"
)

// A declared site's funnel reads the per-site aggregate twins (fnls/lf0s/srls +
// lvips + frfs) and must return EXACTLY what a raw scan of the same site
// returns -- full rows, in the same order, force-reason and rate_limit
// pseudo-rows included -- so shortening events_retention (which bounds only the
// raw scan) no longer changes a declared site's 30-day funnel.  An UNDECLARED
// site writes no twins, so its aggregate path is empty and Funnel's dispatch
// keeps it on the raw scan.
func TestFunnelAggSite_MatchesScanForDeclaredSite(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	at := func(hoursAgo int) string {
		return time.Now().Add(-time.Duration(hoursAgo) * time.Hour).UTC().Format("2006-01-02 15:04:05")
	}
	seed := func(site string, ipn byte, verdict, phase, payload, when string) {
		if _, err := d.ExecContext(ctx, `INSERT INTO unmask_event
			(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
			VALUES (?,'','',0,?,'UA','',?,0,?,0,0,'','',?,?)`,
			site, []byte{10, 0, 0, ipn}, verdict, phase, payload, when); err != nil {
			t.Fatal(err)
		}
	}
	h := at(10)
	// declared site a.example: two verdicts through the funnel, a rate-limited
	// serve (drives ServeRL + the rate_limit pseudo-row) and a header-forced
	// chain (drives the force-reason pseudo-row).
	seed("a.example", 1, "ok", "serve", `{}`, h)
	seed("a.example", 1, "ok", "load", `{}`, h)
	seed("a.example", 1, "ok", "bv_pow_only", `{}`, h)
	seed("a.example", 2, "bot_x", "serve", `{}`, h)
	seed("a.example", 2, "bot_x", "load", `{}`, h)
	seed("a.example", 4, "ok", "serve", `{"rl":1}`, h)
	seed("a.example", 5, "ok", "serve", `{"force_reason":"header"}`, h)
	seed("a.example", 5, "ok", "load", `{"force_reason":"header"}`, h)
	// Two parts of a page that were refused, one under a verdict with nothing
	// else: no row and no column has them, and the total says how many.
	seed("a.example", 6, "ok", "part_refused", `{}`, h)
	seed("a.example", 6, "suspect_y", "part_refused", `{}`, h)
	// undeclared site b.example: also has traffic (must NOT get a per-site agg).
	seed("b.example", 3, "ok", "serve", `{}`, h)
	seed("b.example", 3, "ok", "load", `{}`, h)

	prev := DefinedSitesFn
	DefinedSitesFn = func() map[string]bool { return map[string]bool{"a.example": true} }
	defer func() { DefinedSitesFn = prev }()

	if err := AggregateHourly(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	defer hourlyReady.Store(false)

	bots := []string{"bot_x"}
	scan, err := funnelScan(ctx, d, "a.example", nil, 100, bots, nil)
	if err != nil {
		t.Fatal(err)
	}
	agg, err := funnelAgg(ctx, d, "a.example", 100, bots, nil)
	if err != nil {
		t.Fatal(err)
	}
	// Full parity: same rows, same order, every field.  (HLL estimates are
	// exact at this cardinality, and both paths share the row builders.)
	if len(scan) != len(agg) {
		t.Fatalf("row counts differ: scan=%d agg=%d\n scan=%+v\n agg=%+v", len(scan), len(agg), scan, agg)
	}
	for i := range scan {
		if scan[i] != agg[i] {
			t.Errorf("row %d differs:\n scan=%+v\n agg =%+v", i, scan[i], agg[i])
		}
	}
	// And the aggregate genuinely holds the numbers (not silently empty): the
	// rate_limit pseudo-row leads, the header pseudo-row is present, and the ok
	// verdict row carries the rate-limited serve in ServeRL.
	if len(agg) == 0 || agg[0].Verdict != "rate_limit" {
		t.Fatalf("agg should lead with the rate_limit pseudo-row, got %+v", agg)
	}
	var okRow, headerRow FunnelRow
	for _, r := range agg {
		switch r.Verdict {
		case "ok":
			okRow = r
		case "header":
			headerRow = r
		}
	}
	if okRow.Serve != 3 || okRow.ServeRL != 1 || okRow.Load != 2 || okRow.BVPowOnly != 1 {
		t.Errorf("agg ok row: %+v (want serve=3 serve_rl=1 load=2 bv_pow_only=1)", okRow)
	}
	for _, r := range agg {
		switch {
		case r.Verdict == "TOTAL" && (r.PartsRefused != 2 || r.Serve != 4 || r.Silent != 1):
			t.Errorf("the total: %+v (want 2 refused parts beside serve=4 silent=1)", r)
		case r.Verdict == "suspect_y":
			t.Errorf("a row for a verdict seen on refused parts alone: %+v", r)
		}
	}
	if headerRow.Serve != 1 || headerRow.Load != 1 {
		t.Errorf("agg header pseudo-row: %+v (want serve=1 load=1)", headerRow)
	}

	// Undeclared site: no twins were written, so the aggregate path is empty.
	bAgg, err := funnelAgg(ctx, d, "b.example", 100, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range bAgg {
		if r.Verdict == "ok" && (r.Serve != 0 || r.Load != 0) {
			t.Errorf("undeclared-site agg should be empty (falls back to raw scan via Funnel), got ok row %+v", r)
		}
	}
}

// The rate_limit row is the one row of the funnel read from raw events beside
// the aggregate.  For a range picked by its dates it covers that range like the
// rows around it, at its first hour and at its last, in a declared site's
// funnel and in the install-wide one, before and after the row's own rollup.
func TestFunnelRateLimitRowFollowsTheChosenRange(t *testing.T) {
	d := iwTestDB(t)
	ctx := context.Background()
	now := time.Now()
	hoursAgo := func(n int) time.Time { return now.Add(-time.Duration(n) * time.Hour) }
	ipn := byte(0)
	limited := func(when time.Time, n int) {
		t.Helper()
		for ; n > 0; n-- {
			ipn++
			if _, err := d.ExecContext(ctx, `INSERT INTO unmask_event
				(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
				VALUES ('a.example','','',0,?,'UA','','ok',0,'serve',0,0,'','','{"rl":1}',?)`,
				[]byte{10, 0, 0, ipn}, when.UTC().Format("2006-01-02 15:04:05")); err != nil {
				t.Fatal(err)
			}
		}
	}
	limited(hoursAgo(200), 16)
	limited(hoursAgo(120), 8)
	limited(hoursAgo(30), 4)
	limited(hoursAgo(1), 2)
	limited(hoursAgo(0), 1)

	prev := DefinedSitesFn
	DefinedSitesFn = func() map[string]bool { return map[string]bool{"a.example": true} }
	defer func() { DefinedSitesFn = prev }()
	if err := AggregateHourly(ctx, d, nil); err != nil {
		t.Fatal(err)
	}
	defer hourlyReady.Store(false)

	check := func(when string) {
		t.Helper()
		for _, c := range []struct {
			name string
			ctx  context.Context
			want int
		}{
			{"days in the past", WithWindow(ctx, Window{Start: hoursAgo(144).Unix(), End: hoursAgo(96).Unix()}), 8},
			{"up to the hour before this one", WithWindow(ctx, Window{Start: hoursAgo(48).Unix(), End: hoursAgo(1).Unix()}), 4 + 2},
			{"the last day, a preset", ctx, 2 + 1},
		} {
			for site, declared := range map[string]bool{"a.example": true, "": false} {
				// What the statistics page passes with a range of dates: the
				// window on the context, and the hours of an unknown preset.
				rows, err := Funnel(c.ctx, d, site, nil, RangeHours("custom"), nil, nil, declared)
				if err != nil {
					t.Fatal(err)
				}
				serves := map[string]int{}
				for _, r := range rows {
					serves[r.Verdict] = r.Serve
				}
				if serves["rate_limit"] != c.want || serves["TOTAL"] != c.want {
					t.Errorf("%s, site %q, %s: the rate_limit row counts %d and the TOTAL row %d, want %d in both",
						when, site, c.name, serves["rate_limit"], serves["TOTAL"], c.want)
				}
			}
		}
	}
	check("before the row's rollup")
	if err := RollupRateLimitFunnel(ctx, d); err != nil {
		t.Fatal(err)
	}
	check("after it")
}

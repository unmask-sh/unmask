package dashboard

import (
	"context"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// The landing page's 24h counters, read from the hourly rollup instead of the
// raw event table.
//
// The stats page moved to unmask_aggregate_hourly long ago; the landing page
// did not, and kept counting by scanning unmask_event on every load.  That is
// O(events in the window) against a table that only grows, and it stopped
// being viable exactly where it matters most: on the busiest fleet node the
// database had reached 9.4GB against 7GB of RAM, so nothing stayed cached and
// the page took 20 seconds cold (1.5s warm -- the same queries, once the pages
// were in memory).  Reading the rollup makes the cost O(hours), which is 24
// rows for a day and does not move as the install grows.
//
// The numbers themselves are unchanged: each function here has a Scan twin
// that is still used whenever the aggregate cannot answer -- a site or host
// filter (the rollup is install-wide), or an aggregator that has not finished
// its first pass.  The twins are the definition; these are the fast path.

// PhaseCount returns how many events of the given phases were recorded in the
// last `hours`.  Phases are OR-ed, mirroring the raw `phase IN (...)`.
func PhaseCount(ctx context.Context, d *db.DB, phases []string, site string, hosts []string, hours int) (int, bool) {
	if d == nil || len(phases) == 0 {
		return 0, false
	}
	if site != "" || len(hosts) > 0 || !HourlyAggReady() {
		return 0, false
	}
	return sumHourly(ctx, d, hkPhase, phases, hours)
}

// UnruledPoWCond is the condition on unmask_event for the abandon rate's
// population: an ORDINARY visitor -- no rule pointing at them, on the
// transparent chain -- and, of an abandon, one who had not passed.  The default
// action of the country tab and of the ASN tab is no rule: force_default says
// that it raised the challenge, under the reason "geo" or "asn".
//
// The page is held open for a moment after the solve (the minimum display
// time), and a visitor who goes then has the cookie: the solve is counted as a
// pass already, and the abandon beside it took the same visitor off the blocked
// figure a second time, and read as somebody the challenge had lost.
func UnruledPoWCond(d *db.DB) string {
	field := func(name string) string { return jsonExtract(d, "payload_json", "$."+name) }
	reason, mode, left := field("force_reason"), field("chmode"), field("abandon_phase")
	return `(` + reason + ` IS NULL OR ` + reason + ` IN ('', 'none') OR COALESCE(` + field("force_default") + `, 0) = 1) AND ` + mode + ` = 'pow_only'
          AND (` + left + ` IS NULL OR substr(` + left + `, 1, 3) <> 'bv_')`
}

// UnruledPoWCount returns how many visitors of UnruledPoWCond reached the given
// phase in the last `hours`.
func UnruledPoWCount(ctx context.Context, d *db.DB, phase, site string, hosts []string, hours int) (int, bool) {
	if d == nil || phase == "" {
		return 0, false
	}
	if site != "" || len(hosts) > 0 || !HourlyAggReady() {
		return 0, false
	}
	return sumHourly(ctx, d, hkUnruledPoW, []string{phase}, hours)
}

// DisabledHostAnswers returns how many visitors passed a challenge on the
// disabled hosts in the last `hours`, and how many ordinary ones left theirs
// (the abandons UnruledPoWCount counts on the other hosts).
//
// The pages leave those hosts out of everything they count from events.  The
// access log's counters hold their requests all the same, with no host to
// leave them out by, so where the challenges are the log's the answers taken
// off them have to be every host's: without these, each visitor who passed on
// a disabled host that still serves was one more blocked bot.
func DisabledHostAnswers(ctx context.Context, d *db.DB, site string, hours int) (passed, left int, err error) {
	if d == nil {
		return 0, 0, nil
	}
	// The hours folded while a host was disabled hold its answers whether or
	// not it is disabled still; the events are read for the hosts that are.
	stmt := `SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '` + hkDisabledAnswer + `' AND ` + hourWindow(ctx, hours, "bucket_hour") + `
        GROUP BY bucket_key`
	if site != "" || !HourlyAggReady() {
		off := disabledHostCond()
		if off == "" {
			return 0, 0, nil
		}
		stmt = `SELECT phase, COUNT(*) FROM unmask_event
        WHERE ` + tsWindow(ctx, hours, "date_created") + siteCond(site) + off + ` AND ` + answersChallengeCond(d) + `
        GROUP BY phase`
	}
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var phase string
		var n int
		if err := rows.Scan(&phase, &n); err != nil {
			return 0, 0, err
		}
		if phase == "abandon" {
			left += n
		} else {
			passed += n
		}
	}
	return passed, left, rows.Err()
}

// answersChallengeCond is answersChallenge as a condition on unmask_event.
func answersChallengeCond(d *db.DB) string {
	return `(phase IN ('bv_pow_only', 'bv_captcha_only', 'bv_pow_then_captcha')
          OR (phase = 'abandon' AND ` + UnruledPoWCond(d) + `))`
}

// sumHourly totals one bucket kind over a set of keys within the window.
//
// Returns ok=false on any error rather than a zero: a landing-page KPI that
// silently reads zero because a query failed is indistinguishable from a quiet
// site, and the caller has a correct-but-slower path to fall back to.
func sumHourly(ctx context.Context, d *db.DB, kind string, keys []string, hours int) (int, bool) {
	ph := strings.TrimSuffix(strings.Repeat("?,", len(keys)), ",")
	args := make([]any, 0, len(keys))
	for _, k := range keys {
		args = append(args, k)
	}
	var n int64
	err := d.QueryRowContext(ctx, `
        SELECT COALESCE(SUM(cnt), 0) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+kind+`' AND `+hourWindow(ctx, hours, "bucket_hour")+`
          AND bucket_key IN (`+ph+`)`, args...).Scan(&n)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

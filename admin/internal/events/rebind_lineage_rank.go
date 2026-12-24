package events

import (
	"context"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// RebindLineageRow: one solved challenge (a _bvj lineage) and how far it has
// travelled.
//
// A lineage is minted by one solve and can then be re-bound onto other
// addresses without solving again.  That is a feature for a phone leaving
// wifi, and the whole business model of a distributed crawler: solve once,
// then walk the credential across a fleet.  The two look identical in every
// per-request view -- each individual request is a legitimate pass -- and
// differ only in this aggregate: how many distinct addresses one solve has
// been carried to.
//
// On a production install the crawler that prompted this had solved once and
// re-bound across its whole address pool, and nothing in the interface could
// say so.
type RebindLineageRow struct {
	Lineage    string // random id from the _bvj cookie
	IPs        int    // distinct addresses this solve has been re-bound onto (in the window)
	Rebinds    int    // successful silent re-binds (in the window)
	Rejects    int    // refused re-binds -- cap, ASN veto, UA/JA4 mismatch (in the window)
	LastSeenTS int64  // most recent activity (unix seconds)
}

// jsonField renders a payload_json field read for the active driver.  SQLite's
// json_extract returns the bare value; MariaDB's needs unquoting or every
// comparison carries the quotes.
func jsonField(d *db.DB, field string) string {
	if d.Driver != "sqlite" {
		return `JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$.` + field + `'))`
	}
	return `json_extract(payload_json, '$.` + field + `')`
}

// rebindPhases is the rebind card's phase list, written out rather than bound:
// the card index over these rows (migration 0037) carries this term in its
// WHERE, and SQLite uses a partial index only for a query that names it.
const rebindPhases = "('bv_rebind','bv_rebind_reject')"

// RankByRebindLineage ranks lineages by how many distinct addresses they have
// been re-bound onto, then by volume.
//
// Ordered by address count rather than by request count on purpose: a busy
// phone can re-bind often between two networks and is uninteresting, while a
// credential appearing on many addresses is the shape worth looking at even at
// low volume -- the production case ran at a handful of requests per five
// minutes and was invisible in every volume ranking on the page.
//
// Rejects are counted beside the successes because they say the cap is
// biting: a lineage with far more refusals than passes is one the operator's
// limits are already holding back, and one with none has never come close.
//
// site and hosts narrow it to the re-binds of that site and those hosts, as
// they narrow the reuse rankings beside it.  The card index carries neither,
// so a narrowed read goes to the table for each re-bind of the window.
func RankByRebindLineage(ctx context.Context, d *db.DB, sinceMin, limit int, site string, hosts []string) ([]RebindLineageRow, error) {
	if d == nil {
		return nil, nil
	}
	if limit < 1 || limit > 200 {
		limit = 20
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	if win == "" {
		win = "1=1"
	}
	cond, condArgs := rankScope(site, hosts)
	// The rebinds of the window with their lineage, read the way the card
	// index (migration 0037) carries it, then grouped outside the read: on
	// SQLite the lineage is an indexed value the subquery returns, where a
	// GROUP BY on the expression itself would go to the table for every row
	// (LIMIT -1 keeps SQLite from folding the subquery back in).
	var rowsSQL string
	if d.Driver == db.DriverSQLite {
		rowsSQL = `SELECT payload_json ->> '$.lineage' AS lin, phase, ip_address, date_created
		           FROM unmask_event` + d.CardIndexHint(db.IdxEventRebind) + `
		           WHERE ` + win + ` AND phase IN ` + rebindPhases + d.CardPayloadTerm() + cond + `
		           LIMIT -1`
	} else {
		rowsSQL = `SELECT ` + jsonField(d, "lineage") + ` AS lin, phase, ip_address, date_created
		           FROM unmask_event WHERE ` + win + ` AND phase IN ` + rebindPhases + cond
	}
	stmt := `SELECT lin,
	                COUNT(DISTINCT CASE WHEN phase = ? THEN ip_address END),
	                SUM(CASE WHEN phase = ? THEN 1 ELSE 0 END),
	                SUM(CASE WHEN phase = ? THEN 1 ELSE 0 END),
	                MAX(date_created)
	         FROM (` + rowsSQL + `) rebinds
	         WHERE lin IS NOT NULL AND lin <> ''
	         GROUP BY lin
	         ORDER BY 2 DESC, 3 DESC
	         LIMIT ?`
	args := append([]any{string(PhaseBVRebind), string(PhaseBVRebind), string(PhaseBVRebindReject)}, condArgs...)
	rows, err := d.QueryContext(ctx, stmt, append(args, limit)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RebindLineageRow{}
	for rows.Next() {
		var r RebindLineageRow
		var last any
		if err := rows.Scan(&r.Lineage, &r.IPs, &r.Rebinds, &r.Rejects, &last); err != nil {
			return nil, err
		}
		if at, ok := eventTime(last); ok {
			r.LastSeenTS = at.Unix()
		}
		// A lineage that only ever produced refusals never re-bound anywhere,
		// and listing it as travel would overstate what happened.
		if r.Rebinds == 0 {
			continue
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// RebindLineageCaps reports, per lineage, the counters the cap is enforced
// against: total re-binds ever, and re-binds inside the current window.  These
// live outside the event log (the cap has to survive retention pruning), so
// they are read separately and merged by the caller.
//
// A window is an hour long and is started over by the next re-bind, so the
// count of a lineage that has stopped stays in its row for good.  One whose
// hour is over has spent nothing, as the check has it (db.RebindAllow).
//
// The counters are those of the pages.  What an open page asks for by itself
// has a row of its own (db.LineageParts), and a lineage with that one alone
// has spent nothing here.
//
// Returns an empty map rather than an error when the table is absent -- an
// install that has never had a roaming client has no rows, and a missing cap
// reading must not blank the ranking beside it.
func RebindLineageCaps(ctx context.Context, d *db.DB, lineages []string) map[string][2]int {
	out := map[string][2]int{}
	if d == nil || len(lineages) == 0 {
		return out
	}
	ph := strings.TrimSuffix(strings.Repeat("?,?,", len(lineages)), ",")
	args := make([]any, 0, 2*len(lineages)+1)
	args = append(args, time.Now().Unix())
	for _, l := range lineages {
		args = append(args, l, l+db.LineageParts)
	}
	rows, err := d.QueryContext(ctx,
		"SELECT lineage, `count`, CASE WHEN ? - window_start >= 3600 THEN 0 ELSE window_count END FROM unmask_rebind_lineage "+
			"WHERE lineage IN ("+ph+")", args...)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var l string
		var total, window int
		if err := rows.Scan(&l, &total, &window); err != nil {
			return out
		}
		if pages, parts := strings.CutSuffix(l, db.LineageParts); parts {
			if _, known := out[pages]; !known {
				out[pages] = [2]int{}
			}
			continue
		}
		out[l] = [2]int{total, window}
	}
	return out
}

package dashboard

import (
	"context"
	"database/sql"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// HourlyCompare is the dashboard's "requests per hour, today against
// yesterday" chart: two days of hourly request totals in the operator's zone.
type HourlyCompare struct {
	Today     [24]int
	Yesterday [24]int
	// TodayFrom and YesterdayFrom are the first hour of the day the counters
	// cover: 0 for a day they cover whole, 24 for one that was over when the
	// install began to count.  The hours before it are not hours without a
	// request.
	TodayFrom     int
	YesterdayFrom int
	// NowHour is the hour (0-23, operator's zone) the reading was taken in;
	// today's bars after it hold nothing yet.
	NowHour int
	// OK is false when the counters hold nothing for either day -- the
	// access-log feed is off, or the install is younger than an hour.
	OK bool
}

// HourlyRequests reads two days of unmask_cookie_minute 'total' rows -- the
// same counter the composition card divides up, so the two agree -- and sums
// them per hour of the operator's calendar day.  site "" is every site.
//
// Minute rows rather than the hourly rollup: the rollup settles two hours
// behind, and the chart's point is the current hour against the same hour
// yesterday.  Two days is at most 48 hours of minute rows per site, read by
// the table's (kind, bucket_min) index.
func HourlyRequests(ctx context.Context, d *db.DB, site string, loc *time.Location, now time.Time) (HourlyCompare, error) {
	var hc HourlyCompare
	if d == nil {
		return hc, nil
	}
	if loc == nil {
		loc = time.UTC
	}
	local := now.In(loc)
	hc.NowHour = local.Hour()
	today := time.Date(local.Year(), local.Month(), local.Day(), 0, 0, 0, 0, loc)
	yesterday := today.AddDate(0, 0, -1)
	var first sql.NullInt64 // the oldest minute there is, of any site
	if err := d.QueryRowContext(ctx, `SELECT MIN(bucket_min) FROM unmask_cookie_minute`).Scan(&first); err != nil {
		return hc, err
	}
	if first.Valid {
		hc.TodayFrom, hc.YesterdayFrom = countedFrom(first.Int64, today), countedFrom(first.Int64, yesterday)
	}
	args := []any{yesterday.Unix() / 60}
	cond := ""
	if site != "" {
		cond = " AND site = ?"
		args = append(args, site)
	}
	rows, err := d.QueryContext(ctx, `
        SELECT bucket_min, SUM(cnt)
        FROM unmask_cookie_minute
        WHERE kind = 'total' AND bucket_min >= ?`+cond+`
        GROUP BY bucket_min`, args...)
	if err != nil {
		return HourlyCompare{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var min int64
		var n int
		if err := rows.Scan(&min, &n); err != nil {
			return HourlyCompare{}, err
		}
		t := time.Unix(min*60, 0).In(loc)
		switch {
		case t.Before(today):
			hc.Yesterday[t.Hour()] += n
		default:
			hc.Today[t.Hour()] += n
		}
		hc.OK = true
	}
	return hc, rows.Err()
}

// countedFrom is the hour of the day that begins at day in which minute falls:
// 0 when it is before the day, 24 when it is after it.
func countedFrom(minute int64, day time.Time) int {
	switch t := time.Unix(minute*60, 0).In(day.Location()); {
	case t.Before(day):
		return 0
	case t.Before(day.AddDate(0, 0, 1)):
		return t.Hour()
	}
	return 24
}

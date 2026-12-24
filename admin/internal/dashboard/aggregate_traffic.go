package dashboard

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

const (
	// trafficIPState is the unmask_aggregate_state.name whose last_id holds the
	// last UTC unix-hour whose per-minute traffic sketches have been folded into
	// unmask_aggregate_hll(bucket_kind=hkTrafficIP).
	trafficIPState = "traffic_ip"
	// trafficSettleHours keeps the most recent hours out of the rollup so late
	// log datagrams (nginxlog flushes a past minute read-merge-write, so a
	// minute bucket can still grow after its minute passes) settle before that
	// hour is frozen into an hourly sketch. Hours newer than this are read live
	// from the per-minute table by DailyUniqueIPs, so they never lag either.
	// Rows kept in memory longer than this hold the rollups back further
	// (settledThrough).
	trafficSettleHours = 2
	// trafficRollupBatchHours bounds how many hours one rollup pass folds (and
	// holds a write tx for) at a time, so the first-run backfill of the whole
	// retained history commits incrementally instead of in one long-locked tx.
	trafficRollupBatchHours = 48
)

// RollupTrafficHLL pre-merges the per-minute unmask_traffic_hll(kind='ip')
// sketches into hourly sketches in unmask_aggregate_hll(bucket_kind=hkTrafficIP,
// bucket=<UTC 'YYYY-MM-DD HH'>, bucket_key=<site>). DailyUniqueIPs then merges
// ~24 hourly sketches per day plus a short live tail instead of ~1440
// per-minute rows per day (~65k for the 30-day view), which took ~15s under
// pure-Go SQLite — long enough to trip the dashboard card's per-query timeout.
//
// It is the single writer of the hkTrafficIP rows, driven by the admin's 60s
// ticker plus a startup run. last_id in unmask_aggregate_state name=trafficIPState
// is the last settled UTC unix-hour folded; each pass folds the hours from
// there up to settledThrough (now - trafficSettleHours, or short of rows still
// held in memory) and advances the cursor per committed
// batch. Idempotent: a batch recomputes each hour's sketch from scratch and
// overwrites, and the cursor only advances after the batch commits, so a crash
// never loses or double-counts. The hkTrafficIP rows share the 'YYYY-MM-DD HH'
// bucket format with the other hourly sketches, so PruneHourly already trims
// them at the 32-day window.
func RollupTrafficHLL(ctx context.Context, d *db.DB) error {
	if d == nil {
		return nil
	}
	nowHour := time.Now().Unix() / 3600
	start, err := rollupFrom(ctx, d, trafficIPState, nowHour)
	if err != nil {
		return err
	}
	lastSettled := settledThrough(d, nowHour, db.UnwrittenAccessLog)
	for start <= lastSettled {
		end := start + trafficRollupBatchHours - 1
		if end > lastSettled {
			end = lastSettled
		}
		if err := rollupTrafficRange(ctx, d, start, end); err != nil {
			return err
		}
		start = end + 1
	}
	return nil
}

// settledThrough is the last UTC unix-hour a rollup with a time cursor may
// fold at nowHour: trafficSettleHours back, and never as late as the hour of
// a row of its source (db.UnwrittenEvents, db.UnwrittenAccessLog) that a
// writer still keeps in memory (db.OldestUnwritten).
//
// Such a rollup folds an hour once and moves its cursor past it, and the
// cards read a folded hour from the rollup alone.  The events and access-log
// counts of a hold of the database's writes (a schema update or a compaction
// run from the shell), or of a write that keeps failing, wait in memory with
// the time they happened: after a hold longer than the horizon, a pass
// folded their hours before they were written, and those hours stayed short
// of them for good (review finding D9).  The hours held back here are read
// live from the source tables, as the unsettled ones are, until the rows are
// written and a pass folds them.
func settledThrough(d *db.DB, nowHour int64, source string) int64 {
	last := nowHour - trafficSettleHours
	if t, ok := d.OldestUnwritten(source); ok {
		if h := t.Unix()/3600 - 1; h < last {
			last = h
		}
	}
	return last
}

// rollupTrafficRange folds the per-minute sketches in UTC unix-hours
// [fromHour, toHour] (inclusive) into one hourly sketch per (hour, site) and
// advances the cursor to toHour, all in a single tx.
func rollupTrafficRange(ctx context.Context, d *db.DB, fromHour, toHour int64) error {
	rows, err := d.QueryContext(ctx,
		`SELECT bucket_min, site, sketch FROM unmask_traffic_hll
		 WHERE kind = 'ip' AND bucket_min >= ? AND bucket_min < ?`,
		fromHour*60, (toHour+1)*60)
	if err != nil {
		return err
	}
	type hourSite struct {
		hour int64
		site string
	}
	by := map[hourSite]*hll{}
	for rows.Next() {
		var bm int64
		var site string
		var blob []byte
		if err := rows.Scan(&bm, &site, &blob); err != nil {
			rows.Close()
			return err
		}
		k := hourSite{bm / 60, site}
		s := by[k]
		if s == nil {
			s = &hll{}
			by[k] = s
		}
		s.mergeBytes(blob)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sqlite := d.Driver == db.DriverSQLite

	up := `INSERT INTO unmask_aggregate_hll (bucket, bucket_kind, bucket_key, sketch) VALUES (?, ?, ?, ?)`
	if sqlite {
		up += ` ON CONFLICT(bucket, bucket_kind, bucket_key) DO UPDATE SET sketch = excluded.sketch`
	} else {
		up += ` ON DUPLICATE KEY UPDATE sketch = VALUES(sketch)`
	}
	stmt, err := tx.PrepareContext(ctx, up)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for k, s := range by {
		bucket := time.Unix(k.hour*3600, 0).UTC().Format("2006-01-02 15")
		if _, err := stmt.ExecContext(ctx, bucket, hkTrafficIP, k.site, s[:]); err != nil {
			return err
		}
	}

	// Advance the cursor to toHour even when the range had no rows (a quiet
	// window is still "done"); not advancing would rescan it every pass.
	st := `INSERT INTO unmask_aggregate_state (name, last_id, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`
	if sqlite {
		st += ` ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id, updated_at = excluded.updated_at`
	} else {
		st += ` ON DUPLICATE KEY UPDATE last_id = VALUES(last_id), updated_at = VALUES(updated_at)`
	}
	if _, err := tx.ExecContext(ctx, st, trafficIPState, toHour); err != nil {
		return err
	}
	return tx.Commit()
}

// rollupFrom is the first UTC unix-hour a pass of the rollup name has still to
// fold at nowHour, given one of the cursors below.
//
// A cursor later than any hour a pass may fold was left by one that ran while
// the clock was ahead, as a hardware clock kept in local time is until the
// time service puts it right: it folded hours that had not come yet, with
// nothing in them, and called them done.  The cursor goes back to where the
// clock now allows, and each of those hours is folded again when it is over.
//
// Or it is right, and the clock is the one behind: a machine without a working
// hardware clock starts at some earlier time, and what the database holds
// looks the same.  Taken back then, a month of hours would be folded again
// once the clock is right, which it is within minutes.  So the cursor is taken
// back when it has been too late for clockAheadWait.
//
// Never before the retention window: the rows a rollup reads are pruned at
// hourlyKeep days, so older hours have nothing left to fold.
func rollupFrom(ctx context.Context, d *db.DB, name string, nowHour int64) (int64, error) {
	cursor, err := storedCursor(ctx, d, name)
	if err != nil {
		return 0, err
	}
	last := nowHour - trafficSettleHours
	if cursor <= last {
		cursorAhead.Delete(name)
	} else {
		if since, _ := cursorAhead.LoadOrStore(name, time.Now()); time.Since(since.(time.Time)) < clockAheadWait {
			return cursor + 1, nil // later than any hour to fold: the pass has nothing to do
		}
		cursorAhead.Delete(name)
		if _, err := d.ExecContext(ctx,
			`UPDATE unmask_aggregate_state SET last_id = ?, updated_at = CURRENT_TIMESTAMP WHERE name = ?`,
			last, name); err != nil {
			return 0, err
		}
		cursor = last
	}
	return max(cursor+1, nowHour-int64(hourlyKeep)*24), nil
}

// clockAheadWait is how long a cursor stands past the hours a pass may fold
// before it is taken back.  A variable for the tests.
var clockAheadWait = 10 * time.Minute

// cursorAhead holds, by rollup, when a pass of this process first found its
// cursor there (a time.Time: its monotonic reading does not follow the clock).
var cursorAhead sync.Map

// stateCursor returns the last settled UTC unix-hour a rollup has folded, or
// -1 when it has never run (= the read side falls back to scanning the live
// per-minute tables).  Never an hour later than a pass may fold by now: what a
// cursor past that calls done is read live, until a pass takes it back
// (rollupFrom).
func stateCursor(ctx context.Context, d *db.DB, name string) (int64, error) {
	cursor, err := storedCursor(ctx, d, name)
	return min(cursor, time.Now().Unix()/3600-trafficSettleHours), err
}

// storedCursor is unmask_aggregate_state.last_id for a rollup cursor name as
// it stands, or -1 when the row is absent.
func storedCursor(ctx context.Context, d *db.DB, name string) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx,
		`SELECT last_id FROM unmask_aggregate_state WHERE name = ?`, name).Scan(&id)
	if err == sql.ErrNoRows {
		return -1, nil
	}
	if err != nil {
		return 0, err
	}
	return id, nil
}

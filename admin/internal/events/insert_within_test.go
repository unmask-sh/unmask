package events

import (
	"context"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// insertWithinDB opens a migrated database with the flusher running on it,
// and counts the notices given.  The flusher is stopped before the database
// is closed, so no row is written after the test.
func insertWithinDB(t *testing.T) (*db.DB, *int) {
	t.Helper()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/w.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	StartFlusher(d, 10, 20)
	t.Cleanup(StopFlusher)
	notices := new(int)
	OnInsert = func(*Event) { *notices++ }
	t.Cleanup(func() { OnInsert = nil })
	return d, notices
}

// rowsOf counts the rows of a phase, waiting up to wait for want of them.
func rowsOf(t *testing.T, d *db.DB, phase string, want int, wait time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(wait)
	for {
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM unmask_event WHERE phase = ?`, phase).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n >= want || time.Now().After(deadline) {
			return n
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// withinCeiling is what a bounded write may take here: the bounds are a
// tenth of a second, and a write that waited the lock out would take the
// busy timeout, five seconds.
const withinCeiling = 2500 * time.Millisecond

// With nothing in the way the row is written before InsertWithin returns,
// and the notice is given once.
func TestInsertWithinWritesNow(t *testing.T) {
	d, notices := insertWithinDB(t)
	if !InsertWithin(context.Background(), d, &Event{IPPacked: PackIP("192.0.2.1"), Phase: "load"}, 100*time.Millisecond) {
		t.Fatal("the row was not written directly")
	}
	if n := rowsOf(t, d, "load", 1, 0); n != 1 {
		t.Errorf("%d rows on return, want 1", n)
	}
	if *notices != 1 {
		t.Errorf("%d notices, want 1", *notices)
	}
	// An event no writer takes is let go, without a notice.
	if InsertWithin(context.Background(), d, nil, 100*time.Millisecond) {
		t.Error("a nil event was written")
	}
	if *notices != 1 {
		t.Errorf("%d notices after a nil event, want 1", *notices)
	}
}

// Against another writer's lock InsertWithin returns at its bound, not at
// the busy timeout; the row is written once the lock is free, once, at the
// time it arrived; and the notice is given once, not once per attempt.
func TestInsertWithinLeavesTheRowWithTheFlusher(t *testing.T) {
	d, notices := insertWithinDB(t)
	ctx := context.Background()
	holder, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	arrived := time.Now().UTC()
	start := time.Now()
	direct := InsertWithin(ctx, d, &Event{IPPacked: PackIP("192.0.2.2"), Phase: "load"}, 100*time.Millisecond)
	took := time.Since(start)
	if direct {
		t.Fatal("the row was written through another writer's lock")
	}
	if took > withinCeiling {
		t.Errorf("the write waited %v against a bound of 100ms", took)
	}
	if *notices != 1 {
		t.Errorf("%d notices for one row, want 1", *notices)
	}
	if n := rowsOf(t, d, "load", 1, 0); n != 0 {
		t.Errorf("%d rows while the lock is held, want 0", n)
	}
	// Held a second longer, so that the row is the flusher's to write and
	// not a direct write that came late, and so that the time it is dated
	// tells its arrival from its writing.
	time.Sleep(time.Second)
	if _, err := holder.ExecContext(ctx, `ROLLBACK`); err != nil {
		t.Fatal(err)
	}
	if n := rowsOf(t, d, "load", 1, 20*time.Second); n != 1 {
		t.Fatalf("%d rows after the lock was free, want 1", n)
	}
	// Once: the flusher's retries do not write it again.
	time.Sleep(200 * time.Millisecond)
	if n := rowsOf(t, d, "load", 1, 0); n != 1 {
		t.Errorf("%d rows a moment later, want 1", n)
	}
	var at time.Time
	if err := d.QueryRow(`SELECT date_created FROM unmask_event WHERE phase = 'load'`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	if d := at.Sub(arrived); d < -50*time.Millisecond || d > 600*time.Millisecond {
		t.Errorf("the row is dated %v from its arrival, want the arrival (it was written over a second later)", d)
	}
	if *notices != 1 {
		t.Errorf("%d notices once the row was written, want 1", *notices)
	}
}

// A client that hung up does not take its row with it: the direct write is
// bounded by the wait, not ended by the request's context.
func TestInsertWithinOutlivesTheRequest(t *testing.T) {
	d, _ := insertWithinDB(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if !InsertWithin(ctx, d, &Event{IPPacked: PackIP("192.0.2.3"), Phase: "load"}, 100*time.Millisecond) {
		t.Error("the row of a request that had ended was not written")
	}
	if n := rowsOf(t, d, "load", 1, 0); n != 1 {
		t.Errorf("%d rows, want 1", n)
	}
}

// While the writes are held the direct write is not tried: the row goes to
// the flusher at once, and is written when the hold is over.
func TestInsertWithinUnderAHold(t *testing.T) {
	d, notices := insertWithinDB(t)
	d.HoldWrites(true)
	start := time.Now()
	direct := InsertWithin(context.Background(), d, &Event{IPPacked: PackIP("192.0.2.4"), Phase: "load"}, 2*time.Second)
	if took := time.Since(start); direct || took > time.Second {
		t.Errorf("under a hold: direct=%v after %v, want the row queued at once", direct, took)
	}
	if n := rowsOf(t, d, "load", 1, 200*time.Millisecond); n != 0 {
		t.Errorf("%d rows under the hold, want 0", n)
	}
	d.HoldWrites(false)
	if n := rowsOf(t, d, "load", 1, 20*time.Second); n != 1 {
		t.Errorf("%d rows after the hold, want 1", n)
	}
	if *notices != 1 {
		t.Errorf("%d notices, want 1", *notices)
	}
}

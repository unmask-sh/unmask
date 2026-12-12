package db

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// execWithinDB opens a database with a table to write and a pool of n
// connections.
func execWithinDB(t *testing.T, n int) *DB {
	t.Helper()
	d, err := Open(settings.DB{Driver: string(DriverSQLite), SQLitePath: filepath.Join(t.TempDir(), "w.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	d.SetMaxOpenConns(n)
	if _, err := d.Exec(`CREATE TABLE w (v INTEGER)`); err != nil {
		t.Fatal(err)
	}
	return d
}

// busyTimeoutMS reads the busy timeout of the connection the pool hands out.
func busyTimeoutMS(t *testing.T, d *DB) int64 {
	t.Helper()
	var ms int64
	if err := d.QueryRow(`PRAGMA busy_timeout`).Scan(&ms); err != nil {
		t.Fatal(err)
	}
	return ms
}

// lockWaitCeiling is what a bounded write may take in these tests.  The
// bounds are a tenth of a second; a write that waited the lock out would
// take the busy timeout, five seconds, so a loaded runner has room.
const lockWaitCeiling = 2500 * time.Millisecond

// Against another writer's lock, ExecWithin gives up at its own bound and
// not at the pool's busy timeout, says so the way a busy write does, and
// leaves the connection waiting as long as it did before.
func TestExecWithinBoundsTheWaitForTheWriteLock(t *testing.T) {
	d := execWithinDB(t, 2)
	ctx := context.Background()
	if got, want := busyTimeoutMS(t, d), sqliteBusyTimeout.Milliseconds(); got != want {
		t.Fatalf("a pooled connection waits %d ms, want the busy timeout %d", got, want)
	}
	holder, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	if _, err := holder.ExecContext(ctx, `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	defer holder.ExecContext(ctx, `ROLLBACK`)

	start := time.Now()
	_, err = d.ExecWithin(ctx, 100*time.Millisecond, `INSERT INTO w (v) VALUES (1)`)
	took := time.Since(start)
	if err == nil {
		t.Fatal("the write went through another writer's lock")
	}
	if !IsTransientWriteErr(err) {
		t.Errorf("the error is %v, want a busy write's", err)
	}
	if took > lockWaitCeiling {
		t.Errorf("the write waited %v against a bound of 100ms", took)
	}
	// The holder keeps one of the two connections, so this reads the other:
	// the one the write ran on.
	if got, want := busyTimeoutMS(t, d), sqliteBusyTimeout.Milliseconds(); got != want {
		t.Errorf("the connection was left waiting %d ms, want %d", got, want)
	}

	// A context that ends while the statement waits does not keep the
	// timeout from being put back.
	cctx, cancel := context.WithTimeout(ctx, 20*time.Millisecond)
	defer cancel()
	if _, err := d.ExecWithin(cctx, 200*time.Millisecond, `INSERT INTO w (v) VALUES (2)`); err == nil {
		t.Fatal("the write went through another writer's lock")
	}
	if cctx.Err() == nil {
		t.Fatal("the context outlived the write: the case was not tried")
	}
	if got, want := busyTimeoutMS(t, d), sqliteBusyTimeout.Milliseconds(); got != want {
		t.Errorf("after a context that ended meanwhile the connection waits %d ms, want %d", got, want)
	}
}

// With no connection of the pool free, ExecWithin gives up at its bound too:
// the wait for a connection is not outside it.
func TestExecWithinBoundsTheWaitForAConnection(t *testing.T) {
	d := execWithinDB(t, 1)
	ctx := context.Background()
	holder, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()

	start := time.Now()
	_, err = d.ExecWithin(ctx, 100*time.Millisecond, `INSERT INTO w (v) VALUES (1)`)
	took := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("the error is %v, want the deadline's", err)
	}
	if took > lockWaitCeiling {
		t.Errorf("the write waited %v for a connection against a bound of 100ms", took)
	}
}

// With nothing in the way the statement is simply run, and the one
// connection of the pool waits as long as it did before.
func TestExecWithinWritesAndPutsTheTimeoutBack(t *testing.T) {
	d := execWithinDB(t, 1)
	ctx := context.Background()
	res, err := d.ExecWithin(ctx, 100*time.Millisecond, `INSERT INTO w (v) VALUES (?)`, 7)
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		t.Errorf("%d rows written, want 1", n)
	}
	var v int
	if err := d.QueryRow(`SELECT v FROM w`).Scan(&v); err != nil || v != 7 {
		t.Errorf("read %d (%v), want 7", v, err)
	}
	if got, want := busyTimeoutMS(t, d), sqliteBusyTimeout.Milliseconds(); got != want {
		t.Errorf("the connection was left waiting %d ms, want %d", got, want)
	}
}

// A context that had ended before the statement was reached leaves the
// connection as it was: waiting the pool's timeout, and still the pool's.
// (The pragma takes effect under such a context and reports its error all
// the same, so a timeout set under the caller's context would stay set.)
func TestExecWithinLeavesTheConnectionAsItWasUnderAnEndedContext(t *testing.T) {
	d := execWithinDB(t, 1)
	bg := context.Background()
	conn, err := d.Conn(bg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	ended, cancel := context.WithCancel(bg)
	cancel()
	if _, err := execBusyBounded(ended, conn, 77*time.Millisecond, `INSERT INTO w (v) VALUES (1)`); !errors.Is(err, context.Canceled) {
		t.Errorf("the error is %v, want the context's", err)
	}
	var ms int64
	if err := conn.QueryRowContext(bg, `PRAGMA busy_timeout`).Scan(&ms); err != nil {
		t.Fatalf("the connection was not kept: %v", err)
	}
	if want := sqliteBusyTimeout.Milliseconds(); ms != want {
		t.Errorf("the connection was left waiting %d ms, want %d", ms, want)
	}
}

// A connection whose timeout could not be put back is not handed out again:
// the pool opens another, with its own timeout.
func TestDiscardConnKeepsAShortTimeoutOutOfThePool(t *testing.T) {
	d := execWithinDB(t, 1)
	ctx := context.Background()
	shorten := func(discard bool) {
		t.Helper()
		conn, err := d.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=77`); err != nil {
			t.Fatal(err)
		}
		if discard {
			discardConn(conn)
		}
		conn.Close()
	}
	// Returned as it is, the one connection of the pool keeps what it was set to.
	shorten(false)
	if got := busyTimeoutMS(t, d); got != 77 {
		t.Fatalf("the pool's connection waits %d ms, want the 77 it was left with: the check below would prove nothing", got)
	}
	shorten(true)
	if got, want := busyTimeoutMS(t, d), sqliteBusyTimeout.Milliseconds(); got != want {
		t.Errorf("after the discard the pool hands out a connection waiting %d ms, want %d", got, want)
	}
}

package db

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"strconv"
	"time"
)

// sqliteBusyTimeout is how long a statement on a connection of the pool waits
// for another writer's lock before it fails as busy: the busy_timeout the
// connections are opened with (Open).
const sqliteBusyTimeout = 5 * time.Second

// ExecWithin runs one statement, waiting no longer than within for SQLite's
// write lock, and for a connection of the pool to run it on.
//
// A statement on a pooled connection waits out the busy timeout against
// another writer's lock, with its connection in hand the whole time.  The
// pool is a handful of connections, so writes arriving behind one long
// write wait for a connection each and then for their own busy timeout, one
// after the other, and whatever else needs a connection waits behind them.
// A context deadline does not shorten the wait: it sits in SQLite's busy
// handler, which the interrupt does not reach.  So the statement runs on one
// connection whose busy timeout is what is left of within while the
// statement runs, and the pool's own again after it.
//
// An error is the statement's, or the context's when no connection came free
// in time.  A caller that must know whether the statement ran passes a
// context that does not end (context.WithoutCancel): the driver reports a
// context that ended meanwhile as the error of a statement that may have
// completed.  The caller checks WritesHeld, as for any raw statement.  On
// MariaDB, whose writers do not wait on one another this way, the statement
// runs as it is.
func (d *DB) ExecWithin(ctx context.Context, within time.Duration, query string, args ...any) (sql.Result, error) {
	if d.Driver != DriverSQLite {
		return d.ExecContext(ctx, query, args...)
	}
	deadline := time.Now().Add(within)
	cctx, cancel := context.WithDeadline(ctx, deadline)
	conn, err := d.Conn(cctx)
	cancel()
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	return execBusyBounded(ctx, conn, time.Until(deadline), query, args...)
}

// execBusyBounded is ExecWithin on the connection it took: the statement,
// between a busy timeout of wait and the pool's own again.
//
// The timeout is set and put back under a context that does not end.  SQLite
// applies this pragma as it compiles it, and the driver compiles a statement
// before it looks at the context, so under a context that had ended the
// timeout would be set and the call would still report the context's error:
// a connection given up on at that point would go back to the pool waiting
// this briefly for every later write.  A connection whose timeout is not
// known to be the pool's does not go back at all: it is closed, and the pool
// opens another.
func execBusyBounded(ctx context.Context, conn *sql.Conn, wait time.Duration, query string, args ...any) (sql.Result, error) {
	plain := context.WithoutCancel(ctx)
	// At least a millisecond: zero would take the busy handler away, and the
	// statement would fail against a lock held for an instant.
	ms := max(wait.Milliseconds(), 1)
	if _, err := conn.ExecContext(plain, "PRAGMA busy_timeout="+strconv.FormatInt(ms, 10)); err != nil {
		discardConn(conn)
		return nil, err
	}
	res, err := conn.ExecContext(ctx, query, args...)
	if _, rerr := conn.ExecContext(plain, "PRAGMA busy_timeout="+strconv.FormatInt(sqliteBusyTimeout.Milliseconds(), 10)); rerr != nil {
		discardConn(conn)
	}
	return res, err
}

// discardConn closes a connection for good instead of letting it return to
// the pool: the driver's own word for a connection not to be used again.
func discardConn(conn *sql.Conn) {
	_ = conn.Raw(func(any) error { return driver.ErrBadConn })
}

package events

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// serverStandIn is a database server for InsertWithin's MariaDB side: exec
// answers each statement, and at most one connection is given out.
type serverStandIn struct {
	exec func(ctx context.Context) error
}

func (s *serverStandIn) Connect(context.Context) (driver.Conn, error) { return s, nil }
func (s *serverStandIn) Driver() driver.Driver                        { return nil }
func (s *serverStandIn) Prepare(string) (driver.Stmt, error)          { return nil, errors.New("not here") }
func (s *serverStandIn) Close() error                                 { return nil }
func (s *serverStandIn) Begin() (driver.Tx, error)                    { return nil, errors.New("not here") }
func (s *serverStandIn) ExecContext(ctx context.Context, _ string, _ []driver.NamedValue) (driver.Result, error) {
	return driver.RowsAffected(1), s.exec(ctx)
}

// onServer runs one InsertWithin against the stand-in, for a client that hung
// up before it: whether the row was written, and how many the flusher and the
// count of events let go have of it.
func onServer(t *testing.T, exec func(ctx context.Context) error) (written bool, kept int, letGo uint64) {
	t.Helper()
	pool := sql.OpenDB(&serverStandIn{exec: exec})
	pool.SetMaxOpenConns(1)
	defer pool.Close()
	f := &Flusher{ch: make(chan *Event, 4)}
	old := globalFlusher.Swap(f)
	defer globalFlusher.Store(old)
	before := GlobalFlusherDropped()
	ctx, hangUp := context.WithCancel(context.Background())
	hangUp()
	written = InsertWithin(ctx, &db.DB{DB: pool, Driver: db.DriverMariaDB}, &Event{IPPacked: PackIP("192.0.2.7"), Phase: "bv_pow_only"}, 50*time.Millisecond)
	return written, len(f.ch), GlobalFlusherDropped() - before
}

// A page's report is written whatever becomes of the connection it came on:
// the visitor has passed and left, and the row is the only trace of it.  What
// is not written is with the flusher, or counted.
func TestARowOutlivesItsRequestOnAServerToo(t *testing.T) {
	if written, kept, letGo := onServer(t, func(ctx context.Context) error { return ctx.Err() }); !written || kept != 0 || letGo != 0 {
		t.Errorf("a client that hung up: written %v, %d with the flusher, %d let go", written, kept, letGo)
	}
	refusal := errors.New("Error 1205: Lock wait timeout exceeded")
	if written, kept, letGo := onServer(t, func(context.Context) error { return refusal }); written || kept != 1 || letGo != 0 {
		t.Errorf("a row the server refused: written %v, %d with the flusher, %d let go", written, kept, letGo)
	}

	defer func(d time.Duration) { serverInsertMax = d }(serverInsertMax)
	serverInsertMax = 50 * time.Millisecond
	silent := func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }
	if written, kept, letGo := onServer(t, silent); written || kept != 0 || letGo != 1 {
		t.Errorf("a server that gives no answer: written %v, %d with the flusher, %d let go; it may have the row, so it is counted and not sent again", written, kept, letGo)
	}
}

// While every connection is busy nothing of the row has been sent, and the
// flusher has it when the time given is over.
func TestARowWaitsForNoServerConnection(t *testing.T) {
	pool := sql.OpenDB(&serverStandIn{exec: func(context.Context) error { return nil }})
	pool.SetMaxOpenConns(1)
	defer pool.Close()
	busy, err := pool.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	f := &Flusher{ch: make(chan *Event, 4)}
	old := globalFlusher.Swap(f)
	defer globalFlusher.Store(old)
	began := time.Now()
	if InsertWithin(context.Background(), &db.DB{DB: pool, Driver: db.DriverMariaDB}, &Event{IPPacked: PackIP("192.0.2.8"), Phase: "load"}, 50*time.Millisecond) || len(f.ch) != 1 {
		t.Errorf("%d rows with the flusher, want the one", len(f.ch))
	}
	if took := time.Since(began); took > withinCeiling {
		t.Errorf("waited %v for a connection", took)
	}
}

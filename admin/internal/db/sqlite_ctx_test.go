package db

import (
	"context"
	"database/sql/driver"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	msqlite "modernc.org/sqlite"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestRowsStayUnderTheContextsWatch: a query that streams its rows is cut
// short at the context's deadline like one that works in a single step --
// the library watches the first step only (see sqlite_ctx.go).  A row here
// costs a few milliseconds through a function registered for the test; two
// thousand of them would take ten seconds, the deadline is a fraction of one.
func TestRowsStayUnderTheContextsWatch(t *testing.T) {
	msqlite.MustRegisterDeterministicScalarFunction("unmask_test_slow", 1, func(_ *msqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		time.Sleep(5 * time.Millisecond)
		return args[0], nil
	})
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "w.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if _, err := d.Exec(`CREATE TABLE t (id INTEGER PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	tx, err := d.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2000; i++ {
		if _, err := tx.Exec(`INSERT INTO t (id) VALUES (?)`, i); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}

	// Without a deadline every row comes.
	n := 0
	rows, err := d.QueryContext(context.Background(), `SELECT unmask_test_slow(id) FROM t WHERE id < 20`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		n++
	}
	rows.Close()
	if n != 20 {
		t.Fatalf("%d rows without a deadline, want 20", n)
	}

	// With one, the rows stop soon after it.  The first rows come at once
	// (the first step is the library's own watched one), and the fifth row's
	// step runs a ten-second subquery: the step nothing but this package's
	// watch reaches -- database/sql's close waits for the step to end.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	rows, err = d.QueryContext(ctx, `SELECT a.id FROM t a WHERE a.id < 4 OR (SELECT COUNT(*) FROM t b WHERE unmask_test_slow(b.id) >= 0) > 1990`)
	if err != nil {
		t.Fatal(err)
	}
	n = 0
	for rows.Next() {
		n++
	}
	err = rows.Err()
	rows.Close()
	took := time.Since(t0)
	if took > 3*time.Second {
		t.Fatalf("the rows ran %v past a 300 ms deadline (%d rows): the watch does not reach past the first step", took, n)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("rows ended with %v after %d rows, want the context's deadline", err, n)
	}
	if n >= 5 {
		t.Errorf("%d rows came although the deadline passed in the fifth row's step", n)
	}

	// The connection goes on serving after the interrupt.
	var c int
	if err := d.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM t`).Scan(&c); err != nil || c != 2000 {
		t.Errorf("after the interrupt: count %d, %v", c, err)
	}
}

// TestAReadCutShortNamesItsContext: a caller whose time ran out hears that,
// not that a statement was "interrupted", whichever of the two watches ended
// it.  The stand-in answers as the library does when this package's watch was
// the first: with the statement's own error.
func TestAReadCutShortNamesItsContext(t *testing.T) {
	c := &watchedConn{Conn: cutConn{}, endings: endings{interrupt: func() {}}}
	st, err := c.Prepare("step")
	if err != nil {
		t.Fatal(err)
	}
	read := func(ctx context.Context, query string) error {
		var rows driver.Rows
		var err error
		if query == "prepared" {
			rows, err = st.(driver.StmtQueryContext).QueryContext(ctx, nil)
		} else {
			rows, err = c.QueryContext(ctx, query, nil)
		}
		if err != nil {
			return err
		}
		defer rows.Close()
		return rows.Next(nil)
	}
	for _, query := range []string{"step", "rows", "prepared"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
		if err := read(ctx, query); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: past the deadline the read ended with %v, want the context's own error", query, err)
		}
		cancel()
		ctx, cancel = context.WithCancel(context.Background())
		time.AfterFunc(5*time.Millisecond, cancel)
		if err := read(ctx, query); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: given up on, the read ended with %v, want the context's own error", query, err)
		}
	}

	// What the context did not end keeps its own error: another fault past
	// the deadline, and an interrupt from elsewhere while there is time left.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Millisecond)
	defer cancel()
	if err := read(ctx, "disk"); !errors.Is(err, codeError(10)) {
		t.Errorf("a disk error past the deadline came back as %v", err)
	}
	ctx, cancel = context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	if err := read(ctx, "at once"); !errors.Is(err, codeError(9)) {
		t.Errorf("an interrupt with time left came back as %v", err)
	}
}

// cutConn stands in for the library's connection: every read of it ends in
// an error, "step" and its prepared twin in the first step, "rows" in a row
// after that, all once the context is over but "at once".
type cutConn struct{ driver.Conn }

func (cutConn) Prepare(string) (driver.Stmt, error) { return cutStmt{}, nil }

func (cutConn) QueryContext(ctx context.Context, query string, _ []driver.NamedValue) (driver.Rows, error) {
	switch query {
	case "rows":
		return cutRows{ctx: ctx}, nil
	case "at once":
		return nil, codeError(9)
	}
	<-ctx.Done()
	if query == "disk" {
		return nil, codeError(10)
	}
	return nil, codeError(9)
}

type cutStmt struct{ driver.Stmt }

func (cutStmt) QueryContext(ctx context.Context, _ []driver.NamedValue) (driver.Rows, error) {
	return cutConn{}.QueryContext(ctx, "step", nil)
}

type cutRows struct {
	driver.Rows
	ctx context.Context
}

func (r cutRows) Next([]driver.Value) error { <-r.ctx.Done(); return codeError(9) }
func (cutRows) Close() error                { return nil }

// codeError is an error with a result code, as the library's: 9 is
// SQLITE_INTERRUPT, 10 SQLITE_IOERR.
type codeError int

func (e codeError) Error() string { return fmt.Sprintf("the statement's own error (%d)", int(e)) }
func (e codeError) Code() int     { return int(e) }

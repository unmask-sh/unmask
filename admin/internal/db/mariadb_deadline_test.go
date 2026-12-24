package db

import (
	"context"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
)

// A read whose caller gave up ends on the server as well, whether a deadline
// passed or the page was closed, for a statement sent as it is and for one
// with arguments, which the driver prepares first.  Closing the connection,
// all the driver does, is not enough: the server goes on until it has a row
// to send.
func TestMariaDBEndsAReadItsCallerGaveUpOn(t *testing.T) {
	d, err := Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	running := func() (ids []int64) {
		t.Helper()
		rows, err := d.QueryContext(t.Context(),
			`SELECT ID FROM information_schema.PROCESSLIST WHERE INFO LIKE 'SELECT BENCHMARK(%' AND ID <> CONNECTION_ID()`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		return ids
	}
	// Hours of work, unless it is ended.  RAND() keeps the server from
	// folding the expression to a constant.
	const hours = int64(1) << 40
	deadline := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(t.Context(), 150*time.Millisecond)
	}
	closed := func() (context.Context, context.CancelFunc) {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(150*time.Millisecond, cancel)
		return ctx, cancel
	}
	// Several rounds: the driver sees the context end by itself, and the
	// query must be ended whichever of the two is the faster.
	for i := range 12 {
		c := []struct {
			name  string
			query string
			args  []any
			until func() (context.Context, context.CancelFunc)
		}{
			{"a deadline", fmt.Sprintf(`SELECT BENCHMARK(%d, SHA1(RAND()))`, hours), nil, deadline},
			{"a deadline, with arguments", `SELECT BENCHMARK(?, SHA1(RAND()))`, []any{hours}, deadline},
			{"a closed page", `SELECT BENCHMARK(?, SHA1(RAND()))`, []any{hours}, closed},
		}[i%3]
		ctx, cancel := c.until()
		var x any
		err := d.QueryRowContext(ctx, c.query, c.args...).Scan(&x)
		cancel()
		if err == nil {
			t.Fatalf("%s: the query finished", c.name)
		}
		var left []int64
		for start := time.Now(); time.Since(start) < 5*time.Second; time.Sleep(20 * time.Millisecond) {
			if left = running(); len(left) == 0 {
				break
			}
		}
		if len(left) != 0 {
			t.Errorf("%s: the server still ran the query 5 s after its caller gave up", c.name)
			for _, id := range left {
				_, _ = d.ExecContext(t.Context(), fmt.Sprintf("KILL %d", id))
			}
		}
	}
}

// Ending a query ends its connection, and no other statement's: one given up
// on at the moment it finishes must not leave its connection in the pool with
// the KILL still on its way.
func TestMariaDBGivesNoOneAConnectionBeingEnded(t *testing.T) {
	d, err := Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.SetMaxOpenConns(2)
	var n, gaveUp int
	for i := range 400 {
		ctx, cancel := context.WithCancel(t.Context())
		time.AfterFunc(time.Duration(rand.IntN(400))*time.Microsecond, cancel)
		if d.QueryRowContext(ctx, `SELECT ?`, i).Scan(&n) != nil {
			gaveUp++
		}
		for range 3 {
			if err := d.QueryRowContext(t.Context(), `SELECT ?`, i).Scan(&n); err != nil || n != i {
				t.Fatalf("round %d: a query of somebody else's: %d, %v", i, n, err)
			}
		}
		cancel()
	}
	if gaveUp == 0 || gaveUp == 400 {
		t.Errorf("%d of 400 queries were given up on: the test did not meet the moment it is for", gaveUp)
	}
}

// Behind a load balancer the connection a KILL goes over may be another
// server's than the query's.  The number is a stranger's there.
func TestMariaDBEndsNothingOnAnotherServer(t *testing.T) {
	cfg, err := mariaDBConfig(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	inner, err := mysql.MySQLDriver{}.OpenConnector(cfg.FormatDSN())
	if err != nil {
		t.Fatal(err)
	}
	c := &mariadbConnector{Connector: inner}
	conn, err := inner.Connect(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	id, server := mariadbConnectionID(t.Context(), conn)
	if id == 0 || server == "" {
		t.Fatalf("the connection is number %d of server %q", id, server)
	}
	c.kill(id, "another-"+server)
	if still, _ := mariadbConnectionID(t.Context(), conn); still != id {
		t.Fatal("a connection was ended for its number, on another server than the query's")
	}
	c.kill(id, server)
	for start := time.Now(); ; time.Sleep(20 * time.Millisecond) {
		if still, _ := mariadbConnectionID(t.Context(), conn); still == 0 {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the connection outlived its KILL on its own server")
		}
	}
}

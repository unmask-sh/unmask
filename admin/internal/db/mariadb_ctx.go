package db

// The MariaDB driver answers the end of a query's context by closing the
// connection, and tells the server nothing.  The server looks at the
// connection when it has a row to send, so a GROUP BY or a COUNT whose page
// had given up on it ran to its end all the same -- on one of the server's
// connections that the pool no longer counted.  A statistics page opened
// again and again over a large table left a copy of its heaviest queries
// running for every time.
//
// So the pool's connections are the driver's under the watch sqlite_ctx.go
// has, and a query that comes back with its context over is ended with the
// server's own means: KILL, naming the connection it runs on.  A user needs
// no privilege to end a connection of its own.

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
)

// mariadbKillTimeout bounds the KILL of one query, its connection included.
const mariadbKillTimeout = 5 * time.Second

// openMariaDB returns the pool for cfg, and cfg in the form gorm reads it in.
func openMariaDB(cfg *mysql.Config) (*sql.DB, string, error) {
	dsn := cfg.FormatDSN()
	c, err := mysql.MySQLDriver{}.OpenConnector(dsn)
	if err != nil {
		return nil, "", err
	}
	return sql.OpenDB(&mariadbConnector{Connector: c}), dsn, nil
}

// mariadbConnector is the driver's connector with every connection watched.
type mariadbConnector struct {
	driver.Connector
	killing sync.Mutex // one KILL at a time: a closed page gives up on all its queries at once
	warned  sync.Once
}

func (c *mariadbConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	w := &watchedConn{Conn: conn}
	// Without its number the connection is the driver's own, unwatched.
	if id, server := mariadbConnectionID(ctx, conn); id != 0 {
		w.abandoned = func() {
			// The driver has closed the connection for the same reason --
			// unless the query finished at that very moment, and then it
			// would go back to the pool with a KILL on its way.
			w.gone.Store(true)
			go c.kill(id, server)
		}
	}
	return w, nil
}

// kill ends connection id of the named server, over a connection of its own:
// the pool's may all be busy, with queries like the one to be ended.  Where a
// load balancer stands in front of several servers the new connection may be
// another one's, and the number a stranger's there: nothing is ended then.
func (c *mariadbConnector) kill(id uint64, server string) {
	c.killing.Lock()
	defer c.killing.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), mariadbKillTimeout)
	defer cancel()
	conn, err := c.Connector.Connect(ctx)
	if err == nil {
		defer func() { _ = conn.Close() }()
		if _, at := mariadbConnectionID(ctx, conn); at != server {
			err = fmt.Errorf("it runs on %q, and a new connection reached %q", server, at)
		} else if e, ok := conn.(driver.ExecerContext); ok {
			_, err = e.ExecContext(ctx, "KILL "+strconv.FormatUint(id, 10), nil)
		}
	}
	var refused *mysql.MySQLError
	if err == nil || errors.As(err, &refused) && refused.Number == 1094 { // no such connection: it was over
		return
	}
	c.warned.Do(func() {
		log.Printf("mariadb: a query nobody waits for any more could not be ended on the server, and runs to its end there: %v", err)
	})
}

// mariadbConnectionID is the number the server knows conn by, and the
// server's name; 0 when it does not say.
func mariadbConnectionID(ctx context.Context, conn driver.Conn) (id uint64, server string) {
	q, ok := conn.(driver.QueryerContext)
	if !ok {
		return 0, ""
	}
	rows, err := q.QueryContext(ctx, "SELECT CONNECTION_ID(), CONCAT(@@hostname, ':', @@port)", nil)
	if err != nil {
		return 0, ""
	}
	defer func() { _ = rows.Close() }()
	row := make([]driver.Value, 2)
	if err := rows.Next(row); err != nil {
		return 0, ""
	}
	text := func(v driver.Value) string {
		if b, ok := v.([]byte); ok {
			return string(b)
		}
		return fmt.Sprint(v)
	}
	id, _ = strconv.ParseUint(text(row[0]), 10, 64)
	return id, text(row[1])
}

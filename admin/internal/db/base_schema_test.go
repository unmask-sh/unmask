package db

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The indexes an interrupted rebuild left out are made at the next start,
// before the daemon listens: nine seconds for a quarter of a million rows, and
// not a word in the log.
func TestASlowStatementOfTheBaseSchemaIsNamed(t *testing.T) {
	d, err := Open(settings.DB{Driver: string(DriverSQLite), SQLitePath: filepath.Join(t.TempDir(), "t.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM k WHERE i < 3000)
		INSERT INTO unmask_event (site, host, ip_address, phase, date_created) SELECT 's','h',randomblob(4),'serve',datetime('now','-'||i||' seconds') FROM k`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DROP INDEX idx_unmask_event_ip_date`); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func(was time.Duration) func() { return func() { baseSlowAfter = was } }(baseSlowAfter))
	baseSlowAfter = 0
	said := make(chan string, 100)
	if _, err := MigrateWith(d, MigrateOptions{Logf: func(f string, a ...any) { said <- fmt.Sprintf(f, a...) }}); err != nil {
		t.Fatal(err)
	}
	const want = "db: still at `CREATE INDEX IF NOT EXISTS idx_unmask_event_ip_date ON unmask_event(ip_address, date_created)`"
	for {
		select {
		case line := <-said:
			if strings.HasPrefix(line, want) {
				return
			}
		case <-time.After(time.Second):
			t.Fatal("the index was made without a word")
		}
	}
}

// Every start ran an ALTER on the table of accounts that changed nothing, and
// waited for whoever held the table: with a dump at work, the daemon did not
// listen until the dump was over.
func TestMariaDB_StartDoesNotWaitForTheTableOfAccounts(t *testing.T) {
	conn, err := Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := Migrate(conn); err != nil {
		t.Fatal(err)
	}
	column := func() (width int, comment string) {
		t.Helper()
		if err := conn.QueryRow(`SELECT CHARACTER_MAXIMUM_LENGTH, COLUMN_COMMENT FROM INFORMATION_SCHEMA.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 'unmask_user' AND COLUMN_NAME = 'password_hash'`).Scan(&width, &comment); err != nil {
			t.Fatal(err)
		}
		return width, comment
	}
	// As 0.1.0 made it: widened once, its comment with it.
	if _, err := conn.Exec(`ALTER TABLE unmask_user MODIFY COLUMN password_hash VARCHAR(72) NOT NULL`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(conn); err != nil {
		t.Fatal(err)
	}
	if w, c := column(); w != 128 || c != "argon2id PHC hash" {
		t.Errorf("widened to %d, comment %q", w, c)
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dump, err := conn.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer dump.Close()
	if _, err := dump.ExecContext(ctx, `LOCK TABLES unmask_user READ`); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- Migrate(conn) }()
	select {
	case err = <-done:
	case <-time.After(15 * time.Second):
		t.Error("the start waits for the dump")
	}
	if _, uerr := dump.ExecContext(ctx, `UNLOCK TABLES`); uerr != nil {
		t.Fatal(uerr)
	}
	if t.Failed() {
		err = <-done
	}
	if err != nil {
		t.Errorf("migrate beside the dump: %v", err)
	}
}

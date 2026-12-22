package db

import (
	"strings"
	"testing"
)

// TestMariaDB_AIReadsTables: migration 0057 on a live MariaDB.  The columns
// are there in the order they are documented in, each with its comment, and
// so is each table's; the keys hold, and tell two pages apart by their
// letters' case; the file run again changes nothing.  Skips unless
// UNMASK_TEST_MARIADB_HOST is set (= make test-mariadb).  Rows carry an hour
// of their own and are removed.
func TestMariaDB_AIReadsTables(t *testing.T) {
	conn, err := Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	defer conn.Close()
	if err := Migrate(conn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	cleanup := func() {
		_, _ = conn.Exec(`DELETE FROM unmask_ai_read_hourly WHERE bucket_hour = 490000`)
		_, _ = conn.Exec(`DELETE FROM unmask_ai_page_daily WHERE bucket_day = 490000`)
		_, _ = conn.Exec(`DELETE FROM unmask_ai_visit_hourly WHERE bucket_hour = 490000`)
	}
	cleanup()
	defer cleanup()

	list := func(q string, args ...any) []string {
		t.Helper()
		rows, err := conn.Query(q, args...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	for _, tb := range aiReadsTables {
		cols := list(`SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION`, tb.name)
		if got, want := strings.Join(cols, ","), strings.Join(tb.columns, ","); got != want {
			t.Errorf("%s columns = %s, want %s", tb.name, got, want)
		}
		if bare := list(`SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.COLUMNS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND COLUMN_COMMENT = ''`, tb.name); len(bare) > 0 {
			t.Errorf("%s: no comment on %s", tb.name, strings.Join(bare, ", "))
		}
		if c := list(`SELECT TABLE_COMMENT FROM INFORMATION_SCHEMA.TABLES
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ?`, tb.name); len(c) != 1 || c[0] == "" {
			t.Errorf("%s has no comment", tb.name)
		}
		if key := strings.Join(list(`SELECT COLUMN_NAME FROM INFORMATION_SCHEMA.STATISTICS
			WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? AND INDEX_NAME = 'PRIMARY' ORDER BY SEQ_IN_INDEX`, tb.name), ","); key != tb.key {
			t.Errorf("%s primary key = %s, want %s", tb.name, key, tb.key)
		}
		for _, idx := range tb.indexes {
			if has, err := hasIndexNamed(conn, tb.name, idx); err != nil || !has {
				t.Errorf("%s on %s: has=%v err=%v", idx, tb.name, has, err)
			}
		}
	}
	aiReadsKeysHold(t, conn)

	if _, err := conn.Exec(`DELETE FROM schema_migrations WHERE version = 57`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(conn); err != nil {
		t.Fatalf("0057 run again over its own result: %v", err)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM unmask_ai_read_hourly WHERE bucket_hour = 490000`:  2,
		`SELECT COUNT(*) FROM unmask_ai_page_daily WHERE bucket_day = 490000`:    3,
		`SELECT COUNT(*) FROM unmask_ai_visit_hourly WHERE bucket_hour = 490000`: 1,
	} {
		var n int
		if err := conn.QueryRow(q).Scan(&n); err != nil || n != want {
			t.Errorf("after a second run, %s = %d (%v), want %d", q, n, err, want)
		}
	}
}

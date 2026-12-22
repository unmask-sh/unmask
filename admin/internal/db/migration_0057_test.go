package db

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// aiReadsTables is what 0057 creates, column by column, with the indexes the
// page's queries and the log reader's lean on.
var aiReadsTables = []struct {
	name, key        string
	columns, indexes []string
}{
	{"unmask_ai_read_hourly", "bucket_hour,site,crawler,ident",
		[]string{"bucket_hour", "site", "crawler", "ident", "page_reads", "files", "robots", "sitemaps", "unchanged", "missing", "moved", "held", "other", "last_read"},
		[]string{"idx_ai_read_site_hour"}},
	{"unmask_ai_page_daily", "bucket_day,site,path,crawler",
		[]string{"bucket_day", "site", "path", "crawler", "cnt", "hours", "last_read", "paths"},
		[]string{"idx_ai_page_site_day"}},
	{"unmask_ai_visit_hourly", "bucket_hour,site,service,visitor",
		[]string{"bucket_hour", "site", "service", "visitor", "cnt", "seen_at", "path"},
		[]string{"idx_ai_visit_visitor", "idx_ai_visit_site_hour"}},
}

// aiReadsKeysHold puts one row of each table in and asks for the same key
// again, which has to be refused, and for a path of another spelling, which
// is another page.
func aiReadsKeysHold(t *testing.T, d *DB) {
	t.Helper()
	for _, c := range []struct {
		what, q  string
		args     []any
		accepted bool
	}{
		{"a crawler's hour", `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads) VALUES (490000, 'a.example', 'GPTBot', 'range', 1)`, nil, true},
		{"the same again", `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads) VALUES (490000, 'a.example', 'GPTBot', 'range', 1)`, nil, false},
		{"a forger of its name", `INSERT INTO unmask_ai_read_hourly (bucket_hour, site, crawler, ident, page_reads) VALUES (490000, 'a.example', 'GPTBot', 'spoof', 1)`, nil, true},
		{"a page", `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours) VALUES (490000, 'a.example', ?, 'GPTBot', 1, '3:1')`, []any{"/Guide"}, true},
		{"the same page again", `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours) VALUES (490000, 'a.example', ?, 'GPTBot', 1, '3:1')`, []any{"/Guide"}, false},
		{"a page in other letters", `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours) VALUES (490000, 'a.example', ?, 'GPTBot', 1, '3:1')`, []any{"/guide"}, true},
		{"the pages past the list", `INSERT INTO unmask_ai_page_daily (bucket_day, site, path, crawler, cnt, hours, paths) VALUES (490000, 'a.example', '', '', 1, '3:1', ?)`, []any{[]byte{0, 1, 0xff}}, true},
		{"a person", `INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (490000, 'a.example', 'chatgpt', '0123456789abcdef', 1, 1, '/Guide')`, nil, true},
		{"the same person again", `INSERT INTO unmask_ai_visit_hourly (bucket_hour, site, service, visitor, cnt, seen_at, path) VALUES (490000, 'a.example', 'chatgpt', '0123456789abcdef', 1, 1, '/')`, nil, false},
	} {
		if _, err := d.Exec(c.q, c.args...); (err == nil) != c.accepted {
			t.Errorf("%s: %v, accepted should be %v", c.what, err, c.accepted)
		}
	}
	var paths []byte
	if err := d.QueryRow(`SELECT paths FROM unmask_ai_page_daily WHERE bucket_day = 490000 AND path = ''`).Scan(&paths); err != nil || string(paths) != "\x00\x01\xff" {
		t.Errorf("the sketch came back as %x (%v)", paths, err)
	}
}

// TestMigration0057AddsTheAIReadTables: the three tables behind "Read by AI",
// with their keys and their indexes; the file run again changes nothing.
func TestMigration0057AddsTheAIReadTables(t *testing.T) {
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	for _, tb := range aiReadsTables {
		for _, col := range tb.columns {
			if has, err := hasColumn(d, tb.name, col); err != nil || !has {
				t.Errorf("%s.%s: has=%v err=%v", tb.name, col, has, err)
			}
		}
		for _, idx := range tb.indexes {
			if has, err := hasIndexNamed(d, tb.name, idx); err != nil || !has {
				t.Errorf("%s on %s: has=%v err=%v", idx, tb.name, has, err)
			}
		}
	}
	aiReadsKeysHold(t, d)

	if _, err := d.Exec(`DELETE FROM schema_migrations WHERE version = 57`); err != nil {
		t.Fatal(err)
	}
	if err := Migrate(d); err != nil {
		t.Fatalf("0057 run again over its own result: %v", err)
	}
	for q, want := range map[string]int{
		`SELECT COUNT(*) FROM unmask_ai_read_hourly`:                2,
		`SELECT COUNT(*) FROM unmask_ai_page_daily`:                 3,
		`SELECT COUNT(*) FROM unmask_ai_visit_hourly`:               1,
		`SELECT COUNT(*) FROM schema_migrations WHERE version = 57`: 1,
	} {
		var n int
		if err := d.QueryRow(q).Scan(&n); err != nil || n != want {
			t.Errorf("after a second run, %s = %d (%v), want %d", q, n, err, want)
		}
	}
}

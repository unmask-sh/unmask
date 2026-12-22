package dashboard

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// TestMariaDB_AIReads: the queries behind "Read by AI" on MariaDB, over the
// same rows and with the same answers as on SQLite.  What differs there is
// the path, which has a collation of its own, the sketch, which comes back
// from a BLOB, and the sums, which come back as DECIMAL.
func TestMariaDB_AIReads(t *testing.T) {
	d, err := db.Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// The container's database is shared across the TestMariaDB_* suite:
	// every case starts from none of these rows, and the last leaves none.
	clear := func() {
		for _, tb := range []string{"unmask_ai_read_hourly", "unmask_ai_page_daily", "unmask_ai_visit_hourly"} {
			if _, err := d.Exec(`DELETE FROM ` + tb); err != nil {
				t.Fatalf("%s: %v", tb, err)
			}
		}
	}
	t.Cleanup(clear)
	for name, run := range map[string]func(*testing.T, *db.DB){
		"sums":              aiReadsSumCase,
		"pages by hand":     aiPagesByHandCase,
		"pages past a list": aiPagesPastTheListCase,
		"visits":            aiVisitsCase,
	} {
		clear()
		t.Run(name, func(t *testing.T) { run(t, d) })
	}
}

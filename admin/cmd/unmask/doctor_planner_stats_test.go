package main

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestPlannerStatsAreAskedForWhenTheyMatter goes with a database from its
// install on.  Of its first events the statistics are not asked for, by doctor
// or by a migrate that builds them itself: taken then, they have SQLite read
// whole indexes later.  Once they matter, doctor asks for them -- also where
// there are some of those first events -- and what it names settles it.
func TestPlannerStatsAreAskedForWhenTheyMatter(t *testing.T) {
	prev := db.PlannerStatsFrom
	db.PlannerStatsFrom = 100
	t.Cleanup(func() { db.PlannerStatsFrom = prev })
	config, database := migrateConfig(t, "")

	run := func(f func([]string) error) string {
		t.Helper()
		out, err := captureStdout(t, func() error { return f([]string{"-config", config}) })
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return out
	}
	withDB := func(f func(*db.DB)) {
		t.Helper()
		d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: database})
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		f(d)
	}
	exec := func(stmt string, args ...any) {
		t.Helper()
		withDB(func(d *db.DB) {
			if _, err := d.Exec(stmt, args...); err != nil {
				t.Fatal(err)
			}
		})
	}
	events := func(n int) {
		t.Helper()
		exec(`WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?)
			INSERT INTO unmask_event (site, host, ip_address, phase, date_created)
			SELECT 's', 'h', X'0A000001', 'serve', CURRENT_TIMESTAMP FROM k`, n)
	}
	doctorSays := func(when, level, want string) {
		t.Helper()
		var got []string
		withDB(func(d *db.DB) {
			checkPlannerStats(d,
				func(_, msg string) { got = append(got, "ok: "+msg) },
				func(_, msg string) { got = append(got, "warn: "+msg) })
		})
		if len(got) != 1 || !strings.HasPrefix(got[0], level+": ") || !strings.Contains(got[0], want) {
			t.Errorf("%s: doctor says %q; want one line, %s, with %q", when, got, level, want)
		}
	}
	const built, few = "statistics built", "fewer than 100 events yet"

	if out := run(cmdMigrate); strings.Contains(out, built) {
		t.Errorf("migrate built statistics of a new database:\n%s", out)
	}
	doctorSays("a new database", "ok", "not needed yet: they matter from about 100 events on")

	events(9)
	if out := run(cmdDBAnalyze); !strings.Contains(out, few) || !strings.Contains(out, "run this again when `unmask doctor` says so") {
		t.Errorf("db-analyze of 9 events does not say that they will not last:\n%s", out)
	}
	doctorSays("9 events, analysed", "ok", "index statistics present")

	events(91)
	doctorSays("100 events, the statistics of 9", "warn", "from when there were 9 events, and there are 100 or more now")
	if out := run(cmdMigrate); !strings.Contains(out, built) {
		t.Errorf("migrate left the statistics of 9 events to a database of 100:\n%s", out)
	}
	doctorSays("100 events, migrated", "ok", "index statistics present")
	if out := run(cmdDBAnalyze); strings.Contains(out, few) {
		t.Errorf("db-analyze of 100 events calls them few:\n%s", out)
	}

	exec(`DROP TABLE sqlite_stat1`)
	doctorSays("100 events, no statistics", "warn", "no index statistics (sqlite_stat1): a view of one site reads the events of every site")

	// What the daemon of another driver has to say: nothing to do.
	var got string
	checkPlannerStats(&db.DB{Driver: db.DriverMariaDB}, func(_, msg string) { got = msg }, func(_, msg string) { got = "warn: " + msg })
	if !strings.HasPrefix(got, "n/a") {
		t.Errorf("on MariaDB doctor says %q", got)
	}
}

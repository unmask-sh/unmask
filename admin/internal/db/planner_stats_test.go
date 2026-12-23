package db

import (
	"context"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestEventDateIndexHint: SQLite needs the hint (its planner scans the whole
// (ip_address, date_created) covering index for GROUP BY ip_address, even after
// ANALYZE); MariaDB names its indexes differently and estimates the range from
// live InnoDB statistics, so it must stay unhinted.
func TestEventDateIndexHint(t *testing.T) {
	const win = "date_created > 'x'"
	lite, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer lite.Close()
	if err := Migrate(lite); err != nil {
		t.Fatal(err)
	}
	if got := lite.EventDateIndexHint(win); got != " INDEXED BY "+IdxEventDateCover {
		t.Errorf("sqlite hint = %q, want the date cover index", got)
	}
	// A database where 0038 waits for the operator still has the plain date
	// index, and the hint falls back to it; with neither there is no pin.
	ctx := context.Background()
	for _, step := range []struct {
		stmts []string
		want  string
	}{
		{[]string{`DROP INDEX ` + IdxEventDateCover, `CREATE INDEX idx_unmask_event_date ON unmask_event(date_created)`}, " INDEXED BY idx_unmask_event_date"},
		{[]string{`DROP INDEX idx_unmask_event_date`}, ""},
	} {
		for _, s := range step.stmts {
			if _, err := lite.Exec(s); err != nil {
				t.Fatal(err)
			}
		}
		if err := lite.RefreshIndexes(ctx); err != nil {
			t.Fatal(err)
		}
		if got := lite.EventDateIndexHint(win); got != step.want {
			t.Errorf("after %q: hint = %q, want %q", step.stmts, got, step.want)
		}
	}
	if got := (&DB{Driver: DriverMariaDB}).EventDateIndexHint(win); got != "" {
		t.Errorf("mariadb must be unhinted, got %q", got)
	}
	// No window, no hint: INDEXED BY on a query that cannot use the index is a
	// hard SQLite error, so this guard is the reason the window is a parameter
	// rather than something every caller has to remember.
	for _, d := range []*DB{lite, {Driver: DriverMariaDB}} {
		if got := d.EventDateIndexHint(""); got != "" {
			t.Errorf("%s: an unwindowed query must not be pinned, got %q", d.Driver, got)
		}
	}
}

// TestDateCoverIndexReplacesTheDateIndex: once 0038 has built the date cover
// index and dropped the plain one, a later start must not put the plain one
// back.  The base schema runs at every start, so naming it there would: a
// second index on every event write, which nothing reads, and on a large
// table a build before the daemon listens.
func TestDateCoverIndexReplacesTheDateIndex(t *testing.T) {
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	for start := 1; start <= 2; start++ {
		if err := Migrate(d); err != nil {
			t.Fatal(err)
		}
		if err := d.RefreshIndexes(ctx); err != nil {
			t.Fatal(err)
		}
		if !d.HasIndex(IdxEventDateCover) {
			t.Fatalf("start %d: no %s", start, IdxEventDateCover)
		}
		if d.HasIndex("idx_unmask_event_date") {
			t.Fatalf("start %d: the replaced idx_unmask_event_date is there", start)
		}
	}
}

// TestIndexHintsFollowTheIndexes: INDEXED BY names an index, and SQLite
// refuses a statement naming one that is not there.  An index can be absent
// on a healthy install -- a deferrable migration the operator has not applied
// yet -- so a hint is only written for an index the database has, and comes
// back by itself once the index is built.
func TestIndexHintsFollowTheIndexes(t *testing.T) {
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// Before the schema exists there is nothing to pin to.
	if got := d.EventJA4IndexHint(); got != "" {
		t.Errorf("no schema yet: hint = %q, want none", got)
	}
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	const want = " INDEXED BY idx_unmask_event_ja4_phase"
	if got := d.EventJA4IndexHint(); got != want {
		t.Fatalf("after migrate: hint = %q, want %q", got, want)
	}

	ctx := context.Background()
	if _, err := d.ExecContext(ctx, `DROP INDEX idx_unmask_event_ja4_phase`); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	if got := d.EventJA4IndexHint(); got != "" {
		t.Fatalf("index gone: hint = %q, want none", got)
	}
	// The read the hint is for still answers without it.
	q := `SELECT COUNT(*) FROM unmask_event` + d.EventJA4IndexHint() + ` WHERE ja4 = 'x' AND phase = 'serve' AND date_created > '2000-01-01'`
	var n int
	if err := d.QueryRowContext(ctx, q).Scan(&n); err != nil {
		t.Fatalf("the unhinted read must work while the index is absent: %v", err)
	}

	if _, err := d.ExecContext(ctx, `CREATE INDEX idx_unmask_event_ja4_phase ON unmask_event(ja4, phase, date_created)`); err != nil {
		t.Fatal(err)
	}
	if err := d.RefreshIndexes(ctx); err != nil {
		t.Fatal(err)
	}
	if got := d.EventJA4IndexHint(); got != want {
		t.Fatalf("index back: hint = %q, want %q", got, want)
	}
	// A handle with no connection knows nothing, and unknown reads as absent.
	if got := (&DB{Driver: DriverSQLite}).EventJA4IndexHint(); got != "" {
		t.Errorf("no connection: hint = %q, want none", got)
	}
}

// TestRefreshPlannerStatsPopulatesStat1: a fresh unmask DB ships no sqlite_stat1,
// which is what makes the planner pick a full covering-index scan for the hunt /
// stats GROUP BY + DISTINCT queries.  RefreshPlannerStats must create it, and be
// safe to call repeatedly (`unmask db-analyze` may be re-run on a live DB).
func TestRefreshPlannerStatsPopulatesStat1(t *testing.T) {
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	stat1Rows := func() int {
		var n int
		// sqlite_stat1 does not exist until ANALYZE has run at least once.
		var tbl int
		if err := d.QueryRowContext(ctx,
			`SELECT COUNT(*) FROM sqlite_master WHERE name='sqlite_stat1'`).Scan(&tbl); err != nil {
			t.Fatal(err)
		}
		if tbl == 0 {
			return -1
		}
		if err := d.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_stat1`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if got := stat1Rows(); got != -1 {
		t.Fatalf("a fresh DB must have no sqlite_stat1 (the bug's precondition), got %d rows", got)
	}
	if ok, err := d.HasPlannerStats(ctx); err != nil || ok {
		t.Fatalf("HasPlannerStats on a fresh DB = (%v, %v); want (false, nil)", ok, err)
	}
	// Some rows so ANALYZE has something to sample.
	for i := 0; i < 50; i++ {
		if _, err := d.ExecContext(ctx,
			`INSERT INTO unmask_event (site, host, ip_address, phase, date_created)
			 VALUES ('s','h', X'0A000001', 'serve', CURRENT_TIMESTAMP)`); err != nil {
			t.Fatal(err)
		}
	}

	if err := d.RefreshPlannerStats(ctx); err != nil {
		t.Fatalf("RefreshPlannerStats: %v", err)
	}
	if got := stat1Rows(); got <= 0 {
		t.Fatalf("sqlite_stat1 must be populated after RefreshPlannerStats, got %d", got)
	}
	if ok, err := d.HasPlannerStats(ctx); err != nil || !ok {
		t.Fatalf("HasPlannerStats after ANALYZE = (%v, %v); want (true, nil)", ok, err)
	}
	// Idempotent: `unmask db-analyze` may be re-run on a live DB.
	if err := d.RefreshPlannerStats(ctx); err != nil {
		t.Fatalf("RefreshPlannerStats (2nd): %v", err)
	}
	if got := stat1Rows(); got <= 0 {
		t.Fatalf("sqlite_stat1 must survive a repeat run, got %d", got)
	}
}

// TestHasPlannerStatsMariaDB: InnoDB keeps its own statistics, so the check must
// report "present" without touching the connection.
func TestHasPlannerStatsMariaDB(t *testing.T) {
	ok, err := (&DB{Driver: DriverMariaDB}).HasPlannerStats(context.Background())
	if err != nil || !ok {
		t.Errorf("mariadb HasPlannerStats = (%v, %v); want (true, nil)", ok, err)
	}
}

// TestRefreshPlannerStatsMariaDBNoop: the pragmas are SQLite-only; on MariaDB the
// call must be a silent no-op rather than sending invalid SQL to the server.
func TestRefreshPlannerStatsMariaDBNoop(t *testing.T) {
	// No connection is dialled: a non-SQLite driver returns before touching it.
	d := &DB{Driver: DriverMariaDB}
	if err := d.RefreshPlannerStats(context.Background()); err != nil {
		t.Errorf("mariadb RefreshPlannerStats must be a no-op, got %v", err)
	}
}

// TestPlannerStatsAreWantedWhenTheyMatter: from a number of events on, and
// where there are none or those of a table a tenth of that size.  A database
// analysed before its first event has none: they were there for doctor, and
// the planner had nothing of them.
func TestPlannerStatsAreWantedWhenTheyMatter(t *testing.T) {
	prev := PlannerStatsFrom
	PlannerStatsFrom = 100
	t.Cleanup(func() { PlannerStatsFrom = prev })
	d, err := Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()

	run := func(stmt string, args ...any) {
		t.Helper()
		if _, err := d.ExecContext(ctx, stmt, args...); err != nil {
			t.Fatal(err)
		}
	}
	events := func(n int) {
		t.Helper()
		run(`WITH RECURSIVE k(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM k WHERE i < ?)
			INSERT INTO unmask_event (site, host, ip_address, phase, date_created)
			SELECT 's', 'h', X'0A000001', 'serve', CURRENT_TIMESTAMP FROM k`, n)
	}
	analyse := func() {
		t.Helper()
		if err := d.RefreshPlannerStats(ctx); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, wanted bool, taken int64) {
		t.Helper()
		gotWanted, gotTaken, err := d.PlannerStatsWanted(ctx)
		if err != nil || gotWanted != wanted || gotTaken != taken {
			t.Errorf("%s: wanted %v, taken of %d events, err %v; want %v, %d", when, gotWanted, gotTaken, err, wanted, taken)
		}
		if has, err := d.HasPlannerStats(ctx); err != nil || has != (taken > 0) {
			t.Errorf("%s: HasPlannerStats = %v, %v; want %v", when, has, err, taken > 0)
		}
	}

	check("before the schema", false, 0)
	if err := Migrate(d); err != nil {
		t.Fatal(err)
	}
	check("a new database", false, 0)
	analyse()
	check("a new database, analysed", false, 0)
	events(9)
	analyse()
	check("9 events, analysed", false, 9)
	events(90)
	check("99 events, the statistics of 9", false, 9)
	events(1)
	check("100 events, the statistics of 9", true, 9)
	analyse()
	check("100 events, analysed", false, 100)
	run(`DROP TABLE sqlite_stat1`)
	check("100 events, no statistics", true, 0)

	// One old row that the retention left: the ids are far apart, and there
	// are two events.
	run(`DELETE FROM unmask_event WHERE id > 1`)
	run(`INSERT INTO unmask_event (id, site, host, ip_address, phase, date_created) VALUES (5000000, 's', 'h', X'0A000001', 'serve', CURRENT_TIMESTAMP)`)
	check("2 events, 5,000,000 ids apart", false, 0)

	if wanted, _, err := (&DB{Driver: DriverMariaDB}).PlannerStatsWanted(ctx); err != nil || wanted {
		t.Errorf("mariadb: wanted %v, %v; InnoDB maintains its own", wanted, err)
	}
}

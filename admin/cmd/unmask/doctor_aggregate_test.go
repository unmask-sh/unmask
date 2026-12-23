package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// doctor's hourly-aggregate line: caught up is OK; behind, or no pass yet,
// WARNs and says what the stats page does meanwhile -- raw scans on a
// table the scan can finish, "aggregating" on one it cannot.
func TestAggregateStatusVerdict(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	orig := dashboard.RawScanCeiling
	dashboard.RawScanCeiling = 2_000_000
	t.Cleanup(func() { dashboard.RawScanCeiling = orig })

	if warn, msg := aggregateStatusVerdict(dashboard.AggregateStatus{}, now); warn || !strings.Contains(msg, "no events") {
		t.Errorf("empty install: warn=%v msg=%q", warn, msg)
	}
	small := dashboard.AggregateStatus{Events: 300_000, Backlog: 300_000, MaxID: 300_000}
	if warn, msg := aggregateStatusVerdict(small, now); !warn || !strings.Contains(msg, "no pass has completed") || !strings.Contains(msg, "read raw events") {
		t.Errorf("small table, no pass: warn=%v msg=%q", warn, msg)
	}
	large := dashboard.AggregateStatus{Events: 25_000_000, Backlog: 25_000_000, MaxID: 25_000_000}
	if warn, msg := aggregateStatusVerdict(large, now); !warn || !strings.Contains(msg, "'aggregating'") || !strings.Contains(msg, "25.0M") {
		t.Errorf("large table, no pass: warn=%v msg=%q", warn, msg)
	}
	behind := dashboard.AggregateStatus{HasCursor: true, Cursor: 100, MaxID: 100_100, Backlog: 100_000, Events: 100_100, UpdatedAt: now.Add(-3 * time.Hour)}
	if warn, msg := aggregateStatusVerdict(behind, now); !warn || !strings.Contains(msg, "100k events behind") || !strings.Contains(msg, "3h0m0s ago") {
		t.Errorf("behind: warn=%v msg=%q", warn, msg)
	}
	ok := dashboard.AggregateStatus{HasCursor: true, Cursor: 5000, MaxID: 5100, Backlog: 100, Events: 5100, UpdatedAt: now.Add(-time.Minute)}
	if warn, msg := aggregateStatusVerdict(ok, now); warn || !strings.Contains(msg, "caught up") {
		t.Errorf("caught up: warn=%v msg=%q", warn, msg)
	}
}

// doctor's aggregate-window line names every table past the window with its
// age, skips empty tables, and is OK when all are inside.
func TestAggregateWindowsVerdict(t *testing.T) {
	now := time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)
	ws := []dashboard.AggregateWindow{
		{Table: "unmask_aggregate_hourly", OldestAge: 20 * 24 * time.Hour},
		{Table: "unmask_cookie_minute", OldestAge: 102 * 24 * time.Hour, KeepDays: 32, Over: true},
		{Table: "unmask_crawler_minute", Empty: true},
	}
	justPruned := db.AggregatePruneRecord{StartedAt: now.Add(-10 * time.Minute).Unix(), CompletedAt: now.Add(-10 * time.Minute).Unix()}
	warn, msg := aggregateWindowsVerdict(ws, justPruned, true, now)
	if !warn || !strings.Contains(msg, "unmask_cookie_minute (oldest row 102d, kept 32d)") || strings.Contains(msg, "aggregate_hourly") {
		t.Errorf("over: warn=%v msg=%q", warn, msg)
	}
	if !strings.Contains(msg, "is not trimming it") {
		t.Errorf("a table still over its window minutes after a completed prune is the prune's doing: msg=%q", msg)
	}
	ws[1].Over = false
	ws[1].OldestAge = 30 * 24 * time.Hour
	if warn, msg := aggregateWindowsVerdict(ws, justPruned, true, now); warn || !strings.Contains(msg, "2 table(s) within") {
		t.Errorf("clean (empty table not counted): warn=%v msg=%q", warn, msg)
	}
}

// A table past its window is only the prune's fault once a prune has been
// over it.  Right after an upgrade from a version that did not prune the
// table, the rows that piled up under the old version are still there and the
// first prune is minutes away: doctor said "the hourly prune is not trimming
// it" of exactly that state, and an operator went to report a defect that was
// about to fix itself.
func TestAggregateWindowsVerdictTellsNotYetFromNotWorking(t *testing.T) {
	now := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	ws := []dashboard.AggregateWindow{
		{Table: "unmask_traffic_country_hourly", OldestAge: 46 * 24 * time.Hour, KeepDays: 32, Over: true},
		{Table: "unmask_aggregate_hourly", OldestAge: 20 * 24 * time.Hour},
	}
	const table = "unmask_traffic_country_hourly (oldest row 46d, kept 32d)"

	// No prune on record: the version that records them has only just started.
	warn, msg := aggregateWindowsVerdict(ws, db.AggregatePruneRecord{}, false, now)
	if warn {
		t.Errorf("no prune has run yet: this is not a warning (msg=%q)", msg)
	}
	if !strings.Contains(msg, table) || !strings.Contains(msg, "look again in an hour") || strings.Contains(msg, "not trimming") {
		t.Errorf("no prune has run yet: msg=%q", msg)
	}
	// A run that started and has not completed one yet reads the same.
	started := db.AggregatePruneRecord{StartedAt: now.Add(-time.Minute).Unix()}
	if warn, msg := aggregateWindowsVerdict(ws, started, true, now); warn || !strings.Contains(msg, "look again in an hour") {
		t.Errorf("first prune under way: warn=%v msg=%q", warn, msg)
	}

	// The prune failed on the table: a warning that names it and says why.
	failed := db.AggregatePruneRecord{
		StartedAt: now.Add(-20 * time.Minute).Unix(), CompletedAt: now.Add(-80 * time.Minute).Unix(),
		Failed: map[string]string{"unmask_traffic_country_hourly": "database is locked"},
	}
	warn, msg = aggregateWindowsVerdict(ws, failed, true, now)
	if !warn || !strings.Contains(msg, "failed on unmask_traffic_country_hourly: database is locked") || !strings.Contains(msg, "20m0s ago") {
		t.Errorf("failed prune: warn=%v msg=%q", warn, msg)
	}

	// The prune has not completed for hours: the daemon is what to look at.
	stale := db.AggregatePruneRecord{StartedAt: now.Add(-9 * time.Hour).Unix(), CompletedAt: now.Add(-9 * time.Hour).Unix()}
	warn, msg = aggregateWindowsVerdict(ws, stale, true, now)
	if !warn || !strings.Contains(msg, "last completed 9h0m0s ago") || !strings.Contains(msg, "daemon is running") {
		t.Errorf("stale prune: warn=%v msg=%q", warn, msg)
	}
}

// doctor's schema line: up to date, an update waiting for the operator, one
// being applied, and migrations the daemon's start failed to apply.
func TestSchemaVerdict(t *testing.T) {
	now := time.Date(2026, 9, 29, 12, 0, 0, 0, time.UTC)
	if level, msg := schemaVerdict(nil, nil, db.SchemaUpdateRecord{}, false, now, true); level != "ok" || msg != "up to date" {
		t.Errorf("nothing pending: %s %q", level, msg)
	}
	index := db.PendingMigration{Version: 32, Name: "0032_event_ja4_index", Deferrable: true, Table: "unmask_event",
		Rows: 3000000, Indexes: []string{"idx_unmask_event_ja4_phase"}, EstLow: 3 * time.Minute, EstHigh: 9 * time.Minute}
	order := db.PendingMigration{Version: 33, Name: "0033_event_ja4_index_order", Deferrable: true, Table: "unmask_event"}
	waiting := []db.PendingMigration{index, order}
	level, msg := schemaVerdict(waiting, waiting, db.SchemaUpdateRecord{}, false, now, true)
	if level != "warn" || !strings.Contains(msg, "2 update(s) wait for you") || !strings.Contains(msg, "0032_event_ja4_index") ||
		!strings.Contains(msg, "estimated 3-9 min") || !strings.Contains(msg, "unmask migrate") {
		t.Errorf("waiting: %s %q", level, msg)
	}
	if strings.Contains(msg, "0033") {
		t.Errorf("0033 builds nothing (0032 builds its index) and should not be named: %q", msg)
	}
	failed := db.SchemaUpdateRecord{State: db.SchemaUpdateFailed, Err: "disk full\n" + db.StatementMark + "\nCREATE INDEX x ON y (z)", EndedAt: now.Add(-time.Hour).Unix()}
	if _, msg := schemaVerdict(waiting, waiting, failed, false, now, true); !strings.Contains(msg, "the last attempt failed: disk full") || strings.Contains(msg, "CREATE INDEX") {
		t.Errorf("after a failed attempt: msg=%q", msg)
	}
	// A run that is going (db.SchemaUpdateAlive says so), here on another host.
	running := db.SchemaUpdateRecord{State: db.SchemaUpdateRunning, Host: "other", By: "alice",
		StartedAt: now.Add(-time.Minute).Unix(), EstLowSec: 180, EstHighSec: 540}
	if level, msg := schemaVerdict(waiting, waiting, running, true, now, true); level != "ok" || !strings.Contains(msg, "being applied") ||
		!strings.Contains(msg, "by alice on other") || !strings.Contains(msg, "3-9 min") || !strings.Contains(msg, "changes to users and manual bans wait") {
		t.Errorf("running: %s %q", level, msg)
	}
	// Where the index is built online nothing waits, and the line does not
	// say that anything does.
	if _, msg := schemaVerdict(waiting, waiting, running, true, now, false); !strings.Contains(msg, "the challenge is served meanwhile") ||
		strings.Contains(msg, "wait") {
		t.Errorf("running, built online: msg=%q", msg)
	}
	// A pending migration that is not one of those: the start failed on it,
	// and what it adds is missing.  Also beside one that may wait, and it is
	// the one counted.
	plain := db.PendingMigration{Version: 40, Name: "0040_new_column"}
	for _, c := range []struct{ pending, left []db.PendingMigration }{
		{[]db.PendingMigration{plain}, nil},
		{append([]db.PendingMigration{plain}, waiting...), waiting},
	} {
		if level, msg := schemaVerdict(c.pending, c.left, db.SchemaUpdateRecord{}, false, now, true); level != "err" ||
			!strings.Contains(msg, "1 migration(s)") || !strings.Contains(msg, "not applied") || !strings.Contains(msg, "migrate failed at startup") || !strings.Contains(msg, "sudo unmask migrate") {
			t.Errorf("not applied at startup, with %d that may wait: %s %q", len(c.left), level, msg)
		}
	}
	// A record that still says "running" of a run that is gone: the update
	// waits again, and the line says so rather than "being applied".
	if level, msg := schemaVerdict(waiting, waiting, running, false, now, true); level != "warn" || strings.Contains(msg, "being applied") ||
		!strings.Contains(msg, "wait for you") {
		t.Errorf("a dead run's record: %s %q", level, msg)
	}
}

// What doctor makes of a database whose start-up migrations did not all go
// in: a column this version reads is missing, which is an error and not a
// warning beside "up to date" -- doctor is where an operator who cannot sign
// in looks next.  An index left for the operator stays a warning.
func TestDoctorSchemaLevels(t *testing.T) {
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "d.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	level := func() string {
		t.Helper()
		got := ""
		add := func(l string) func(string, string) {
			return func(title, _ string) {
				if title != "DB schema" || got != "" {
					t.Errorf("unexpected line: %s %s after %q", l, title, got)
				}
				got = l
			}
		}
		checkSchema(settings.Settings{}, conn, add("ok"), add("warn"), add("err"))
		return got
	}
	if got := level(); got != "ok" {
		t.Errorf("up to date: %q", got)
	}
	exec := func(q string) {
		t.Helper()
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`DELETE FROM schema_migrations WHERE version = 33`) // an index
	if got := level(); got != "warn" {
		t.Errorf("an index left for the operator: %q, want warn", got)
	}
	exec(`ALTER TABLE unmask_user DROP COLUMN session_stamp`)
	exec(`DELETE FROM schema_migrations WHERE version = 56`)
	if got := level(); got != "err" {
		t.Errorf("a column the sign-in reads is missing: %q, want err", got)
	}
}

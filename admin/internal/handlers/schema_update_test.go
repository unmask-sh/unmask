package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// schemaHandler is a handler over a database that was migrated the way an
// install's is, holding n events, with the fingerprint index migrations
// (0032, 0033) undone: an install that has just been upgraded across them.
// deferOver is the daemon's threshold; a millisecond makes the index build one
// the daemon leaves for the operator, however small the table.
func schemaHandler(t *testing.T, n int, deferOver float64) *Handler {
	t.Helper()
	cfg := settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "s.sqlite"), SchemaUpdateDeferSeconds: deferOver}
	conn, err := db.Open(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := tx.Exec(`INSERT INTO unmask_event (site, host, ip_address, ja4, phase, date_created)
			VALUES ('s', 'h', X'0A000001', ?, 'serve', CURRENT_TIMESTAMP)`, fmt.Sprintf("t13d%04d", i%97)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`DROP INDEX IF EXISTS idx_unmask_event_ja4_phase`,
		`DELETE FROM schema_migrations WHERE version IN (32, 33)`,
	} {
		if _, err := conn.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if err := conn.RefreshIndexes(context.Background()); err != nil {
		t.Fatal(err)
	}
	h := &Handler{DB: conn, HostID: "test-host", UserRepo: user.New(conn)}
	h.SetSettings(settings.Settings{
		DB:     cfg,
		Server: settings.Server{BasePath: "/unmask"},
		Secret: settings.Secret{BVSecret: "test-secret", CaptchaSecretBase: "test-base", AdminSecret: "test-admin-secret"},
	})
	return h
}

func asRole(r *http.Request, role string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), sessionCtxKey{}, &SessionPayload{UserID: 1, Role: role}))
}

func indexThere(t *testing.T, h *Handler) bool {
	t.Helper()
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='idx_unmask_event_ja4_phase'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// TestSchemaViewNothingWaiting: nearly every install.  No view, so no notice
// and nothing for the page to render.
func TestSchemaViewNothingWaiting(t *testing.T) {
	h := schemaHandler(t, 50, 0) // the default threshold: 50 rows build in no time
	// What the daemon does at startup.
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v != nil {
		t.Fatalf("view = %+v, want none", v)
	}
	if n, running := h.SchemaWaiting(); n != 0 || running {
		t.Errorf("waiting=%d running=%v", n, running)
	}
	if h.DB.WritesHeld() {
		t.Error("writes held with nothing going on")
	}
	if !indexThere(t, h) {
		t.Error("a small table's index is built at startup")
	}
}

// TestSchemaViewPending: an update waits.  Everyone who signs in sees it; the
// button is the superadmin's.
func TestSchemaViewPending(t *testing.T) {
	h := schemaHandler(t, 200, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if indexThere(t, h) {
		t.Fatal("the index was built at startup although it was to be deferred")
	}
	super := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if super == nil || super.State != "pending" || !super.CanRun || super.CanCancel {
		t.Fatalf("superadmin view = %+v", super)
	}
	if super.Est == "" {
		t.Error("the notice must say how long the update is expected to take")
	}
	for _, role := range []string{user.RoleAdmin, user.RoleViewer} {
		v := h.schemaView(role, i18n.LangEN)
		if v == nil || v.State != "pending" {
			t.Fatalf("%s view = %+v, want the notice", role, v)
		}
		if v.CanRun || v.CanCancel {
			t.Errorf("%s may run=%v cancel=%v; starting a schema update takes a superadmin", role, v.CanRun, v.CanCancel)
		}
	}
	if n, running := h.SchemaWaiting(); n != 2 || running {
		t.Errorf("waiting=%d running=%v, want the two index migrations", n, running)
	}
	if h.DB.WritesHeld() {
		t.Error("writes are held while the update only waits")
	}
}

func TestEstimateText(t *testing.T) {
	for _, c := range []struct {
		lo, hi time.Duration
		en, ja string
	}{
		{0, 0, "no time", "ほぼ 0 秒"},
		{time.Second, 3 * time.Second, "under 10 s", "10 秒未満"},
		{25 * time.Second, 28 * time.Second, "about 30 s", "約 30 秒"},
		{12 * time.Second, 36 * time.Second, "20-40 s", "20〜40 秒"},
		{4 * time.Minute, 10 * time.Minute, "4-10 min", "4〜10 分"},
		{9*time.Minute + time.Second, 10 * time.Minute, "about 10 min", "約 10 分"},
	} {
		if got := estimateText(i18n.LangEN, c.lo, c.hi); got != c.en {
			t.Errorf("en(%v, %v) = %q, want %q", c.lo, c.hi, got, c.en)
		}
		if got := estimateText(i18n.LangJA, c.lo, c.hi); got != c.ja {
			t.Errorf("ja(%v, %v) = %q, want %q", c.lo, c.hi, got, c.ja)
		}
	}
	if got := durationText(i18n.LangEN, 232); got != "3 min 52 s" {
		t.Errorf("durationText en = %q", got)
	}
	if got := durationText(i18n.LangJA, 52); got != "52 秒" {
		t.Errorf("durationText ja = %q", got)
	}
}

// TestSchemaUpdateHelper is not a test: it is the process the tests below
// start in place of `unmask migrate`, selected by an environment variable so
// that an ordinary run of the suite skips it.  It does what that command does
// -- applies the pending schema update with a record, stopping when it is
// signalled -- after holding the write lock for a while, the way a build over
// a large table does.
func TestSchemaUpdateHelper(t *testing.T) {
	path := os.Getenv("UNMASK_TEST_SCHEMA_DB")
	if path == "" {
		t.Skip("helper process for the schema update tests")
	}
	hold, _ := time.ParseDuration(os.Getenv("UNMASK_TEST_SCHEMA_HOLD"))
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: path})
	if err != nil {
		fmt.Println("helper: open:", err)
		os.Exit(3)
	}
	defer conn.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	opt := db.SchemaUpdateOptions{Host: os.Getenv("UNMASK_TEST_SCHEMA_HOST"), By: os.Getenv("UNMASK_TEST_SCHEMA_BY"),
		Logf: func(f string, a ...any) { fmt.Printf(f+"\n", a...) }}
	if hold > 0 {
		// The run's lock, its record, then the write lock, held -- what a
		// build over a large table looks like from outside.
		lock, err := conn.LockSchemaRun(ctx)
		if err != nil {
			fmt.Println("helper: run lock:", err)
			os.Exit(3)
		}
		defer lock.Release()
		rec := db.SchemaUpdateRecord{State: db.SchemaUpdateRunning, Host: opt.Host, By: opt.By, PID: os.Getpid(),
			Items: []string{"0032_event_ja4_index"}, StartedAt: time.Now().Unix(), EstLowSec: 60, EstHighSec: 180}
		if err := conn.SaveMaintState(ctx, db.MaintSchemaUpdate, rec); err != nil {
			fmt.Println("helper: record:", err)
			os.Exit(3)
		}
		c, err := conn.Conn(ctx)
		if err != nil {
			os.Exit(3)
		}
		if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
			fmt.Println("helper: lock:", err)
			os.Exit(3)
		}
		select {
		case <-time.After(hold):
		case <-ctx.Done():
		}
		_, _ = c.ExecContext(context.Background(), "ROLLBACK")
		_ = c.Close()
		if ctx.Err() != nil {
			rec.State, rec.Err, rec.EndedAt = db.SchemaUpdateCancelled, "cancelled", time.Now().Unix()
			_ = conn.SaveMaintState(context.Background(), db.MaintSchemaUpdate, rec)
			fmt.Println("helper: cancelled")
			lock.Release()
			os.Exit(1)
		}
		lock.Release() // ApplySchemaUpdate takes it again
	}
	if _, err := db.ApplySchemaUpdate(ctx, conn, opt); err != nil {
		fmt.Println("helper:", err)
		os.Exit(1)
	}
	fmt.Println("schema applied")
	os.Exit(0)
}

// helperRunFlag is the argument that starts this test binary as
// TestSchemaUpdateHelper; TestMain has the liveness check recognise it.
const helperRunFlag = "-test.run=^TestSchemaUpdateHelper$"

// helperCommand makes h start TestSchemaUpdateHelper where it would start
// `unmask migrate`.
func helperCommand(h *Handler, hold time.Duration) {
	h.SchemaCommand = func(by string) (*exec.Cmd, error) {
		cmd := exec.Command(os.Args[0], helperRunFlag)
		cmd.Env = append(os.Environ(),
			"UNMASK_TEST_SCHEMA_DB="+h.cfg().DB.SQLitePath,
			"UNMASK_TEST_SCHEMA_HOLD="+hold.String(),
			"UNMASK_TEST_SCHEMA_HOST="+h.HostID,
			"UNMASK_TEST_SCHEMA_BY="+by,
		)
		return cmd, nil
	}
}

// waitForRecord waits until the run has written its record: from then on it
// handles a signal itself, and the daemon knows who started it.
func waitForRecord(t *testing.T, h *Handler) {
	t.Helper()
	waitFor(t, "the run's record", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		rec, ok, err := h.DB.LoadSchemaUpdate(context.Background())
		return err == nil && ok && rec.State == db.SchemaUpdateRunning && h.DB.SchemaUpdateAlive(context.Background(), rec, time.Now())
	})
	// The last try refreshed the daemon before it read the record: when the
	// record appeared in between, the daemon's own view still lacks it (no
	// starter, no record time -- a failure seen on a loaded CI runner).
	// Refresh once more now that the record is known to be there.
	h.SchemaRefresh(context.Background())
}

func waitFor(t *testing.T, what string, within time.Duration, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func postJSON(t *testing.T, fn http.HandlerFunc, path, role string) (int, map[string]any) {
	t.Helper()
	req := asRole(httptest.NewRequest(http.MethodPost, path, nil), role)
	rr := httptest.NewRecorder()
	fn(rr, req)
	var body map[string]any
	_ = json.Unmarshal(rr.Body.Bytes(), &body)
	return rr.Code, body
}

// TestSchemaUpdateRunFromTheUI: the button.  The update runs as a process of
// its own; while it holds the write lock the daemon's writers stand back, the
// events that arrive are kept, and a change in the admin UI is answered with
// why it cannot be made; afterwards the index is there, the events are
// written, and the notice says the update finished.
func TestSchemaUpdateRunFromTheUI(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 1500*time.Millisecond)
	fl := events.NewFlusher(h.DB, 10, 50)
	defer fl.Stop()
	countEvents := func() int {
		var n int
		if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event WHERE phase = 'load'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	h.SchemaRefresh(context.Background())
	code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin)
	if code != http.StatusOK {
		t.Fatalf("run: %d %v", code, body)
	}
	if !h.DB.WritesHeld() {
		t.Fatal("writes must be held from the moment the run is started, before its record can be seen")
	}
	// A second press while it runs is refused.
	if code, _ := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusConflict {
		t.Errorf("second run: %d, want 409", code)
	}

	// While it runs.
	waitForRecord(t, h)
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "running" || !v.CanCancel || v.CanRun {
		t.Fatalf("view while running = %+v", v)
	}
	if v.StartedAt == 0 || v.By == "" {
		t.Errorf("the running notice carries no start time or starter: %+v", v)
	}
	if other := h.schemaView(user.RoleAdmin, i18n.LangEN); other == nil || other.State != "running" || other.CanCancel {
		t.Errorf("admin view while running = %+v", other)
	}
	for i := 0; i < 25; i++ {
		fl.Submit(&events.Event{Site: "s", IPPacked: []byte{10, 0, 0, 9}, Phase: "load"})
	}
	time.Sleep(300 * time.Millisecond)
	if n := countEvents(); n != 0 {
		t.Errorf("%d events were written against the held lock; they are to be kept", n)
	}

	// Afterwards.
	waitFor(t, "the run to end", 15*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return !running && !h.DB.WritesHeld()
	})
	if !indexThere(t, h) {
		t.Fatal("the index is not there after the run")
	}
	if got := h.DB.EventJA4IndexHint(); got == "" {
		t.Error("the index hint did not come back: the daemon must re-read the index list when a run ends")
	}
	waitFor(t, "the kept events to be written", 5*time.Second, func() bool { return countEvents() == 25 })
	if n, running := h.SchemaWaiting(); n != 0 || running {
		t.Errorf("after the run: waiting=%d running=%v", n, running)
	}
	rec, ok, err := h.DB.LoadSchemaUpdate(context.Background())
	if err != nil || !ok || rec.State != db.SchemaUpdateDone {
		t.Fatalf("record = (%+v, %v, %v)", rec, ok, err)
	}
}

// TestSchemaUpdateCancel: the run is stopped; the update is pending again, and
// the notice says the last one was cancelled.
func TestSchemaUpdateCancel(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 30*time.Second)
	h.SchemaRefresh(context.Background())

	// Nothing to cancel before it is started.
	if code, _ := postJSON(t, h.AdminSchemaUpdateCancel, "/unmask/admin/api/schema-update/cancel", user.RoleSuperadmin); code != http.StatusConflict {
		t.Errorf("cancel with nothing running: %d, want 409", code)
	}
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("run: %d %v", code, body)
	}
	waitForRecord(t, h)
	if code, body := postJSON(t, h.AdminSchemaUpdateCancel, "/unmask/admin/api/schema-update/cancel", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("cancel: %d %v", code, body)
	}
	waitFor(t, "the run to stop", 10*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return !running && !h.DB.WritesHeld()
	})
	if indexThere(t, h) {
		t.Fatal("a cancelled run built the index")
	}
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "pending" || !v.Cancelled || !v.CanRun {
		t.Fatalf("view after cancel = %+v, want pending, marked cancelled, and runnable again", v)
	}
}

// TestSchemaRunStartedElsewhere: `unmask migrate` typed into a shell.  The
// daemon did not start it, and has to notice it all the same: hold its
// writes, show the notice, and offer no cancel button for a process it
// cannot tell is a migrate run (the stand-in is this test binary; see
// TestSchemaCancelARunFromAShell for one it can).
func TestSchemaRunStartedElsewhere(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 1200*time.Millisecond)
	cmd, _ := h.SchemaCommand("cli")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	waitFor(t, "the daemon to notice the run", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return running
	})
	if !h.DB.WritesHeld() {
		t.Error("writes are not held for a run the daemon did not start")
	}
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "running" || v.Cancellable || v.CanCancel || v.By != "cli" {
		t.Fatalf("view = %+v, want running, started by cli, with no cancel button", v)
	}
	if code, _ := postJSON(t, h.AdminSchemaUpdateCancel, "/unmask/admin/api/schema-update/cancel", user.RoleSuperadmin); code != http.StatusConflict {
		t.Errorf("cancel of a process that is no migrate run: %d, want 409", code)
	}
	if code, _ := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusConflict {
		t.Errorf("run while one is going: %d, want 409", code)
	}
	// Until its record says done: the stand-in lets its lock go between
	// holding the write lock and applying the update (a real run holds it
	// throughout), and in that moment nothing is running.
	waitFor(t, "the run to end", 15*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		rec, ok, _ := h.DB.LoadSchemaUpdate(context.Background())
		_, running := h.SchemaWaiting()
		return ok && rec.State == db.SchemaUpdateDone && !running && !h.DB.WritesHeld()
	})
	if !indexThere(t, h) || h.DB.EventJA4IndexHint() == "" {
		t.Error("index or hint missing after a run started elsewhere")
	}
}

// TestSchemaCancelARunFromAShell: a `migrate` typed into a shell can be stopped
// from the notice too, as a compaction can: the daemon makes sure the process
// on record is a migrate run it may signal and sends it what Ctrl-C would.
// The build is rolled back, the update waits again, and the stop is in the
// audit log once the writes are let go.
func TestSchemaCancelARunFromAShell(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, time.Minute)
	cmd, _ := h.SchemaCommand(db.SchemaUpdateByCLI)
	// A trailing "migrate" makes the stand-in's command line read as a run's
	// (the test binary takes it as a positional argument and ignores it).
	cmd.Args = append(cmd.Args, "migrate")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })

	waitFor(t, "the run's record", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		rec, ok, _ := h.DB.LoadSchemaUpdate(context.Background())
		_, running := h.SchemaWaiting()
		return ok && running && rec.State == db.SchemaUpdateRunning && rec.PID == cmd.Process.Pid
	})
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || !v.Cancellable || !v.CanCancel || v.StopHint != "" || v.CancelNote != i18n.T(i18n.LangEN, "schema_update.cancel_note") {
		t.Fatalf("superadmin's view of a migrate from a shell = %+v, want it stoppable", v)
	}
	page := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	for _, w := range []string{`id="schup-cancel"`, `id="schup-stop-dialog"`, i18n.T(i18n.LangEN, "schema_update.cancel_note"), `data-step="index"`} {
		if !strings.Contains(page, w) {
			t.Errorf("the notice of a run from a shell lacks %q", w)
		}
	}
	if a := h.schemaView(user.RoleAdmin, i18n.LangEN); a == nil || a.Cancellable || a.StopHint != i18n.T(i18n.LangEN, "schema_update.stop_hint_role") {
		t.Errorf("admin's view = %+v", a)
	}
	if code, body := postJSON(t, h.AdminSchemaUpdateCancel, "/unmask/admin/api/schema-update/cancel", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("cancel: %d %v", code, body)
	}
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("the run did not stop")
	}
	waitFor(t, "the writes to be let go", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return !running && !h.DB.WritesHeld()
	})
	if rec, ok, _ := h.DB.LoadSchemaUpdate(context.Background()); !ok || rec.State != db.SchemaUpdateCancelled {
		t.Errorf("record = %+v, want cancelled", rec)
	}
	if indexThere(t, h) {
		t.Error("a cancelled run built the index")
	}
	waitFor(t, "the stop in the audit log", 5*time.Second, func() bool {
		var n int
		err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = 'schema_update.cancel' AND target = ?`, db.SchemaUpdateByCLI).Scan(&n)
		return err == nil && n == 1
	})
}

// TestSchemaNoticeStepsAndStops: the notice draws the run's steps and says
// what a stop does at each -- nothing lost during the builds, only the
// statistics at the end -- and offers no stop while the new index is copied
// into the file, which a stop would only leave to the daemon's next write.
func TestSchemaNoticeStepsAndStops(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lock, err := h.DB.LockSchemaRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	// This test's own process: a run on record that is no migrate process.
	rec := db.SchemaUpdateRecord{State: db.SchemaUpdateRunning, Host: "test-host", PID: os.Getpid(), By: "cli",
		Items: []string{"0032_event_ja4_index"}, StartedAt: time.Now().Add(-time.Minute).Unix(), EstLowSec: 60, EstHighSec: 180,
		Stage: db.SchemaStageCheckpoint, Done: 1, StageAt: time.Now().Unix()}
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, rec); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	v := h.schemaView(user.RoleSuperadmin, i18n.LangJA)
	if v == nil || v.Phase != db.SchemaStageCheckpoint || v.CanCancel || v.StopHint != "" ||
		v.CancelNote != i18n.T(i18n.LangJA, "schema_update.cancel_note_ckpt") {
		t.Fatalf("view at the checkpoint = %+v", v)
	}
	want := []StepBar{{db.SchemaStageIndex, 100, false, false}, {db.SchemaStageCheckpoint, 100, true, true}, {db.SchemaStageFinish, 0, false, false}}
	if fmt.Sprint(v.Bars) != fmt.Sprint(want) {
		t.Errorf("bars = %+v, want %+v", v.Bars, want)
	}
	if _, err := h.schemaCancel(); err != errSchemaCommitted {
		t.Errorf("cancel at the checkpoint: %v, want errSchemaCommitted", err)
	}

	// After it: only the statistics are given up.  A run this daemon cannot
	// signal gets the way to stop it where it runs.
	rec.Stage = db.SchemaStageFinish
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, rec); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	v = h.schemaView(user.RoleSuperadmin, i18n.LangJA)
	if v == nil || v.Phase != db.SchemaStageFinish || v.Cancellable ||
		v.StopNote != i18n.Tf(i18n.LangJA, "schema_update.stop_hint_shell", os.Getpid())+i18n.T(i18n.LangJA, "schema_update.cancel_note_finish") {
		t.Errorf("view at the finish = %+v", v)
	}
}

// TestSchemaRunKilled: a run that dies without a word -- killed, out of
// memory -- leaves a record that says "running".  Its process is gone, so the
// daemon must not believe it: the writes are released and the notice offers
// the update again, saying the last attempt was interrupted.
func TestSchemaRunKilled(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 30*time.Second)
	h.SchemaRefresh(context.Background())
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("run: %d %v", code, body)
	}
	waitForRecord(t, h)
	h.schema.mu.Lock()
	child := h.schema.child
	h.schema.mu.Unlock()
	if child == nil {
		t.Fatal("no child process")
	}
	_ = child.Process.Kill()
	waitFor(t, "the daemon to see the run is gone", 10*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return !running && !h.DB.WritesHeld()
	})
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "failed" || !v.CanRun || !strings.Contains(v.Err, "interrupted") {
		t.Fatalf("view after the run was killed = %+v, want failed (interrupted) and runnable again", v)
	}
	// The database is whole: the update can be run again, to the end.
	helperCommand(h, 0)
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("run after the killed one: %d %v", code, body)
	}
	waitFor(t, "the second run to end", 15*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		n, running := h.SchemaWaiting()
		return n == 0 && !running
	})
	if !indexThere(t, h) {
		t.Fatal("index not built by the run after the killed one")
	}
}

// pagesWithTheHeader are admin pages, each rendered by its own template.  The
// notice is part of the header they all include; none of them lists it.
func pagesWithTheHeader(h *Handler) map[string]http.HandlerFunc {
	if h.BanMgr == nil {
		h.BanMgr = ban.New(h.DB, "", time.Hour) // the bans page lists from it
	}
	return map[string]http.HandlerFunc{
		"/unmask/admin/":          h.AdminTopOverview,
		"/unmask/admin/hunt/":     h.AdminHuntIndex,
		"/unmask/admin/stats/":    h.AdminStats,
		"/unmask/admin/bans/":     h.AdminBansIndex,
		"/unmask/admin/settings/": h.AdminSettingsIndex,
		"/unmask/admin/audit/":    h.AdminAuditIndex,
		"/unmask/admin/users/":    h.AdminUsersIndex,
	}
}

func renderAs(t *testing.T, fn http.HandlerFunc, path, role, lang string) string {
	t.Helper()
	req := asRole(httptest.NewRequest(http.MethodGet, path, nil), role)
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: lang})
	rr := httptest.NewRecorder()
	fn(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("%s as %s: status %d", path, role, rr.Code)
	}
	body := rr.Body.String()
	// A template that fails part way still answers 200, with the page cut
	// short: the closing tag is what says it rendered to the end.
	if !strings.Contains(body, "</html>") {
		t.Fatalf("%s as %s: the page is cut short (no </html>): a template error", path, role)
	}
	return body
}

// TestSchemaNoticeOnEveryPage: the notice is where the operator is, whichever
// page that is, and says what waits in their language.  Nothing of it is on a
// page when nothing waits.
func TestSchemaNoticeOnEveryPage(t *testing.T) {
	h := schemaHandler(t, 200, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())

	for path, fn := range pagesWithTheHeader(h) {
		super := renderAs(t, fn, path, user.RoleSuperadmin, "en")
		if !strings.Contains(super, `id="schup"`) || !strings.Contains(super, `data-state="pending"`) {
			t.Errorf("%s: the notice is missing", path)
			continue
		}
		if !strings.Contains(super, "A database update is waiting") || !strings.Contains(super, `id="schup-run"`) {
			t.Errorf("%s: superadmin: no message or no run button", path)
		}
		if strings.Contains(super, "schema_update.") {
			t.Errorf("%s: a raw translation key is on the page", path)
		}
		if !strings.Contains(super, `data-api="/unmask/admin/api/schema-update"`) {
			t.Errorf("%s: the notice does not know where its API is", path)
		}
	}

	viewer := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "en")
	if !strings.Contains(viewer, "A database update is waiting") {
		t.Error("viewer: the notice is for everyone who signs in")
	}
	if strings.Contains(viewer, `id="schup-run"`) {
		t.Error("viewer: the run button is the superadmin's")
	}
	if !strings.Contains(viewer, "A superadmin can run it.") {
		t.Error("viewer: the notice must say who can act on it")
	}

	ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja")
	if !strings.Contains(ja, "データベースの更新があります") || !strings.Contains(ja, "今すぐ実行") {
		t.Error("ja: the notice is not in Japanese")
	}

	// Applied: the notice of something waiting is gone from every page.
	if _, err := db.ApplySchemaUpdate(context.Background(), h.DB, db.SchemaUpdateOptions{Host: h.HostID, By: "cli"}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, `data-state="pending"`) || strings.Contains(body, `id="schup-run"`) {
			t.Errorf("%s: still offers the update after it was applied", path)
		}
	}
}

// A change to the database that this version needs, and that the daemon could
// not make when it started: only the log and `unmask doctor` said so, while
// signing in or a page failed over the column that was not there.  It stands
// at the top of every page, with the button that applies it -- unless the
// daemon is still to try again by itself.
func TestSchemaNoticeOfAChangeThisVersionNeeds(t *testing.T) {
	h := schemaHandler(t, 50, 0)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	// 0056 adds the column a sign-in reads.
	if _, err := h.DB.Exec(`DELETE FROM schema_migrations WHERE version = 56`); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "pending" || !v.Required || v.Count != 1 || !v.CanRun {
		t.Fatalf("the view of a change that is not applied: %+v", v)
	}
	if n, going := h.SchemaWaiting(); n != 1 || going {
		t.Errorf("SchemaWaiting = (%d, %v), want the one: /metrics counts it", n, going)
	}
	const says = "A database change this version needs is not applied yet"
	page := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if !strings.Contains(page, says) || !strings.Contains(page, `class="schup schup-failed"`) || !strings.Contains(page, `id="schup-run"`) || !strings.Contains(page, `<code class="cmd">sudo unmask migrate</code>`) {
		t.Errorf("the page does not say what is missing, or how to apply it")
	}
	if strings.Contains(page, "no time") || strings.Contains(page, "A database update is waiting") {
		t.Error("the page words it as an update that can wait")
	}
	viewer := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "en")
	if !strings.Contains(viewer, says) || !strings.Contains(viewer, "A superadmin can run it.") || strings.Contains(viewer, "sudo unmask migrate") {
		t.Error("a viewer is not told, or is told what only a superadmin can do")
	}
	if ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja"); !strings.Contains(ja, "この版に必要なデータベースの更新が、まだ適用されていません") {
		t.Error("ja: the notice is not in Japanese")
	}

	// The daemon still tries by itself (another process held the database).
	h.RetryStartMigrations(func() error { return nil })
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v != nil {
		t.Errorf("the daemon is to try again, and the page asks the operator: %+v", v)
	}
	if err := h.schemaReserve(); !errors.Is(err, errSchemaNothing) {
		t.Errorf("a run beside the daemon's own try: %v", err)
	}
	h.RetryStartMigrations(nil)

	// A run that failed says why, in the one line that says it.
	failed := db.SchemaUpdateRecord{State: db.SchemaUpdateFailed, By: "root", EndedAt: time.Now().Unix(),
		Err: "apply 0056_user_session_stamp: disk full\n" + db.StatementMark + "\nALTER TABLE unmask_user ADD COLUMN x"}
	if err := h.DB.SaveMaintState(context.Background(), db.MaintSchemaUpdate, failed); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v == nil || v.State != "failed" || !v.Required || v.Err != "apply 0056_user_session_stamp: disk full" {
		t.Errorf("after a run that failed: %+v", v)
	}

	// The button may start a run, and once that has applied it nothing is said.
	if err := h.schemaReserve(); err != nil {
		t.Errorf("the button is refused: %v", err)
	}
	h.schema.starting = false
	if _, err := db.ApplySchemaUpdate(context.Background(), h.DB, db.SchemaUpdateOptions{Host: h.HostID, By: "cli"}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v != nil && v.State == "pending" {
		t.Errorf("applied, and still asked for: %+v", v)
	}
}

// TestNoNoticeOnAnOrdinaryInstall: an install with nothing waiting renders
// none of the notice -- not its markup, not its script.
func TestNoNoticeOnAnOrdinaryInstall(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	h.SchemaRefresh(context.Background())
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "schup") {
			t.Errorf("%s: carries the schema update notice with nothing waiting", path)
		}
	}
}

// TestChangesWaitWhileWritesAreHeld: a schema update holds the write lock.
// A change made in the admin UI would wait out the busy timeout and fail with
// a driver error; it is answered at once instead, with what is going on --
// JSON for the API, a page for a form.  Reading is not affected, and the
// request that stops the update goes through.
func TestChangesWaitWhileWritesAreHeld(t *testing.T) {
	for _, base := range []string{"/unmask", "/unmask/"} {
		t.Run("base "+base, func(t *testing.T) { changesWaitWhileWritesAreHeld(t, base) })
	}
}

func changesWaitWhileWritesAreHeld(t *testing.T, basePath string) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = basePath
	h.SetSettings(s)
	reached := 0
	next := func(w http.ResponseWriter, r *http.Request) { reached++; w.WriteHeader(http.StatusNoContent) }

	do := func(method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "127.0.0.1:5555"
		session := issueSessionCookie(h.adminSecret(), "/unmask", 1, "superadmin", false, false, stampOf(t, h, 1))
		r.AddCookie(session)
		r.Header.Set("X-CSRF-Token", csrfTokenFor(h.adminSecret(), session.Value))
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AuthMiddleware(next)(rr, r)
		return rr
	}

	// Not held: everything goes through.
	if rr := do(http.MethodPost, "/unmask/admin/users/save"); rr.Code != http.StatusNoContent {
		t.Fatalf("writes not held: POST answered %d", rr.Code)
	}

	h.DB.HoldWrites(true)
	defer h.DB.HoldWrites(false)
	reached = 0

	// What writes to the database itself waits, and says why.
	rr := do(http.MethodPost, "/unmask/admin/users/save")
	if rr.Code != http.StatusServiceUnavailable || reached != 0 {
		t.Fatalf("a user save while writes are held: %d (handler reached %d times), want 503 and the handler untouched", rr.Code, reached)
	}
	if !strings.Contains(rr.Body.String(), "The database is being updated") || !strings.Contains(rr.Body.String(), `href="/unmask/admin/"`) {
		t.Errorf("the page does not say what is going on or offer a way back: %s", rr.Body.String())
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("no Retry-After")
	}
	for _, p := range []string{"/unmask/admin/profile/save", "/unmask/admin/advisor/dismiss", "/unmask/admin/advisor/undismiss", "/unmask/admin/advisor/ai-run", "/unmask/admin/ask/clear", "/unmask/admin/ask/delete"} {
		reached = 0
		if rr := do(http.MethodPost, p); rr.Code != http.StatusServiceUnavailable || reached != 0 {
			t.Errorf("POST %s while writes are held: %d (reached %d), want 503", p, rr.Code, reached)
		}
	}
	// An API path is answered in JSON.
	rr = httptest.NewRecorder()
	h.respondWritesHeld(rr, httptest.NewRequest(http.MethodPost, "/unmask/admin/api/x", nil))
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("an API post while writes are held: %d %s", rr.Code, rr.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["error"] != "schema_update_running" || body["message"] == "" {
		t.Errorf("API body = %s", rr.Body.String())
	}

	// What writes only an audit row -- kept until the lock is free -- goes
	// through: the settings above all, where an attack is answered; and the
	// bans, kept the same way (the page refuses an edit itself); the hunt
	// page's rules; the map's position; a question to the AI; the hosts.
	for _, c := range []struct{ method, path string }{
		{http.MethodGet, "/unmask/admin/"},
		{http.MethodGet, "/unmask/admin/api/schema-update"},
		{http.MethodPost, "/unmask/admin/api/schema-update/cancel"},
		{http.MethodPost, "/unmask/admin/bans/save"},
		{http.MethodPost, "/unmask/admin/hunt/action"},
		{http.MethodPost, "/unmask/admin/api/map-location"},
		{http.MethodPost, "/unmask/admin/api/hosts/toggle"},
		{http.MethodPost, "/unmask/admin/api/sites/promote"},
		{http.MethodPost, "/unmask/admin/ask/send"},
		{http.MethodPost, "/unmask/admin/notices/panel"},
		{http.MethodPost, "/unmask/admin/settings/save"},
		{http.MethodPost, "/unmask/admin/settings/branding/site/save"},
		{http.MethodPost, "/unmask/admin/settings/snapshot"},
		{http.MethodPost, "/unmask/admin/upgrade-review/apply"},
		{http.MethodPost, "/unmask/admin/audit/restore"},
		{http.MethodPost, "/unmask/admin/api/notify/test"},
		{http.MethodPost, "/unmask/admin/api/iprange/sync"},
		{http.MethodPost, "/unmask/admin/api/community-bans/vote"},
		{http.MethodDelete, "/unmask/admin/api/community-bans/vote/7"},
	} {
		reached = 0
		if rr := do(c.method, c.path); rr.Code != http.StatusNoContent || reached != 1 {
			t.Errorf("%s %s while writes are held: %d (handler reached %d times), want it to go through", c.method, c.path, rr.Code, reached)
		}
	}
}

// TestChallengeServesWhileTheWriteLockIsHeld: the promise the notice makes.
// A schema update holds SQLite's write lock for as long as the index build
// takes; the visitor's side of the daemon -- the challenge page, its beacons,
// the verification that issues the cookie, the credential check -- has to
// go on answering at its usual speed.  One write on any of those paths would
// wait out the busy timeout, five seconds a request, and then fail.
//
// The lock here is a real one, taken on another connection the way the
// update's process takes it.
func TestChallengeServesWhileTheWriteLockIsHeld(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Secret.CaptchaSecretBase = "test-base"
	s.Challenge.Default.PowCookieValidSeconds = 86400 * 7
	s.Challenge.Default.DebugRateLimitPer5Min = 100
	s.Challenge.Default.CaptchaProvider.Provider = "builtin"
	s.Challenge.Default.CaptchaProvider.BuiltinScoreThreshold = 0.5
	h.SetSettings(s)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), time.Hour)
	fl := events.StartFlusher(h.DB, 10, 50)
	t.Cleanup(func() { events.StopFlusher(); _ = fl })

	ctx := context.Background()
	lock, err := h.DB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	released := false
	release := func() {
		if !released {
			released = true
			_, _ = lock.ExecContext(ctx, "ROLLBACK")
			_ = lock.Close()
		}
	}
	defer release()
	h.DB.HoldWrites(true)
	defer h.DB.HoldWrites(false)

	const ip = "198.51.100.7"
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	// What a wait for the lock costs is the busy timeout, five seconds a
	// request, on top of the path's own time.  A path without one answers in
	// milliseconds -- except that a handler compresses the page's script once,
	// on its first page, and under the race detector on a loaded machine that
	// alone took over two seconds.  The limit sits above that, so the test
	// says "waited for the lock" and not "the machine was busy".
	const limit = 4 * time.Second
	within := func(name string, fn func() int) int {
		t.Helper()
		t0 := time.Now()
		code := fn()
		if took := time.Since(t0); took > limit {
			t.Errorf("%s took %v with the write lock held (limit %v): something on this path waits for the lock", name, took, limit)
		}
		return code
	}
	req := func(method, path, body string) *http.Request {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("X-Real-IP", ip)
		r.Header.Set("User-Agent", ua)
		r.Header.Set("X-Client-JA4", "t13d1517h2_aaa_bbb")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		return r
	}

	// The challenge page.
	var page string
	code := within("the challenge page", func() int {
		rr := httptest.NewRecorder()
		h.ServeChallengeOrJSON(rr, req(http.MethodGet, "/unmask/challenge/?u=%2F", ""))
		page = rr.Body.String()
		return rr.Code
	})
	if code != http.StatusOK && code != http.StatusForbidden {
		t.Fatalf("the challenge page answered %d", code)
	}
	if !strings.Contains(page, "<html") {
		t.Fatalf("the challenge page is not a page: %.200s", page)
	}

	// Its beacons.
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	for _, phase := range []string{"load", "pow_pass"} {
		if code := within("the "+phase+" beacon", func() int {
			rr := httptest.NewRecorder()
			h.DebugBeacon(rr, req(http.MethodPost, "/unmask/api/debug", `{"phase":"`+phase+`","flags":3,"reload_count":0,"ua":"x","bt":"`+bt+`"}`))
			return rr.Code
		}); code != http.StatusOK {
			t.Errorf("the %s beacon answered %d", phase, code)
		}
	}

	// The verification that issues the cookie.
	ct := agedCT("test-base", ip)
	var cookie string
	if code := within("the verification", func() int {
		rr := httptest.NewRecorder()
		h.VerifyJSON(rr, req(http.MethodPost, "/unmask/api/verify",
			`{"token":"x","ct":"`+ct+`","sig":{"hasMouseEvents":true,"clickAt":3000,"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]],"windowSize":[1280,800]}}`))
		for _, c := range rr.Result().Cookies() {
			if c.Name == "_bv" {
				cookie = c.Value
			}
		}
		return rr.Code
	}); code != http.StatusOK {
		t.Errorf("the verification answered %d", code)
	}
	if cookie == "" {
		t.Error("no _bv cookie: a visitor who passes during the update would be challenged again")
	}

	// The credential check, as an nginx asks it that still runs the
	// configuration of 0.1.64.
	within("the credential check", func() int {
		r := req(http.MethodGet, "/unmask/api/check", "")
		r.RemoteAddr = "127.0.0.1:5555"
		r.Header.Set("X-Original-URI", "/")
		r.Header.Set("X-Original-Host", "example.com")
		r.Header.Set("X-Banned", "0")
		r.Header.Set("Signature-Input", `sig1=("@authority");tag="web-bot-auth"`)
		rr := httptest.NewRecorder()
		h.CredentialCheck(rr, r)
		return rr.Code
	})

	// An automatic ban (a honeypot hit) is kept, not thrown at the lock.
	within("an automatic ban", func() int {
		h.BanMgr.AddWithSourceAction(ctx, "203.0.113.50", "", ban.SourceHoneypot, "trap", "", "deny")
		return 0
	})

	// Nothing of the above reached the table while the lock was held ...
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event`).Scan(&n); err != nil {
		t.Fatalf("reading during the hold: %v", err)
	}
	if n != 0 {
		t.Errorf("%d events were written against the held lock", n)
	}
	// ... and all of it does once the lock is free.
	release()
	h.DB.HoldWrites(false)
	waitFor(t, "the events recorded during the hold", 10*time.Second, func() bool {
		var n int
		_ = h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event`).Scan(&n)
		return n >= 3
	})
}

// TestSchemaNoticeWhileRunning: what the page carries while the update runs --
// the state, the place the elapsed time is written into, and the cancel button
// for the one who may press it.
func TestSchemaNoticeWhileRunning(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 30*time.Second)
	h.SchemaRefresh(context.Background())
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("run: %d %v", code, body)
	}
	defer func() { _, _ = h.schemaCancel() }()
	waitForRecord(t, h)

	super := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	for _, want := range []string{`data-state="running"`, `id="schup-elapsed"`, `id="schup-cancel"`, "Updating the database.", "The challenge is working."} {
		if !strings.Contains(super, want) {
			t.Errorf("superadmin, running: the page lacks %q", want)
		}
	}
	if strings.Contains(super, `id="schup-run"`) {
		t.Error("the run button is on the page while the update runs")
	}
	viewer := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "ja")
	if !strings.Contains(viewer, `data-state="running"`) || !strings.Contains(viewer, "データベースを更新しています") {
		t.Error("viewer, running: the notice is missing")
	}
	if strings.Contains(viewer, `id="schup-cancel"`) {
		t.Error("viewer: the cancel button is the superadmin's")
	}

	// The status the page polls.
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/api/schema-update", nil), user.RoleViewer)
	rr := httptest.NewRecorder()
	h.AdminSchemaUpdateStatus(rr, req)
	var v SchemaUpdateView
	if err := json.Unmarshal(rr.Body.Bytes(), &v); err != nil || v.State != "running" || v.StartedAt == 0 || v.Now == 0 {
		t.Errorf("status while running = %s (%v)", rr.Body.String(), err)
	}

	if code, body := postJSON(t, h.AdminSchemaUpdateCancel, "/unmask/admin/api/schema-update/cancel", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("cancel: %d %v", code, body)
	}
	waitFor(t, "the run to stop", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		_, running := h.SchemaWaiting()
		return !running
	})
	after := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if !strings.Contains(after, `data-state="pending"`) || !strings.Contains(after, "The last update was cancelled.") || !strings.Contains(after, `id="schup-run"`) {
		t.Error("after a cancel the page must offer the update again and say the last one was cancelled")
	}
	// With nothing to show the status says so, and nothing else.
	if _, err := db.ApplySchemaUpdate(context.Background(), h.DB, db.SchemaUpdateOptions{Host: h.HostID, By: "cli"}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if _, err := h.DB.Exec(`DELETE FROM unmask_maint_state WHERE name = 'schema_update'`); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	rr = httptest.NewRecorder()
	h.AdminSchemaUpdateStatus(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/api/schema-update", nil), user.RoleViewer))
	var none map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &none); err != nil || none["state"] != "none" {
		t.Errorf("status with nothing to show = %s", rr.Body.String())
	}
}

// TestSchemaNoticeWordsFollowTheDatabase: the notice says what waits only
// where something does.  On SQLite the run holds the write lock, so the page
// warns that saving settings has to wait; MariaDB builds the index online, and
// the same warning there would be untrue -- it would have an operator plan a
// maintenance window for an update that stops nothing.
func TestSchemaNoticeWordsFollowTheDatabase(t *testing.T) {
	h := schemaHandler(t, 200, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "pending" {
		t.Fatalf("view = %+v, want the update pending", v)
	}
	if !v.HoldsWrites {
		t.Fatal("SQLite: the run holds the write lock, and the view must say so")
	}
	onSQLite := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if !strings.Contains(onSQLite, "Settings can be saved and bans placed or lifted as usual") || !strings.Contains(onSQLite, "such as users, wait until it has finished") {
		t.Error("SQLite: the notice must say what waits (the rows of the database) and what does not (settings, bans)")
	}
	if !strings.Contains(onSQLite, `id="schup-run-dialog"`) || !strings.Contains(onSQLite, "so do saving settings and placing or lifting bans. Changes that rewrite rows of the database, such as users, wait until it has finished") {
		t.Error("SQLite: the confirmation must say what cannot be changed during the run")
	}

	tmpl, err := loadDashboardTemplate()
	if err != nil {
		t.Fatal(err)
	}
	render := func(v SchemaUpdateView, lang i18n.Lang) string {
		t.Helper()
		var b strings.Builder
		if err := tmpl.ExecuteTemplate(&b, "schema_update_notice", map[string]any{
			"SchemaUpdate": &v, "Lang": lang, "BasePath": "/unmask",
		}); err != nil {
			t.Fatalf("render the notice: %v", err)
		}
		return b.String()
	}
	for _, c := range []struct {
		lang   i18n.Lang
		state  string
		want   []string
		absent []string
	}{
		{i18n.LangEN, "pending",
			[]string{"A database update is waiting", "and so do changes such as saving settings", `id="schup-run-dialog"`, "Start the database update?"},
			[]string{"wait until", "recorded afterwards", "cannot be changed"}},
		{i18n.LangEN, "running",
			[]string{"Updating the database", "go through as usual"},
			[]string{"wait until"}},
		{i18n.LangJA, "pending",
			[]string{"データベースの更新があります", "そのまま行えます", `id="schup-run-dialog"`, "データベースを更新しますか?"},
			[]string{"完了まで待ちます", "完了後に記録", "編集ができません"}},
		{i18n.LangJA, "running",
			[]string{"データベースを更新しています", "そのまま行えます"},
			[]string{"完了までお待ちください"}},
	} {
		online := *v
		online.HoldsWrites = false
		online.State = c.state
		if c.state == "running" {
			online.CanRun, online.StartedAt = false, online.Now-5
		}
		online.Est = estimateText(c.lang, 20*time.Second, 40*time.Second)
		out := render(online, c.lang)
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("online, %s, %s: the notice lacks %q", c.lang, c.state, w)
			}
		}
		for _, a := range c.absent {
			if strings.Contains(out, a) {
				t.Errorf("online, %s, %s: the notice says %q, which is not so on a database that builds online", c.lang, c.state, a)
			}
		}
		if strings.Contains(out, "schema_update.") {
			t.Errorf("online, %s, %s: a raw translation key is in the notice", c.lang, c.state)
		}
	}
}

// TestQuickRunFromTheButtonIsAnswered: an update started with the button is
// answered with "finished" however quick it was.  A run under a second used to
// be no news at all -- right for a new install's first migrate from a shell,
// wrong for the administrator who pressed the button and saw the notice
// vanish with nothing in its place (a fast machine builds a small table's
// index in less than that).
func TestQuickRunFromTheButtonIsAnswered(t *testing.T) {
	h := schemaHandler(t, 50, 0)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	quick := func(by string) db.SchemaUpdateRecord {
		now := time.Now().Unix()
		return db.SchemaUpdateRecord{
			State: db.SchemaUpdateDone, Items: []string{"0032_event_ja4_index"}, Host: h.HostID, By: by,
			StartedAt: now, EndedAt: now, Seconds: 0.3,
		}
	}
	ctx := context.Background()

	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, quick("alice")); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "done" {
		t.Fatalf("view = %+v, want the finished notice for a run started with the button", v)
	}
	if v.Took != "under 1 s" {
		t.Errorf("took = %q, want it worded (not \"0 s\")", v.Took)
	}
	if ja := h.schemaView(user.RoleSuperadmin, i18n.LangJA); ja == nil || ja.Took != "1 秒未満" {
		t.Errorf("ja view = %+v", ja)
	}
	body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if !strings.Contains(body, "The database update finished (under 1 s).") || !strings.Contains(body, `id="schup-dismiss"`) {
		t.Error("the page does not say that the update finished")
	}

	// From a shell, a run that took no time is a new install's first migrate.
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, quick(db.SchemaUpdateByCLI)); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v != nil {
		t.Errorf("view = %+v, want nothing for a quick run from a shell", v)
	}
}

// TestRunRecordedUnderAnEarlierHostID: a container's host id is its
// container's, new on every re-create, so a run cut short by `docker compose
// up` leaves a record that says "running" under an id this node no longer
// has.  Judged by its age, as it once was, that record held the new daemon's
// writes for an hour and refused every run.  What decides is the run's lock:
// free, the record is stale; held (a run in a sibling container on the same
// files), a run is going.
func TestRunRecordedUnderAnEarlierHostID(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stale := db.SchemaUpdateRecord{
		State: db.SchemaUpdateRunning, Host: "0123456789ab", PID: 57, By: "alice",
		Items:     []string{"0032_event_ja4_index", "0033_event_ja4_index_order"},
		StartedAt: time.Now().Add(-3 * time.Minute).Unix(), EstLowSec: 60, EstHighSec: 180,
	}
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, stale); err != nil {
		t.Fatal(err)
	}

	h.SchemaRefresh(ctx)
	if h.DB.WritesHeld() {
		t.Fatal("writes are held for a run that no process is running")
	}
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "failed" || !v.CanRun || !strings.Contains(v.Err, "interrupted") {
		t.Fatalf("view = %+v, want the update offered again, the last attempt interrupted", v)
	}

	// A run in a sibling container, on the same database: it holds the lock.
	lock, err := h.DB.LockSchemaRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	if !h.DB.WritesHeld() {
		t.Error("a run holding its lock under another host id: writes are not held")
	}
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v == nil || v.State != "running" || v.CanCancel {
		t.Errorf("view while the lock is held = %+v, want running, not ours to cancel", v)
	}
	lock.Release()
	h.SchemaRefresh(ctx)
	if h.DB.WritesHeld() {
		t.Error("the lock is free again and writes are still held")
	}

	// And the update can be run: the stale record does not refuse it.
	if _, err := db.ApplySchemaUpdate(ctx, h.DB, db.SchemaUpdateOptions{Host: h.HostID, By: "cli"}); err != nil {
		t.Fatalf("a run after the stale record: %v", err)
	}
	if !indexThere(t, h) {
		t.Error("index not built")
	}
}

// TestQuickRunFromAShellBringsTheHintsBack: a run from a shell that is over
// before the daemon's watch sees it going (a small table builds in less than
// its two seconds) still has the daemon re-read its index list -- the hints
// that name the new index were otherwise off until the next restart.
func TestQuickRunFromAShellBringsTheHintsBack(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(context.Background())
	if h.DB.EventJA4IndexHint() != "" {
		t.Fatal("a hint for an index that is not there")
	}
	// The run, in full, between two looks of the daemon -- in a process of
	// its own, as `unmask migrate` is: its own handle on the database file.
	other, err := db.Open(h.cfg().DB)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := db.ApplySchemaUpdate(context.Background(), other, db.SchemaUpdateOptions{Host: h.HostID, By: "cli"}); err != nil {
		t.Fatal(err)
	}
	if !indexThere(t, h) {
		t.Fatal("the run did not build the index")
	}
	h.SchemaRefresh(context.Background())
	if h.DB.EventJA4IndexHint() == "" {
		t.Error("the daemon did not take the new index into its hints after a run it never saw going")
	}
}

// TestSchemaNoticeSaysWhatTheRunIsDoing: the notice used to say only "updating
// the database" and how long it had been at it -- over twenty minutes after an
// index built in under half a minute, with nothing to tell a stuck run from
// one at work (2026-10-06).  It says
// now which migration is being built and how far through the list, what
// follows the builds, how many events wait in memory against the limit, and
// when the run has gone past its estimate.
func TestSchemaNoticeSaysWhatTheRunIsDoing(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	lock, err := h.DB.LockSchemaRun(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	rec := db.SchemaUpdateRecord{
		State: db.SchemaUpdateRunning, Host: "elsewhere", PID: 57, By: "cli",
		Items:     []string{"0032_event_ja4_index", "0033_event_ja4_index_order"},
		StartedAt: time.Now().Add(-time.Minute).Unix(), EstLowSec: 60, EstHighSec: 180,
		Stage: db.SchemaStageIndex, Current: "0033_event_ja4_index_order", Done: 1, StageAt: time.Now().Unix(),
	}
	save := func() {
		t.Helper()
		if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, rec); err != nil {
			t.Fatal(err)
		}
		h.SchemaRefresh(ctx)
	}
	save()

	v := h.schemaView(user.RoleViewer, i18n.LangEN)
	if v == nil || v.State != "running" {
		t.Fatalf("view = %+v, want running", v)
	}
	if v.Stage != "Building 0033_event_ja4_index_order (2 of 2)." || v.Over {
		t.Errorf("stage %q over %v, want the second build and within the estimate", v.Stage, v.Over)
	}
	if v.HeldLimit != db.HeldEventsLimit() || v.HeldLimit == 0 {
		t.Errorf("held limit = %d, want %d", v.HeldLimit, db.HeldEventsLimit())
	}
	page := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "ja")
	for _, want := range []string{
		"0033_event_ja4_index_order の index を作成しています (2 / 2)。",
		`id="schup-held"`, i18n.Tf(i18n.LangJA, "vacuum.held_now", "0", commaInt(db.HeldEventsLimit())),
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the notice lacks %q", want)
		}
	}
	if !strings.Contains(page, `id="schup-over" hidden`) {
		t.Error("the over-estimate line shows within the estimate")
	}

	// Past the long end of the estimate, on what follows the builds.
	rec.StartedAt = time.Now().Add(-4 * time.Minute).Unix()
	rec.Stage, rec.Current, rec.Done = db.SchemaStageFinish, "", 2
	save()
	v = h.schemaView(user.RoleViewer, i18n.LangEN)
	if v.Stage != "The index is built; finishing up." || !v.Over {
		t.Errorf("stage %q over %v, want finishing and over the estimate", v.Stage, v.Over)
	}
	page = renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "en")
	if !strings.Contains(page, "It is taking longer than the estimate") || strings.Contains(page, `id="schup-over" hidden`) {
		t.Error("the over-estimate line is not shown past the estimate")
	}

	// The status the page polls carries the same.
	rr := httptest.NewRecorder()
	h.AdminSchemaUpdateStatus(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/api/schema-update", nil), user.RoleViewer))
	var got SchemaUpdateView
	if err := json.Unmarshal(rr.Body.Bytes(), &got); err != nil || got.Stage == "" || !got.Over || got.HeldLimit == 0 {
		t.Errorf("status = %s (%v), want stage, over and the held limit", rr.Body.String(), err)
	}

	// A record from a version that kept no stage: the notice is as before.
	rec.Stage = ""
	save()
	if v := h.schemaView(user.RoleViewer, i18n.LangEN); v.Stage != "" {
		t.Errorf("stage from a record without one = %q", v.Stage)
	}
	page = renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, "en")
	if !strings.Contains(page, `id="schup-stage" hidden`) {
		t.Error("an empty stage line is shown")
	}
}

func commaInt(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

// TestRunThatFinishedWithoutItsEndIsNoNews: up to 0.1.49 a run whose work
// after the builds outlasted the end record's deadline stayed on record as
// running after it had finished (2026-10-06).  Its lock is free, so nothing
// believes it is going; but once another update waited, the notice called it
// interrupted -- for good, since only a run rewrites the record.  A run whose
// migrations are all applied finished, and is no news; one whose migrations
// still wait was killed, and is said so.
func TestRunThatFinishedWithoutItsEndIsNoNews(t *testing.T) {
	h := schemaHandler(t, 300, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	stale := db.SchemaUpdateRecord{
		State: db.SchemaUpdateRunning, Host: "test-host", PID: 140890, By: "cli",
		Items:     []string{"0031_maint_state"}, // applied: the run finished
		StartedAt: time.Now().Add(-48 * time.Hour).Unix(), EstLowSec: 37, EstHighSec: 113,
	}
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, stale); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "pending" || v.Err != "" || !v.CanRun {
		t.Fatalf("view = %+v, want the waiting update offered, with no word of the finished run", v)
	}
	if h.DB.WritesHeld() {
		t.Error("writes are held for a run that ended")
	}

	// The same record naming a migration that still waits: that run died.
	stale.Items = []string{"0032_event_ja4_index", "0033_event_ja4_index_order"}
	if err := h.DB.SaveMaintState(ctx, db.MaintSchemaUpdate, stale); err != nil {
		t.Fatal(err)
	}
	h.SchemaRefresh(ctx)
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v == nil || v.State != "failed" || !strings.Contains(v.Err, "interrupted") {
		t.Errorf("view = %+v, want the last attempt reported interrupted", v)
	}
}

// TestLowPriorityArgv: the run's child goes behind the daemon's own work
// through nice and ionice when the system has them, and runs as it is when it
// does not.
func TestLowPriorityArgv(t *testing.T) {
	both := func(name string) (string, error) { return "/usr/bin/" + name, nil }
	exe, args := lowPriority("/usr/sbin/unmask", []string{"migrate", "-by", "x"}, both)
	if got := exe + " " + strings.Join(args, " "); got != "/usr/bin/nice -n 10 /usr/bin/ionice -c 2 -n 7 /usr/sbin/unmask migrate -by x" {
		t.Errorf("argv = %q", got)
	}
	none := func(string) (string, error) { return "", exec.ErrNotFound }
	if exe, args := lowPriority("/usr/sbin/unmask", []string{"migrate"}, none); exe != "/usr/sbin/unmask" || strings.Join(args, " ") != "migrate" {
		t.Errorf("without nice and ionice: %q %q", exe, args)
	}
	niceOnly := func(name string) (string, error) {
		if name == "nice" {
			return "/bin/nice", nil
		}
		return "", exec.ErrNotFound
	}
	if exe, args := lowPriority("/usr/sbin/unmask", []string{"migrate"}, niceOnly); exe != "/bin/nice" || strings.Join(args, " ") != "-n 10 /usr/sbin/unmask migrate" {
		t.Errorf("with nice alone: %q %q", exe, args)
	}
}

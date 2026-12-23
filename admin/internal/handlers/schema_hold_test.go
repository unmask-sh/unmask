package handlers

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// underALockWait is less than the one busy timeout (5 s) a write under the
// lock waits out, and enough for what else is timed with it: checking a
// password alone takes a second or two on a loaded host.
const underALockWait = 4 * time.Second

// holdTheWriteLock takes SQLite's write lock the way a schema update's index
// build does, and holds the daemon's writers as the daemon does when it sees
// one.  The returned function lets both go.
func holdTheWriteLock(t *testing.T, h *Handler) (release func()) {
	t.Helper()
	ctx := context.Background()
	lock, err := h.DB.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lock.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	h.DB.HoldWrites(true)
	var once sync.Once
	release = func() {
		once.Do(func() {
			h.DB.HoldWrites(false)
			_, _ = lock.ExecContext(ctx, "ROLLBACK")
			_ = lock.Close()
		})
	}
	t.Cleanup(release)
	return release
}

// TestSignInDuringAHold: signing in writes the last-login time and an audit
// row.  Under a schema update's lock each used to wait out the busy timeout
// -- ten seconds to sign in, and the audit row lost -- which is when an
// operator signs in to watch the update, or to answer an attack.  They wait
// in memory now, and are written when the lock is free.
func TestSignInDuringAHold(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	ctx := context.Background()
	if _, err := h.UserRepo.CreateWithProfile(ctx, "gina", "test-password-gina", "superadmin", "", false); err != nil {
		t.Fatal(err)
	}
	release := holdTheWriteLock(t, h)
	form := url.Values{"username": {"gina"}, "password": {"test-password-gina"}}
	req := loginRequest(h, form)
	rr := httptest.NewRecorder()
	t0 := time.Now()
	h.AdminLoginPost(rr, req)
	if took := time.Since(t0); took > underALockWait {
		t.Errorf("signing in took %v under the lock", took)
	}
	signedIn := false
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName && c.Value != "" {
			signedIn = true
		}
	}
	if !signedIn {
		t.Fatalf("no session under the lock (code %d)", rr.Code)
	}
	logins := func() int {
		var n int
		if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = 'login' AND username = 'gina'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := logins(); n != 0 {
		t.Fatalf("%d audit rows written under the lock", n)
	}
	release()
	h.UserRepo.FlushHeld(ctx)
	if n := logins(); n != 1 {
		t.Errorf("after the lock: %d login rows, want the one kept", n)
	}
	var last *time.Time
	if err := h.DB.QueryRow(`SELECT last_login FROM unmask_user WHERE username = 'gina'`).Scan(&last); err != nil || last == nil {
		t.Errorf("last_login not written after the lock (%v)", err)
	}
}

// TestBeaconLimitDuringAHold: the beacon's per-address limit counts the rows
// written, and under a hold nothing is written until the lock is free.  The
// beacons accepted meanwhile are counted in memory: one token no longer sends
// without limit, pushing visitors' own events out of the kept list.
func TestBeaconLimitDuringAHold(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Secret.CaptchaSecretBase = "test-base"
	s.Challenge.Default.DebugRateLimitPer5Min = 20
	h.SetSettings(s)
	// The daemon's flusher, which keeps what a hold does not let it write.
	events.StartFlusher(h.DB, 10, 50)
	t.Cleanup(events.StopFlusher)
	holdTheWriteLock(t, h)

	const ip = "198.51.100.9"
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	accepted, refused := 0, 0
	t0 := time.Now()
	for i := 0; i < 40; i++ {
		r := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(`{"phase":"load","flags":0,"reload_count":0,"ua":"x","bt":"`+bt+`"}`))
		r.Header.Set("X-Real-IP", ip)
		r.Header.Set("Content-Type", "application/json")
		rr := httptest.NewRecorder()
		h.DebugBeacon(rr, r)
		switch rr.Code {
		case http.StatusOK:
			accepted++
		case http.StatusTooManyRequests:
			refused++
		default:
			t.Fatalf("beacon %d answered %d: %s", i, rr.Code, rr.Body.String())
		}
	}
	if took := time.Since(t0); took > underALockWait {
		t.Errorf("40 beacons took %v under the lock", took)
	}
	if accepted != 20 || refused != 20 {
		t.Errorf("under the hold: %d accepted, %d refused; want the limit of 20 to hold", accepted, refused)
	}
}

// TestFailedStartIsShown: a run started with the button that ends before it
// can keep a record -- it cannot open the database, it finds another run --
// is answered with its own last words.  The notice used to return to
// "waiting" as if the button had never been pressed.  The statement an error
// quotes below the reason is not the reason.
func TestFailedStartIsShown(t *testing.T) {
	h := schemaHandler(t, 200, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	h.SchemaCommand = func(by string) (*exec.Cmd, error) {
		cmd := exec.Command("sh", "-c", `echo "2026/12/23 04:02:51 unmask: migrate: apply schema: permission denied
`+db.StatementMark+`
CREATE INDEX IF NOT EXISTS i
    ON t(a);" >&2; exit 1`)
		out := &logLines{prefix: "schema update: "}
		cmd.Stdout, cmd.Stderr = out, out
		return cmd, nil
	}
	h.SchemaRefresh(context.Background())
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("run: %d %v", code, body)
	}
	waitFor(t, "the run to be reaped", 10*time.Second, func() bool {
		h.schema.mu.Lock()
		defer h.schema.mu.Unlock()
		return h.schema.child == nil && h.schema.childPID == 0
	})
	v := h.schemaView(user.RoleSuperadmin, i18n.LangEN)
	if v == nil || v.State != "failed" || !strings.Contains(v.Err, "permission denied") || !v.CanRun {
		t.Fatalf("view after a start that failed = %+v, want failed with the run's own words, and a retry", v)
	}
	if v.Err != "apply schema: permission denied" {
		t.Errorf("the reason reads %q, want the line that says it, without its prefix", v.Err)
	}
	// A run that then gets as far as its record replaces the message.
	helperCommand(h, 0)
	if code, body := postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin); code != http.StatusOK {
		t.Fatalf("retry: %d %v", code, body)
	}
	waitFor(t, "the retry to end", 15*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		n, running := h.SchemaWaiting()
		return n == 0 && !running
	})
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v == nil || v.State != "done" {
		t.Errorf("after a retry that worked: %+v, want done", v)
	}
}

// TestDoublePressStartsOneRun: two presses of the button at once start one
// run, write one audit row, and tell the other that a run is going.
func TestDoublePressStartsOneRun(t *testing.T) {
	h := schemaHandler(t, 200, 0.001)
	if _, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()}); err != nil {
		t.Fatal(err)
	}
	helperCommand(h, 2*time.Second)
	h.SchemaRefresh(context.Background())
	var wg sync.WaitGroup
	codes := make([]int, 2)
	for i := range codes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			codes[i], _ = postJSON(t, h.AdminSchemaUpdateRun, "/unmask/admin/api/schema-update/run", user.RoleSuperadmin)
		}(i)
	}
	wg.Wait()
	ok, conflict := 0, 0
	for _, c := range codes {
		switch c {
		case http.StatusOK:
			ok++
		case http.StatusConflict:
			conflict++
		}
	}
	if ok != 1 || conflict != 1 {
		t.Fatalf("two presses: %v, want one 200 and one 409", codes)
	}
	waitFor(t, "the run to end", 20*time.Second, func() bool {
		h.SchemaRefresh(context.Background())
		n, running := h.SchemaWaiting()
		return n == 0 && !running
	})
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = 'schema_update.run'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d audit rows for one run", n)
	}
}

// TestSettingsDoNotCallTheDatabaseUnwritableDuringAnUpdate: the retention
// tab probes whether the daemon can write.  Under a schema update's lock the
// probe waited out the busy timeout and then called the database unwritable,
// with a chown and a restart as the fix -- a restart that stops the update.
func TestSettingsDoNotCallTheDatabaseUnwritableDuringAnUpdate(t *testing.T) {
	h := schemaHandler(t, 50, 0)
	holdTheWriteLock(t, h)
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/retention/", nil), user.RoleSuperadmin)
	req.SetPathValue("tab", "retention")
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
	rr := httptest.NewRecorder()
	t0 := time.Now()
	h.AdminSettingsIndex(rr, req)
	body := rr.Body.String()
	if rr.Code != http.StatusOK || !strings.Contains(body, "</html>") {
		t.Fatalf("the retention tab: %d, cut short = %v", rr.Code, !strings.Contains(body, "</html>"))
	}
	if took := time.Since(t0); took > 3*time.Second {
		t.Errorf("the retention tab took %v under the lock", took)
	}
	if strings.Contains(body, "NOT writable") || strings.Contains(body, "systemctl restart unmask") {
		t.Error("the tab calls the database unwritable during an update, and offers a restart")
	}
	if !strings.Contains(body, "A database update is running") {
		t.Error("the tab does not say why the write was not probed")
	}
}

// TestPasswordResetDuringAHold: a reset writes the new password and spends
// the token.  Under a hold it failed, and said "invalid token" of a token that
// was still good; it says what is going on now.
func TestPasswordResetDuringAHold(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	holdTheWriteLock(t, h)
	form := url.Values{"token": {"abc"}, "password": {"x-long-enough-1"}, "password2": {"x-long-enough-1"}}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/reset-password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
	rr := httptest.NewRecorder()
	t0 := time.Now()
	h.AdminResetPasswordPost(rr, req)
	if took := time.Since(t0); took > underALockWait {
		t.Errorf("the reset took %v under the lock", took)
	}
	if rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "The database is being updated") {
		t.Errorf("a reset under the hold: %d %.200s", rr.Code, rr.Body.String())
	}
}

// TestStopSchemaRunCancelsTheChild: the daemon's shutdown stops the run it
// started and waits for it: the run records itself as cancelled, and the lock
// the last writes need is free.  Left running, it lost its output pipe and
// died on its next line without saying how it ended.
func TestStopSchemaRunCancelsTheChild(t *testing.T) {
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
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	t0 := time.Now()
	h.StopSchemaRun(ctx)
	if took := time.Since(t0); took > 10*time.Second {
		t.Errorf("stopping the run took %v", took)
	}
	h.schema.mu.Lock()
	gone := h.schema.child == nil
	h.schema.mu.Unlock()
	if !gone {
		t.Fatal("the run is still going after StopSchemaRun")
	}
	rec, ok, err := h.DB.LoadSchemaUpdate(context.Background())
	if err != nil || !ok || rec.State != db.SchemaUpdateCancelled {
		t.Errorf("record after the stop = %+v (%v, %v), want cancelled", rec, ok, err)
	}
	if held, _ := h.DB.SchemaRunLockHeld(context.Background()); held {
		t.Error("the run's lock is still held after it stopped")
	}
	// Nothing to stop: returns at once.
	t0 = time.Now()
	h.StopSchemaRun(ctx)
	if time.Since(t0) > time.Second {
		t.Error("StopSchemaRun with no run waited")
	}
}

// A start whose migrations meet another process's lock leaves the daemon on
// the schema of the version before, where no account can be read and nobody
// can sign in.  The daemon applies them itself once the lock is free: right
// after a compaction or a schema update from a shell -- it makes no try before
// those let their run lock go -- and within one of its own waits after
// anything else.
func TestMigrationsTheStartMissedAreAppliedOnceTheLockIsFree(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(*db.DB) (*db.SchemaRunLock, error) // the holder's run lock
	}{
		{"a compaction", func(d *db.DB) (*db.SchemaRunLock, error) { return d.LockVacuumRun(context.Background()) }},
		{"a schema update", func(d *db.DB) (*db.SchemaRunLock, error) { return d.LockSchemaRun(context.Background()) }},
		{"a process without a run lock", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			h := schemaHandler(t, 20, 0)
			ctx, cancel := context.WithCancel(context.Background())
			if _, err := h.UserRepo.Create(ctx, "boss", "test-password-boss", user.RoleSuperadmin); err != nil {
				t.Fatal(err)
			}
			signIn := func() *httptest.ResponseRecorder {
				rr := httptest.NewRecorder()
				h.AdminLoginPost(rr, loginRequest(h, url.Values{"username": {"boss"}, "password": {"test-password-boss"}}))
				return rr
			}
			accountsUnreadable(t, h)

			// The other process: its run lock, if it is one that takes one,
			// and SQLite's write lock.
			other, err := db.Open(h.cfg().DB)
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			unlock := func() {}
			if c.run != nil {
				lock, err := c.run(other)
				if err != nil {
					t.Fatal(err)
				}
				unlock = lock.Release
			}
			writer, err := other.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer writer.Close()
			if _, err := writer.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
				t.Fatal(err)
			}

			// The daemon, whose start has just failed on that lock.
			var tries, failed atomic.Int32
			h.RetryStartMigrations(func() error {
				tries.Add(1)
				_, err := db.MigrateWith(h.DB, db.MigrateOptions{Defer: true, DeferOver: h.cfg().DB.SchemaUpdateDeferOver()})
				if err != nil {
					failed.Add(1)
				}
				return err
			})
			done := make(chan struct{})
			go func() { defer close(done); h.RunSchemaWatch(ctx) }()
			defer func() { cancel(); <-done }()

			if c.run != nil {
				time.Sleep(3 * time.Second) // more than one turn of the watch
				if n := tries.Load(); n != 0 {
					t.Errorf("%d tries while the run holds the database; each waits out the busy timeout for nothing", n)
				}
			} else {
				waitFor(t, "a try that meets the lock", 30*time.Second, func() bool { return failed.Load() == 1 })
			}
			if rr := signIn(); rr.Code != http.StatusServiceUnavailable {
				t.Errorf("a sign-in before the migrations: %d to %q", rr.Code, rr.Header().Get("Location"))
			}

			if _, err := writer.ExecContext(ctx, "ROLLBACK"); err != nil {
				t.Fatal(err)
			}
			unlock()
			waitFor(t, "the migrations to be applied", 30*time.Second, func() bool {
				pending, err := db.PendingMigrations(h.DB)
				return err == nil && len(pending) == 0
			})
			waitFor(t, "the writes to be let go", 30*time.Second, func() bool { return !h.DB.WritesHeld() })
			if rr := signIn(); rr.Code != http.StatusFound || rr.Header().Get("Location") != "/unmask/admin/" {
				t.Errorf("a sign-in after them: %d to %q", rr.Code, rr.Header().Get("Location"))
			}
			time.Sleep(3 * time.Second)
			if n, bad := tries.Load(), failed.Load(); n != bad+1 {
				t.Errorf("%d tries, %d of them failed: the pass goes on after it went through", n, bad)
			}
		})
	}
}

// One try after another on the start's migrations: the wait between them
// doubles up to a minute, a try keeps the page from starting a run beside it
// and the daemon's writers from waiting for the same lock, and an error that
// is not a lock's -- it would come again, after the same statements had run
// over the table again -- is the last.
func TestRetryStartMigrationsPacesItself(t *testing.T) {
	h := schemaHandler(t, 20, 0)
	h.SchemaRefresh(context.Background()) // 0032 and 0033 wait: the page has a run to start
	locked := errors.New("run numbered migrations: apply 0056_user_session_stamp: database is locked (5) (SQLITE_BUSY)")
	tries, result := 0, locked
	h.RetryStartMigrations(func() error {
		tries++
		if !h.DB.WritesHeld() {
			t.Error("the daemon's writes are not held during a try")
		}
		if err := h.schemaReserve(); !errors.Is(err, db.ErrSchemaUpdateRunning) {
			t.Errorf("a run from the page during a try: %v, want it told that one is going", err)
		}
		return result
	})
	try := func() (made bool, wait time.Duration) {
		t.Helper()
		before := tries
		h.retryStartMigrations(context.Background())
		if h.DB.WritesHeld() {
			t.Fatal("the writes are still held after a try")
		}
		h.schema.mu.Lock()
		defer h.schema.mu.Unlock()
		if h.schema.going() {
			t.Fatal("a try left its claim behind")
		}
		wait = time.Until(h.schema.startPassAt)
		h.schema.startPassAt = time.Now() // the wait is over
		return tries > before, wait
	}
	for i, want := range []time.Duration{2, 4, 8, 16, 32, 60, 60} {
		made, wait := try()
		if !made || wait > want*time.Second || wait < want*time.Second-time.Second {
			t.Errorf("try %d: made=%v, the next in %v, want %ds", i+1, made, wait, want)
		}
	}
	h.schema.mu.Lock()
	h.schema.startPassAt = time.Now().Add(time.Minute)
	h.schema.mu.Unlock()
	if made, _ := try(); made {
		t.Error("a try before its time")
	}
	result = errors.New("run numbered migrations: apply 0057_x: no such table: y")
	if made, _ := try(); !made {
		t.Error("no try when it was due")
	}
	result = nil
	if made, _ := try(); made {
		t.Error("another try after an error that is not a lock's")
	}
	// The page can start its run again.
	if err := h.schemaReserve(); err != nil {
		t.Errorf("a run from the page afterwards: %v", err)
	}
}

// TestBansDuringAHold: the bans page works while a schema update holds the
// writes -- a ban placed is listed as one to be written and lifted again by
// its key, a row is lifted and its delete waits -- and only the edit, which
// rewrites a row, is answered with the reason.
func TestBansDuringAHold(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	h.BanMgr = ban.New(h.DB, "", 0)
	post := func(form url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		return rr
	}
	saved := func(rr *httptest.ResponseRecorder) bool {
		return rr.Code == http.StatusFound && strings.Contains(rr.Header().Get("Location"), "saved=1")
	}
	page := func() string {
		r := httptest.NewRequest(http.MethodGet, "/unmask/admin/bans/", nil)
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminBansIndex(rr, asRole(r, "admin"))
		if rr.Code != http.StatusOK {
			t.Fatalf("bans page: %d", rr.Code)
		}
		return rr.Body.String()
	}
	ctx := context.Background()
	// A row from before the hold.
	if rr := post(url.Values{"op": {"add"}, "ip": {"203.0.113.71"}, "scope": {"ip_only"}, "reason": {"before"}}); !saved(rr) {
		t.Fatalf("add before the hold: %d %s %s", rr.Code, rr.Header().Get("Location"), rr.Body.String())
	}
	var id int64
	if err := h.DB.QueryRow(`SELECT id FROM unmask_ban WHERE ip = '203.0.113.71'`).Scan(&id); err != nil {
		t.Fatal(err)
	}

	h.DB.HoldWrites(true)
	defer h.DB.HoldWrites(false)
	// Placed: in force, listed as one to be written.
	if rr := post(url.Values{"op": {"add"}, "ip": {"203.0.113.70"}, "scope": {"ip_only"}, "reason": {"during"}}); !saved(rr) {
		t.Fatalf("add during the hold: %d %s", rr.Code, rr.Header().Get("Location"))
	}
	if !h.BanMgr.IsBanned(ctx, "203.0.113.70", "") {
		t.Error("the ban placed during the hold is not enforced")
	}
	if body := page(); !strings.Contains(body, "203.0.113.70") || !strings.Contains(body, "to be written") || !strings.Contains(body, `name="held" value="1"`) {
		t.Error("the page does not list the kept ban as one to be written, with the form that lifts it by its key")
	}
	// Lifted: the row stays until the lock is free, unbanned from now.
	if rr := post(url.Values{"op": {"delete"}, "id": {strconv.FormatInt(id, 10)}}); !saved(rr) {
		t.Fatalf("delete during the hold: %d %s", rr.Code, rr.Header().Get("Location"))
	}
	if h.BanMgr.IsBanned(ctx, "203.0.113.71", "") {
		t.Error("the lifted ban is still enforced")
	}
	if strings.Contains(page(), "203.0.113.71") {
		t.Error("the page still lists the lifted ban")
	}
	// The edit rewrites a row: refused with the reason.
	if rr := post(url.Values{"op": {"edit"}, "id": {strconv.FormatInt(id, 10)}, "ip": {"203.0.113.71"}, "scope": {"ip_only"}}); rr.Code != http.StatusServiceUnavailable || !strings.Contains(rr.Body.String(), "The database is being updated") {
		t.Errorf("edit during the hold: %d %s", rr.Code, rr.Body.String())
	}
	// The kept ban, lifted again by its key.
	if rr := post(url.Values{"op": {"delete"}, "held": {"1"}, "ip": {"203.0.113.70"}, "scope": {"ip_only"}}); !saved(rr) {
		t.Fatalf("dropping the kept ban: %d %s", rr.Code, rr.Header().Get("Location"))
	}
	if h.BanMgr.IsBanned(ctx, "203.0.113.70", "") || strings.Contains(page(), "203.0.113.70") {
		t.Error("the dropped ban is still enforced or listed")
	}

	h.DB.HoldWrites(false)
	h.BanMgr.FlushHeld()
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows after the hold: %d (%v), want the lifted row deleted and the dropped ban never written", n, err)
	}
}

// TestSchemaRefreshHoldsOnTheLockBeforeReading: a run started from a shell
// holds its lock from its first moment; the daemon must hold its writes from
// the lock alone, before -- and whether or not -- the database answers its
// reads (on a slow disk under a build they take minutes).
func TestSchemaRefreshHoldsOnTheLockBeforeReading(t *testing.T) {
	h := installedHandler(t)
	lock, err := h.DB.LockSchemaRun(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// The reads cannot be made: a context already over.
	over, cancel := context.WithCancel(context.Background())
	cancel()
	h.SchemaRefresh(over)
	if !h.DB.WritesHeld() {
		t.Fatal("the writes are not held although a run holds the lock")
	}
	if _, running := h.SchemaWaiting(); !running {
		t.Error("the run known from its lock is not reported as running")
	}
	if v := h.schemaView(user.RoleSuperadmin, i18n.LangEN); v == nil || v.State != "running" || v.StartedAt == 0 {
		t.Errorf("view = %+v, want running, started now (no record yet)", v)
	}
	// The lock released: the hold lifts, with or without the reads.
	lock.Release()
	h.SchemaRefresh(over)
	if h.DB.WritesHeld() {
		t.Error("the writes are still held after the lock was released")
	}
	h.SchemaRefresh(context.Background())
	if h.DB.WritesHeld() {
		t.Error("the writes are held with no run going")
	}
}

// TestSchemaStatusAnswersWhileARefreshIsSlow: the status poll answers from
// what the daemon knows, at once, while a refresh is still reading the
// database (a build on a slow disk can keep one going for minutes).
func TestSchemaStatusAnswersWhileARefreshIsSlow(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	h.schema.refreshMu.Lock() // a refresh that does not come back
	defer h.schema.refreshMu.Unlock()
	done := make(chan int, 1)
	go func() {
		rr := httptest.NewRecorder()
		h.AdminSchemaUpdateStatus(rr, asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/api/schema-update", nil), user.RoleSuperadmin))
		done <- rr.Code
	}()
	select {
	case code := <-done:
		if code != http.StatusOK {
			t.Errorf("status %d", code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the status poll waited for the refresh")
	}
}

// TestOverviewWhileWritesAreHeld: while a build holds the database the
// dashboard's section reads nothing and says it is waiting, at once, instead
// of standing in line behind the build's reads.
func TestOverviewWhileWritesAreHeld(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	h.DB.HoldWrites(true)
	defer h.DB.HoldWrites(false)
	t0 := time.Now()
	body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if took := time.Since(t0); took > 3*time.Second {
		t.Errorf("the dashboard took %v under a hold", took)
	}
	if !strings.Contains(body, `id="day-held"`) || !strings.Contains(body, "The database is being updated, so this section") {
		t.Error("the dashboard does not say its section is waiting for the update")
	}
	if strings.Contains(body, i18n.T(i18n.LangEN, "overview.kpi.timeout_banner")) {
		t.Error("the dashboard calls the pause a timeout")
	}
	// The section's refresh (a fragment, no closing tag to look for).
	req := asRole(httptest.NewRequest(http.MethodGet, "/unmask/admin/?partial=day", nil), user.RoleSuperadmin)
	req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
	rr := httptest.NewRecorder()
	h.AdminTopOverview(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), `id="day-held"`) {
		t.Errorf("the refreshed section: %d, says it is waiting: %v", rr.Code, strings.Contains(rr.Body.String(), `id="day-held"`))
	}
	h.DB.HoldWrites(false)
	if after := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en"); strings.Contains(after, `id="day-held"`) {
		t.Error("the dashboard still says it is waiting after the hold")
	}
}

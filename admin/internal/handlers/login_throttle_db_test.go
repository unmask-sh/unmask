package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// migratedDB is a fresh SQLite database with every migration applied, which
// is what the daemon runs on: the table the counters live in is there.
func migratedDB(t *testing.T) *db.DB {
	t.Helper()
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dbTempDir(t), "t.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	return conn
}

func dbThrottle(conn *db.DB) *loginThrottle {
	tr := newLoginThrottle()
	tr.store = &loginThrottleStore{db: conn}
	return tr
}

// The counters live in the database: the lock a run of failures trips is
// seen by another throttle on the same database (another node, or this one
// after a restart), a successful sign-in clears it for both, and the memory
// cells stay empty throughout.
func TestLoginThrottleCountsInTheDatabase(t *testing.T) {
	conn := migratedDB(t)
	a, b := dbThrottle(conn), dbThrottle(conn)
	now := time.Unix(1_800_000_000, 0)
	key := loginKey("203.0.113.7")

	for i := 0; i < a.failLimit-1; i++ {
		if d := a.note(key, now, a.failLimit, a.failWindow, a.lockFor); d != 0 {
			t.Fatalf("failure %d already locked", i+1)
		}
	}
	// The other node sees the count so far: its one failure trips the lock.
	if d := b.note(key, now, b.failLimit, b.failWindow, b.lockFor); d != b.lockFor {
		t.Fatalf("failure %d on the other node should trip the lock for %v, got %v", b.failLimit, b.lockFor, d)
	}
	if d := a.lockedFor(key, now.Add(time.Minute)); d <= 0 {
		t.Error("the lock is not seen on the first node")
	}
	if d := dbThrottle(conn).lockedFor(key, now.Add(time.Minute)); d <= 0 {
		t.Error("the lock did not survive a restart (a fresh throttle on the same database)")
	}
	// Another event while locked renews nothing and reports the remainder.
	if d := a.note(key, now.Add(5*time.Minute), a.failLimit, a.failWindow, a.lockFor); d != a.lockFor-5*time.Minute {
		t.Errorf("event under the lock answered %v, want the %v left", d, a.lockFor-5*time.Minute)
	}
	if d := a.lockedFor(key, now.Add(a.lockFor+time.Second)); d != 0 {
		t.Error("the lock outlived its duration")
	}
	if d := a.lockedFor(loginKey("198.51.100.9"), now); d != 0 {
		t.Error("an unrelated address got locked")
	}
	// A successful sign-in takes the account's own failures off the count,
	// for every node; another account's stay.
	later := now.Add(time.Hour)
	own, other := loginOwnKey("203.0.113.7", "alice"), loginOwnKey("203.0.113.7", "mallory")
	for i := 0; i < a.failLimit-1; i++ {
		a.noteOwn(own, later)
		a.note(key, later, a.failLimit, a.failWindow, a.lockFor)
	}
	a.forgive(key, other, later) // mallory signs in: nothing of alice's goes
	b.forgive(key, own, later)   // alice signs in, on the other node
	for i := 0; i < b.failLimit-1; i++ {
		if d := b.note(key, later, b.failLimit, b.failWindow, b.lockFor); d != 0 {
			t.Fatalf("failure %d after the account's own login locked: its failures were not taken off the shared count", i+1)
		}
	}
	a.noteOwn(own, later)
	a.forgive(key, other, later)
	if d := a.note(key, later, a.failLimit, a.failWindow, a.lockFor); d == 0 {
		t.Error("a login as another account kept the address from locking at its tenth failure")
	}
	if len(a.cells) != 0 || len(b.cells) != 0 {
		t.Errorf("the memory cells were used (%d / %d) although the database answered", len(a.cells), len(b.cells))
	}
}

// Failures older than the window do not count: the window opens anew.  And
// the two axes keep their own rows.
func TestLoginThrottleWindowInTheDatabase(t *testing.T) {
	conn := migratedDB(t)
	tr := dbThrottle(conn)
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < tr.failLimit-1; i++ {
		tr.note(loginKey("a"), now, tr.failLimit, tr.failWindow, tr.lockFor)
	}
	later := now.Add(tr.failWindow + time.Second)
	if d := tr.note(loginKey("a"), later, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
		t.Error("stale failures still counted toward the lock")
	}
	for i := 0; i < tr.forgotLimit-1; i++ {
		if d := tr.note(forgotKey("a"), later, tr.forgotLimit, tr.forgotWindow, tr.forgotWindow); d != 0 {
			t.Fatalf("request %d already capped", i+1)
		}
	}
	if d := tr.note(forgotKey("a"), later, tr.forgotLimit, tr.forgotWindow, tr.forgotWindow); d == 0 {
		t.Fatal("the forgot-password cap never tripped")
	}
	if d := tr.lockedFor(loginKey("a"), later); d != 0 {
		t.Error("the forgot-password cap leaked into the login axis")
	}
}

// Without the table (a database from before the migration, the tests' own
// schema) the counters fall back to this node's memory and keep working.
func TestLoginThrottleFallsBackToMemoryWithoutTheTable(t *testing.T) {
	h := newTestHandler(t)
	tr := h.throttle()
	if tr.store == nil {
		t.Fatal("a handler with a database should have the store")
	}
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < tr.failLimit-1; i++ {
		if d := tr.note(loginKey("x"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
			t.Fatalf("failure %d already locked", i+1)
		}
	}
	if d := tr.note(loginKey("x"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != tr.lockFor {
		t.Fatalf("the lock did not trip in memory: %v", d)
	}
	if len(tr.cells) == 0 {
		t.Error("the memory cells were not used")
	}
}

// While a schema update holds the database's writes the memory counts,
// so a sign-in does not wait on the lock.
func TestLoginThrottleUsesMemoryWhileWritesAreHeld(t *testing.T) {
	conn := migratedDB(t)
	tr := dbThrottle(conn)
	conn.HoldWrites(true)
	defer conn.HoldWrites(false)
	now := time.Unix(1_800_000_000, 0)
	tr.note(loginKey("h"), now, tr.failLimit, tr.failWindow, tr.lockFor)
	if len(tr.cells) != 1 {
		t.Errorf("under a hold the event should be counted in memory; cells = %d", len(tr.cells))
	}
	var n int64
	if err := conn.QueryRow(`SELECT COUNT(*) FROM unmask_login_throttle`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows written under the hold: %d (%v)", n, err)
	}
}

// A schema update or a compaction holds the writes, not the locks: one that
// the table has is seen during it, and one that the memory took during it
// holds once it is over.
func TestLoginThrottleLocksOutlastHeldWrites(t *testing.T) {
	conn := migratedDB(t)
	tr := dbThrottle(conn)
	now := time.Unix(1_800_000_000, 0)
	lock := func(key string) {
		t.Helper()
		var d time.Duration
		for i := 0; i < tr.failLimit; i++ {
			d = tr.note(key, now, tr.failLimit, tr.failWindow, tr.lockFor)
		}
		if d != tr.lockFor {
			t.Fatalf("%s: failure %d answered %v, want the lock of %v", key, tr.failLimit, d, tr.lockFor)
		}
	}
	before, during := loginKey("203.0.113.7"), loginKey("198.51.100.9")
	lock(before)
	conn.HoldWrites(true)
	defer conn.HoldWrites(false)
	lock(during)
	for _, held := range []bool{true, false} {
		conn.HoldWrites(held)
		for _, key := range []string{before, during} {
			if d := tr.lockedFor(key, now); d != tr.lockFor {
				t.Errorf("writes held %v: %s is locked for %v, want %v", held, key, d, tr.lockFor)
			}
		}
	}
}

// refuseThrottleWrites has the database refuse to write the counters while it
// still reads them: what a full disk does, a server that has become a
// read-only replica, or another writer's lock held past the wait.  The
// function it returns ends that.
func refuseThrottleWrites(t *testing.T, conn *db.DB) func() {
	t.Helper()
	for _, op := range []string{"INSERT", "UPDATE", "DELETE"} {
		if _, err := conn.Exec(`CREATE TRIGGER refuse_` + op + ` BEFORE ` + op + ` ON unmask_login_throttle BEGIN SELECT RAISE(ABORT, 'refused'); END`); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		for _, op := range []string{"INSERT", "UPDATE", "DELETE"} {
			if _, err := conn.Exec(`DROP TRIGGER refuse_` + op); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Events the table refuses are counted in this node's memory, and count
// there: a lock that trips in the memory holds although the table names none,
// and what was counted short of one brings the table's lock nearer for as
// long as it is inside the window.
func TestLoginThrottleCountsWhatTheTableRefused(t *testing.T) {
	conn := migratedDB(t)
	tr := dbThrottle(conn)
	tr.failLimit = 3
	now := time.Unix(1_800_000_000, 0)
	fail := func(addr, account string, at time.Time) time.Duration {
		tr.noteOwn(loginOwnKey(addr, account), at)
		return tr.note(loginKey(addr), at, tr.failLimit, tr.failWindow, tr.lockFor)
	}
	const locked, split, old = "203.0.113.7", "198.51.100.9", "192.0.2.4"

	accept := refuseThrottleWrites(t, conn)
	for i := 1; i < tr.failLimit; i++ {
		for _, addr := range []string{locked, split, old} {
			if d := fail(addr, "alice", now); d != 0 {
				t.Fatalf("%s: refused failure %d already locked (%v)", addr, i, d)
			}
		}
	}
	if d := fail(locked, "alice", now); d != tr.lockFor {
		t.Fatalf("refused failure %d answered %v, want the lock of %v", tr.failLimit, d, tr.lockFor)
	}
	left := tr.lockFor - time.Minute
	if d := tr.lockedFor(loginKey(locked), now.Add(time.Minute)); d != left {
		t.Errorf("the locked address has %v left, want %v: the table alone was asked", d, left)
	}
	accept()

	if d := tr.lockedFor(loginKey(locked), now.Add(time.Minute)); d != left {
		t.Errorf("once the table takes writes again the locked address has %v left, want %v", d, left)
	}
	if d := fail(locked, "alice", now.Add(time.Minute)); d != left {
		t.Errorf("a failure under that lock answered %v, want the %v left", d, left)
	}
	if d := fail(split, "bob", now); d != tr.lockFor {
		t.Errorf("the third failure answered %v, want the lock of %v: the refused ones are missing", d, tr.lockFor)
	}
	if d := dbThrottle(conn).lockedFor(loginKey(split), now.Add(time.Minute)); d != left {
		t.Errorf("another node sees %v of that lock, want %v", d, left)
	}
	if d := fail(old, "bob", now.Add(tr.failWindow+time.Second)); d != 0 {
		t.Errorf("failures from before the window still counted: %v", d)
	}
}

// The failures the table refused come off with the rest when their account
// signs in, also once another account's have been counted in the table.
func TestLoginThrottleForgivesWhatTheTableRefused(t *testing.T) {
	conn := migratedDB(t)
	tr := dbThrottle(conn)
	tr.failLimit = 4
	now := time.Unix(1_800_000_000, 0)
	const addr = "203.0.113.7"
	fail := func(account string) time.Duration {
		tr.noteOwn(loginOwnKey(addr, account), now)
		return tr.note(loginKey(addr), now, tr.failLimit, tr.failWindow, tr.lockFor)
	}
	accept := refuseThrottleWrites(t, conn)
	fail("alice")
	fail("alice")
	accept()
	fail("mallory")
	tr.forgive(loginKey(addr), loginOwnKey(addr, "alice"), now)
	for i := 2; i < tr.failLimit; i++ {
		if d := fail("mallory"); d != 0 {
			t.Fatalf("mallory's failure %d locked (%v): alice's were still counted", i, d)
		}
	}
	if d := fail("mallory"); d != tr.lockFor {
		t.Errorf("mallory's failure %d answered %v, want the lock of %v", tr.failLimit, d, tr.lockFor)
	}
}

// Through the handler: while the counters cannot be written, the address
// that hammered the login is refused before its password is looked at, so the
// right one does not get in either.
func TestLoginPostLocksWhileTheTableRefusesWrites(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	h.loginThrottle = newLoginThrottle()
	h.loginThrottle.failLimit = 3
	lockTestUser(t, h, "owner") // test-password-owner
	accept := refuseThrottleWrites(t, h.DB)
	defer accept()
	post := func(addr, password string) *httptest.ResponseRecorder {
		req := loginRequest(h, url.Values{"username": {"owner"}, "password": {password}})
		req.RemoteAddr = addr + ":44321"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr
	}
	for i := 1; i <= 3; i++ {
		want := http.StatusFound
		if i == 3 {
			want = http.StatusTooManyRequests
		}
		if rr := post("203.0.113.7", "guess"); rr.Code != want {
			t.Fatalf("wrong password %d answered %d, want %d", i, rr.Code, want)
		}
	}
	if rr := post("203.0.113.7", "test-password-owner"); rr.Code != http.StatusTooManyRequests {
		t.Errorf("the right password from the locked address answered %d %q, want 429", rr.Code, rr.Header().Get("Location"))
	}
	if rr := post("198.51.100.9", "test-password-owner"); rr.Code != http.StatusFound || strings.Contains(rr.Header().Get("Location"), "err=") {
		t.Errorf("the right password from another address answered %d %q, want the sign-in", rr.Code, rr.Header().Get("Location"))
	}
}

// Through the handler, across a restart: the address that hammered the
// login is still locked when a new daemon (a new Handler on the same
// database) answers its next attempt.
func TestLoginPostLockSurvivesARestart(t *testing.T) {
	conn := migratedDB(t)
	post := func(h *Handler) *httptest.ResponseRecorder {
		form := url.Values{"username": {"admin"}, "password": {"wrong"}}
		req := loginRequest(h, form) // with the form's CSRF token, so the refusal is the lock's
		req.RemoteAddr = "203.0.113.7:44321"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr
	}
	first := &Handler{DB: conn}
	limit := first.throttle().failLimit
	for i := 0; i < limit-1; i++ {
		if rr := post(first); rr.Code != http.StatusFound {
			t.Fatalf("failure %d: want the invalid-login redirect, got %d", i+1, rr.Code)
		}
	}
	if rr := post(first); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("failure %d should answer 429, got %d", limit, rr.Code)
	}
	restarted := &Handler{DB: conn}
	if rr := post(restarted); rr.Code != http.StatusTooManyRequests {
		t.Fatalf("after a restart the locked address answered %d, want 429", rr.Code)
	}
}

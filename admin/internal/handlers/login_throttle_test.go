package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// The credential endpoints carry their own per-IP guard now, because the
// rate-limit zone that used to stand in front of them never fired: the
// protected path hands every client that can reach the login POST a _bv
// cookie, and challenge-mode zones exempt _bv holders from counting.  A
// handler-side counter has no cookie to be exempted by -- these tests drive
// the counter itself; the handler wiring is covered below.
func TestLoginThrottleLocksAfterRepeatedFailures(t *testing.T) {
	tr := newLoginThrottle()
	now := time.Unix(1_800_000_000, 0)

	for i := 0; i < tr.failLimit-1; i++ {
		if d := tr.note(loginKey("203.0.113.7"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
			t.Fatalf("failure %d already locked", i+1)
		}
	}
	if d := tr.note(loginKey("203.0.113.7"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != tr.lockFor {
		t.Fatalf("failure %d should trip the lock for %v, got %v", tr.failLimit, tr.lockFor, d)
	}
	if d := tr.lockedFor(loginKey("203.0.113.7"), now.Add(time.Minute)); d <= 0 {
		t.Error("the address should still be locked a minute in")
	}
	// Another address is untouched -- the scope is per-IP by design (a
	// per-account lockout would let an attacker lock the operator out).
	if d := tr.lockedFor(loginKey("198.51.100.9"), now); d != 0 {
		t.Error("an unrelated address got locked")
	}
	// The lock expires on its own.
	if d := tr.lockedFor(loginKey("203.0.113.7"), now.Add(tr.lockFor+time.Second)); d != 0 {
		t.Error("the lock outlived its duration")
	}
}

func TestLoginThrottleWindowAndReset(t *testing.T) {
	tr := newLoginThrottle()
	now := time.Unix(1_800_000_000, 0)

	// Failures older than the window age out: N-1 stale failures plus one
	// fresh one must not lock.
	for i := 0; i < tr.failLimit-1; i++ {
		tr.note(loginKey("a"), now, tr.failLimit, tr.failWindow, tr.lockFor)
	}
	later := now.Add(tr.failWindow + time.Second)
	if d := tr.note(loginKey("a"), later, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
		t.Error("stale failures still counted toward the lock")
	}

	// A successful login takes the account's own failures off the address's
	// count mid-streak...
	fail := func(addr, account string) time.Duration {
		tr.noteOwn(loginOwnKey(addr, account), now)
		return tr.note(loginKey(addr), now, tr.failLimit, tr.failWindow, tr.lockFor)
	}
	for i := 0; i < tr.failLimit-1; i++ {
		fail("b", "alice")
	}
	tr.forgive(loginKey("b"), loginOwnKey("b", "Alice "), now) // the name as the account has it
	if d := fail("b", "alice"); d != 0 {
		t.Error("an account's own failures were not forgiven by its login")
	}
	// ...and none of another account's: nine guesses at alice, a login as
	// mallory, and the tenth guess locks the address as if nobody had
	// signed in.
	for i := 0; i < tr.failLimit-1; i++ {
		fail("c", "alice")
	}
	tr.forgive(loginKey("c"), loginOwnKey("c", "mallory"), now)
	if d := fail("c", "alice"); d == 0 {
		t.Error("a login as another account took the guesses at alice off the count")
	}
	// A mix: mallory's own two typos go, the guesses at alice stay.
	for i := 0; i < 5; i++ {
		fail("d", "alice")
	}
	fail("d", "mallory")
	fail("d", "mallory")
	tr.forgive(loginKey("d"), loginOwnKey("d", "mallory"), now)
	for i := 0; i < tr.failLimit-5-1; i++ {
		if d := fail("d", "alice"); d != 0 {
			t.Fatalf("locked at guess %d after the login: mallory's own failures were still counted", 5+i+1)
		}
	}
	if d := fail("d", "alice"); d == 0 {
		t.Error("the address was not locked at the tenth guess at alice")
	}
}

// Through the handler: an account holder cannot buy more guesses at another
// account with logins of their own.  Nine wrong passwords for boss, a
// correct login as vic, and the next wrong password for boss is the tenth
// failure of the address: locked.  A login used to clear the whole count.
func TestLoginOfOneAccountDoesNotForgiveGuessesAtAnother(t *testing.T) {
	h := installedHandler(t)
	ctx := context.Background()
	const vicPass, bossPass = "vic-pass-2026-long", "boss-pass-2026-long"
	if _, err := h.UserRepo.Create(ctx, "vic", vicPass, user.RoleViewer); err != nil {
		t.Fatal(err)
	}
	if _, err := h.UserRepo.Create(ctx, "boss", bossPass, user.RoleSuperadmin); err != nil {
		t.Fatal(err)
	}
	post := func(name, password string) int {
		req := loginRequest(h, url.Values{"username": {name}, "password": {password}})
		req.RemoteAddr = "203.0.113.9:40000"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr.Code
	}
	tr := h.throttle()
	for i := 0; i < tr.failLimit-1; i++ {
		if code := post("boss", "wrong-guess"); code != http.StatusFound {
			t.Fatalf("guess %d: %d, want the invalid-login redirect", i+1, code)
		}
	}
	if code := post("vic", vicPass); code != http.StatusFound {
		t.Fatalf("vic's own login: %d", code)
	}
	if code := post("boss", "wrong-guess"); code != http.StatusTooManyRequests {
		t.Fatalf("the tenth guess at boss after vic's login: %d, want 429 -- the count was cleared", code)
	}

	// The owner's own typos are forgiven by the owner's login, as before.
	post2 := func(name, password string) int {
		req := loginRequest(h, url.Values{"username": {name}, "password": {password}})
		req.RemoteAddr = "203.0.113.10:40000"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr.Code
	}
	for i := 0; i < tr.failLimit-1; i++ {
		post2("boss", "typo")
	}
	if code := post2("boss", bossPass); code != http.StatusFound {
		t.Fatalf("boss's own login after nine typos: %d", code)
	}
	if code := post2("boss", "typo"); code != http.StatusFound {
		t.Errorf("a typo after boss's own login: %d, want the invalid-login redirect (own failures forgiven)", code)
	}
}

// End-to-end through the handler: the eleventh bad password from one address
// answers 429 with Retry-After, and the login page is no longer consulted.
func TestLoginPostLocksTheHammeringAddress(t *testing.T) {
	h := newTestHandler(t)
	post := func() *httptest.ResponseRecorder {
		form := url.Values{"username": {"admin"}, "password": {"wrong"}}
		req := loginRequest(h, form)
		req.RemoteAddr = "203.0.113.7:44321"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr
	}
	tr := h.throttle()
	for i := 0; i < tr.failLimit-1; i++ {
		if rr := post(); rr.Code != http.StatusFound {
			t.Fatalf("failure %d: want the invalid-login redirect, got %d", i+1, rr.Code)
		}
	}
	rr := post()
	if rr.Code != http.StatusTooManyRequests {
		t.Fatalf("failure %d should answer 429, got %d", tr.failLimit, rr.Code)
	}
	if rr.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After gives the client nothing to schedule by")
	}
	// And it holds on the next attempt, before any credential check runs.
	if rr := post(); rr.Code != http.StatusTooManyRequests {
		t.Errorf("locked address answered %d, want 429", rr.Code)
	}
}

// accountsUnreadable leaves the accounts' table as the release before
// migration 0056 had it, which every read of an account now fails on: a
// daemon whose start could not apply its migrations.  The function returned
// applies the migration.
func accountsUnreadable(t *testing.T, h *Handler) (readable func()) {
	t.Helper()
	for _, q := range []string{
		`ALTER TABLE unmask_user DROP COLUMN session_stamp`,
		`DELETE FROM schema_migrations WHERE version = 56`,
	} {
		if _, err := h.DB.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return func() {
		t.Helper()
		if err := db.Migrate(h.DB); err != nil {
			t.Fatal(err)
		}
	}
}

// A sign-in the database could not be asked about is not a failed sign-in:
// "invalid username or password" would be said of the right one too, and the
// lockout and the audit log would hold it against whoever knows it.
func TestSignInTellsADatabaseErrorFromAWrongPassword(t *testing.T) {
	h := installedHandler(t)
	withBasePath(h, "/unmask")
	const pass = "test-password-boss"
	if _, err := h.UserRepo.Create(context.Background(), "boss", pass, user.RoleSuperadmin); err != nil {
		t.Fatal(err)
	}
	post := func(name, password string) *httptest.ResponseRecorder {
		req := loginRequest(h, url.Values{"username": {name}, "password": {password}})
		req.RemoteAddr = "198.51.100.77:44321"
		rr := httptest.NewRecorder()
		h.AdminLoginPost(rr, req)
		return rr
	}
	failures := func() (n int) {
		t.Helper()
		if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action IN ('login_failed', 'login_locked')`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	readable := accountsUnreadable(t, h)
	for i := 0; i < h.throttle().failLimit+1; i++ {
		for _, name := range []string{"boss", "nobody"} { // the answer names no account
			rr := post(name, pass)
			if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" || !strings.Contains(rr.Body.String(), "database did not answer") {
				t.Fatalf("try %d as %s: %d to %q %.80q, want 503 naming the database", i+1, name, rr.Code, rr.Header().Get("Location"), rr.Body.String())
			}
		}
	}
	if n := failures(); n != 0 {
		t.Errorf("%d failed sign-ins on record for a database that did not answer", n)
	}

	// With the account readable the password is right at once: nothing was
	// counted against the address.
	readable()
	rr := post("boss", pass)
	if loc := rr.Header().Get("Location"); rr.Code != http.StatusFound || loc != "/unmask/admin/" {
		t.Fatalf("the right password: %d to %q", rr.Code, loc)
	}
	// And what is a failure stays one: a wrong password, an unknown name.
	for i, c := range [][2]string{{"boss", "wrong"}, {"nobody", pass}} {
		if loc := post(c[0], c[1]).Header().Get("Location"); !strings.Contains(loc, "err=invalid") {
			t.Errorf("%s with %q: to %q, want err=invalid", c[0], c[1], loc)
		}
		if n := failures(); n != i+1 {
			t.Errorf("%d failed sign-ins on record, want %d", n, i+1)
		}
	}
}

// The forgot-password cap counts REQUESTS -- each accepted one sends mail and
// mints a token, so there is no "failure" to wait for.
func TestForgotPasswordCapsRequestsPerAddress(t *testing.T) {
	tr := newLoginThrottle()
	now := time.Unix(1_800_000_000, 0)
	for i := 0; i < tr.forgotLimit-1; i++ {
		if d := tr.note(forgotKey("x"), now, tr.forgotLimit, tr.forgotWindow, tr.forgotWindow); d != 0 {
			t.Fatalf("request %d already capped", i+1)
		}
	}
	if d := tr.note(forgotKey("x"), now, tr.forgotLimit, tr.forgotWindow, tr.forgotWindow); d == 0 {
		t.Fatal("the cap never tripped")
	}
	// The two axes are namespaced: burning the forgot cap must not have
	// touched the same address's login state.
	if d := tr.note(loginKey("x"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
		t.Error("forgot-password requests leaked into the login-failure count")
	}
}

// An IPv6 client has a whole /64 to send from, so counted by the full address
// it had a fresh counter for every attempt.  The key is the /64; an IPv4
// address (also when written as IPv6) stays the address, so IPv4 counting is
// as it was.
func TestLoginThrottleCountsIPv6ByPrefix(t *testing.T) {
	tr := newLoginThrottle()
	now := time.Unix(1_800_000_000, 0)

	for i := 0; i < tr.failLimit-1; i++ {
		addr := fmt.Sprintf("2001:db8:1:2::%x", i+1)
		if d := tr.note(loginKey(addr), now, tr.failLimit, tr.failWindow, tr.lockFor); d != 0 {
			t.Fatalf("failure %d (from %s) already locked", i+1, addr)
		}
	}
	if d := tr.note(loginKey("2001:db8:1:2:ffff:ffff:ffff:ffff"), now, tr.failLimit, tr.failWindow, tr.lockFor); d != tr.lockFor {
		t.Fatalf("the %dth failure from the same /64 should trip the lock, got %v", tr.failLimit, d)
	}
	if d := tr.lockedFor(loginKey("2001:db8:1:2::abcd"), now); d <= 0 {
		t.Error("another address in the locked /64 is not locked")
	}
	if d := tr.lockedFor(loginKey("2001:db8:1:3::1"), now); d != 0 {
		t.Error("the next /64 over got locked")
	}
	if d := tr.lockedFor(forgotKey("2001:db8:1:2::1"), now); d != 0 {
		t.Error("login failures leaked into the /64's forgot-password count")
	}

	if loginKey("203.0.113.7") != loginKey("::ffff:203.0.113.7") {
		t.Error("an IPv4 address written as IPv6 got its own counter")
	}
	for in, want := range map[string]string{
		"203.0.113.7":         "203.0.113.7",
		"2001:db8:1:2::5":     "2001:db8:1:2::/64",
		"fe80::1%eth0":        "fe80::/64",
		"not-an-address":      "not-an-address",
		"":                    "",
		"::ffff:198.51.100.9": "198.51.100.9",
	} {
		if got := throttleAddr(in); got != want {
			t.Errorf("throttleAddr(%q) = %q, want %q", in, got, want)
		}
	}
}

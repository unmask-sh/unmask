package handlers

import (
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// testSessionStamp is a stamp in the form of one, for a cookie that no
// account's row is checked against: a handler without a user store, or a
// route that reads none.
const testSessionStamp = "00112233445566778899aabbccddeeff"

// stampOf returns the session stamp of account uid in h's user store --
// drawn first, as a sign-in does, when the account has none -- or
// testSessionStamp when h has no store or the store no such account.
func stampOf(t testing.TB, h *Handler, uid int64) string {
	t.Helper()
	if h == nil || h.UserRepo == nil {
		return testSessionStamp
	}
	ctx := context.Background()
	u, err := h.UserRepo.GetByID(ctx, uid)
	if errors.Is(err, user.ErrNotFound) {
		return testSessionStamp
	}
	if err != nil {
		t.Fatalf("read account %d: %v", uid, err)
	}
	stamp, err := h.UserRepo.EnsureSessionStamp(ctx, u)
	if err != nil {
		t.Fatalf("the session stamp of account %d: %v", uid, err)
	}
	return stamp
}

// signedSession is a session cookie as issueSessionCookie signs one, with
// the expiry given instead of a full lifetime away.
func signedSession(secret string, uid int64, role string, exp time.Time, remember bool, stamp string) *http.Cookie {
	flag := "0"
	if remember {
		flag = "1"
	}
	body := strconv.FormatInt(uid, 10) + "." + role + "." + strconv.FormatInt(exp.Unix(), 10) + "." + flag + "." + stamp
	return &http.Cookie{Name: sessionCookieName, Value: body + "." + sessionSign(secret, body)}
}

// v1SessionCookie is a session cookie as 0.1.61 and earlier issued it: the
// account's session generation where the stamp is now, signed under the key
// labelled "unmask admin session v1".
func v1SessionCookie(t testing.TB, secret string, uid int64, role string, gen int64) *http.Cookie {
	t.Helper()
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, "unmask admin session v1", sha256.Size)
	if err != nil {
		t.Fatal(err)
	}
	body := strconv.FormatInt(uid, 10) + "." + role + "." + strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10) + ".0." + strconv.FormatInt(gen, 10)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(body))
	return &http.Cookie{Name: sessionCookieName, Value: body + "." + hex.EncodeToString(mac.Sum(nil))[:32]}
}

// sessionStampHandler is a handler on a migrated user store, with the setup
// token kept away from the host's (a real one would send AuthMiddleware into
// the wizard).  root exists so the account under test is never the last
// superadmin.
func sessionStampHandler(t *testing.T) *Handler {
	t.Helper()
	h, _ := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Secret.BVSecret = "test-bv-secret-0123456789abcdef"
		s.Secret.AdminSecret = "test-admin-secret-0123456789abcdef"
		s.Server.BasePath = "/unmask"
	})
	origPath, origLegacy := SetupTokenPath, legacySetupTokenPath
	SetupTokenPath, legacySetupTokenPath = filepath.Join(t.TempDir(), ".setup-token"), ""
	t.Cleanup(func() { SetupTokenPath, legacySetupTokenPath = origPath, origLegacy })
	if _, err := h.UserRepo.CreateWithProfile(context.Background(), "root", "test-password-root", "superadmin", "", false); err != nil {
		t.Fatal(err)
	}
	return h
}

// serveWithSession runs one request through AuthMiddleware and reports
// whether it reached the handler.
func serveWithSession(h *Handler, c *http.Cookie) (*httptest.ResponseRecorder, bool) {
	called := false
	mw := h.AuthMiddleware(func(w http.ResponseWriter, r *http.Request) { called = true })
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/", nil)
	req.AddCookie(c)
	rr := httptest.NewRecorder()
	mw(rr, req)
	return rr, called
}

func sessionCookieOf(rr *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rr.Result().Cookies() {
		if c.Name == sessionCookieName {
			return c
		}
	}
	return nil
}

// signIn posts the sign-in form to h and returns the session cookie it set
// (nil for none) with the response.
func signIn(h *Handler, username, password string) (*http.Cookie, *httptest.ResponseRecorder) {
	rr := httptest.NewRecorder()
	h.AdminLoginPost(rr, loginRequest(h, url.Values{"username": {username}, "password": {password}}))
	return sessionCookieOf(rr), rr
}

// The session cookie carries nothing the server could revoke, so it used to
// stay good for the rest of its life -- 30 days with "remember me" -- after
// the password it was signed in with was changed or reset.  It carries the
// account's session stamp, which SetPassword draws anew.
func TestPasswordChangeEndsExistingSessions(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	secret := h.adminSecret()
	old := issueSessionCookie(secret, "/unmask", eve.ID, eve.Role, false, true, eve.SessionStamp)
	if rr, called := serveWithSession(h, old); !called {
		t.Fatalf("a current session must pass (code=%d loc=%q)", rr.Code, rr.Header().Get("Location"))
	}

	if err := h.UserRepo.SetPassword(ctx, eve.ID, "test-password-eve2"); err != nil {
		t.Fatal(err)
	}
	rr, called := serveWithSession(h, old)
	if called {
		t.Fatal("a session from before the password change still reached the handler")
	}
	if rr.Code != http.StatusFound || !strings.Contains(rr.Header().Get("Location"), "/admin/login") {
		t.Fatalf("want a login redirect, got %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if c := sessionCookieOf(rr); c == nil || c.MaxAge >= 0 {
		t.Error("the revoked cookie was not cleared on the response")
	}
	// The signature itself is still fine: the revocation is the stamp the
	// account's row holds, not the cookie.
	if verifySessionCookie(secret, old.Value) == nil {
		t.Error("the old cookie should still verify as signed; the stamp is what refuses it")
	}

	// Signing in with the new password issues a cookie under the new stamp,
	// and that one passes.
	fresh, lrr := signIn(h, "eve", "test-password-eve2")
	if fresh == nil || fresh.Value == "" {
		t.Fatalf("login with the new password issued no session (code=%d loc=%q)", lrr.Code, lrr.Header().Get("Location"))
	}
	after, err := h.UserRepo.GetByID(ctx, eve.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pay := verifySessionCookie(secret, fresh.Value); pay == nil || pay.Stamp != after.SessionStamp || pay.Stamp == eve.SessionStamp {
		t.Fatalf("the new session should carry the account's new stamp %q (old %q), got %+v", after.SessionStamp, eve.SessionStamp, pay)
	}
	if rr, called := serveWithSession(h, fresh); !called {
		t.Fatalf("the new session must pass (code=%d loc=%q)", rr.Code, rr.Header().Get("Location"))
	}
	// Signing in again (which may rehash) leaves that session alone.
	if c, _ := signIn(h, "eve", "test-password-eve2"); c == nil {
		t.Fatal("the second sign-in issued no session")
	}
	if rr, called := serveWithSession(h, fresh); !called {
		t.Fatalf("the new session must still pass after another sign-in (code=%d)", rr.Code)
	}
}

// Suspending ends the sessions for good: the middleware already turns a
// suspended account away, and re-enabling must not bring its old cookies
// back.
func TestSuspensionEndsSessionsForGood(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	c := issueSessionCookie(h.adminSecret(), "/unmask", eve.ID, eve.Role, false, false, eve.SessionStamp)
	if _, called := serveWithSession(h, c); !called {
		t.Fatal("a current session must pass")
	}
	if err := h.UserRepo.SetDisabled(ctx, eve.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := h.UserRepo.SetDisabled(ctx, eve.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, called := serveWithSession(h, c); called {
		t.Fatal("a cookie from before the suspension came back to life on re-enabling")
	}
}

// The operator who changes their own password on the profile page keeps the
// session they did it from: the response carries a cookie under the new
// stamp, while a cookie from another device of theirs is ended.
func TestOwnPasswordChangeKeepsTheChangersSession(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	secret := h.adminSecret()
	otherDevice := issueSessionCookie(secret, "/unmask", eve.ID, eve.Role, false, true, eve.SessionStamp)

	form := url.Values{
		"op":               {"password"},
		"current_password": {"test-password-eve1"},
		"new_password":     {"test-password-eve2"},
		"confirm_password": {"test-password-eve2"},
	}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/profile/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req = req.WithContext(context.WithValue(req.Context(), sessionCtxKey{},
		&SessionPayload{UserID: eve.ID, Role: eve.Role, Remember: true, Stamp: eve.SessionStamp}))
	rr := httptest.NewRecorder()
	h.AdminProfileSave(rr, req)
	if rr.Code != http.StatusFound || !strings.Contains(rr.Header().Get("Location"), "saved=1") {
		t.Fatalf("password change: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	mine := sessionCookieOf(rr)
	if mine == nil || mine.Value == "" {
		t.Fatal("the response carried no fresh session cookie for the session that made the change")
	}
	after, err := h.UserRepo.GetByID(ctx, eve.ID)
	if err != nil {
		t.Fatal(err)
	}
	pay := verifySessionCookie(secret, mine.Value)
	if pay == nil || pay.Stamp != after.SessionStamp || pay.Stamp == eve.SessionStamp || !pay.Remember {
		t.Fatalf("fresh cookie payload = %+v, want the new stamp %q with remember kept", pay, after.SessionStamp)
	}
	if rr, called := serveWithSession(h, mine); !called {
		t.Fatalf("the changer's fresh session must pass (code=%d loc=%q)", rr.Code, rr.Header().Get("Location"))
	}
	if _, called := serveWithSession(h, otherDevice); called {
		t.Fatal("the account's session on another device survived the password change")
	}
}

// A superadmin's wizard re-run is gated by the same session as the rest of
// the admin, stamp included.
func TestSetupReconfigureRefusesARevokedSession(t *testing.T) {
	h, uid := reconfHandler(t, true)
	req := httptest.NewRequest(http.MethodGet, "/admin/setup/", nil)
	req.AddCookie(superadminCookie(t, h, uid))
	if h.setupSuperadmin(req) == nil {
		t.Fatal("a current superadmin session must be accepted")
	}
	if err := h.UserRepo.SetPassword(context.Background(), uid, "another-password-1"); err != nil {
		t.Fatal(err)
	}
	if h.setupSuperadmin(req) != nil {
		t.Fatal("a session from before the password change was accepted for the wizard")
	}
}

// stampNode is one of two daemons that hold the same admin_secret and keep
// databases of their own, as nodes that were each given the same config.yml
// and their own SQLite are.  Its database's first account is username, with
// role.
func stampNode(t *testing.T, username, role string) (*Handler, *user.User) {
	t.Helper()
	dir := t.TempDir()
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "node.sqlite")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	repo := user.New(conn)
	u, err := repo.Create(context.Background(), username, "test-password-"+username, role)
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{DB: conn, UserRepo: repo, ConfigPath: filepath.Join(dir, "config.yml")}
	h.SetSettings(settings.Settings{
		Server: settings.Server{BasePath: "/unmask"},
		Secret: settings.Secret{BVSecret: "test-secret", AdminSecret: reconfAdminSecret},
	})
	tokenPaths(t, dir)
	return h, u
}

// Two daemons that hold the same admin_secret over databases of their own
// sign the same cookie for "account 1": each database numbers its accounts
// from 1, and the session generation was a count every account started at
// 0.  So a cookie from one node passed on the other as that node's account
// 1, in that account's role -- a viewer of one node was the superadmin of
// the other -- and a sign-out there signed the other node's account out.
// The stamp is drawn at random per account: the other node's account 1 does
// not hold it.
func TestSessionOfAnotherDatabaseIsRefused(t *testing.T) {
	a, vera := stampNode(t, "vera", user.RoleViewer)
	b, root := stampNode(t, "root", user.RoleSuperadmin)
	if vera.ID != root.ID || vera.SessionGen != root.SessionGen {
		t.Fatalf("the two accounts must have what the old cookie named them by in common: id %d/%d, generation %d/%d",
			vera.ID, root.ID, vera.SessionGen, root.SessionGen)
	}
	if vera.SessionStamp == root.SessionStamp {
		t.Fatal("two accounts drew the same stamp")
	}

	fromA, rr := signIn(a, "vera", "test-password-vera")
	if fromA == nil {
		t.Fatalf("sign-in on A: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if _, called := serveWithSession(a, fromA); !called {
		t.Fatal("A's own session must pass on A")
	}

	// On B it is nobody's session: refused and cleared, not taken for B's
	// account 1.
	rr, called := serveWithSession(b, fromA)
	if called {
		t.Fatal("a session A's database issued passed on B, as B's account 1 (a superadmin)")
	}
	if rr.Code != http.StatusFound || !strings.Contains(rr.Header().Get("Location"), "/admin/login") {
		t.Errorf("want the sign-in redirect on B, got %d %q", rr.Code, rr.Header().Get("Location"))
	}
	if c := sessionCookieOf(rr); c == nil || c.MaxAge >= 0 {
		t.Error("B did not clear the cookie it refused")
	}
	req := httptest.NewRequest(http.MethodGet, "/unmask/admin/setup/", nil)
	req.AddCookie(fromA)
	if b.setupSuperadmin(req) != nil {
		t.Fatal("A's session opened B's setup wizard")
	}

	// Nor does it sign B's account 1 out: a logout on B with A's cookie (and
	// the CSRF token A gave it, which B computes alike) ends nothing there and
	// writes no logout row in B's account's name.
	fromB, rr := signIn(b, "root", "test-password-root")
	if fromB == nil {
		t.Fatalf("sign-in on B: %d %q", rr.Code, rr.Header().Get("Location"))
	}
	logout := b.AdminIPAllowMiddleware(b.RequireCSRFFunc(b.AdminLogout))
	rec := httptest.NewRecorder()
	logout(rec, csrfPost("/unmask/admin/logout", []*http.Cookie{fromA}, csrfTokenFor(reconfAdminSecret, fromA.Value)))
	if rec.Code != http.StatusFound {
		t.Fatalf("logout on B with A's cookie: %d", rec.Code)
	}
	if _, called := serveWithSession(b, fromB); !called {
		t.Fatal("A's cookie signed B's account 1 out")
	}
	var n int
	if err := b.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = 'logout'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("B's audit log has %d logout row(s) from A's cookie", n)
	}
	// B's own sessions are still B's to end.
	rec = httptest.NewRecorder()
	logout(rec, csrfPost("/unmask/admin/logout", []*http.Cookie{fromB}, csrfTokenFor(reconfAdminSecret, fromB.Value)))
	if _, called := serveWithSession(b, fromB); called {
		t.Fatal("B's own logout did not end B's session")
	}
	if _, called := serveWithSession(a, fromA); !called {
		t.Fatal("B's logout ended A's session")
	}
}

// The sliding refresh reissues the cookie under the stamp it came with,
// which the account's row holds: the refreshed session passes, and the
// account's sessions still end with it when they are ended.
func TestSessionRefreshKeepsTheStamp(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	secret := h.adminSecret()
	for _, remember := range []bool{false, true} {
		cur, err := h.UserRepo.GetByID(ctx, eve.ID)
		if err != nil {
			t.Fatal(err)
		}
		// An hour left: under half of either lifetime, so it is refreshed.
		old := signedSession(secret, eve.ID, eve.Role, time.Now().Add(time.Hour), remember, cur.SessionStamp)
		rr, called := serveWithSession(h, old)
		if !called {
			t.Fatalf("remember=%v: a current session must pass (code=%d)", remember, rr.Code)
		}
		fresh := sessionCookieOf(rr)
		if fresh == nil || fresh.MaxAge <= 0 {
			t.Fatalf("remember=%v: a session with an hour left was not refreshed: %+v", remember, fresh)
		}
		pay := verifySessionCookie(secret, fresh.Value)
		if pay == nil || pay.UserID != eve.ID || pay.Stamp != cur.SessionStamp || pay.Remember != remember {
			t.Fatalf("remember=%v: refreshed payload %+v, want the stamp %q kept", remember, pay, cur.SessionStamp)
		}
		if time.Until(time.Unix(pay.Exp, 0)) < sessionTTL/2 {
			t.Errorf("remember=%v: the refresh did not extend the session (exp %d)", remember, pay.Exp)
		}
		if _, called := serveWithSession(h, fresh); !called {
			t.Fatalf("remember=%v: the refreshed session must pass", remember)
		}
		if err := h.UserRepo.EndSessions(ctx, eve.ID); err != nil {
			t.Fatal(err)
		}
		if _, called := serveWithSession(h, fresh); called {
			t.Fatalf("remember=%v: the refreshed session outlived the end of the account's sessions", remember)
		}
	}
}

// clearStamp gives account id the empty stamp of a row from before
// migration 0056.
func clearStamp(t *testing.T, h *Handler, id int64) {
	t.Helper()
	if _, err := h.DB.Exec(`UPDATE unmask_user SET session_stamp = '' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// An account from before migration 0056 has no stamp until its first
// sign-in draws one.  Sign-ins that arrive at once store one stamp, and
// every session they issue carries it and passes.  A cookie with no stamp
// -- which no path issues -- is not that account's session.
func TestFirstSignInGivesTheAccountItsStamp(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	clearStamp(t, h, eve.ID)
	secret := h.adminSecret()
	blank := signedSession(secret, eve.ID, eve.Role, time.Now().Add(time.Hour), false, "")
	if verifySessionCookie(secret, blank.Value) != nil {
		t.Fatal("a cookie with an empty stamp verified")
	}
	if _, called := serveWithSession(h, blank); called {
		t.Fatal("a cookie with an empty stamp passed for the account whose row has none")
	}

	const n = 4
	cookies := make([]*http.Cookie, n)
	codes := make([]int, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			c, rr := signIn(h, "eve", "test-password-eve1")
			cookies[i], codes[i] = c, rr.Code
		}()
	}
	close(start)
	wg.Wait()
	row, err := h.UserRepo.GetByID(ctx, eve.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !user.IsSessionStamp(row.SessionStamp) {
		t.Fatalf("after the sign-ins the account holds %q, not a stamp", row.SessionStamp)
	}
	for i, c := range cookies {
		if c == nil {
			t.Fatalf("sign-in %d issued no session (code %d)", i, codes[i])
		}
		if pay := verifySessionCookie(secret, c.Value); pay == nil || pay.Stamp != row.SessionStamp {
			t.Fatalf("sign-in %d: payload %+v, want the stored stamp %q", i, pay, row.SessionStamp)
		}
		if _, called := serveWithSession(h, c); !called {
			t.Fatalf("the session of sign-in %d does not pass", i)
		}
	}
}

// The first sign-in of an account without a stamp writes one.  While a
// schema update holds the database's writes that write is refused, and the
// sign-in is told to come back (the writes-held page) with no session; an
// account that has its stamp signs in as it always did.
func TestFirstSignInWhileWritesAreHeld(t *testing.T) {
	h := sessionStampHandler(t)
	ctx := context.Background()
	eve, err := h.UserRepo.CreateWithProfile(ctx, "eve", "test-password-eve1", "admin", "", false)
	if err != nil {
		t.Fatal(err)
	}
	clearStamp(t, h, eve.ID)

	h.DB.HoldWrites(true)
	t.Cleanup(func() { h.DB.HoldWrites(false) })
	c, rr := signIn(h, "eve", "test-password-eve1")
	if c != nil || rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
		t.Fatalf("the first sign-in while writes are held: %d, cookie %v, want 503 and no session", rr.Code, c)
	}
	if root, rr := signIn(h, "root", "test-password-root"); root == nil {
		t.Fatalf("an account with its stamp could not sign in while writes are held: %d %q", rr.Code, rr.Header().Get("Location"))
	}

	h.DB.HoldWrites(false)
	if c, rr := signIn(h, "eve", "test-password-eve1"); c == nil {
		t.Fatalf("the first sign-in after the hold: %d %q", rr.Code, rr.Header().Get("Location"))
	}
}

// A cookie issued before the stamp -- the session generation where the
// stamp is now, signed under the session key's v1 label -- is refused
// without an error, on every path: the two that take a session's signed role
// with no account to check it against (a database with no account, a daemon
// waiting for its database) included.  The upgrade signs every operator out
// once, by design.
func TestOldFormatCookieIsRefused(t *testing.T) {
	h, uid := reconfHandler(t, true)
	withBasePath(h, "/unmask")
	old := v1SessionCookie(t, reconfAdminSecret, uid, user.RoleSuperadmin, 0)
	if verifySessionCookie(reconfAdminSecret, old.Value) != nil {
		t.Fatal("a cookie of the v1 shape verified")
	}
	rr, called := serveWithSession(h, old)
	if called || rr.Code != http.StatusFound || !strings.Contains(rr.Header().Get("Location"), "/admin/login") {
		t.Fatalf("a v1 cookie on an admin page: reached=%v %d %q, want the sign-in redirect", called, rr.Code, rr.Header().Get("Location"))
	}
	setupReq := func(c *http.Cookie) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "/unmask/admin/setup/", nil)
		r.AddCookie(c)
		return r
	}
	if h.setupSuperadmin(setupReq(old)) != nil {
		t.Fatal("a v1 cookie opened the wizard")
	}
	empty, _ := reconfHandler(t, false)
	waiting := waitingHandler(t)
	for name, x := range map[string]*Handler{"a database with no account": empty, "a daemon waiting for its database": waiting} {
		if x.setupSuperadmin(setupReq(old)) != nil {
			t.Errorf("%s: a v1 superadmin cookie opened the wizard", name)
		}
		// The exception itself stands: a cookie of this release is taken
		// there on its signed role, as before.
		if x.setupSuperadmin(setupReq(superadminCookie(t, x, uid))) == nil {
			t.Errorf("%s: a current superadmin cookie no longer opens the wizard", name)
		}
	}

	// Under the current key: a count where the stamp goes, no stamp, the
	// shape from before the generation, or anything but 32 lower-case hex
	// digits is no session either.
	const secret = "s"
	exp := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	for name, body := range map[string]string{
		"generation":     "1.admin." + exp + ".0.0",
		"empty stamp":    "1.admin." + exp + ".0.",
		"no fifth field": "1.admin." + exp + ".0",
		"upper case":     "1.admin." + exp + ".0." + strings.ToUpper(testSessionStamp),
		"short":          "1.admin." + exp + ".0." + testSessionStamp[:30],
		"long":           "1.admin." + exp + ".0." + testSessionStamp + "00",
	} {
		if verifySessionCookie(secret, body+"."+sessionSign(secret, body)) != nil {
			t.Errorf("%s: %q verified", name, body)
		}
	}
	if pay := verifySessionCookie(secret, issueSessionCookie(secret, "/unmask", 1, user.RoleAdmin, false, false, testSessionStamp).Value); pay == nil || pay.Stamp != testSessionStamp {
		t.Errorf("the stamp did not round-trip through the cookie: %+v", pay)
	}
}

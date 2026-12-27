package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// reconfHandler returns a fully-migrated handler.  When withAdmin is true it
// also seeds a superadmin and returns its id (= setupHasAdmin true).
// reconfAdminSecret is the admin key of the handlers reconfHandler builds:
// what superadminCookie signs with, and what a test that derives a CSRF
// token for one of those sessions must use (csrfTokenFor).
const reconfAdminSecret = "test-admin-secret"

func reconfHandler(t *testing.T, withAdmin bool) (*Handler, int64) {
	t.Helper()
	dir := t.TempDir()
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "rc.sqlite")})
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	repo := user.New(conn)
	var uid int64
	if withAdmin {
		hash, herr := user.HashPassword("correct-horse-battery")
		if herr != nil {
			t.Fatalf("hash: %v", herr)
		}
		u, cerr := repo.CreateWithHash(context.Background(), "admin", hash, user.RoleSuperadmin)
		if cerr != nil {
			t.Fatalf("create admin: %v", cerr)
		}
		uid = u.ID
	}
	h := &Handler{DB: conn, UserRepo: repo, ConfigPath: filepath.Join(dir, "config.yml")}
	h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret", AdminSecret: reconfAdminSecret}})
	// Point the token path at a non-existent temp file so the bootstrap path is
	// driven purely by the user count, not a stray token on the host.
	oldTok, oldLegacy := SetupTokenPath, legacySetupTokenPath
	SetupTokenPath = filepath.Join(dir, ".setup-token")
	legacySetupTokenPath = ""
	t.Cleanup(func() { SetupTokenPath, legacySetupTokenPath = oldTok, oldLegacy })
	return h, uid
}

// superadminCookie is a superadmin session for account uid of h, under
// the account's stamp (stampOf), signed with reconfAdminSecret.
func superadminCookie(t testing.TB, h *Handler, uid int64) *http.Cookie {
	t.Helper()
	return issueSessionCookie(reconfAdminSecret, "/", uid, user.RoleSuperadmin, false, false, stampOf(t, h, uid))
}

// --- setupSuperadmin auth matrix ---

func TestSetupSuperadmin_RejectsNoSession(t *testing.T) {
	h, _ := reconfHandler(t, true)
	req := httptest.NewRequest("GET", "/admin/setup/", nil)
	if h.setupSuperadmin(req) != nil {
		t.Error("no session should not be treated as superadmin")
	}
}

func TestSetupSuperadmin_RejectsNonSuperadmin(t *testing.T) {
	h, _ := reconfHandler(t, true)
	// Seed a viewer and present its session.
	repo := user.New(h.DB)
	hash, _ := user.HashPassword("correct-horse-battery")
	v, err := repo.CreateWithHash(context.Background(), "viewer", hash, user.RoleViewer)
	if err != nil {
		t.Fatalf("create viewer: %v", err)
	}
	req := httptest.NewRequest("GET", "/admin/setup/", nil)
	req.AddCookie(issueSessionCookie(reconfAdminSecret, "/", v.ID, user.RoleViewer, false, false, v.SessionStamp))
	if h.setupSuperadmin(req) != nil {
		t.Error("a viewer must not pass the superadmin gate")
	}
}

func TestSetupSuperadmin_AcceptsSuperadmin(t *testing.T) {
	h, uid := reconfHandler(t, true)
	req := httptest.NewRequest("GET", "/admin/setup/", nil)
	req.AddCookie(superadminCookie(t, h, uid))
	if h.setupSuperadmin(req) == nil {
		t.Error("a valid superadmin session should pass the gate")
	}
}

// TestWizardKey_SuperadminOnEmptyDB is the regression guard for the "setup
// session expired; reload and re-enter the token" loop: after switching to a
// fresh / empty DB the live table has no admin (setupHasAdmin()==false), but a
// superadmin holding a session from before the switch must keep driving the
// wizard.  Keying the state off setupHasAdmin() dropped them into the bootstrap
// token branch (no token on a configured install) -> empty key -> getWizardState
// nil -> "session expired".  Auth must win.
func TestWizardKey_SuperadminOnEmptyDB(t *testing.T) {
	h, _ := reconfHandler(t, false) // migrated, NO admin -> setupHasAdmin()==false
	if has, _ := h.setupHasAdmin(); has {
		t.Fatal("precondition: the DB must have no admin")
	}
	req := httptest.NewRequest("GET", "/admin/setup/", nil)
	req.AddCookie(superadminCookie(t, h, 1)) // a cookie that predates the DB switch
	// The user row is absent in the empty DB, so setupSuperadmin falls back to
	// the (HMAC-signed) cookie role and still recognizes the superadmin.
	if h.setupSuperadmin(req) == nil {
		t.Fatal("a valid superadmin session must pass even when the live DB is empty")
	}
	if k := h.wizardStateKey(req); k != "sess:1" {
		t.Errorf("want session-keyed wizard state on an empty DB, got %q (the bug returned \"\")", k)
	}
	if h.getWizardState(req) == nil {
		t.Error("getWizardState must not be nil for an authed superadmin (nil triggers 'session expired')")
	}
}

// TestReconfigureNoOp covers the "nothing to apply" detection that hides the
// review-step install button (and short-circuits a direct install POST): the
// selected DB is the one the daemon already runs AND no new admin is created.
func TestReconfigureNoOp(t *testing.T) {
	h, _ := reconfHandler(t, true) // admin exists; targetDBStats reuses h.DB
	live := h.cfg().DB

	if !h.reconfigureNoOp(&wizardState{DB: live, DBSet: true, UserSkipped: true}) {
		t.Error("same DB + existing admin + no new user should be a no-op")
	}
	if h.reconfigureNoOp(&wizardState{DB: live, DBSet: true, UserSet: true, Username: "extra"}) {
		t.Error("creating a new admin is a real change, not a no-op")
	}
	other := settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "other.sqlite")}
	if h.reconfigureNoOp(&wizardState{DB: other, DBSet: true, UserSkipped: true}) {
		t.Error("switching to a different DB is a change, not a no-op")
	}
	if h.reconfigureNoOp(nil) {
		t.Error("a nil wizard state must not be treated as a no-op")
	}
}

// The wizard offers "skip" on a database that somebody can administer
// afterwards.  It counted every account: with viewers only, or a superadmin
// who is suspended, the skip was offered and led to an install nobody could
// administer.
func TestSetupTargetCountsWhoCanAdminister(t *testing.T) {
	h, uid := reconfHandler(t, true)
	other := settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "other.sqlite")}
	conn, err := db.Open(other)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	ctx, repo := context.Background(), user.New(conn)
	add := func(name, role string) *user.User {
		t.Helper()
		u, err := repo.Create(ctx, name, "test-password-1", role)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	count := func(what string, want int) {
		t.Helper()
		if n := h.targetDBUsers(other); n != want {
			t.Errorf("%s: %d who can administer, want %d", what, n, want)
		}
		// "Empty" is a database without an account, not one that nobody can
		// administer.
		if n, _, used := h.targetDBStats(other); n != want || used != (what != "no account") {
			t.Errorf("%s: the review says %d, in use %v, want %d", what, n, used, want)
		}
	}
	// A name that is taken: "use Skip" is said where the step has the button.
	taken := func(name, key string) {
		t.Helper()
		req := httptest.NewRequest("GET", "/admin/setup/", nil)
		req.AddCookie(superadminCookie(t, h, uid))
		s := h.getWizardState(req)
		s.DB, s.DBSet = other, true
		form := url.Values{"username": {name}, "password": {"correct-horse-battery"}, "password_confirm": {"correct-horse-battery"},
			"_csrf": {csrfTokenOf(reconfAdminSecret, req)}}
		req = httptest.NewRequest("POST", "/admin/setup/user", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(superadminCookie(t, h, uid))
		rr := httptest.NewRecorder()
		h.AdminSetupSaveUser(rr, req)
		to, err := url.Parse(rr.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		if got, want := to.Query().Get("err"), i18n.T(i18n.LangEN, key); got != want {
			t.Errorf("%s is taken: %q, want %q", name, got, want)
		}
	}
	count("no account", 0)
	add("vera", user.RoleViewer)
	taken("vera", "setup.err.username_taken")
	add("ann", user.RoleAdmin)
	count("a viewer and an admin", 0)
	add("root", user.RoleSuperadmin)
	count("a superadmin", 1)
	taken("root", "setup.err.username_taken_skip")
	gone := add("gone", user.RoleSuperadmin)
	if err := repo.SetDisabled(ctx, gone.ID, true); err != nil {
		t.Fatal(err)
	}
	count("and a suspended one", 1)
	// A database from before an account could be suspended.
	if _, err := conn.Exec(`ALTER TABLE unmask_user DROP COLUMN disabled`); err != nil {
		t.Fatal(err)
	}
	count("without the column", 2)
}

// --- SetupGate ---

func TestSetupGate_ConfiguredRejectsUnauthed(t *testing.T) {
	h, _ := reconfHandler(t, true)
	called := false
	gate := h.SetupGate(func(http.ResponseWriter, *http.Request) { called = true })
	req := httptest.NewRequest("GET", "/admin/setup/", nil) // no session
	rr := httptest.NewRecorder()
	gate(rr, req)
	if called {
		t.Error("/setup/ must not be served to an unauthenticated request on a configured install")
	}
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/admin/" {
		t.Errorf("want 302 -> /admin/, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
}

func TestSetupGate_ConfiguredAllowsSuperadmin(t *testing.T) {
	h, uid := reconfHandler(t, true)
	called := false
	gate := h.SetupGate(func(w http.ResponseWriter, _ *http.Request) { called = true; w.WriteHeader(200) })
	req := httptest.NewRequest("GET", "/admin/setup/", nil)
	req.AddCookie(superadminCookie(t, h, uid))
	rr := httptest.NewRecorder()
	gate(rr, req)
	if !called {
		t.Errorf("superadmin should reach /setup/ for reconfigure, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
}

func TestSetupGate_BootstrapForcesSetup(t *testing.T) {
	h, _ := reconfHandler(t, false) // no admin yet
	called := false
	gate := h.SetupGate(func(http.ResponseWriter, *http.Request) { called = true })
	req := httptest.NewRequest("GET", "/admin/", nil) // non-setup path
	rr := httptest.NewRecorder()
	gate(rr, req)
	if called {
		t.Error("bootstrap must redirect non-setup paths to the wizard")
	}
	if rr.Code != http.StatusFound || rr.Header().Get("Location") != "/admin/setup/" {
		t.Errorf("want 302 -> /admin/setup/, got %d -> %q", rr.Code, rr.Header().Get("Location"))
	}
}

// --- wizardState.step() with UserSkipped ---

func TestWizardStep_UserSkippedAdvancesToReview(t *testing.T) {
	s := &wizardState{DBSet: true, UserSkipped: true}
	if got := s.step(true); got != "review" {
		t.Errorf("skipped user step should advance to review, got %q", got)
	}
	s2 := &wizardState{DBSet: true}
	if got := s2.step(true); got != "user" {
		t.Errorf("un-set, un-skipped user should stay on user step, got %q", got)
	}
}

// The options step is the first run's: after the user step a bootstrap
// wizard goes there, a reconfiguring superadmin straight to the review.
func TestWizardStep_OptionsOnlyOnTheFirstRun(t *testing.T) {
	s := &wizardState{DBSet: true, UserSet: true}
	if got := s.step(false); got != "options" {
		t.Errorf("bootstrap after the user step: got %q, want options", got)
	}
	if got := s.step(true); got != "review" {
		t.Errorf("reconfigure after the user step: got %q, want review (no options step)", got)
	}
	s.OptionsSet = true
	if got := s.step(false); got != "review" {
		t.Errorf("bootstrap after the options step: got %q, want review", got)
	}
}

package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// openMariaDB is the MariaDB that UNMASK_TEST_MARIADB_* name, migrated (make
// test-mariadb); the test skips without one.
func openMariaDB(t *testing.T) *db.DB {
	t.Helper()
	host := os.Getenv("UNMASK_TEST_MARIADB_HOST")
	if host == "" {
		t.Skip("UNMASK_TEST_MARIADB_HOST not set; run `make test-mariadb` for a containerized MariaDB")
	}
	port, err := strconv.Atoi(os.Getenv("UNMASK_TEST_MARIADB_PORT"))
	if err != nil {
		port = 3306
	}
	envOr := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	d, err := db.Open(settings.DB{Driver: string(db.DriverMariaDB), MariaDB: settings.MariaDB{
		Host: host, Port: port,
		User:     envOr("UNMASK_TEST_MARIADB_USER", "root"),
		Password: os.Getenv("UNMASK_TEST_MARIADB_PASSWORD"),
		Database: envOr("UNMASK_TEST_MARIADB_DATABASE", "unmask_test"),
	}})
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	return d
}

// saveMessage is what the page a save returns to is told: "" for a save that
// went through, else the message it shows.
func saveMessage(rr *httptest.ResponseRecorder) string {
	if strings.Contains(rr.Header().Get("Location"), "saved=1") {
		return ""
	}
	for _, c := range rr.Result().Cookies() {
		if c.Name == flashCookiePrefix+"err" {
			msg, _ := url.QueryUnescape(c.Value)
			return msg
		}
	}
	return "(neither saved nor told why)"
}

// postOwnProfile posts the profile page as the account u.
func postOwnProfile(h *Handler, u *user.User, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/profile/save", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminProfileSave(rr, asUser(req, u.ID, u.Role))
	return rr
}

// usersSaveIsOneChange: the edit page of an account has one button, and what
// it sends is one change with one audit record.  A save that leaves the
// address and the alert setting as they are applies the role and the
// password (MariaDB counts such a row as not changed, which is not "no such
// account"); a save refused for its address applies nothing and records
// nothing.
func usersSaveIsOneChange(t *testing.T, h *Handler) {
	ctx := context.Background()
	tag := "save" + strconv.Itoa(os.Getpid()) + "-"
	t.Cleanup(func() {
		_, _ = h.DB.Exec(`DELETE FROM unmask_user WHERE username LIKE ?`, tag+"%")
		_, _ = h.DB.Exec(`DELETE FROM unmask_user_audit WHERE target LIKE ?`, tag+"%")
	})
	if _, err := h.UserRepo.CreateWithProfile(ctx, tag+"alice", "test-password-alice", "superadmin", tag+"alice@example.com", false); err != nil {
		t.Fatal(err)
	}
	bob, err := h.UserRepo.CreateWithProfile(ctx, tag+"bob", "test-password-bob1", "viewer", tag+"bob@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	get := func() user.User {
		t.Helper()
		u, err := h.UserRepo.GetByID(ctx, bob.ID)
		if err != nil {
			t.Fatal(err)
		}
		return *u
	}
	records := func() []string {
		t.Helper()
		rows, err := h.DB.Query(`SELECT detail FROM unmask_user_audit WHERE action = 'user_update' AND target = ? ORDER BY id`, bob.Username)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				t.Fatal(err)
			}
			out = append(out, s)
		}
		return out
	}
	save := func(role, email, password string, more ...string) string {
		form := url.Values{"op": {"update"}, "id": {strconv.FormatInt(bob.ID, 10)}, "role": {role}, "email": {email}, "password": {password}}
		for _, k := range more {
			form.Set(k, "1")
		}
		return saveMessage(postUsersSave(t, h, form))
	}

	// The address and the alert setting as they were.
	if msg := save("admin", bob.Email.String, "test-password-bob2"); msg != "" {
		t.Errorf("a new role and password: %s", msg)
	}
	cur := get()
	if cur.Role != "admin" {
		t.Errorf("the role is %q, want admin", cur.Role)
	}
	if user.CheckPassword(cur.PasswordHash, "test-password-bob2") != nil {
		t.Error("the password typed on the page was not set")
	}
	recs := records()
	if len(recs) != 1 {
		t.Fatalf("%d audit records of the save, want 1: %q", len(recs), recs)
	}
	var rec struct {
		Role            string         `json:"role"`
		Email           string         `json:"email"`
		PasswordChanged bool           `json:"password_changed"`
		Before          map[string]any `json:"before"`
	}
	if err := json.Unmarshal([]byte(recs[0]), &rec); err != nil {
		t.Fatalf("%v: %s", err, recs[0])
	}
	if rec.Role != "admin" || rec.Email != bob.Email.String || !rec.PasswordChanged ||
		len(rec.Before) != 1 || rec.Before["role"] != "viewer" {
		t.Errorf("the audit record %s, want the role from viewer to admin, a new password and nothing else", recs[0])
	}
	if strings.Contains(recs[0], "test-password") {
		t.Errorf("the audit record holds the password: %s", recs[0])
	}

	// Another account's address: nothing of the save is applied.
	if msg := save("superadmin", tag+"alice@example.com", "test-password-bob3", "alert_opt_out", "password_locked"); msg != user.ErrEmailTaken.Error() {
		t.Errorf("another account's address: %q, want %q", msg, user.ErrEmailTaken)
	}
	if now := get(); now != cur {
		t.Errorf("a save refused for its address left\n%+v, want\n%+v", now, cur)
	}
	if recs := records(); len(recs) != 1 {
		t.Errorf("a save that was refused is on record: %q", recs)
	}

	// Everything as it is.
	if msg := save("admin", bob.Email.String, ""); msg != "" {
		t.Errorf("a save with nothing changed: %s", msg)
	}
	if now := get(); now != cur {
		t.Errorf("a save with nothing changed left\n%+v, want\n%+v", now, cur)
	}

	// The rest of the form.
	if msg := save("admin", "", "", "alert_opt_out", "password_locked"); msg != "" {
		t.Errorf("no address, no alerts, a locked password: %s", msg)
	}
	if now := get(); now.Email.Valid || !now.AlertOptOut || !now.PasswordLocked || now.PasswordHash != cur.PasswordHash {
		t.Errorf("the account after it: %+v", now)
	}
	recs = records()
	last := recs[len(recs)-1]
	rec.PasswordChanged, rec.Before = false, nil
	if err := json.Unmarshal([]byte(last), &rec); err != nil {
		t.Fatalf("%v: %s", err, last)
	}
	if rec.PasswordChanged || len(rec.Before) != 3 || rec.Before["email"] != bob.Email.String ||
		rec.Before["alert_opt_out"] != false || rec.Before["password_locked"] != false {
		t.Errorf("the audit record %s, want the former address, alert setting and lock", last)
	}
}

func TestUsersPageSaveIsOneChange(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	usersSaveIsOneChange(t, h)
}

func TestMariaDB_UsersPageSaveIsOneChange(t *testing.T) {
	d := openMariaDB(t)
	h, _ := newInviteTestHandler(t)
	h.DB, h.UserRepo = d, &user.Repository{DB: d}
	usersSaveIsOneChange(t, h)
}

// The account's own page saves its profile as it is, on either database.
func TestMariaDB_OwnProfileSavedAsItIs(t *testing.T) {
	d := openMariaDB(t)
	h, _ := newInviteTestHandler(t)
	h.DB, h.UserRepo = d, &user.Repository{DB: d}
	name := "own" + strconv.Itoa(os.Getpid())
	t.Cleanup(func() {
		_, _ = d.Exec(`DELETE FROM unmask_user WHERE username = ?`, name)
		_, _ = d.Exec(`DELETE FROM unmask_user_audit WHERE username = ?`, name)
	})
	u, err := h.UserRepo.CreateWithProfile(context.Background(), name, "test-password-own1", "viewer", name+"@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	rr := postOwnProfile(h, u, url.Values{"op": {"profile"}, "email": {u.Email.String}})
	if msg := saveMessage(rr); msg != "" {
		t.Errorf("the profile saved as it is: %d %s %s", rr.Code, msg, rr.Body.String())
	}
}

// An account that was created and could not be locked exists all the same,
// and the audit log has it, as an account that is not locked.
func TestAnAccountCreatedWithoutItsLockIsAudited(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	if _, err := h.DB.Exec(`CREATE TRIGGER refuse_lock BEFORE UPDATE OF password_locked ON unmask_user
		BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"op": {"create"}, "username": {"shared"}, "password": {"test-password-shared"}, "role": {"viewer"}, "password_locked": {"1"}}
	if msg := saveMessage(postUsersSave(t, h, form)); !strings.Contains(msg, "the password lock was not set") {
		t.Fatalf("the page says %q, want that the lock was not set", msg)
	}
	if u, err := h.UserRepo.GetByUsername(context.Background(), "shared"); err != nil || u.PasswordLocked {
		t.Fatalf("the account: %+v, %v", u, err)
	}
	var detail string
	if err := h.DB.QueryRow(`SELECT detail FROM unmask_user_audit WHERE action = 'user_create' AND target = 'shared'`).Scan(&detail); err != nil {
		t.Fatalf("the audit log on the account: %v", err)
	}
	if !strings.Contains(detail, `"password_locked":false`) {
		t.Errorf("the audit record %s says the account is locked", detail)
	}
}

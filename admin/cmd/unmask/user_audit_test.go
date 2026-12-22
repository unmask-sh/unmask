package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// userCommandDB is a migrated database of the test's own and a config.yml
// that names it, for the `unmask user` commands.
func userCommandDB(t *testing.T) (cfg string, conn *db.DB) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "unmask.sqlite")
	cfg = filepath.Join(dir, "config.yml")
	if err := os.WriteFile(cfg, []byte("db:\n  driver: sqlite\n  sqlite_path: "+dbPath+"\nsecret:\n  bv_secret: 0123456789abcdef0123456789abcdef\n  admin_secret: 0123456789abcdef0123456789abcdef\n  captcha_secret_base: 0123456789abcdef0123456789abcdef\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	conn, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: dbPath})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err := db.Migrate(conn); err != nil {
		t.Fatal(err)
	}
	return cfg, conn
}

// An account created, promoted, given a new password or deleted with
// `unmask user` is a change the admin's own page records when it is made
// there.  From the shell it wrote nothing; it writes the same actions under
// the name a shell is recorded as.
func TestUserCommandsAreAudited(t *testing.T) {
	cfg, conn := userCommandDB(t)
	const pw = "correct-horse-battery-staple"
	steps := []struct {
		run    func() error
		action string
	}{
		{func() error {
			return cmdUserCreate([]string{"-config", cfg, "-role", "viewer", "-password", pw, "alice"})
		}, "user_create"},
		{func() error { return cmdUserSetRole([]string{"-config", cfg, "alice", "admin"}) }, "user_set_role"},
		{func() error { return cmdUserResetPassword([]string{"-config", cfg, "-password", pw + "-2", "alice"}) }, "user_reset_password"},
		{func() error { return cmdUserDelete([]string{"-config", cfg, "alice"}) }, "user_delete"},
	}
	for _, s := range steps {
		if err := s.run(); err != nil {
			t.Fatalf("%s: %v", s.action, err)
		}
	}
	rows, err := conn.Query(`SELECT action, username, COALESCE(target, ''), COALESCE(detail, '') FROM unmask_user_audit ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var action, username, target, detail string
		if err := rows.Scan(&action, &username, &target, &detail); err != nil {
			t.Fatal(err)
		}
		if username != db.SchemaUpdateByCLI || target != "alice" {
			t.Errorf("%s: recorded under %q for %q, want %q for alice", action, username, target, db.SchemaUpdateByCLI)
		}
		if strings.Contains(detail, pw) {
			t.Errorf("%s: the row carries a password", action)
		}
		got = append(got, action)
	}
	if strings.Join(got, ",") != "user_create,user_set_role,user_reset_password,user_delete" {
		t.Errorf("audit rows: %v", got)
	}
}

// An account that was created and could not be locked exists all the same,
// and the log has it, as an account that is not locked.
func TestAnAccountCreatedWithoutItsLockIsAudited(t *testing.T) {
	cfg, conn := userCommandDB(t)
	if _, err := conn.Exec(`CREATE TRIGGER refuse_lock BEFORE UPDATE OF password_locked ON unmask_user
		BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	err := cmdUserCreate([]string{"-config", cfg, "-role", "viewer", "-password", "correct-horse-battery-staple", "-password-locked", "shared"})
	if err == nil || !strings.Contains(err.Error(), "the password lock was not set") {
		t.Fatalf("the command answered %v, want that the lock was not set", err)
	}
	var detail string
	if err := conn.QueryRow(`SELECT detail FROM unmask_user_audit WHERE action = 'user_create' AND target = 'shared'`).Scan(&detail); err != nil {
		t.Fatalf("the audit log on the account: %v", err)
	}
	if !strings.Contains(detail, `"password_locked":false`) {
		t.Errorf("the audit record %s says the account is locked", detail)
	}
}

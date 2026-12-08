package user

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"sync"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// openStampDB is a migrated SQLite store of the test's own.
func openStampDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return d
}

// openStampMariaDB is the MariaDB that UNMASK_TEST_MARIADB_* name, migrated
// (make test-mariadb); the test skips without one.
func openStampMariaDB(t *testing.T) *db.DB {
	t.Helper()
	host := os.Getenv("UNMASK_TEST_MARIADB_HOST")
	if host == "" {
		t.Skip("UNMASK_TEST_MARIADB_HOST not set; run `make test-mariadb` for a containerized MariaDB")
	}
	port := 3306
	if p := os.Getenv("UNMASK_TEST_MARIADB_PORT"); p != "" {
		if v, err := strconv.Atoi(p); err == nil {
			port = v
		}
	}
	envOr := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	d, err := db.Open(settings.DB{
		Driver: string(db.DriverMariaDB),
		MariaDB: settings.MariaDB{
			Host: host, Port: port,
			User:     envOr("UNMASK_TEST_MARIADB_USER", "root"),
			Password: os.Getenv("UNMASK_TEST_MARIADB_PASSWORD"),
			Database: envOr("UNMASK_TEST_MARIADB_DATABASE", "unmask_test"),
		},
	})
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	return d
}

// stampTag namespaces the accounts a test makes in a database it may share
// with other tests (MariaDB), and removes them when the test ends.
func stampTag(t *testing.T, d *db.DB, name string) string {
	t.Helper()
	tag := name + strconv.Itoa(os.Getpid()) + "-"
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM unmask_user WHERE username LIKE ?`, tag+"%") })
	return tag
}

// What ends an account's sessions draws it a new session stamp and still
// advances the generation (what a release from before the stamp checks, if
// one is downgraded to); everything else that writes the account leaves
// both alone.
func sessionStampMoves(t *testing.T, d *db.DB) {
	r := New(d)
	ctx := context.Background()
	tag := stampTag(t, d, "stamp")

	u, err := r.Create(ctx, tag+"alice", "first-password-1", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSessionStamp(u.SessionStamp) || u.SessionGen != 0 {
		t.Fatalf("a new account: stamp %q, generation %d; want a stamp and generation 0", u.SessionStamp, u.SessionGen)
	}
	other, err := r.CreateWithProfile(ctx, tag+"bob", "first-password-1", RoleViewer, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if !IsSessionStamp(other.SessionStamp) || other.SessionStamp == u.SessionStamp {
		t.Fatalf("a second account's stamp %q (the first's %q)", other.SessionStamp, u.SessionStamp)
	}

	prev := *u
	check := func(what string, ends bool) {
		t.Helper()
		cur, err := r.GetByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		switch {
		case !IsSessionStamp(cur.SessionStamp):
			t.Fatalf("after %s: stamp %q", what, cur.SessionStamp)
		case ends && (cur.SessionStamp == prev.SessionStamp || cur.SessionGen != prev.SessionGen+1):
			t.Fatalf("after %s: stamp %q (was %q), generation %d (was %d); want a new stamp and the next generation",
				what, cur.SessionStamp, prev.SessionStamp, cur.SessionGen, prev.SessionGen)
		case !ends && (cur.SessionStamp != prev.SessionStamp || cur.SessionGen != prev.SessionGen):
			t.Fatalf("after %s: stamp %q (was %q), generation %d (was %d); want both kept",
				what, cur.SessionStamp, prev.SessionStamp, cur.SessionGen, prev.SessionGen)
		}
		prev = *cur
	}

	if err := r.SetPassword(ctx, u.ID, "second-password-2"); err != nil {
		t.Fatal(err)
	}
	check("SetPassword", true)
	if err := r.RehashPassword(ctx, u.ID, "second-password-2"); err != nil {
		t.Fatal(err)
	}
	check("RehashPassword (the password did not change)", false)
	if err := CheckPassword(prev.PasswordHash, "second-password-2"); err != nil {
		t.Fatalf("the rehashed password no longer checks: %v", err)
	}
	if err := r.SetDisabled(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	check("a suspension", true)
	if err := r.SetDisabled(ctx, u.ID, false); err != nil {
		t.Fatal(err)
	}
	check("re-enabling (sessions from before stay ended)", false)
	if prev.Disabled {
		t.Fatal("re-enabling did not clear the flag")
	}
	if err := r.EndSessions(ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	check("EndSessions", true)
	if err := r.SetRole(ctx, u.ID, RoleViewer); err != nil {
		t.Fatal(err)
	}
	check("SetRole (the middleware reads the role from the row)", false)
	if err := r.SetProfile(ctx, u.ID, tag+"alice@example.com", true); err != nil {
		t.Fatal(err)
	}
	if err := r.SetPasswordLocked(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	if err := r.IssueResetToken(ctx, u.ID, "reset-token-for-the-test", 3600); err != nil {
		t.Fatal(err)
	}
	r.TouchLastLogin(ctx, u.ID)
	if err := r.SetUILang(ctx, u.ID, "ja"); err != nil {
		t.Fatal(err)
	}
	check("the profile, the password lock, a reset token, a sign-in time and the language", false)
	if cur, err := r.GetByID(ctx, other.ID); err != nil || cur.SessionStamp != other.SessionStamp {
		t.Fatalf("the other account's stamp moved with the first's: %q (was %q, %v)", cur.SessionStamp, other.SessionStamp, err)
	}

	if err := r.SetPassword(ctx, 1<<40, "nobody-password-9"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("SetPassword on a missing account: err=%v, want ErrNotFound", err)
	}
	if err := r.EndSessions(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Fatalf("EndSessions on a missing account: err=%v, want ErrNotFound", err)
	}
}

// clearStamp gives account id the empty stamp of a row from before
// migration 0056.
func clearStamp(t *testing.T, d *db.DB, id int64) {
	t.Helper()
	if _, err := d.Exec(`UPDATE unmask_user SET session_stamp = '' WHERE id = ?`, id); err != nil {
		t.Fatal(err)
	}
}

// An account from before migration 0056 has no stamp.  EnsureSessionStamp
// gives it one, stored where the row has none and read back, so sessions
// issued at the same moment all carry the one stored first.  It gives none
// on an account changed since the caller read it -- another password, a
// suspension, a removal -- whose new stamp may be the one that ended its
// sessions.  An account that has its stamp is answered without a write.
func lazySessionStamp(t *testing.T, d *db.DB) {
	r := New(d)
	ctx := context.Background()
	tag := stampTag(t, d, "lazy")

	u, err := r.Create(ctx, tag+"carol", "first-password-1", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	// Answered from the row read, with no write: refused writes do not matter.
	d.HoldWrites(true)
	got, err := r.EnsureSessionStamp(ctx, u)
	d.HoldWrites(false)
	if err != nil || got != u.SessionStamp {
		t.Fatalf("an account with a stamp: %q, %v; want its own %q", got, err, u.SessionStamp)
	}

	// At once, for an account with none.
	for round := 0; round < 5; round++ {
		clearStamp(t, d, u.ID)
		read, err := r.GetByID(ctx, u.ID)
		if err != nil || read.SessionStamp != "" {
			t.Fatalf("round %d: the cleared row reads %q, %v", round, read.SessionStamp, err)
		}
		const n = 6
		stamps := make([]string, n)
		errs := make([]error, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for i := range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				mine := *read // each issue holds the row as it read it
				<-start
				stamps[i], errs[i] = r.EnsureSessionStamp(ctx, &mine)
			}()
		}
		close(start)
		wg.Wait()
		cur, err := r.GetByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		if !IsSessionStamp(cur.SessionStamp) {
			t.Fatalf("round %d: the row holds %q after the issues", round, cur.SessionStamp)
		}
		for i := range n {
			if errs[i] != nil || stamps[i] != cur.SessionStamp {
				t.Fatalf("round %d, issue %d: %q, %v; want the stored stamp %q", round, i, stamps[i], errs[i], cur.SessionStamp)
			}
		}
		if cur.SessionGen != read.SessionGen || cur.PasswordHash != read.PasswordHash {
			t.Fatalf("round %d: giving a stamp changed more than the stamp", round)
		}
	}

	// Changed since it was read: no stamp is handed out on what was read.
	for i, c := range []struct {
		name   string
		change func(id int64) error
		want   error
	}{
		{"password changed", func(id int64) error { return r.SetPassword(ctx, id, "another-password-2") }, ErrSessionsEnded},
		{"suspended", func(id int64) error { return r.SetDisabled(ctx, id, true) }, ErrSessionsEnded},
		{"removed", func(id int64) error { return r.Delete(ctx, id) }, ErrNotFound},
	} {
		v, err := r.Create(ctx, fmt.Sprintf("%sv%d", tag, i), "first-password-1", RoleAdmin)
		if err != nil {
			t.Fatal(err)
		}
		clearStamp(t, d, v.ID)
		read, err := r.GetByID(ctx, v.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := c.change(v.ID); err != nil {
			t.Fatal(err)
		}
		if got, err := r.EnsureSessionStamp(ctx, read); !errors.Is(err, c.want) || got != "" {
			t.Errorf("%s since the read: %q, %v; want %v", c.name, got, err, c.want)
		}
	}

	// A write is what it takes, and a hold on the writes refuses it.
	w, err := r.Create(ctx, tag+"held", "first-password-1", RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	clearStamp(t, d, w.ID)
	read, err := r.GetByID(ctx, w.ID)
	if err != nil {
		t.Fatal(err)
	}
	d.HoldWrites(true)
	_, err = r.EnsureSessionStamp(ctx, read)
	d.HoldWrites(false)
	if !errors.Is(err, db.ErrWritesHeld) {
		t.Fatalf("giving a stamp while the writes are held: %v, want ErrWritesHeld", err)
	}
	if got, err := r.EnsureSessionStamp(ctx, read); err != nil || !IsSessionStamp(got) {
		t.Fatalf("after the hold: %q, %v", got, err)
	}
}

func TestSessionStampMoves(t *testing.T) { sessionStampMoves(t, openStampDB(t)) }

func TestLazySessionStamp(t *testing.T) { lazySessionStamp(t, openStampDB(t)) }

// The same on MariaDB: migration 0056's column and the conditional write.
// Runs under `make test-mariadb` (UNMASK_TEST_MARIADB_HOST); skips without it.
func TestMariaDB_SessionStamp(t *testing.T) {
	d := openStampMariaDB(t)
	t.Run("moves", func(t *testing.T) { sessionStampMoves(t, d) })
	t.Run("lazy", func(t *testing.T) { lazySessionStamp(t, d) })
}

func TestIsSessionStamp(t *testing.T) {
	s, err := newSessionStamp()
	if err != nil {
		t.Fatal(err)
	}
	if !IsSessionStamp(s) {
		t.Fatalf("a drawn stamp %q is not one", s)
	}
	for _, bad := range []string{"", "0", "00112233445566778899AABBCCDDEEFF", "00112233445566778899aabbccddeef", "00112233445566778899aabbccddeeff0", "00112233445566778899aabbccddeefg", "0011223344556677.899aabbccddeeff"} {
		if IsSessionStamp(bad) {
			t.Errorf("%q passes for a stamp", bad)
		}
	}
}

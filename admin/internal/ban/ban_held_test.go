package ban

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A honeypot hit arrives on the access log's receive loop while a schema
// update holds the write lock.  The ban must not make that loop wait out the
// busy timeout at every hit (the socket behind it drops what it cannot hold),
// and must not be lost because its write failed: it is kept, and written when
// the lock is free.
func TestAutomaticBanWaitsForHeldWrites(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	banFile := filepath.Join(dir, "ban.list")
	mgr := New(d, banFile, time.Hour)
	created := 0
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) { created++ }
	rows := func() int {
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	d.HoldWrites(true)
	t0 := time.Now()
	mgr.AddWithSourceAction(context.Background(), "203.0.113.30", "t13d_x", SourceHoneypot, "trap /wp-login.php", "", "deny")
	mgr.AddWithSourceAction(context.Background(), "203.0.113.31", "", SourceHoneypot, "trap /.env", "", "")
	// A write that waited would sit out the busy timeout, five seconds.  The
	// bound is a second and not a few hundred milliseconds: a loaded CI runner
	// has stalled this for longer than that with nothing waiting at all.
	if took := time.Since(t0); took > time.Second {
		t.Errorf("two bans took %v while writes were held; they must not wait for the lock", took)
	}
	if n := rows(); n != 0 {
		t.Fatalf("%d ban(s) written while writes were held", n)
	}
	if created != 0 {
		t.Error("the ban was announced before it was written")
	}
	before := time.Now().Unix()

	d.HoldWrites(false)
	mgr.writeHeld()
	if mgr.shouldFlush() {
		if err := mgr.flush(); err != nil {
			t.Fatal(err)
		}
	}
	if n := rows(); n != 2 {
		t.Fatalf("%d of 2 kept bans were written", n)
	}
	if created != 2 {
		t.Errorf("OnCreated ran %d times, want once per ban", created)
	}
	// The ban dates from the hit, not from when it could be written: its
	// expiry is counted from the offence.
	var bannedAt int64
	if err := d.QueryRow(`SELECT banned_at FROM unmask_ban WHERE ip = '203.0.113.30'`).Scan(&bannedAt); err != nil {
		t.Fatal(err)
	}
	if bannedAt > before {
		t.Errorf("banned_at = %d, after the hold ended (%d)", bannedAt, before)
	}
	file, _ := os.ReadFile(banFile)
	for _, want := range []string{"203.0.113.30|t13d_x|honeypot|deny", "203.0.113.31|"} {
		if !strings.Contains(string(file), want) {
			t.Errorf("the ban file does not carry %q:\n%s", want, file)
		}
	}
	// Written once: a second pass finds nothing kept.
	mgr.writeHeld()
	if n := rows(); n != 2 || created != 2 {
		t.Errorf("a second pass wrote again: rows=%d created=%d", n, created)
	}
}

// TestKeptBansAreEnforcedAtOnce: a ban kept while a schema update holds the
// writes is enforced meanwhile -- the ban file (native) is written from the
// table and the kept bans, and the checks (forward-auth) look at both -- where
// it used to wait for the end of the build.  A scanner that trips the
// honeypot again and again is one entry, not thousands.
func TestKeptBansAreEnforcedAtOnce(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	banFile := filepath.Join(dir, "ban.list")
	mgr := New(d, banFile, time.Hour)
	ctx := context.Background()

	d.HoldWrites(true)
	for i := 0; i < 50; i++ {
		mgr.AddWithSourceAction(ctx, "203.0.113.40", "t13d_y", SourceHoneypot, "trap /wp-login.php", "", "")
	}
	mgr.AddWithSourceAction(ctx, "203.0.113.41", "", SourceHoneypot, "trap /.env", "", "deny")
	mgr.mu.Lock()
	kept := len(mgr.held)
	mgr.mu.Unlock()
	if kept != 2 {
		t.Errorf("%d kept bans for two clients", kept)
	}
	if !mgr.IsBanned(ctx, "203.0.113.40", "t13d_y") || !mgr.IsBanned(ctx, "203.0.113.41", "") {
		t.Error("a kept ban is not enforced by the checks")
	}
	if action, source, ok := mgr.IsBannedActionSource(ctx, "203.0.113.41", ""); !ok || action != "deny" || source != SourceHoneypot {
		t.Errorf("the check's answer for a kept ban = %q %q %v", action, source, ok)
	}
	mgr.settle()
	file, _ := os.ReadFile(banFile)
	for _, want := range []string{"203.0.113.40|t13d_y|honeypot|", "203.0.113.41||honeypot|deny"} {
		if !strings.Contains(string(file), want) {
			t.Errorf("the ban file does not carry the kept ban %q:\n%s", want, file)
		}
	}

	// At shutdown, with the lock free: written.
	mgr.FlushHeld() // still held: nothing
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n)
	if n != 0 {
		t.Fatalf("%d written while writes were held", n)
	}
	d.HoldWrites(false)
	mgr.FlushHeld()
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n)
	if n != 2 {
		t.Errorf("%d of 2 kept bans written", n)
	}
}

// TestKeptBansStayInTheFileWhileWritten: the kept bans are written to the
// table one at a time once the hold ends, and an addition's flush can come in
// between.  A kept ban leaves the list only once its row is there: the file
// written in between carries every one of them, where it used to carry only
// those already written -- the rest were unbanned until the next flush.
func TestKeptBansStayInTheFileWhileWritten(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	banFile := filepath.Join(dir, "ban.list")
	mgr := New(d, banFile, time.Hour)
	ctx := context.Background()

	d.HoldWrites(true)
	mgr.AddWithSourceAction(ctx, "203.0.113.50", "", SourceHoneypot, "trap /wp-login.php", "", "deny")
	mgr.AddWithSourceAction(ctx, "203.0.113.51", "", SourceHoneypot, "trap /.env", "", "deny")
	d.HoldWrites(false)

	var between []byte
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) {
		if between == nil { // after the first row, before the second
			if err := mgr.flush(); err != nil {
				t.Error(err)
			}
			between, _ = os.ReadFile(banFile)
		}
	}
	mgr.writeHeld()
	for _, want := range []string{"203.0.113.50||honeypot|deny", "203.0.113.51||honeypot|deny"} {
		if !strings.Contains(string(between), want) {
			t.Errorf("the file written while the kept bans were being written lacks %q:\n%s", want, between)
		}
	}
	mgr.mu.Lock()
	left := len(mgr.held)
	mgr.mu.Unlock()
	if left != 0 {
		t.Errorf("%d kept ban(s) still listed after they were written", left)
	}
}

// TestKeptBansAreWrittenOnce: the loop's tick and the daemon's shutdown can
// write the kept bans at the same moment.  Each is written, and announced,
// once.
func TestKeptBansAreWrittenOnce(t *testing.T) {
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	mgr := New(d, filepath.Join(dir, "ban.list"), time.Hour)
	ctx := context.Background()
	d.HoldWrites(true)
	for i := 0; i < 20; i++ {
		mgr.AddWithSourceAction(ctx, fmt.Sprintf("203.0.113.%d", 100+i), "", SourceHoneypot, "trap /.env", "", "deny")
	}
	d.HoldWrites(false)

	var mu sync.Mutex
	announced := map[string]int{}
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) {
		mu.Lock()
		announced[ip]++
		mu.Unlock()
	}
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			mgr.writeHeld()
		}()
	}
	wg.Wait()
	for ip, n := range announced {
		if n != 1 {
			t.Errorf("%s announced %d times", ip, n)
		}
	}
	if len(announced) != 20 {
		t.Errorf("%d of 20 kept bans announced", len(announced))
	}
}

// A check finds an operator's ban while it goes from the kept ones into the
// table: read one after the other, the kept bans that stand in place of a row
// and the ones that hold on the client could be from either side of it.
func TestAnOperatorsBanHoldsWhileItIsWritten(t *testing.T) {
	d, mgr, _ := openHeldTest(t)
	ctx := context.Background()
	for i := 0; i < 40; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i+1)
		d.HoldWrites(true)
		if err := mgr.AddManual(ctx, ip, "", "by hand", "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
		d.HoldWrites(false)
		done := make(chan struct{})
		go func() {
			defer close(done)
			mgr.writeHeld()
		}()
		for writing := true; writing; {
			select {
			case <-done:
				writing = false
			default:
			}
			if _, _, banned := mgr.IsBannedActionSource(ctx, ip, fingerprintN(1)); !banned {
				t.Fatalf("%s is not banned while its ban is written", ip)
			}
		}
	}
}

// openHeldTest: a migrated SQLite and a manager with a ban file, for the
// tests of what an operator does during a hold.
func openHeldTest(t *testing.T) (*db.DB, *Manager, string) {
	t.Helper()
	dir := t.TempDir()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(dir, "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	banFile := filepath.Join(dir, "ban.list")
	return d, New(d, banFile, time.Hour), banFile
}

// TestOperatorBanDuringAHold: a ban the operator places while a schema update
// holds the writes is in force at once -- the file, the checks, the list --
// and announced at once; it is written when the lock is free, once, and not
// announced again.
func TestOperatorBanDuringAHold(t *testing.T) {
	d, mgr, banFile := openHeldTest(t)
	ctx := context.Background()
	created := 0
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) { created++ }
	rows := func() int {
		var n int
		if err := d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	d.HoldWrites(true)
	t0 := time.Now()
	if err := mgr.AddManualWithScope(ctx, "203.0.113.50", "", ScopeIPOnly, "during the update", "op", "", 0); err != nil {
		t.Fatalf("an operator's ban during a hold: %v", err)
	}
	if took := time.Since(t0); took > time.Second {
		t.Errorf("the ban took %v while writes were held; it must not wait for the lock", took)
	}
	if n := rows(); n != 0 {
		t.Fatalf("%d ban(s) written while writes were held", n)
	}
	if created != 1 {
		t.Errorf("OnCreated ran %d times, want once, at once: the operator is here now", created)
	}
	if !mgr.IsBanned(ctx, "203.0.113.50", "") {
		t.Error("the kept ban is not enforced by the checks")
	}
	if file, _ := os.ReadFile(banFile); !strings.Contains(string(file), "203.0.113.50||manual|deny") {
		t.Errorf("the ban file does not carry the kept ban:\n%s", file)
	}
	snap := mgr.Snapshot()
	if len(snap) != 1 || !snap[0].Held || snap[0].ID != 0 || snap[0].Source != SourceManual || snap[0].Scope != ScopeIPOnly || snap[0].BannedBy != "op" {
		t.Fatalf("the list during the hold = %+v, want the kept ban, marked as held", snap)
	}

	d.HoldWrites(false)
	mgr.writeHeld()
	if n := rows(); n != 1 {
		t.Fatalf("%d row(s) after the hold, want the kept ban written", n)
	}
	if created != 1 {
		t.Errorf("OnCreated ran %d times in all; the write must not announce the ban again", created)
	}
	snap = mgr.Snapshot()
	if len(snap) != 1 || snap[0].Held || snap[0].ID == 0 || snap[0].Reason != "during the update" {
		t.Errorf("the list after the hold = %+v, want the row, no longer marked", snap)
	}
	mgr.writeHeld() // nothing kept: nothing changes
	if n := rows(); n != 1 || created != 1 {
		t.Errorf("a second pass changed things: rows=%d created=%d", n, created)
	}
}

// TestLiftingABanDuringAHold: a row the operator unbans during a hold is out
// of the file, the checks and the list at once, and deleted when the lock is
// free.  Placed again meanwhile, the key is a row of its own.
func TestLiftingABanDuringAHold(t *testing.T) {
	d, mgr, banFile := openHeldTest(t)
	ctx := context.Background()
	if err := mgr.AddManualWithScope(ctx, "203.0.113.60", "t13d_z", "", "first", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM unmask_ban WHERE ip = '203.0.113.60'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	if !mgr.IsBanned(ctx, "203.0.113.60", "t13d_z") {
		t.Fatal("the row is not enforced before the hold")
	}

	d.HoldWrites(true)
	if _, err := mgr.Remove(ctx, id); err != nil {
		t.Fatalf("lifting a ban during a hold: %v", err)
	}
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban WHERE id = ?`, id).Scan(&n)
	if n != 1 {
		t.Fatal("the row was deleted while writes were held")
	}
	if mgr.IsBanned(ctx, "203.0.113.60", "t13d_z") || mgr.IsBanned(ctx, "203.0.113.60", "") {
		t.Error("a lifted ban is still enforced by the checks")
	}
	if _, _, banned := mgr.IsBannedActionSource(ctx, "203.0.113.60", "t13d_z"); banned {
		t.Error("a lifted ban is still answered by IsBannedActionSource")
	}
	mgr.settle()
	if file, _ := os.ReadFile(banFile); strings.Contains(string(file), "203.0.113.60|t13d_z") {
		t.Errorf("the ban file still carries the lifted ban:\n%s", file)
	}
	if snap := mgr.Snapshot(); len(snap) != 0 {
		t.Errorf("the list still shows the lifted ban: %+v", snap)
	}
	if _, err := mgr.Remove(ctx, id+100); err == nil {
		t.Error("lifting a row that is not there must fail")
	}
	// The same key, placed again during the hold: kept, listed, in force.
	if err := mgr.AddManualWithScope(ctx, "203.0.113.60", "t13d_z", "", "second", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	if snap := mgr.Snapshot(); len(snap) != 1 || !snap[0].Held || snap[0].Reason != "second" {
		t.Errorf("the list after placing the key again = %+v", snap)
	}
	if !mgr.IsBanned(ctx, "203.0.113.60", "t13d_z") {
		t.Error("the ban placed again is not enforced")
	}

	d.HoldWrites(false)
	mgr.writeHeld()
	var count int
	if err := d.QueryRow(`SELECT COUNT(*) FROM unmask_ban WHERE ip = '203.0.113.60'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("%d row(s) for the key after the hold, want the new one alone", count)
	}
	var reason string
	if err := d.QueryRow(`SELECT reason FROM unmask_ban WHERE ip = '203.0.113.60'`).Scan(&reason); err != nil || reason != "second" {
		t.Errorf("the row after the hold has reason %q (%v), want the ban placed again", reason, err)
	}
	if _, _, banned := mgr.IsBannedActionSource(ctx, "203.0.113.60", "t13d_z"); !banned {
		t.Error("the row written after the hold is not enforced")
	}
	mgr.mu.Lock()
	left := len(mgr.lifted)
	mgr.mu.Unlock()
	if left != 0 {
		t.Errorf("%d lifted id(s) still on the list after the delete", left)
	}
}

// TestLiftKept: a ban placed during a hold is lifted again from the list, by
// its key, since it has no row yet.
func TestLiftKept(t *testing.T) {
	d, mgr, banFile := openHeldTest(t)
	ctx := context.Background()
	d.HoldWrites(true)
	if err := mgr.AddManualWithScope(ctx, "203.0.113.70", "", ScopeIPOnly, "x", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	if was, err := mgr.LiftKept(ctx, "203.0.113.70", "", ScopeIPOnly); err != nil || was.Reason != "x" {
		t.Fatalf("the kept ban was not found by its key: %+v, %v", was, err)
	}
	if mgr.IsBanned(ctx, "203.0.113.70", "") {
		t.Error("a dropped ban is still enforced")
	}
	mgr.settle()
	if file, _ := os.ReadFile(banFile); strings.Contains(string(file), "203.0.113.70") {
		t.Errorf("the ban file still carries the dropped ban:\n%s", file)
	}
	if snap := mgr.Snapshot(); len(snap) != 0 {
		t.Errorf("the list still shows the dropped ban: %+v", snap)
	}
	if _, err := mgr.LiftKept(ctx, "203.0.113.70", "", ScopeIPOnly); err == nil {
		t.Error("lifted twice")
	}
	d.HoldWrites(false)
	mgr.writeHeld()
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n)
	if n != 0 {
		t.Errorf("%d row(s) written for a dropped ban", n)
	}
}

// TestEditDuringAHoldIsRefused: an edit rewrites the row, and nothing can be
// kept for it; it is refused with the reason.
func TestEditDuringAHoldIsRefused(t *testing.T) {
	d, mgr, _ := openHeldTest(t)
	ctx := context.Background()
	if err := mgr.AddManualWithScope(ctx, "203.0.113.80", "", ScopeIPOnly, "x", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := d.QueryRow(`SELECT id FROM unmask_ban WHERE ip = '203.0.113.80'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	d.HoldWrites(true)
	if _, err := mgr.UpdateManual(ctx, id, "203.0.113.80", "", ScopeIPOnly, "y", "", 0); !errors.Is(err, db.ErrWritesHeld) {
		t.Errorf("an edit during a hold: %v, want ErrWritesHeld", err)
	}
}

// TestAutomaticBanKeptWhenTheWriteIsSlow: an automatic ban runs on the
// access log's receive loop.  Against another writer's transaction it must
// not wait out the busy timeout: it is kept, in force from the file and the
// checks, and written when the lock is free.
func TestAutomaticBanKeptWhenTheWriteIsSlow(t *testing.T) {
	d, mgr, banFile := openHeldTest(t)
	ctx := context.Background()
	created := 0
	mgr.OnCreated = func(ip, ja4, source, reason, bannedBy string) { created++ }
	// Another writer's transaction, open for the duration.
	c, err := d.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	mgr.AddWithSourceAction(ctx, "203.0.113.90", "t13d_k", SourceHoneypot, "trap /wp-login.php", "", "deny")
	if took := time.Since(t0); took > 4*time.Second { // of the five; it gives up after 0.3
		t.Errorf("the ban took %v against a held write lock; it must give up well before the busy timeout", took)
	}
	if !mgr.IsBanned(ctx, "203.0.113.90", "t13d_k") {
		t.Error("the kept ban is not enforced by the checks")
	}
	select {
	case <-mgr.wake:
	default:
		t.Error("the loop was not woken for the kept ban")
	}
	if err := mgr.flush(); err != nil {
		t.Fatal(err)
	}
	if file, _ := os.ReadFile(banFile); !strings.Contains(string(file), "203.0.113.90|t13d_k|honeypot|deny") {
		t.Errorf("the ban file does not carry the kept ban:\n%s", file)
	}
	var n int
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&n)
	if n != 0 || created != 0 {
		t.Fatalf("rows=%d created=%d while the lock was held; want nothing written or announced yet", n, created)
	}
	// The lock free: the loop's write lands it, once.
	if _, err := c.ExecContext(ctx, "ROLLBACK"); err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	mgr.writeHeld()
	_ = d.QueryRow(`SELECT COUNT(*) FROM unmask_ban WHERE ip = '203.0.113.90'`).Scan(&n)
	if n != 1 || created != 1 {
		t.Errorf("after the lock: rows=%d created=%d, want 1 and 1", n, created)
	}
}

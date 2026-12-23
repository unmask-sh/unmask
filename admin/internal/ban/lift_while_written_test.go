package ban

import (
	"context"
	"strings"
	"testing"
	"time"
)

// inTable is the action, and the count, of the rows on an address.
func inTable(t *testing.T, m *Manager, ip string) (action string, n int) {
	t.Helper()
	if err := m.DB.QueryRow(`SELECT COUNT(*), COALESCE(MAX(action),'') FROM unmask_ban WHERE ip = ?`, ip).Scan(&n, &action); err != nil {
		t.Fatal(err)
	}
	return action, n
}

// The bans kept during a schema update are written one after another from a
// copy of the list.  One lifted while that goes on was written all the same:
// the page said it was gone, and the client was banned again.  Lifted here
// when the first of them is announced.
func TestABanLiftedWhileTheKeptOnesAreWrittenStaysLifted(t *testing.T) {
	ctx := context.Background()
	const first, second, third = "203.0.113.60", "203.0.113.61", "203.0.113.62"
	for name, lift := range map[string]func(m *Manager) error{
		"by its key": func(m *Manager) error {
			_, err := m.LiftKept(ctx, second, keyJA4, ScopeIPJA4)
			return err
		},
		"with the automatic ones": func(m *Manager) error {
			_, err := m.LiftAuto(ctx, func(e Entry) bool { return e.IP == second })
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			d, m, banFile := openMirrorTest(t)
			d.HoldWrites(true)
			for _, ip := range []string{first, second, third} {
				m.AddWithSourceAction(ctx, ip, keyJA4, SourceHoneypot, "trap", "", "deny")
			}
			d.HoldWrites(false)
			var announced []string
			m.OnCreated = func(ip, ja4, source, reason, bannedBy string) {
				announced = append(announced, ip)
				if ip != first {
					return
				}
				if err := lift(m); err != nil {
					t.Errorf("not lifted: %v", err)
				}
			}
			m.writeHeld()
			m.settle()
			if _, n := inTable(t, m, second); n != 0 || m.IsBanned(ctx, second, keyJA4) || inFile(t, banFile, second, keyJA4) != "" {
				t.Errorf("the ban lifted during the write is there again (%d row)", n)
			}
			if got := strings.Join(announced, " "); got != first+" "+third {
				t.Errorf("announced: %s", got)
			}
			if !m.IsBanned(ctx, first, keyJA4) || !m.IsBanned(ctx, third, keyJA4) || len(m.Snapshot()) != 2 {
				t.Errorf("the others: %+v", m.Snapshot())
			}
		})
	}
}

// The list was drawn while the ban had no row; it has one when the button is
// pressed, or the row is lifted already.
func TestLiftKeptTakesTheRowTheBanHasBecome(t *testing.T) {
	ctx := context.Background()
	const ip = "203.0.113.63"
	for _, again := range []bool{false, true} {
		d, m, banFile := openMirrorTest(t)
		d.HoldWrites(true)
		if err := m.AddManualWithScope(ctx, ip, "", ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
		d.HoldWrites(false)
		m.writeHeld()
		d.HoldWrites(again)
		was, err := m.LiftKept(ctx, ip, "", ScopeIPOnly)
		if err != nil || was.BannedBy != "op" || was.Reason != "by hand" {
			t.Fatalf("held again %v: %+v, %v", again, was, err)
		}
		if _, err := m.LiftKept(ctx, ip, "", ScopeIPOnly); err == nil || err.Error() != "not found" {
			t.Errorf("held again %v: lifted a second time: %v", again, err)
		}
		m.settle()
		if m.IsBanned(ctx, ip, keyJA4) || inFile(t, banFile, ip, keyJA4) != "" || len(m.Snapshot()) != 0 {
			t.Errorf("held again %v: still in force", again)
		}
		d.HoldWrites(false)
		m.writeHeld()
		if _, n := inTable(t, m, ip); n != 0 {
			t.Errorf("held again %v: the row is left", again)
		}
	}
}

// Between the end of a schema update and the write of what it kept, a new ban
// stands: neither the older one kept on its key is written over it, nor is it
// deleted with the row it would have taken over, which was lifted meanwhile.
func TestABanPlacedRightAfterAnUpdateStands(t *testing.T) {
	ctx := context.Background()
	const ip = "203.0.113.64"
	operators := func(m *Manager, action string) {
		t.Helper()
		if err := m.AddManualWithScope(ctx, ip, keyJA4, ScopeIPJA4, "by hand", "op", action, 0); err != nil {
			t.Fatal(err)
		}
	}
	for name, during := range map[string]func(m *Manager){
		"another was kept on its key": func(m *Manager) { operators(m, "captcha_only") },
		"its row was lifted": func(m *Manager) {
			if _, err := m.Remove(ctx, m.Snapshot()[0].ID); err != nil {
				t.Fatal(err)
			}
		},
	} {
		for placed, place := range map[string]func(m *Manager){
			"by hand":   func(m *Manager) { operators(m, "deny") },
			"by a trap": func(m *Manager) { m.AddWithSourceAction(ctx, ip, keyJA4, SourceHoneypot, "trap", "", "deny") },
			"by a rule": func(m *Manager) {
				m.AddAuto(ctx, ip, keyJA4, ScopeIPJA4, "probe_4xx", "10 pages not found", "deny", 600)
			},
		} {
			if name == "another was kept on its key" && placed != "by hand" {
				continue // an automatic ban leaves an operator's
			}
			t.Run(name+", "+placed, func(t *testing.T) {
				d, m, banFile := openMirrorTest(t)
				operators(m, "captcha_only")
				d.HoldWrites(true)
				during(m)
				d.HoldWrites(false)
				place(m)
				for _, when := range []string{"before the write", "after it"} {
					m.settle()
					action, _, _ := m.IsBannedActionSource(ctx, ip, keyJA4)
					if file := inFile(t, banFile, ip, keyJA4); action != "deny" || !strings.HasSuffix(file, "|deny") {
						t.Errorf("%s: the checks answer %q, nginx reads %q; want deny", when, action, file)
					}
					m.writeHeld()
				}
				if action, n := inTable(t, m, ip); n != 1 || action != "deny" {
					t.Errorf("%d rows, the action %q; want one that is deny", n, action)
				}
			})
		}
	}
}

// An edit is of the row as it is: one that was lifted is not there to edit,
// one lifted on the key the edit moves to makes room, and a ban kept on either
// key is not written over it.
func TestAnEditRightAfterAnUpdate(t *testing.T) {
	ctx := context.Background()
	const ip, to = "203.0.113.65", "203.0.113.66"
	d, m, _ := openMirrorTest(t)
	for _, a := range []string{ip, to} {
		if err := m.AddManualWithScope(ctx, a, "", ScopeIPOnly, "by hand", "op", "captcha_only", 0); err != nil {
			t.Fatal(err)
		}
	}
	id := map[string]int64{}
	for _, e := range m.Snapshot() {
		id[e.IP] = e.ID
	}
	d.HoldWrites(true)
	if err := m.AddManualWithScope(ctx, ip, "", ScopeIPOnly, "again", "op", "pow_only", 0); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Remove(ctx, id[to]); err != nil {
		t.Fatal(err)
	}
	d.HoldWrites(false)
	if _, err := m.UpdateManual(ctx, id[to], to, "", ScopeIPOnly, "edited", "deny", KeepExpiry); err == nil {
		t.Error("a lifted ban was edited, and would be in force again")
	}
	if _, err := m.UpdateManual(ctx, id[ip], to, "", ScopeIPOnly, "moved", "deny", KeepExpiry); err != nil {
		t.Fatalf("the ban is not moved to the key of the lifted one: %v", err)
	}
	m.writeHeld()
	list := m.Snapshot()
	if len(list) != 1 || list[0].ID != id[ip] || list[0].IP != to || list[0].Action != "deny" || list[0].Reason != "moved" {
		t.Errorf("after the kept bans were written: %+v, want the one edited row", list)
	}
}

// A ban can run out before it was ever a row: nginx went on enforcing it until
// the update was over, since nothing in the table changed.
func TestAKeptBanThatRunsOutLeavesTheFile(t *testing.T) {
	ctx := context.Background()
	d, m, banFile := openMirrorTest(t)
	d.HoldWrites(true)
	defer d.HoldWrites(false)
	const ip = "203.0.113.67"
	if err := m.AddManualWithScope(ctx, ip, keyJA4, ScopeIPJA4, "by hand", "op", "deny", 3600); err != nil {
		t.Fatal(err)
	}
	m.settle()
	writes := m.flushCount()
	if m.minute(); inFile(t, banFile, ip, keyJA4) == "" || m.flushCount() != writes {
		t.Fatalf("the kept ban is not in the file, or it is written each minute (%d times more)", m.flushCount()-writes)
	}
	m.mu.Lock()
	m.held[0].expiresAt = time.Now().Unix() - 1
	m.mu.Unlock()
	if m.minute(); inFile(t, banFile, ip, keyJA4) != "" {
		t.Error("the ban ran out, and nginx still enforces it")
	}
}

// A row lifted during a schema update is deleted by its ID, which a ban placed
// again on its key would take over.  With the delete refused at the first try
// that ban went into the row all the same, and went with it a minute later.
func TestABanPlacedAgainOutlivesTheDeleteOfTheRowBeforeIt(t *testing.T) {
	ctx := context.Background()
	d, m, banFile := openMirrorTest(t)
	const ip = "203.0.113.70"
	place := func(action string) {
		t.Helper()
		if err := m.AddManualWithScope(ctx, ip, keyJA4, ScopeIPJA4, "by hand", "op", action, 0); err != nil {
			t.Fatal(err)
		}
	}
	place("deny")
	d.HoldWrites(true)
	if _, err := m.Remove(ctx, m.Snapshot()[0].ID); err != nil {
		t.Fatal(err)
	}
	place("captcha_only")
	d.HoldWrites(false)
	if _, err := d.Exec(`CREATE TRIGGER refused BEFORE DELETE ON unmask_ban BEGIN SELECT RAISE(ABORT, 'busy'); END`); err != nil {
		t.Fatal(err)
	}
	for _, at := range []string{"with the delete refused", "at the next pass"} {
		m.writeHeld()
		m.settle()
		if got := inFile(t, banFile, ip, keyJA4); got != "manual|captcha_only" || !m.IsBanned(ctx, ip, keyJA4) {
			t.Errorf("%s: nginx reads %q, banned by the checks %v; want the ban placed again", at, got, m.IsBanned(ctx, ip, keyJA4))
		}
		if _, err := d.Exec(`DROP TRIGGER IF EXISTS refused`); err != nil {
			t.Fatal(err)
		}
	}
	if action, n := inTable(t, m, ip); n != 1 || action != "captcha_only" {
		t.Errorf("the table has %d rows, %q; want the ban placed again", n, action)
	}
}

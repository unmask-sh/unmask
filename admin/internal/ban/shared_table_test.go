package ban

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const sharedJA4 = "t13d1516h2_8daaf6152771_02713d6af862"

// Nodes that share a MariaDB share their bans, says the FAQ.  The table was
// shared; the file each node's nginx reads was written for the node's own
// changes only.
func TestNodesOnOneDatabaseShareTheirBans(t *testing.T) {
	path := filepath.Join(t.TempDir(), "t.db")
	nodesShareTheirBans(t, func() *db.DB {
		d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: path})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		if err := db.Migrate(d); err != nil {
			t.Fatal(err)
		}
		return d
	})
}

func TestMariaDB_NodesShareTheirBans(t *testing.T) {
	clean := func(d *db.DB) {
		if _, err := d.Exec(`DELETE FROM unmask_ban WHERE ip LIKE '203.0.113.7%'`); err != nil {
			t.Fatal(err)
		}
	}
	clean(mariadbFromEnv(t))
	t.Cleanup(func() { clean(mariadbFromEnv(t)) })
	nodesShareTheirBans(t, func() *db.DB { return mariadbFromEnv(t) })
}

// runOut lets the ban on ip have ended a minute ago.
func runOut(t *testing.T, d *db.DB, ip string) {
	t.Helper()
	if _, err := d.Exec(`UPDATE unmask_ban SET expires_at = ? WHERE ip = ?`, time.Now().Unix()-60, ip); err != nil {
		t.Fatal(err)
	}
}

func nodesShareTheirBans(t *testing.T, connect func() *db.DB) {
	t.Helper()
	ctx, dir := context.Background(), t.TempDir()
	node := func(name string) (*Manager, func() string) {
		file := filepath.Join(dir, name)
		m := New(connect(), file, 24*time.Hour)
		m.Start()
		t.Cleanup(m.Close)
		return m, func() string { b, _ := os.ReadFile(file); return string(b) }
	}
	a, fileA := node("a")
	b, fileB := node("b")
	place := func(m *Manager, ip string, sec int64) {
		t.Helper()
		if err := m.AddManualWithScope(ctx, ip, sharedJA4, ScopeIPJA4, "by hand", "op", "deny", sec); err != nil {
			t.Fatal(err)
		}
	}
	idOf := func(ip string) int64 {
		t.Helper()
		for _, e := range a.Snapshot() {
			if e.IP == ip {
				return e.ID
			}
		}
		t.Fatalf("no ban on %s", ip)
		return 0
	}
	// want is what a file has to hold, a minute after the change.
	want := func(what string, file func() string, banned, free []string) {
		t.Helper()
		s := file()
		for _, ip := range banned {
			if !strings.Contains(s, ip+"|") {
				t.Errorf("%s: %s is not banned", what, ip)
			}
		}
		for _, ip := range free {
			if strings.Contains(s, ip+"|") {
				t.Errorf("%s: %s is still banned", what, ip)
			}
		}
	}

	const lifted, short, mistyped, meant, placed, late = "203.0.113.70", "203.0.113.71", "203.0.113.72", "203.0.113.73", "203.0.113.74", "203.0.113.75"
	place(a, lifted, 0)
	place(a, mistyped, 0)
	place(a, short, 3600)
	a.settle()
	b.minute()
	want("placed on the other node", fileB, []string{lifted, short, mistyped}, nil)

	// A minute without a change writes nothing: every worker reads a new file.
	was := b.flushCount()
	b.minute()
	if n := b.flushCount(); n != was {
		t.Errorf("a minute without a change wrote the file %d time(s)", n-was)
	}

	if _, err := a.Remove(ctx, idOf(lifted)); err != nil {
		t.Fatal(err)
	}
	// The end, the time and the action of this one stay as they are.
	if _, err := a.UpdateManual(ctx, idOf(mistyped), meant, sharedJA4, ScopeIPJA4, "by hand", "deny", 0); err != nil {
		t.Fatal(err)
	}
	place(a, placed, 0)
	runOut(t, a.DB, short)
	a.minute() // takes the row that ran out out of the table
	want("the node of the changes", fileA, []string{meant, placed}, []string{lifted, short, mistyped})
	b.minute()
	want("the other node", fileB, []string{meant, placed}, []string{lifted, short, mistyped})
	if b.IsBanned(ctx, lifted, sharedJA4) {
		t.Error("the other node's own check still says banned of a lifted ban")
	}

	// The checks' copy may be read anew without a write of the file (an
	// automatic ban the table did not take): the file is still behind.
	place(a, late, 0)
	b.reloadMirror()
	b.minute()
	want("after a read of the table without a write", fileB, []string{late}, nil)
}

// While a schema update holds the writes, no row can be taken out of the
// table; one that runs out leaves the file all the same.
func TestABanThatRunsOutDuringAHoldLeavesTheFile(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "banned.txt")
	m := New(d, file, 24*time.Hour)
	if err := m.AddManualWithScope(context.Background(), "203.0.113.70", sharedJA4, ScopeIPJA4, "by hand", "op", "deny", 3600); err != nil {
		t.Fatal(err)
	}
	m.settle()
	if s, _ := os.ReadFile(file); !strings.Contains(string(s), "203.0.113.70|") {
		t.Fatalf("the ban is not in the file:\n%s", s)
	}
	runOut(t, d, "203.0.113.70")
	d.HoldWrites(true)
	defer d.HoldWrites(false)
	m.minute()
	if s, _ := os.ReadFile(file); strings.Contains(string(s), "203.0.113.70|") {
		t.Errorf("the ban ran out, and nginx still enforces it:\n%s", s)
	}
}

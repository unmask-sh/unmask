package dashboard

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func hiTestDB(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	return d
}

func hiInsert(t *testing.T, d *db.DB, host, ageExpr string) {
	t.Helper()
	if _, err := d.Exec(`INSERT INTO unmask_event
		(site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict, ja4_verdict_id,
		 phase, flags, reload_count, cookie_bv, cookie_br, payload_json, date_created)
		VALUES ('',?,'',0,x'7f000001','UA','','',0,'serve',0,0,'','','{}',datetime('now',?))`, host, ageExpr); err != nil {
		t.Fatalf("insert: %v", err)
	}
}

// TestHostInventorySingleHostApprox: a single-host DB uses the O(1) id-range
// estimate (flagged approximate), with an accurate last-seen.
func TestHostInventorySingleHostApprox(t *testing.T) {
	d := hiTestDB(t)
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		hiInsert(t, d, "h1", "-10 minutes")
	}
	inv, err := HostInventory(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv) != 1 || inv[0].HostID != "h1" {
		t.Fatalf("inventory = %+v, want single host h1", inv)
	}
	if !inv[0].EventsApprox {
		t.Error("single-host count must be flagged approximate")
	}
	if inv[0].Events != 5 { // ids 1..5, MAX-MIN+1 = 5
		t.Errorf("estimate = %d, want 5", inv[0].Events)
	}
	if inv[0].LastSeenTS == 0 {
		t.Error("last-seen must be set")
	}
}

// TestHostInventoryMultiHostExact: multiple hosts get exact per-host counts and
// are ordered most-recently-active first; a retired host keeps its true (old)
// last-seen.
func TestHostInventoryMultiHostExact(t *testing.T) {
	d := hiTestDB(t)
	ctx := context.Background()
	hiInsert(t, d, "old-host", "-90 minutes")
	hiInsert(t, d, "old-host", "-88 minutes")
	hiInsert(t, d, "old-host", "-86 minutes")
	hiInsert(t, d, "live-host", "-1 minutes")

	inv, err := HostInventory(ctx, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(inv) != 2 {
		t.Fatalf("inventory = %+v, want 2 hosts", inv)
	}
	// Most-recently-active first.
	if inv[0].HostID != "live-host" || inv[1].HostID != "old-host" {
		t.Errorf("order = [%s,%s], want [live-host, old-host]", inv[0].HostID, inv[1].HostID)
	}
	byID := map[string]HostInfo{inv[0].HostID: inv[0], inv[1].HostID: inv[1]}
	if byID["old-host"].Events != 3 || byID["old-host"].EventsApprox {
		t.Errorf("old-host = %d approx=%v, want exact 3", byID["old-host"].Events, byID["old-host"].EventsApprox)
	}
	if byID["live-host"].Events != 1 {
		t.Errorf("live-host events = %d, want 1", byID["live-host"].Events)
	}
}

// A count that did not end in time is unread, not 0: the page shows a dash
// for it, beside the host and when it last wrote.
func TestHostInventorySaysWhichCountsItCouldNotRead(t *testing.T) {
	for _, hosts := range [][]string{{"web1"}, {"web1", "web2"}} {
		d := hiTestDB(t)
		for _, h := range hosts {
			hiInsert(t, d, h, "-5 minutes")
		}
		inv, err := HostInventory(t.Context(), d)
		if err != nil || len(inv) != len(hosts) || inv[0].EventsUnread || inv[0].Events == 0 {
			t.Fatalf("the seed: %+v, %v", inv, err)
		}
		ended, end := context.WithCancel(t.Context())
		end()
		countHostEvents(ended, d, inv)
		for _, hi := range inv {
			if !hi.EventsUnread {
				t.Errorf("%d host(s): %s counts as %d events after a read that failed", len(hosts), hi.HostID, hi.Events)
			}
		}
		if _, err := HostInventory(ended, d); err == nil {
			t.Error("the hosts could not be listed, and nothing says so")
		}
	}
}

// The hosts and when each last wrote come from a few seeks of the index on
// MariaDB as well.  A GROUP BY with a COUNT(*) in it read every entry, on
// each visit to the sites tab and in each doctor run.
func TestMariaDB_HostInventoryDoesNotWalkTheLog(t *testing.T) {
	d, err := db.Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate mariadb: %v", err)
	}
	clear := func() {
		if _, err := d.Exec("DELETE FROM unmask_event"); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	const events = 2000
	if _, err := d.Exec(`INSERT INTO unmask_event (site, host, ip_address, phase, date_created)
		SELECT 'a.example', 'web1', x'7f000001', 'serve', UTC_TIMESTAMP(3) - INTERVAL seq SECOND FROM seq_1_to_2000`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec("ANALYZE TABLE unmask_event"); err != nil {
		t.Fatal(err)
	}
	d.SetMaxOpenConns(1) // the counter is a connection's own
	entriesRead := func() (n int) {
		var name string
		if err := d.QueryRow("SHOW SESSION STATUS LIKE 'Handler_read_next'").Scan(&name, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := entriesRead()
	inv, err := HostInventory(t.Context(), d)
	if err != nil || len(inv) != 1 || inv[0].HostID != "web1" || inv[0].Events != events || time.Since(time.Unix(inv[0].LastSeenTS, 0)) > time.Minute {
		t.Fatalf("inventory = %+v, %v; want web1 with %d events, just now", inv, err, events)
	}
	if read := entriesRead() - before; read > 50 {
		t.Errorf("listing one host read %d entries of the index", read)
	}
}

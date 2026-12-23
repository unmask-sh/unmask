package ban

import (
	"context"
	"fmt"
	"strings"
	"testing"
)

// The automatic bans a pick names are lifted together, out of the table and
// out of force; an operator's own stays, whatever the pick says of it.
func TestLiftAutoLiftsWhatIsPicked(t *testing.T) {
	d, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ja4 = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
	const many = 1100 // more than one statement deletes
	for i := 0; i < many; i++ {
		if _, err := d.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, action, scope) VALUES (?, ?, 'honeypot', 'custom: /search', ?, 0, '', 'ip_ja4')`,
			fmt.Sprintf("198.51.%d.%d", 100+i/250, i%250), ja4, 1000+i); err != nil {
			t.Fatal(err)
		}
	}
	mgr.AddWithSource(ctx, "203.0.113.1", ja4, SourceHoneypot, "wp: /wp-login.php", "")
	if err := mgr.AddManualWithScope(ctx, "203.0.113.2", ja4, ScopeIPJA4, "by hand: /search", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	if !mgr.IsBanned(ctx, "198.51.100.7", ja4) {
		t.Fatal("the bans to lift are not in force")
	}

	lifted, err := mgr.LiftAuto(ctx, func(e Entry) bool { return strings.Contains(e.Reason, "/search") })
	if err != nil || len(lifted) != many {
		t.Fatalf("%d lifted, err %v; want %d", len(lifted), err, many)
	}
	if e := lifted[0]; e.IP == "" || e.JA4 != ja4 || e.Reason != "custom: /search" {
		t.Errorf("a lifted ban is returned as %+v, for a record of it", e)
	}
	var left []string
	for _, e := range mgr.Snapshot() {
		left = append(left, e.IP)
	}
	if strings.Join(left, " ") != "203.0.113.1 203.0.113.2" {
		t.Errorf("left on the list: %v", left)
	}
	for ip, want := range map[string]bool{"198.51.100.7": false, "198.51.104.99": false, "203.0.113.1": true, "203.0.113.2": true} {
		if got := mgr.IsBanned(ctx, ip, ja4); got != want {
			t.Errorf("%s: banned %v, want %v", ip, got, want)
		}
	}
	if lifted, err := mgr.LiftAuto(ctx, func(e Entry) bool { return e.Source == SourceManual || e.BannedBy != "" }); err != nil || len(lifted) != 0 {
		t.Errorf("an operator's ban was lifted with the automatic ones: %+v %v", lifted, err)
	}
}

// During a schema update nothing can be deleted: what is picked is out of
// force at once, the bans kept in memory with it, and the rows go with the
// lock.
func TestLiftAutoDuringAnUpdate(t *testing.T) {
	d, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ja4 = "t13d1516h2_8daaf6152771_bbbbbbbbbbbb"
	mgr.AddWithSource(ctx, "203.0.113.1", ja4, SourceHoneypot, "custom: /search", "")
	d.HoldWrites(true)
	defer d.HoldWrites(false)
	mgr.AddWithSource(ctx, "203.0.113.3", ja4, SourceHoneypot, "custom: /search", "")
	if err := mgr.AddManualWithScope(ctx, "203.0.113.4", ja4, ScopeIPJA4, "by hand: /search", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	if n := len(mgr.Snapshot()); n != 3 {
		t.Fatalf("%d bans on the list, want 3", n)
	}
	lifted, err := mgr.LiftAuto(ctx, func(e Entry) bool { return strings.Contains(e.Reason, "/search") })
	if err != nil || len(lifted) != 2 {
		t.Fatalf("%d lifted, err %v; want 2", len(lifted), err)
	}
	check := func(when string) {
		t.Helper()
		for ip, want := range map[string]bool{"203.0.113.1": false, "203.0.113.3": false, "203.0.113.4": true} {
			if got := mgr.IsBanned(ctx, ip, ja4); got != want {
				t.Errorf("%s, %s: banned %v, want %v", when, ip, got, want)
			}
		}
		if list := mgr.Snapshot(); len(list) != 1 || list[0].IP != "203.0.113.4" {
			t.Errorf("%s, on the list: %+v", when, list)
		}
	}
	check("during the update")
	d.HoldWrites(false)
	mgr.FlushHeld()
	check("after the update")
	var rows int
	if err := d.QueryRow(`SELECT COUNT(*) FROM unmask_ban`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("%d rows in the table, err %v; want the operator's alone", rows, err)
	}
}

// A list that cannot be read is told apart from an empty one.
func TestTheBanListSaysWhenItCannotBeRead(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if list, err := mgr.List(gone); err == nil {
		t.Errorf("a list that was not read: %d bans and no error", len(list))
	}
	if _, err := mgr.LiftAuto(gone, func(Entry) bool { return true }); err == nil {
		t.Error("lifting from a list that was not read: no error")
	}
}

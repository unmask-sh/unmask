package ban

import (
	"os"
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// mariadbFromEnv opens and migrates the MariaDB `make test-mariadb` names in
// the environment, and skips without one.
func mariadbFromEnv(t *testing.T) *db.DB {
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
			Host:     host,
			Port:     port,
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
		t.Fatalf("migrate: %v", err)
	}
	return d
}

// TestMariaDB_AutomaticWriteLeavesAnOperatorsRow: the statement an automatic
// ban is written with (autoWriteOn) on MariaDB, whose ON DUPLICATE KEY
// UPDATE takes no condition: it inserts on a free key, rewrites an automatic
// row and an operator's row that has run out, and leaves a live operator's
// row as it is -- marked by banned_by or by the manual source.
func TestMariaDB_AutomaticWriteLeavesAnOperatorsRow(t *testing.T) {
	d := mariadbFromEnv(t)
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	ips := []string{"198.18.14.1", "198.18.14.2", "198.18.14.3", "198.18.14.4", "198.18.14.5"}
	clear := func() {
		for _, ip := range ips {
			if _, err := d.Exec(`DELETE FROM unmask_ban WHERE ip = ?`, ip); err != nil {
				t.Fatal(err)
			}
		}
	}
	clear()
	t.Cleanup(clear)
	now := time.Now().Unix()
	seed := func(ip, source, bannedBy string, expires int64) {
		if _, err := d.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
			VALUES (?, ?, ?, 'before', ?, ?, ?, 'deny', 'ip_ja4')`, ip, ja4, source, now-60, expires, bannedBy); err != nil {
			t.Fatal(err)
		}
	}
	seed(ips[1], SourceRateLimitAbuse, "", now+60)
	seed(ips[2], SourceManual, "", 0)
	seed(ips[3], SourceHoneypot, "op", 0)
	seed(ips[4], SourceManual, "op", now-10)

	cases := []struct {
		ip        string
		wantTaken bool
		want      banRow
	}{
		{ips[0], true, banRow{source: SourceHoneypot, action: "captcha_only", reason: "trap", expiresAt: now + 3600}},
		{ips[1], true, banRow{source: SourceHoneypot, action: "captcha_only", reason: "trap", expiresAt: now + 3600}},
		{ips[2], false, banRow{source: SourceManual, action: "deny", reason: "before", expiresAt: 0}},
		{ips[3], false, banRow{source: SourceHoneypot, action: "deny", bannedBy: "op", reason: "before", expiresAt: 0}},
		{ips[4], true, banRow{source: SourceHoneypot, action: "captcha_only", reason: "trap", expiresAt: now + 3600}},
	}
	for _, c := range cases {
		taken, err := autoWriteOn(d.Gorm, autoBan{ip: c.ip, ja4: ja4, scope: ScopeIPJA4, source: SourceHoneypot, reason: "trap",
			action: "captcha_only", bannedAt: now, expiresAt: now + 3600}, now)
		if err != nil {
			t.Fatalf("%s: %v", c.ip, err)
		}
		if taken != c.wantTaken {
			t.Errorf("%s: taken = %v, want %v", c.ip, taken, c.wantTaken)
		}
		var got banRow
		if err := d.QueryRow(`SELECT source, action, COALESCE(banned_by,''), COALESCE(reason,''), expires_at FROM unmask_ban
			WHERE ip = ? AND ja4 = ? AND scope = 'ip_ja4'`, c.ip, ja4).Scan(&got.source, &got.action, &got.bannedBy, &got.reason, &got.expiresAt); err != nil {
			t.Fatalf("%s: %v", c.ip, err)
		}
		if got != c.want {
			t.Errorf("%s: row %+v, want %+v", c.ip, got, c.want)
		}
	}
}

// TestMariaDB_EditThatChangesNothing: MariaDB answers an update with the rows
// it changed, so a ban saved as it is counts none -- and is not a ban that is
// not there.
func TestMariaDB_EditThatChangesNothing(t *testing.T) {
	d := mariadbFromEnv(t)
	const ip = "198.18.14.20"
	clear := func() {
		if _, err := d.Exec(`DELETE FROM unmask_ban WHERE ip = ?`, ip); err != nil {
			t.Fatal(err)
		}
	}
	clear()
	t.Cleanup(clear)
	mgr := New(d, "", time.Hour)
	if err := mgr.AddManualWithScope(t.Context(), ip, "", ScopeIPOnly, "as it is", "op", "deny", 3600); err != nil {
		t.Fatal(err)
	}
	var id, ends int64
	row := func() (n int64) {
		if err := d.QueryRow(`SELECT id, expires_at FROM unmask_ban WHERE ip = ?`, ip).Scan(&id, &n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	ends = row()
	if _, err := mgr.UpdateManual(t.Context(), id, ip, "", ScopeIPOnly, "as it is", "deny", KeepExpiry); err != nil {
		t.Errorf("an edit that changes nothing: %v", err)
	}
	if got := row(); got != ends {
		t.Errorf("the end moved from %d to %d", ends, got)
	}
	if _, err := mgr.UpdateManual(t.Context(), id+1000, ip, "", ScopeIPOnly, "as it is", "deny", KeepExpiry); err == nil {
		t.Error("an edit of a ban that is not there was accepted")
	}
}

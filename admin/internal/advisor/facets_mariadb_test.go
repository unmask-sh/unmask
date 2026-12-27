package advisor

import (
	"context"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// mariadbFromEnv opens the server `make test-mariadb` started, or skips.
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
	t.Cleanup(func() { _ = d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	// The container DB is shared across the TestMariaDB_* suite; start clean.
	if _, err := d.ExecContext(context.Background(), "DELETE FROM unmask_event"); err != nil {
		t.Fatalf("clear unmask_event: %v", err)
	}
	return d
}

// On MariaDB, whose default collation folds case, a key's user agents are
// still told apart by their bytes and each one's rows still come together:
// the agent whose requests spread over three reasons is counted once, with
// their sum, beside the one that differs from it only in case.  The paths
// read there too.
func TestMariaDB_FacetsReadUserAgentsAsBytes(t *testing.T) {
	d := mariadbFromEnv(t)
	put := func(ua, payload string, n int) {
		t.Helper()
		for i := 0; i < n; i++ {
			if _, err := d.Exec(`INSERT INTO unmask_event
				(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
				VALUES ('','','',0,?,?,'t13d_maria','',0,'serve',0,0,'','',?,NOW())`,
				events.PackIP("198.51.100.81"), ua, payload); err != nil {
				t.Fatal(err)
			}
		}
	}
	put("Curl/8", `{"orig_path":"/a","force_reason":"asn"}`, 3)
	put("curl/8", `{"orig_path":"/A","force_reason":"geo"}`, 2)
	put("Curl/8", `{"orig_path":"/a"}`, 4)
	put("Curl/8", `{"orig_path":"/b","force_reason":"geo"}`, 1)
	put("Curl/8", `{"orig_path":"/b","force_reason":"geo","force_default":1}`, 2) // the country tab's default: no rule

	f, err := keyFacets(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.81"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	row := f["198.51.100.81"]
	if row.DistinctUAs != 2 || len(row.TopUAs) != 2 ||
		row.TopUAs[0] != (UACount{UA: "Curl/8", Requests: 10}) || row.TopUAs[1] != (UACount{UA: "curl/8", Requests: 2}) {
		t.Errorf("user agents: %+v distinct=%d, want Curl/8 x10 then curl/8 x2", row.TopUAs, row.DistinctUAs)
	}
	if want := []ReasonCount{{Reason: "asn", Serves: 3}, {Reason: "geo", Serves: 3}, {Serves: 6}}; !slices.Equal(row.Reasons, want) {
		t.Errorf("reasons: %+v, want asn, geo and the ordinary path: %+v", row.Reasons, want)
	}
	p, err := keyPaths(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.81"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	if got := p["198.51.100.81"]; got.Distinct == 0 || len(got.Top) == 0 || got.Top[0].Hits < 7 {
		t.Errorf("paths: %+v", got)
	}
}

// The collateral of a fingerprint on MariaDB: the solves and the passes are
// one count although their tables' text need not have one collation (a table
// keeps that of the server that made it), and who was let through is grouped
// by what let them.
func TestMariaDB_CollateralAcrossTheTables(t *testing.T) {
	d := mariadbFromEnv(t)
	const fp = "t13d_mariacol"
	clean := func() {
		for _, table := range []string{"unmask_pass_ip_day", "unmask_let_ip_hourly"} {
			if _, err := d.Exec("DELETE FROM "+table+" WHERE ja4 = ?", fp); err != nil {
				t.Errorf("clean %s: %v", table, err)
			}
		}
		if _, err := d.Exec("ALTER TABLE unmask_pass_ip_day MODIFY ja4 VARCHAR(40) NOT NULL DEFAULT '' COMMENT 'the latest JA4 fingerprint seen for the address in the day'"); err != nil {
			t.Errorf("restore the column: %v", err)
		}
	}
	clean()
	t.Cleanup(clean)
	if _, err := d.Exec("ALTER TABLE unmask_pass_ip_day MODIFY ja4 VARCHAR(40) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL DEFAULT ''"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO unmask_event
		(site,host,scheme,port,ip_address,user_agent,ja4,ja4_verdict,ja4_verdict_id,phase,flags,reload_count,cookie_bv,cookie_br,payload_json,date_created)
		VALUES ('','','',0,?,'Mozilla/5.0',?,'',0,'bv_pow_only',0,0,'','','{}',NOW())`, events.PackIP("198.51.100.1"), fp); err != nil {
		t.Fatal(err)
	}
	insertPass(t, d, "198.51.100.1", fp, "Mozilla/5.0", 1)
	insertPass(t, d, "2001:db8::7", fp, "Mozilla/5.0 (came back)", 12)
	insertLet(t, d, "198.51.100.7", fp, nginxlog.LetIP, "google-common", 1)
	insertLet(t, d, "198.51.100.7", fp, nginxlog.LetIP, "google-common", 2)
	insertLet(t, d, "198.51.100.8", fp, nginxlog.LetPath, "static-assets", 1)
	c, err := JA4Collateral(context.Background(), d, settings.ChallengeConfig{}, fp)
	if err != nil {
		t.Fatal(err)
	}
	if c.PassIPs != 2 || c.IPs != 1 || len(c.PassUAs) != 2 || c.Level != "some" {
		t.Errorf("passers: %+v, want two addresses and both user agents", c)
	}
	if len(c.Let) != 1 || c.Let[0] != (LetGroup{Reason: nginxlog.LetIP, Detail: "google-common", IPs: 1}) {
		t.Errorf("let through: %+v", c.Let)
	}
}

package advisor

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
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

	f, err := keyFacets(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.81"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	row := f["198.51.100.81"]
	if row.DistinctUAs != 2 || len(row.TopUAs) != 2 ||
		row.TopUAs[0] != (UACount{UA: "Curl/8", Requests: 8}) || row.TopUAs[1] != (UACount{UA: "curl/8", Requests: 2}) {
		t.Errorf("user agents: %+v distinct=%d, want Curl/8 x8 then curl/8 x2", row.TopUAs, row.DistinctUAs)
	}
	if len(row.Reasons) != 3 {
		t.Errorf("reasons: %+v, want asn, geo and the ordinary path", row.Reasons)
	}
	p, err := keyPaths(context.Background(), d, "ip_address", packedIPs([]string{"198.51.100.81"}), 60)
	if err != nil {
		t.Fatal(err)
	}
	if got := p["198.51.100.81"]; got.Distinct == 0 || len(got.Top) == 0 || got.Top[0].Hits < 7 {
		t.Errorf("paths: %+v", got)
	}
}

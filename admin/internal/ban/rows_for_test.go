package ban

import (
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// An address is banned with its network: every automatic ban on an IPv6
// client but a first trap's is on its /64, and an operator bans ranges.  Asked
// for the rows on the address alone, the AI's lookup answered "not banned"
// for a client the ban list stops.
func TestRowsForFindsTheBanOnTheNetwork(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	add := func(ip, ja4, scope string, bannedAt, expires int64) {
		t.Helper()
		if err := d.Gorm.Create(&db.Ban{IP: ip, JA4: ja4, Scope: scope, Source: SourceManual, Reason: ip + ja4, BannedAt: bannedAt, ExpiresAt: expires}).Error; err != nil {
			t.Fatal(err)
		}
	}
	add("2001:db8:1:2::/64", "", ScopeIPOnly, now-50, now+3600)
	add("2001:db8:1:2::5", "", ScopeIPOnly, now-10, now-5) // lapsed, and the newer of the two
	add("2001:db8:1::/48", "", ScopeIPOnly, now-90, 0)
	add("2001:db8:1:3::/64", "", ScopeIPOnly, now, 0)
	add("203.0.113.0/24", "", ScopeIPOnly, now-20, 0)
	add("::ffff:203.0.113.77", "", ScopeIPOnly, now-30, 0)
	add("203.0.113.78", "", ScopeIPOnly, now, 0)
	add("", "t13d1516h2_8daaf6152771_02713d6af862", ScopeJA4Only, now, 0)

	for _, c := range []struct {
		ip   string
		want []string
	}{
		// Those in force before the one that lapsed, and the newest first.
		{"2001:db8:1:2::5", []string{"2001:db8:1:2::/64", "2001:db8:1::/48", "2001:db8:1:2::5"}},
		{"2001:0DB8:1:2:0:0:0:5", []string{"2001:db8:1:2::/64", "2001:db8:1::/48", "2001:db8:1:2::5"}},
		{"2001:db8:1:4::5", []string{"2001:db8:1::/48"}},
		{"2001:db8:2::5", nil},
		{"203.0.113.77", []string{"203.0.113.0/24", "::ffff:203.0.113.77"}},
		{"::ffff:203.0.113.77", []string{"203.0.113.0/24", "::ffff:203.0.113.77"}},
		{"203.0.114.77", nil},
	} {
		rows, err := RowsFor(t.Context(), d, c.ip, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, r := range rows {
			got = append(got, r.IP)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("RowsFor(%s) = %v, want %v", c.ip, got, c.want)
		}
	}
	if rows, err := RowsFor(t.Context(), d, "2001:db8:1:2::5", 1); err != nil || len(rows) != 1 || rows[0].IP != "2001:db8:1:2::/64" {
		t.Errorf("one row asked for: %v, %v; want the newest ban in force", rows, err)
	}
	if _, err := RowsFor(t.Context(), d, "not-an-address", 10); err == nil {
		t.Error("what is no address has to be refused, not answered with no ban")
	}
}

// The texts looked up are the ones the checks match an address by: a row is
// among them exactly when the ban file's reader would hold the address to it.
func TestKeysHoldingIsWhatTheMirrorMatches(t *testing.T) {
	rows := []string{
		"203.0.113.5", "::ffff:203.0.113.5", "203.0.113.0/24", "203.0.113.4/31", "203.0.113.5/32", "0.0.0.0/0", "203.0.112.0/24",
		"2001:db8:1:2::5", "2001:db8:1:2::/64", "2001:db8:1:2::4/127", "2001:db8:1:2::5/128", "2001:db8:1:3::/64", "::/0", "::ffff:0:0/96",
	}
	for _, ip := range []string{"203.0.113.5", "::ffff:203.0.113.5", "2001:db8:1:2::5", "2001:DB8:1:2::6", "fe80::1"} {
		keys := keysHolding(ip)
		a := netip.MustParseAddr(ip)
		for _, row := range rows {
			want := sameAddr(row, a.String())
			if p, ok := parsePrefixKey(row); ok {
				want = prefixHolds(p, a)
			}
			if got := slices.Contains(keys, normalizeIP(row)); got != want {
				t.Errorf("%s under the row %s: looked up = %v, matched = %v", ip, row, got, want)
			}
		}
	}
	if keys := keysHolding("x"); keys != nil {
		t.Errorf("no address, and %s", strings.Join(keys, " "))
	}
}

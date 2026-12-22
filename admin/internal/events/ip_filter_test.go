package events

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestParseIPFilter: every form of the address filter names one network, and
// anything else is refused with the forms that are read.
func TestParseIPFilter(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7":            "203.0.113.7",
		" 203.0.113.7 ":          "203.0.113.7",
		"203.0.113.7/32":         "203.0.113.7",
		"::ffff:203.0.113.7":     "203.0.113.7", // stored as its IPv4
		"2001:DB8::1":            "2001:db8::1",
		"2001:db8::":             "2001:db8::", // a whole address, not the start of one
		"203.0.113.0/24":         "203.0.113.0/24",
		"203.0.113.7/24":         "203.0.113.0/24",
		"203.0.113.77/26":        "203.0.113.64/26",
		"0.0.0.0/0":              "0.0.0.0/0",
		"::ffff:203.0.113.0/120": "203.0.113.0/24",
		"2001:db8::/32":          "2001:db8::/32",
		"2001:db8:5::9/46":       "2001:db8:4::/46",
		"203.0.113.":             "203.0.113.0/24",
		"203.0.113":              "203.0.113.0/24",
		"203.0.":                 "203.0.0.0/16",
		"203.":                   "203.0.0.0/8",
		"2001:db8:":              "2001:db8::/32",
		"2001:db8":               "2001:db8::/32",
		"2001:":                  "2001::/16",
		"1:2:3:4:5:6:7:":         "1:2:3:4:5:6:7:0/112",
	} {
		if got := CanonicalIPFilter(in); got != want {
			t.Errorf("%q reads as %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{
		"", "203", "2001", "office", ".", "..", ":", ":::", "::1::",
		"203.0.113.777", "203.0.113.7.", "203.0.113.007", "1.2.3.4.5", "203.0.113.*",
		"203.0.113.1-203.0.113.9", "203.0.113.0/33", "203.0.113.0/", "203.0.113/24",
		"2001:db8::1:", "2001:db8:/32", "2001:db8::/129", "12345:", "1:2:3:4:5:6:7:8:",
		"fe80::1%eth0",
	} {
		p, err := ParseIPFilter(in)
		if err == nil {
			t.Errorf("%q reads as %s, want an error", in, p)
			continue
		}
		for _, form := range []string{"203.0.113.7", "203.0.113.0/24", "2001:db8::/32", "203.0.113.,"} {
			if !strings.Contains(err.Error(), form) {
				t.Errorf("%q: the error does not name the form %s: %v", in, form, err)
			}
		}
		if got := CanonicalIPFilter(in); got != "" {
			t.Errorf("%q has the canonical form %q, want none", in, got)
		}
	}
}

// ipFilterSite holds the rows of the address filter tests apart from those of
// the other tests that share the MariaDB database.
const ipFilterSite = "ip-filter.example"

var (
	filterV4 = []string{"32.1.13.184", "32.1.14.0", "203.0.112.255", "203.0.113.0", "203.0.113.7", "203.0.113.255", "203.0.114.0"}
	filterV6 = []string{"2001:db7:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db8::", "2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff", "2001:db9::"}
)

// checkIPFilter seeds one event per address and reads them back under each
// form of the filter: the page and the count agree, a network holds its first
// and its last address and not their neighbours, and neither family shows in
// a range of the other, although they sort into each other byte by byte
// (32.1.13.184 is the start of 2001:db8::).  A filter that cannot be read
// matches nothing.
func checkIPFilter(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := context.Background()
	all := append(slices.Clone(filterV4), filterV6...)
	for _, ip := range all {
		if err := Insert(ctx, d, &Event{Site: ipFilterSite, IPPacked: PackIP(ip), Phase: "serve", OccurredAt: time.Now().UTC()}); err != nil {
			t.Fatal(err)
		}
	}
	for filter, want := range map[string][]string{
		"":                  all,
		"203.0.113.7":       {"203.0.113.7"},
		"203.0.113.":        {"203.0.113.0", "203.0.113.7", "203.0.113.255"},
		"203.0.113.0/24":    {"203.0.113.0", "203.0.113.7", "203.0.113.255"},
		"203.0.113.0/25":    {"203.0.113.0", "203.0.113.7"},
		"203.0.112.0/23":    {"203.0.112.255", "203.0.113.0", "203.0.113.7", "203.0.113.255"},
		"32.1.13.0/24":      {"32.1.13.184"},
		"0.0.0.0/0":         filterV4,
		"198.51.100.0/24":   nil,
		"2001:db8::1":       {"2001:db8::1"},
		"2001:db8:":         {"2001:db8::", "2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		"2001:db8::/32":     {"2001:db8::", "2001:db8::1", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"},
		"2001:":             filterV6,
		"::/0":              filterV6,
		"2001:db8:1::/48":   nil,
		"203.0.113.777":     nil,
		"203":               nil,
		"not an address %_": nil,
	} {
		rows, err := FetchPaged(ctx, d, filter, "", "", "", "", "", ipFilterSite, nil, 60, 100, 0)
		if err != nil {
			t.Fatalf("filter %q: %v", filter, err)
		}
		got := make([]string, 0, len(rows))
		for _, r := range rows {
			got = append(got, r.IP)
		}
		want = slices.Clone(want)
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("filter %q shows %v, want %v", filter, got, want)
		}
		c, err := CountHourly(ctx, d, filter, "", "", "", "", ipFilterSite, nil, 60, nil)
		if err != nil {
			t.Fatalf("filter %q, counted: %v", filter, err)
		}
		if c.Total != len(want) || c.DistinctIPs != len(want) {
			t.Errorf("filter %q counts %d events from %d addresses, want %d", filter, c.Total, c.DistinctIPs, len(want))
		}
	}
}

func TestAddressFilterHoldsItsNetwork(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: filepath.Join(t.TempDir(), "t.db")})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	checkIPFilter(t, d)

	// A network is read by the address index, as one address is.  A wide one
	// over a period is read by the date: the newest hundred rows, or the end
	// of the period, are reached without the network's rows of every other
	// day.  With no period there is only the address to go by.
	for _, c := range []struct {
		filter  string
		minutes int
		index   string
	}{
		{"203.0.113.7", 60, "idx_unmask_event_ip_date (ip_address"},
		{"203.0.113.7", 0, "idx_unmask_event_ip_date (ip_address"},
		{"203.0.113.", 60, "idx_unmask_event_ip_date (ip_address"},
		{"203.0.113.", 0, "idx_unmask_event_ip_date (ip_address"},
		{"2001:db8:1::/48", 60, "idx_unmask_event_ip_date (ip_address"},
		{"203.0.", 60, "idx_unmask_event_date_cover (date_created"},
		{"203.0.112.0/23", 60, "idx_unmask_event_date_cover (date_created"},
		{"0.0.0.0/0", 60, "idx_unmask_event_date_cover (date_created"},
		{"2001:db8::/32", 60, "idx_unmask_event_date_cover (date_created"},
		{"203.0.", 0, "idx_unmask_event_ip_date (ip_address"},
	} {
		where, args, _ := filterClause(context.Background(), d, c.filter, "", "", "", "", "", "", nil, c.minutes)
		plan := planOf(t, d, "SELECT id, user_agent FROM unmask_event WHERE "+where+" ORDER BY date_created DESC, id DESC LIMIT 100", args...)
		if !strings.Contains(plan, "SEARCH") || !strings.Contains(plan, c.index) {
			t.Errorf("filter %q over %d minutes, want %s):\n%s", c.filter, c.minutes, c.index, plan)
		}
	}
}

// TestMariaDB_AddressFilterHoldsItsNetwork: the same ranges over VARBINARY.
func TestMariaDB_AddressFilterHoldsItsNetwork(t *testing.T) {
	d, err := db.Open(mariadbSettingsFromEnv(t))
	if err != nil {
		t.Fatalf("open mariadb: %v", err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	wipe := func() {
		if _, err := d.Exec("DELETE FROM unmask_event WHERE site = ?", ipFilterSite); err != nil {
			t.Error(err)
		}
	}
	wipe()
	defer wipe()
	checkIPFilter(t, d)
}

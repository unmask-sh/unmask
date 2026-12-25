package ipgeo

import (
	"net/netip"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// The database files the tests here open are written by testutil: real files
// for a real reader, without a fixture from a vendor.

// mmdbEntry maps an IPv4 prefix to one encoded data record.
type mmdbEntry struct {
	prefix netip.Prefix
	data   []byte
}

func countryRecord(iso, name string) []byte { return testutil.CountryRecord(iso, name) }

func asnRecord(asn uint32, org string) []byte { return testutil.ASNRecord(asn, org) }

// writeTestMMDB writes an IPv4 database of the entries to a file in t's
// temporary directory and returns its path.  Prefixes must not overlap.
func writeTestMMDB(t *testing.T, dbType string, entries []mmdbEntry) string {
	t.Helper()
	out := make([]testutil.MMDBEntry, 0, len(entries))
	for _, e := range entries {
		out = append(out, testutil.MMDBEntry{Prefix: e.prefix, Data: e.data})
	}
	return testutil.WriteMMDB(t, dbType, out)
}

// testCountryDB: a Country database placing 203.0.113.0/24 in JP and
// 198.51.100.0/24 in US.
func testCountryDB(t *testing.T) string {
	t.Helper()
	return writeTestMMDB(t, "Test-Country", []mmdbEntry{
		{netip.MustParsePrefix("203.0.113.0/24"), countryRecord("JP", "Japan")},
		{netip.MustParsePrefix("198.51.100.0/24"), countryRecord("US", "United States")},
	})
}

// testASNDB: an ASN database placing 203.0.113.0/24 in AS64500.
func testASNDB(t *testing.T) string {
	t.Helper()
	return writeTestMMDB(t, "Test-ASN", []mmdbEntry{
		{netip.MustParsePrefix("203.0.113.0/24"), asnRecord(64500, "Example Network")},
	})
}

// TestWriteTestMMDB pins the hand-written file against the reader: the
// fixture every other test here opens must say what it was given.
func TestWriteTestMMDB(t *testing.T) {
	r := Open(testCountryDB(t), testASNDB(t))
	defer r.Close()
	if !r.Loaded() || !r.ASNLoaded() {
		t.Fatalf("loaded=%v asn=%v, want both", r.Loaded(), r.ASNLoaded())
	}
	got := r.LookupInfo("203.0.113.7")
	if got.Country != "JP" || got.CountryName != "Japan" || got.ASN != 64500 || got.ASNOrg != "Example Network" {
		t.Fatalf("203.0.113.7: %+v", got)
	}
	if got := r.LookupInfo("198.51.100.200"); got.Country != "US" || got.ASN != 0 {
		t.Fatalf("198.51.100.200: %+v", got)
	}
	if got := r.LookupInfo("192.0.2.1"); got.Country != "" || got.ASN != 0 {
		t.Fatalf("192.0.2.1 (unlisted): %+v", got)
	}
	if asn, org := r.LookupASN("203.0.113.9"); asn != 64500 || org != "Example Network" {
		t.Fatalf("LookupASN: %d %q", asn, org)
	}
}

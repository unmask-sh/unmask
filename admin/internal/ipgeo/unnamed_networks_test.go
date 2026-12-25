package ipgeo

import (
	"net/netip"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// TestANetworkWithoutAName: a record that names no country, or no AS number,
// decodes into nothing and left what the network before it had: nginx took the
// network for one of that country, which the daemon's lookup does not.
func TestANetworkWithoutAName(t *testing.T) {
	none := []byte{0xE0} // an empty map
	// AS 64502, and no name: a map of one, a string of 24 bytes, a uint32.
	number := append(append([]byte{0xE1, 0x58}, "autonomous_system_number"...), 0xC4, 0, 0, 0xFB, 0xF6)
	at := func(prefix string, data []byte) testutil.MMDBEntry {
		return testutil.MMDBEntry{Prefix: netip.MustParsePrefix(prefix), Data: data}
	}
	country := testutil.WriteMMDB(t, "Test-Country", []testutil.MMDBEntry{
		at("10.0.0.0/16", testutil.CountryRecord("JP", "Japan")),
		at("10.1.0.0/16", none),
		at("10.2.0.0/16", testutil.CountryRecord("US", "United States")),
		at("10.3.0.0/16", none),
	})
	got, err := GeoCIDRsForCountries(country, []string{"JP", "US"})
	if want := "    10.0.0.0/16 JP;\n    10.2.0.0/16 US;\n"; err != nil || got != want {
		t.Errorf("countries: %q (%v), want %q", got, err, want)
	}

	asn := testutil.WriteMMDB(t, "Test-ASN", []testutil.MMDBEntry{
		at("10.0.0.0/16", testutil.ASNRecord(64500, "Example Cloud")),
		at("10.1.0.0/16", none),
		at("10.2.0.0/16", testutil.ASNRecord(64501, "")),
		at("10.4.0.0/16", testutil.ASNRecord(64500, "Example Cloud")),
		at("10.5.0.0/16", number),
	})
	targets := []ASNTarget{{ASN: 64501, Value: "AS64501"}, {OrgPattern: "example cloud", Value: "org:example cloud"}}
	got, err = CIDRsForASNTargets(asn, targets)
	if want := "    10.0.0.0/16 \"org:example cloud\";\n    10.2.0.0/16 \"AS64501\";\n    10.4.0.0/16 \"org:example cloud\";\n"; err != nil || got != want {
		t.Errorf("networks: %q (%v), want %q", got, err, want)
	}
	got, err = ASNRateCIDRs(asn, targets, "org:example cloud")
	if want := "    10.0.0.0/16 64500;\n    10.4.0.0/16 64500;\n"; err != nil || got != want {
		t.Errorf("a network's rate: %q (%v), want %q", got, err, want)
	}
	counts, err := ASNCounts(asn, map[string][]string{"example": {"example cloud"}}, nil)
	if err != nil || counts["example"] != 1 {
		t.Errorf("the settings page counts %v (%v), want the one AS number", counts, err)
	}
}

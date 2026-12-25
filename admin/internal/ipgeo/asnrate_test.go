package ipgeo

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// TestASNRateCIDRsGuards pins the no-op guards (no mmdb needed): an empty path,
// no targets, or targets that name neither an AS number nor an org all return
// "" so a rate config with nothing to render emits an empty geo block.
func TestASNRateCIDRsGuards(t *testing.T) {
	cases := []struct {
		name    string
		path    string
		targets []ASNTarget
	}{
		{"empty path", "", []ASNTarget{{ASN: 13335}}},
		{"no targets", "/nonexistent.mmdb", nil},
		{"targets with no ASN/org", "/nonexistent.mmdb", []ASNTarget{{Value: "x"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := ASNRateCIDRs(c.path, c.targets, "x")
			if err != nil || got != "" {
				t.Errorf("ASNRateCIDRs = (%q, %v), want (\"\", nil)", got, err)
			}
		})
	}
}

// TestASNRateCIDRsOfTheDecidingTarget: a rate counts the networks its rule
// decides about.  A provider's counted every network of the provider, those
// that a rule of their own lets pass or gives a wider rate as well, and held
// them to the provider's.
func TestASNRateCIDRsOfTheDecidingTarget(t *testing.T) {
	path := testutil.ASNDB(t,
		testutil.ASNet{Prefix: "10.0.0.0/16", ASN: 64500, Org: "Example Cloud"},
		testutil.ASNet{Prefix: "10.1.0.0/16", ASN: 64501, Org: "Example Cloud East"},
		testutil.ASNet{Prefix: "10.2.0.0/16", ASN: 64502, Org: "Another Host"},
		testutil.ASNet{Prefix: "10.3.0.0/16", ASN: 64503, Org: "Example Cloud West"},
	)
	targets := []ASNTarget{
		{ASN: 64501, Value: "AS64501"},
		{OrgPattern: "example cloud", Value: "org:example cloud"},
		{ASN: 64503, InOrder: true, Value: "AS64503"},
		{ASN: 64502, InOrder: true, Value: "AS64502"},
	}
	for value, want := range map[string]string{
		"AS64501":           "    10.1.0.0/16 64501;\n",
		"org:example cloud": "    10.0.0.0/16 64500;\n    10.3.0.0/16 64503;\n",
		"AS64503":           "",
		"AS64502":           "    10.2.0.0/16 64502;\n",
		"org:nobody":        "",
		"":                  "",
	} {
		if got, err := ASNRateCIDRs(path, targets, value); err != nil || got != want {
			t.Errorf("%s: %q (%v), want %q", value, got, err, want)
		}
	}
}

// TestASNMatcherOrder: an exact AS number outranks everything; the rest --
// org substrings and the AS numbers a catalog provider names (InOrder) --
// match in the caller's order, so a custom org rule placed ahead of a
// provider keeps a network the two share, as AsnConfig.ResolveRule does.
func TestASNMatcherOrder(t *testing.T) {
	m := newASNMatcher([]ASNTarget{
		{ASN: 16509, Value: "AS16509"},
		{OrgPattern: "Akamai Technologies", Value: "org:akamai technologies"},
		{ASN: 63949, InOrder: true, Value: "AS63949"},
		{OrgPattern: "Akamai Connected Cloud", Value: "org:akamai connected cloud"},
	})
	for _, c := range []struct {
		asn       uint
		org, want string
	}{
		{16509, "Amazon.com, Inc.", "AS16509"},
		{63949, "Akamai Technologies, Inc.", "org:akamai technologies"}, // the custom org rule ranks first
		{63949, "Akamai Connected Cloud", "AS63949"},                    // the number, ahead of the later pattern
		{0, "AKAMAI CONNECTED CLOUD", "org:akamai connected cloud"},     // case-insensitive
		{36183, "AKAMAI-AS", ""},
		{13335, "", ""},
	} {
		if got := m.value(c.asn, c.org); got != c.want {
			t.Errorf("AS%d %q -> %q, want %q", c.asn, c.org, got, c.want)
		}
	}
	if !newASNMatcher([]ASNTarget{{Value: "x"}}).empty() {
		t.Error("a target naming neither an AS number nor an org is no target")
	}
}

package settings

import (
	"strings"
	"testing"
)

// A row's site is held against the request's in the daemon's own form of it,
// so the mode of a zone is found for the site nginx counts it on.
func TestAZoneIsFoundForItsSiteAsTheDaemonNamesIt(t *testing.T) {
	long := strings.Repeat("a", 50) + "." + strings.Repeat("b", 30) + ".example"
	rl := RateLimitConfig{Zones: []RateZone{
		{Name: "v6", RequestsPerMin: 10, Site: "[2001:DB8::1]"},
		{Name: "long", RequestsPerMin: 10, Site: long},
		{Name: "dot", RequestsPerMin: 10, Site: "Shop.Example."},
		{Name: "off", RequestsPerMin: 10, Site: "shop.example", Disabled: true},
	}}
	for site, want := range map[string]string{
		"2001:db8::1":      "v6",
		long[:SiteNameMax]: "long",
		"shop.example":     "dot",
		"other.example":    "",
	} {
		var got []string
		for _, z := range rl.ResolveZonesAll("/any", site) {
			if !z.Everywhere { // the default card's rows
				got = append(got, z.Name)
			}
		}
		if strings.Join(got, ",") != want {
			t.Errorf("a request on %s: zones %q, want %q", site, got, want)
		}
	}
}

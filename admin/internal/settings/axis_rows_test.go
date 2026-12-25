package settings

import (
	"strings"
	"testing"
)

// InUse is what makes a filter need its database.
func TestAFilterInUse(t *testing.T) {
	rule := GeoRule{Country: "JP", Action: GeoActionSkip, Enabled: true}
	off := rule
	off.Enabled = false
	for _, c := range []struct {
		what string
		g    GeoConfig
		want bool
	}{
		{"nothing set", GeoConfig{}, false},
		{"skip written out", GeoConfig{DefaultAction: GeoActionSkip, DefaultRatePerMin: 30}, false},
		{"a rule that is switched off", GeoConfig{Rules: []GeoRule{off}}, false},
		{"a rule of no country", GeoConfig{Rules: []GeoRule{{Action: GeoActionDeny, Enabled: true}}}, false},
		{"what rules inherit, and no rule", GeoConfig{DefaultRuleAction: GeoActionDeny}, false},
		{"exempt paths alone", GeoConfig{ExemptPaths: []BypassPath{{Path: "^/feed"}}}, false},
		{"a rule", GeoConfig{Rules: []GeoRule{off, rule}}, true},
		{"a default action", GeoConfig{DefaultAction: GeoActionCaptchaOnly}, true},
	} {
		if got := c.g.InUse(); got != c.want {
			t.Errorf("country filter, %s: in use %v, want %v", c.what, got, c.want)
		}
	}
	for _, c := range []struct {
		what string
		a    AsnConfig
		want bool
	}{
		{"nothing set", AsnConfig{}, false},
		{"a rule that is switched off", AsnConfig{Rules: []AsnRule{{ASN: 64500, Action: GeoActionDeny}}}, false},
		{"a preset that is switched off", AsnConfig{Providers: []AsnProviderSel{{ID: "microsoft", Action: GeoActionDeny}}}, false},
		{"a rule", AsnConfig{Rules: []AsnRule{{ASN: 64500, Action: GeoActionSkip, Enabled: true}}}, true},
		{"a preset", AsnConfig{Providers: []AsnProviderSel{{ID: "microsoft", Enabled: true}}}, true},
		{"a default action", AsnConfig{DefaultAction: GeoActionDeny}, true},
	} {
		if got := c.a.InUse(); got != c.want {
			t.Errorf("ASN filter, %s: in use %v, want %v", c.what, got, c.want)
		}
	}
}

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

package settings

import (
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// A row that says skip was made to let its visitors pass, and the default rate
// had them meet a limit; a rate written on the row itself is the operator's
// word.  A row that skips because the tab's default does keeps the default
// rate: that is how a filter that only throttles is set up, and it would stop
// throttling anyone.
func TestASkipRowInheritsNoRate(t *testing.T) {
	five, zero := iptr(5), iptr(0)
	for _, c := range []struct {
		what        string
		ruleDefault string
		action      string
		rate        *int
		want        int
	}{
		{"skips", "", GeoActionSkip, nil, 0},
		{"skips, a rate of its own", "", GeoActionSkip, five, 5},
		{"skips, no limit of its own", "", GeoActionSkip, zero, 0},
		{"acts", "", GeoActionDeny, nil, 100},
		{"acts, no limit of its own", "", GeoActionDeny, zero, 0},
		{"names no action, rules challenge", "", "", nil, 100},
		{"names no action, rules skip", GeoActionSkip, "", nil, 100},
		{"skips where rules skip", GeoActionSkip, GeoActionSkip, nil, 0},
		{"skips, in another list's word", GeoActionDeny, "allow", nil, 0},
		{"names no action, rules skip, a rate of its own", GeoActionSkip, "", five, 5},
		{"acts where rules skip", GeoActionSkip, GeoActionDeny, nil, 100},
		// A word that is none, in a config.yml written by hand, inherits.
		{"a word that is no action, rules skip", GeoActionSkip, "drop", nil, 100},
	} {
		// The country's row.
		g := GeoConfig{DefaultRatePerMin: 100, DefaultRuleAction: c.ruleDefault,
			Rules: []GeoRule{{Country: "JP", Action: c.action, RatePerMin: c.rate, Enabled: true}}}
		if got := g.EffectiveRatePerMin(c.action, c.rate); got != c.want {
			t.Errorf("country, %s: rate %d, want %d", c.what, got, c.want)
		}
		if got := g.RateRules(); (len(got) == 1) != (c.want > 0) || c.want > 0 && got[0].RatePerMin != c.want {
			t.Errorf("country, %s: throttled rows %+v, want one of rate %d", c.what, got, c.want)
		}
		// A network's: by its number, by its name, and as a preset.
		for how, a := range map[string]AsnConfig{
			"number": {Rules: []AsnRule{{ASN: 64500, Action: c.action, RatePerMin: c.rate, Enabled: true}}},
			"name":   {Rules: []AsnRule{{Org: "Example", Action: c.action, RatePerMin: c.rate, Enabled: true}}},
			"preset": {Providers: []AsnProviderSel{{ID: "linode", Action: c.action, RatePerMin: c.rate, Enabled: true}}},
		} {
			a.DefaultRatePerMin, a.DefaultRuleAction = 100, c.ruleDefault
			asn, org := uint(64500), "Example Cloud"
			if how == "preset" {
				hp := HostingProviderByID("linode")
				if hp == nil || len(hp.ASNs) == 0 {
					t.Fatal("no preset goes by a number")
				}
				asn, org = hp.ASNs[0], ""
			}
			action, rate, ok := a.ResolveRule(asn, org)
			if !ok || rate != c.want || action != a.RuleAction(c.action) {
				t.Errorf("network by its %s, %s: %q at %d (named %v), want %d", how, c.what, action, rate, ok, c.want)
			}
			throttled := len(a.RateRules()) > 0
			if throttled != (c.want > 0) {
				t.Errorf("network by its %s, %s: throttled rows %+v, want rate %d", how, c.what, a.RateRules(), c.want)
			}
			// A row without a rate is in the action map, one with a rate in
			// the zones: in one of the two, never in both.
			if immediate := len(a.EnabledASNRules()) + len(a.EnabledOrgPatterns()) + len(a.EnabledProviderASNs()); (immediate > 0) == throttled {
				t.Errorf("network by its %s, %s: in the action map %d time(s), throttled %v", how, c.what, immediate, throttled)
			}
		}
	}
}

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

// The three readings of a row of the JA4 tab, as the expression both nginx and
// the daemon go by.
func TestTheReadingsOfAJA4Row(t *testing.T) {
	const print = "t13d1516h2_8daaf6152771_b0da82dd1658"
	for _, c := range []struct {
		pattern, regex string
		matches        bool
	}{
		// contains: anywhere in the fingerprint, and what it says is text.
		{"contains:8daaf6152771", `8daaf6152771`, true},
		{"contains:b0da82dd1658", `b0da82dd1658`, true},
		{"contains:t13d15", `t13d15`, true},
		{"contains:h2.8daa", `h2\.8daa`, false},
		{"contains:T13D", `T13D`, false},
		// A regular expression: from the first character.
		{"t13d15..h2_", `^t13d15..h2_`, true},
		{"8daaf6152771", `^8daaf6152771`, false},
		{".*8daaf6152771", `^.*8daaf6152771`, true},
		{"^t13d", `^^t13d`, true},
		// exact: the whole of it.
		{"exact:" + print, `^^` + print + `$`, true},
		{"exact:t13d1516h2", `^^t13d1516h2$`, false},
	} {
		got := JA4PatternRegex(c.pattern)
		if got != c.regex {
			t.Errorf("%s: %s, want %s", c.pattern, got, c.regex)
		}
		if m := regexp.MustCompile(got).MatchString(print); m != c.matches {
			t.Errorf("%s: matches %v, want %v", c.pattern, m, c.matches)
		}
	}
}

// Applied is the rows nginx is given.
func TestTheJA4RowsNginxIsGiven(t *testing.T) {
	c := JA4VerdictsConfig{
		Extra: []JA4VerdictExtraRule{
			{Pattern: "t13d1516h2", Verdict: "bot_a"},
			{Pattern: "t13d1516h2", Verdict: "bot_b"},
			{Pattern: "contains:", Verdict: "bot_c"},
			{Pattern: "", Verdict: "bot_d"},
			{Pattern: `t13"d`, Verdict: "bot_e"},
			{Pattern: `t13\d`, Verdict: "bot_f"},
			{Pattern: "t13d", Verdict: "bot$g"},
			{Pattern: "contains:h2_", Verdict: "bot_h"},
		},
		ExtraDisabled: []bool{false, true},
	}
	var got []int
	for i := -1; i <= len(c.Extra); i++ {
		if c.Applied(i) {
			got = append(got, i)
		}
	}
	if want := []int{0, 7}; !reflect.DeepEqual(got, want) {
		t.Errorf("nginx is given rows %v, want %v", got, want)
	}
}

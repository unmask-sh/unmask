package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestSeverityFromAction: action string -> severity mapping, in the
// pass / skip / pow / captcha / chain / deny ordering.
func TestSeverityFromAction(t *testing.T) {
	cases := []struct {
		in   string
		want axisSeverity
	}{
		{"", sevPass},
		{"pass", sevPass},
		{settings.GeoActionSkip, sevPass},
		{settings.RateChallengePoWOnly, sevPoWOnly},
		{settings.RateChallengeCaptchaOnly, sevCaptchaOnly},
		{settings.RateChallengePoWThenCaptcha, sevPoWThenCaptcha},
		{settings.RateChallengeDeny, sevDeny},
		{"garbage", sevPass}, // unknown falls back to floor
	}
	for _, c := range cases {
		got := severityFromAction(c.in)
		if got != c.want {
			t.Errorf("severityFromAction(%q) = %d, want %d", c.in, got, c.want)
		}
	}
}

// TestChModeFromSeverity: severity -> canonical chMode string.  Pass/deny
// intentionally return "" because no chain is needed.
func TestChModeFromSeverity(t *testing.T) {
	cases := []struct {
		sev  axisSeverity
		want string
	}{
		{sevPass, ""},
		{sevPoWOnly, settings.RateChallengePoWOnly},
		{sevCaptchaOnly, settings.RateChallengeCaptchaOnly},
		{sevPoWThenCaptcha, settings.RateChallengePoWThenCaptcha},
		{sevDeny, ""},
	}
	for _, c := range cases {
		if got := chModeFromSeverity(c.sev); got != c.want {
			t.Errorf("chModeFromSeverity(%d) = %q, want %q", c.sev, got, c.want)
		}
	}
}

// TestGeoDecideForCountry: per-country policy resolution.  Covers default
// fallback, rule override, the "skip" no-op, and the "deny" hard 403.
func TestGeoDecideForCountry(t *testing.T) {
	rules := []settings.GeoRule{
		{Country: "JP", Action: settings.RateChallengePoWOnly, Enabled: true},
		{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true},
		{Country: "DE", Action: settings.GeoActionSkip, Enabled: true},
		{Country: "RU", Action: settings.RateChallengeCaptchaOnly, Enabled: false}, // disabled -> no opinion
		{Country: "FR", Action: ""},                                                // disabled (Enabled unset) -> no opinion, falls to default
		{Country: "IT", Action: "", Enabled: true},                                 // ENABLED registered rule, blank action -> inherits DefaultRuleAction
	}
	geoSkipDefault := settings.GeoConfig{DefaultAction: settings.GeoActionSkip, Rules: rules}
	geoDenyDefault := settings.GeoConfig{DefaultAction: settings.RateChallengeDeny, Rules: rules}
	geoRuleDeny := settings.GeoConfig{DefaultAction: settings.GeoActionSkip, DefaultRuleAction: settings.RateChallengeDeny, Rules: rules}

	cases := []struct {
		name    string
		country string
		geo     settings.GeoConfig
		wantOK  bool
		wantSev axisSeverity
		wantR   string
	}{
		{"no known country, default skip -> silent", "", geoSkipDefault, false, sevPass, ""},
		{"no known country, default deny -> deny, as nginx's map has it", "", geoDenyDefault, true, sevDeny, "geo:(default):deny"},
		{"JP rule pow_only", "JP", geoSkipDefault, true, sevPoWOnly, "geo:JP:pow_only"},
		{"CN rule deny", "CN", geoSkipDefault, true, sevDeny, "geo:CN:deny"},
		{"DE rule explicit skip -> silent", "DE", geoSkipDefault, false, sevPass, ""},
		{"RU disabled rule -> falls to default skip -> silent", "RU", geoSkipDefault, false, sevPass, ""},
		{"FR disabled row -> falls to default skip -> silent", "FR", geoSkipDefault, false, sevPass, ""},
		{"FR disabled row -> falls to default deny -> deny", "FR", geoDenyDefault, true, sevDeny, "geo:FR:deny"},
		// A REGISTERED (enabled) rule with a blank action inherits
		// DefaultRuleAction (default pow_then_captcha) -- NOT the
		// unmatched-country DefaultAction, even when that is skip.
		{"IT registered blank action -> inherits rule default pow_then_captcha", "IT", geoSkipDefault, true, sevPoWThenCaptcha, "geo:IT:pow_then_captcha"},
		{"IT registered blank action + rule default deny -> deny", "IT", geoRuleDeny, true, sevDeny, "geo:IT:deny"},
		// The rate leg of the return value is pinned separately below.
		{"unlisted GB with default skip -> silent", "GB", geoSkipDefault, false, sevPass, ""},
		{"unlisted GB with default deny -> deny", "GB", geoDenyDefault, true, sevDeny, "geo:GB:deny"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d, _, ok := geoDecideForCountry(c.country, c.geo)
			if ok != c.wantOK {
				t.Fatalf("ok=%v, want %v (decision=%+v)", ok, c.wantOK, d)
			}
			if !ok {
				return
			}
			if d.sev != c.wantSev || d.reason != c.wantR {
				t.Errorf("decision=(sev=%d, reason=%q), want (sev=%d, reason=%q)",
					d.sev, d.reason, c.wantSev, c.wantR)
			}
		})
	}

	// The rate leg: a matched rule surfaces its effective RatePerMin (inherit /
	// explicit), an unmatched country never carries one.
	rate30 := 30
	geoRated := settings.GeoConfig{
		DefaultAction:     settings.RateChallengeDeny,
		DefaultRatePerMin: 100,
		Rules: []settings.GeoRule{
			{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true},                      // nil -> inherit 100
			{Country: "BR", Action: settings.RateChallengeDeny, RatePerMin: &rate30, Enabled: true}, // explicit 30
		},
	}
	if _, rate, ok := geoDecideForCountry("CN", geoRated); !ok || rate != 100 {
		t.Errorf("CN should inherit rate 100, got rate=%d ok=%v", rate, ok)
	}
	if _, rate, _ := geoDecideForCountry("BR", geoRated); rate != 30 {
		t.Errorf("BR explicit rate 30, got %d", rate)
	}
	if _, rate, ok := geoDecideForCountry("GB", geoRated); !ok || rate != 0 {
		t.Errorf("unmatched GB rides the default action with NO rate, got rate=%d ok=%v", rate, ok)
	}
}

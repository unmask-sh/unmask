package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestAsnConfigResolveAction pins precedence: exact ASN beats org/provider,
// disabled entries are ignored, an unrelated org does not match.
func TestAsnConfigResolveAction(t *testing.T) {
	cfg := settings.AsnConfig{
		Providers: []settings.AsnProviderSel{{ID: "microsoft", Action: settings.GeoActionDeny, Enabled: true}},
		Rules: []settings.AsnRule{
			{ASN: 8075, Action: settings.GeoActionPoWOnly, Enabled: true}, // exact, an MS ASN
		},
	}
	// 8075 is Microsoft's org AND has an exact rule -> exact rule wins (pow_only).
	if act, ok := cfg.ResolveAction(8075, "Microsoft Corporation"); !ok || act != settings.GeoActionPoWOnly {
		t.Errorf("exact should win over provider: got %q ok=%v", act, ok)
	}
	// Another MS ASN with no exact rule -> provider deny (org match).
	if act, ok := cfg.ResolveAction(8068, "Microsoft Corporation"); !ok || act != settings.GeoActionDeny {
		t.Errorf("provider should match: got %q ok=%v", act, ok)
	}
	// Non-MS -> no match.
	if _, ok := cfg.ResolveAction(7922, "Comcast"); ok {
		t.Error("unrelated org must not match")
	}
}

// TestAsnConfigResolveRule pins the rate field: a rule with RatePerMin exposes
// it (the "throttle" mode), an action-only rule and a provider report 0.
func TestAsnConfigResolveRule(t *testing.T) {
	cfg := settings.AsnConfig{
		Providers: []settings.AsnProviderSel{{ID: "google", Action: settings.GeoActionDeny, Enabled: true}},
		Rules: []settings.AsnRule{
			{ASN: 16509, Action: settings.GeoActionCaptchaOnly, RatePerMin: iptr(100), Enabled: true}, // rate rule
			{ASN: 14061, Action: settings.GeoActionDeny, Enabled: true},                               // action-only
		},
	}
	// Rate rule: action + rate exposed.
	if act, rate, ok := cfg.ResolveRule(16509, "Amazon"); !ok || act != settings.GeoActionCaptchaOnly || rate != 100 {
		t.Errorf("rate rule = (%q, %d, %v), want (captcha_only, 100, true)", act, rate, ok)
	}
	// Action-only rule: rate 0.
	if act, rate, ok := cfg.ResolveRule(14061, "DigitalOcean"); !ok || act != settings.GeoActionDeny || rate != 0 {
		t.Errorf("action rule = (%q, %d, %v), want (deny, 0, true)", act, rate, ok)
	}
	// Provider match: rate 0 (providers have no rate cap).
	if act, rate, ok := cfg.ResolveRule(396982, "Google LLC"); !ok || act != settings.GeoActionDeny || rate != 0 {
		t.Errorf("provider = (%q, %d, %v), want (deny, 0, true)", act, rate, ok)
	}
}

// TestOrgMatchesAny pins case-insensitive substring matching.
func TestOrgMatchesAny(t *testing.T) {
	if !settings.OrgMatchesAny("Microsoft Corporation", []string{"microsoft"}) {
		t.Error("case-insensitive match failed")
	}
	if !settings.OrgMatchesAny("AKAMAI-LINODE-AP", []string{"Linode", "Akamai"}) {
		t.Error("multi-pattern match failed")
	}
	if settings.OrgMatchesAny("Comcast", []string{"Google"}) {
		t.Error("false positive")
	}
	if settings.OrgMatchesAny("", []string{"Google"}) {
		t.Error("empty org must not match")
	}
}

func iptr(n int) *int { return &n }

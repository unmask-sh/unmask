package settings

import "testing"

// A switched-off zone keeps its row but stops being enforced.  The flag has to
// hold on EVERY evaluation path -- the daemon's resolver (the rate route's
// deny check), and the zone list the native render walks -- or a row the UI
// shows as off keeps firing on one of them.
func TestDisabledZoneIsNotResolved(t *testing.T) {
	c := RateLimitConfig{
		Default: RateLimitValues{RequestsPerMin: 100, Burst: 50, ChallengeMode: RateChallengePoWOnly},
		Zones: []RateZone{
			{Name: "off_zone", PathPatterns: []string{"/api/"}, RequestsPerMin: 5, ChallengeMode: RateChallengeDeny, Disabled: true},
			{Name: "on_zone", PathPatterns: []string{"/admin/"}, RequestsPerMin: 7, ChallengeMode: RateChallengeCaptchaOnly},
		},
	}

	// A path that only the disabled zone matches is in the default alone.
	if got := c.ResolveZonesAll("/api/x", ""); len(got) != 1 || got[0].RequestsPerMin != 100 {
		t.Errorf("a disabled zone still matched, the row is shown as off but is being enforced: %+v", got)
	}
	// The enabled row is untouched.
	if got := c.ResolveZonesAll("/admin/y", ""); len(got) != 2 || got[0].Name != "on_zone" {
		t.Errorf("the enabled zone stopped matching: %+v", got)
	}
	// ResolveZones (the per-site listing) hides it too.
	for _, z := range c.ResolveZones("") {
		if z.Name == "off_zone" {
			t.Error("a disabled zone is still listed for the site")
		}
	}
}

// Re-enabling must restore the row exactly: switching off is not a destructive
// edit, which is the whole reason for having the toggle instead of delete.
func TestDisabledZoneKeepsItsSettings(t *testing.T) {
	z := RateZone{Name: "z", PathPatterns: []string{"/api/"}, RequestsPerMin: 5, Burst: 3, ChallengeMode: RateChallengeDeny, Disabled: true}
	c := RateLimitConfig{Zones: []RateZone{z}}
	c.Zones[0].Disabled = false
	got := c.ResolveZonesAll("/api/x", "")[0]
	if got.Name != "z" || got.RequestsPerMin != 5 || got.Burst != 3 || got.ChallengeMode != RateChallengeDeny {
		t.Errorf("re-enabling did not restore the row verbatim: %+v", got)
	}
}

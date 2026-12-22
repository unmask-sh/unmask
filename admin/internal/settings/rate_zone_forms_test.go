package settings

import "testing"

// TestResolveZonesAllHoldsAZoneAgainstEveryForm: a zone applies when one of
// its patterns matches the request's URI in any of the forms handed over,
// and a zone without patterns applies as it always did.
func TestResolveZonesAllHoldsAZoneAgainstEveryForm(t *testing.T) {
	rl := RateLimitConfig{Zones: []RateZone{
		{Name: "login", PathPatterns: []string{`^/wp-login\.php`}, RequestsPerMin: 5},
		{Name: "everywhere", RequestsPerMin: 50},
	}}
	names := func(path string, also ...string) (out []string) {
		for _, z := range rl.ResolveZonesAll(path, "", also...) {
			out = append(out, z.Name)
		}
		return out
	}
	has := func(list []string, name string) bool {
		for _, n := range list {
			if n == name {
				return true
			}
		}
		return false
	}
	if got := names("/wp-login%2Ephp"); has(got, "login") {
		t.Errorf("the URI as sent alone is on the zone's paths: %v", got)
	}
	if got := names("/wp-login%2Ephp", "/wp-login.php"); !has(got, "login") {
		t.Errorf("the routed form did not put the request on the zone's paths: %v", got)
	}
	if got := names("/blog/", "", "/blog/"); has(got, "login") {
		t.Errorf("/blog/ is on the zone's paths: %v", got)
	}
	// The zone without patterns: once, whatever the forms.
	for _, got := range [][]string{names("/blog/"), names("/blog/", "/blog/", "")} {
		n := 0
		for _, name := range got {
			if name == "everywhere" {
				n++
			}
		}
		if n != 1 {
			t.Errorf("the all-paths zone applies %d times: %v", n, got)
		}
	}
}

// A burst of 0 is one config.yml leaves out: nginx takes no `burst=0`, so the
// render puts the default row's figure, or the row's own seed, in its place.
// The page shows what the render writes.
func TestBurstInForce(t *testing.T) {
	for _, c := range []struct {
		name string
		rl   RateLimitConfig
		zone int            // the named zone's burst, stored as 0
		rows map[string]int // the default card's rows
	}{
		{"nothing stored", RateLimitConfig{}, 50, map[string]int{"ip": 50, "ja4": 100, "ip+ja4": 50}},
		{"the default row's figure", RateLimitConfig{Default: RateLimitValues{Burst: 7}}, 7, map[string]int{"ip": 7, "ja4": 100}},
		{"another primary row", RateLimitConfig{Key: "ja4", Default: RateLimitValues{Burst: 9}, IPLimit: AxisLimitConfig{Burst: 3}}, 9, map[string]int{"ja4": 9, "ip": 3}},
		{"a primary row without one", RateLimitConfig{Key: "ja4"}, 50, map[string]int{"ja4": 50}},
		{"a second row without one", RateLimitConfig{Default: RateLimitValues{Burst: 20}, JA4Limit: AxisLimitConfig{Enabled: true, RequestsPerMin: 600}}, 20, map[string]int{"ip": 20, "ja4": 100}},
	} {
		if got := c.rl.ZoneBurst(RateZone{}); got != c.zone {
			t.Errorf("%s: a zone without a burst runs with %d, want %d", c.name, got, c.zone)
		}
		if got := c.rl.ZoneBurst(RateZone{Burst: 1}); got != 1 {
			t.Errorf("%s: a zone's own burst of 1 became %d", c.name, got)
		}
		for _, row := range c.rl.DefaultAxisRows() {
			if want, ok := c.rows[row.Kind]; ok && row.BurstInForce() != want {
				t.Errorf("%s: the %s row runs with %d, want %d", c.name, row.Kind, row.BurstInForce(), want)
			}
		}
	}
}

// The names of the zones unmask renders by itself are taken: nginx refuses a
// second zone of a name.  The crawlers' budget and the numbered zones of the
// country, network and custom rules were free to pick, the save went through,
// and nginx refused the configuration.
func TestRateZoneNameTaken(t *testing.T) {
	for name, want := range map[string]bool{
		"unmask_named_rate": true, "unmask_rate_ja4": true, "unmask_rate_ip": true, "unmask_rate_ipja4": true,
		"unmask_reuse": true, "unmask_reuse_pass": true, "unmask_reuse_captcha": true,
		"georate_0": true, "asnrate_12": true, "crrate_1": true,
		"georate": false, "georate_a": false, "my_georate_0": false, "asnrate_1x": false, "login": false, "unmask_login": false,
	} {
		if got := RateZoneNameTaken(name); got != want {
			t.Errorf("RateZoneNameTaken(%q) = %v, want %v", name, got, want)
		}
	}
}

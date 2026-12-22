package settings

import (
	"reflect"
	"strings"
	"testing"
)

// TestRateLimitResolveZonesEmpty: empty config -> empty slice.
func TestRateLimitResolveZonesEmpty(t *testing.T) {
	var c RateLimitConfig
	if got := c.ResolveZones("shop.example.com"); len(got) != 0 {
		t.Fatalf("empty: want [], got %+v", got)
	}
}

// TestRateLimitResolveZonesAllSites: empty Site applies to every host.
func TestRateLimitResolveZonesAllSites(t *testing.T) {
	z := RateZone{Name: "api", RequestsPerMin: 100, PathPatterns: []string{"/api/"}}
	c := RateLimitConfig{Zones: []RateZone{z}}
	for _, site := range []string{"", "shop.example.com", "blog.example.com"} {
		got := c.ResolveZones(site)
		if !reflect.DeepEqual(got, []RateZone{z}) {
			t.Fatalf("site=%q: want [z], got %+v", site, got)
		}
	}
}

// TestRateLimitResolveZonesSiteSpecific: non-empty Site filters exact match.
func TestRateLimitResolveZonesSiteSpecific(t *testing.T) {
	shop := RateZone{Name: "shop_api", RequestsPerMin: 200, Site: "shop.example.com"}
	c := RateLimitConfig{Zones: []RateZone{shop}}
	if got := c.ResolveZones("shop.example.com"); !reflect.DeepEqual(got, []RateZone{shop}) {
		t.Fatalf("shop: want [shop], got %+v", got)
	}
	if got := c.ResolveZones("blog.example.com"); len(got) != 0 {
		t.Fatalf("blog: want [], got %+v", got)
	}
}

// TestRateLimitResolveZonesAllMatch: a request is in every zone whose paths
// and site it falls in, and in the default rows as well; a zone without a mode
// of its own has the default's.
func TestRateLimitResolveZonesAllMatch(t *testing.T) {
	c := RateLimitConfig{
		Default:  RateLimitValues{Name: "def", RequestsPerMin: 100, Burst: 50, ChallengeMode: RateChallengePoWOnly},
		JA4Limit: AxisLimitConfig{Enabled: true, RequestsPerMin: 600, ChallengeMode: RateChallengeCaptchaOnly},
		Zones: []RateZone{
			{Name: "shop_api", PathPatterns: []string{"/api/"}, Site: "shop.example.com", ChallengeMode: RateChallengeCaptchaOnly},
			{Name: "blog", Site: "blog.example.com", ChallengeMode: RateChallengeDeny},
			{Name: "api", PathPatterns: []string{"/api/"}},
			{Name: "all"},
		},
	}
	for _, c2 := range []struct{ path, site, want string }{
		{"/api/v1", "shop.example.com", "shop_api:captcha_only api:pow_only all:pow_only* def:pow_only* unmask_rate_ja4:captcha_only*"},
		{"/api/v1", "blog.example.com", "blog:deny api:pow_only all:pow_only* def:pow_only* unmask_rate_ja4:captcha_only*"},
		{"/", "blog.example.com", "blog:deny all:pow_only* def:pow_only* unmask_rate_ja4:captcha_only*"},
		{"/", "shop.example.com", "all:pow_only* def:pow_only* unmask_rate_ja4:captcha_only*"},
	} {
		var got []string
		for _, z := range c.ResolveZonesAll(c2.path, c2.site) {
			row := z.Name + ":" + z.ChallengeMode
			if z.Everywhere {
				row += "*"
			}
			got = append(got, row)
		}
		if s := strings.Join(got, " "); s != c2.want {
			t.Errorf("%s%s:\n got %s\nwant %s", c2.site, c2.path, s, c2.want)
		}
	}
}

// TestRateLimitValuesHelpers: ResolvedChallengeMode fallback behaviour on
// the value record.
func TestRateLimitValuesHelpers(t *testing.T) {
	v := RateLimitValues{}
	if got := v.ResolvedChallengeMode(); got != RateChallengePoWThenCaptcha {
		t.Fatalf("ChallengeMode empty: want pow_then_captcha, got %q", got)
	}
	v = RateLimitValues{ChallengeMode: RateChallengePoWOnly}
	if got := v.ResolvedChallengeMode(); got != RateChallengePoWOnly {
		t.Fatalf("ChallengeMode=pow_only: want pow_only, got %q", got)
	}
}

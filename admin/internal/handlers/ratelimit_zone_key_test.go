package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func TestResolveZonesAll(t *testing.T) {
	rl := settings.RateLimitConfig{
		Key:     settings.RateLimitKeyIP,
		Default: settings.RateLimitValues{Name: "unmask_rate", RequestsPerMin: 60},
		Zones: []settings.RateZone{
			{Name: "api", PathPatterns: []string{"/api/"}, RequestsPerMin: 30},
			{Name: "ja4_flood", Key: settings.RateLimitKeyJA4, RequestsPerMin: 600},
			{Name: "off", Disabled: true, RequestsPerMin: 1},
			{Name: "other_site", Site: "other.example.com", RequestsPerMin: 5},
		},
	}
	got := rl.ResolveZonesAll("/api/v1", "shop.example.com")
	names := []string{}
	for _, z := range got {
		names = append(names, z.Name+":"+z.Key)
	}
	want := []string{"api:ip", "ja4_flood:ja4", "unmask_rate:ip"}
	if len(names) != len(want) {
		t.Fatalf("zones = %v, want %v", names, want)
	}
	for i := range want {
		if names[i] != want[i] {
			t.Errorf("zones[%d] = %q, want %q", i, names[i], want[i])
		}
	}
	// Off-path: only the all-paths zones + default.
	got = rl.ResolveZonesAll("/page", "shop.example.com")
	if len(got) != 2 || got[0].Name != "ja4_flood" || got[1].Name != "unmask_rate" {
		t.Errorf("off-path zones wrong: %+v", got)
	}
}

func TestZoneKeyResolved(t *testing.T) {
	rl := settings.RateLimitConfig{Key: settings.RateLimitKeyJA4}
	if k := rl.ZoneKeyResolved(settings.RateZone{}); k != settings.RateLimitKeyJA4 {
		t.Errorf("empty zone key must inherit the global (ja4), got %q", k)
	}
	if k := rl.ZoneKeyResolved(settings.RateZone{Key: "ip"}); k != settings.RateLimitKeyIP {
		t.Errorf("an explicit ip pin must survive a ja4 global, got %q", k)
	}
	if k := rl.ZoneKeyResolved(settings.RateZone{Key: "bogus"}); k != settings.RateLimitKeyJA4 {
		t.Errorf("an invalid zone key must fall back to the global, got %q", k)
	}
	if k := (settings.RateLimitConfig{}).ZoneKeyResolved(settings.RateZone{}); k != settings.RateLimitKeyIP {
		t.Errorf("all-default must resolve to ip, got %q", k)
	}
}

// The zone form round-trips the per-zone key: empty = inherit, a valid kind
// persists verbatim, and an unknown kind is rejected rather than silently
// dropped into "inherit".
func TestApplyRateLimitFormZoneKey(t *testing.T) {
	form := func(key string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=rate-limit",
			strings.NewReader(url.Values{
				"axis_ip_on":    {"1"},
				"zone_0_name":   {"ja4_flood"},
				"zone_0_rpm":    {"600"},
				"zone_0_burst":  {"100"},
				"zone_0_window": {"60"},
				"zone_0_key":    {key},
				"zone_0_on":     {"1"},
			}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = r.ParseForm()
		return r
	}
	var c settings.RateLimitConfig
	if err := applyRateLimitForm(&c, form("ja4")); err != nil {
		t.Fatalf("save: %v", err)
	}
	if len(c.Zones) != 1 || c.Zones[0].Key != "ja4" {
		t.Errorf("zones = %+v", c.Zones)
	}
	if err := applyRateLimitForm(&c, form("")); err != nil {
		t.Fatalf("save: %v", err)
	}
	if c.Zones[0].Key != "" {
		t.Errorf("empty key must persist as inherit, got %q", c.Zones[0].Key)
	}
	if err := applyRateLimitForm(&c, form("bogus")); err == nil {
		t.Error("an unknown key kind must be rejected")
	}
}

// The JA4 axis row round-trips, thresholds survive an off/on cycle, enabling
// on the placeholder adopts the documented seeds, and the reserved zone names
// are refused for operator rows.
func TestApplyRateLimitFormJA4Companion(t *testing.T) {
	form := func(vals url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=rate-limit",
			strings.NewReader(vals.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = r.ParseForm()
		return r
	}
	var c settings.RateLimitConfig
	if err := applyRateLimitForm(&c, form(url.Values{
		"axis_ip_on":      {"1"},
		"axis_ja4_on":     {"1"},
		"axis_ja4_rpm":    {"600"},
		"axis_ja4_burst":  {"100"},
		"axis_ja4_window": {"60"},
		"axis_ja4_chmode": {"pow_only"},
	})); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !c.JA4Limit.Active() || c.JA4Limit.RequestsPerMin != 600 || c.JA4Limit.ChallengeMode != "pow_only" {
		t.Errorf("JA4 row = %+v", c.JA4Limit)
	}
	if c.Key != "" {
		t.Errorf("IP stays the primary; key should remain unset, got %q", c.Key)
	}
	// Row unticked, values still posted: enforcement stops, tuning survives.
	if err := applyRateLimitForm(&c, form(url.Values{
		"axis_ip_on":     {"1"},
		"axis_ja4_rpm":   {"600"},
		"axis_ja4_burst": {"100"},
	})); err != nil {
		t.Fatalf("save: %v", err)
	}
	if c.JA4Limit.Active() || c.JA4Limit.RequestsPerMin != 600 {
		t.Errorf("off-cycle lost the tuning: %+v", c.JA4Limit)
	}
	// Enabling with every field on its placeholder adopts the seeds.
	var fresh settings.RateLimitConfig
	if err := applyRateLimitForm(&fresh, form(url.Values{
		"axis_ip_on":  {"1"},
		"axis_ja4_on": {"1"},
	})); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !fresh.JA4Limit.Active() || fresh.JA4Limit.RequestsPerMin != 600 || fresh.JA4Limit.Burst != 100 {
		t.Errorf("placeholder enable should adopt the 600/100 seeds, got %+v", fresh.JA4Limit)
	}
	// Every row off is a config error: the default zone cannot vanish.
	if err := applyRateLimitForm(&fresh, form(url.Values{"axis_ja4_rpm": {"600"}})); err == nil {
		t.Error("all axis rows off must be rejected")
	}
	// The reserved names cannot be taken by an operator zone.
	for _, name := range []string{settings.JA4LimitZoneName, settings.IPLimitZoneName, settings.IPJA4LimitZoneName,
		settings.ReuseZoneName, settings.NamedRescueZoneName, "georate_0", "asnrate_1", "crrate_1"} {
		if err := applyRateLimitForm(&fresh, form(url.Values{
			"axis_ip_on":    {"1"},
			"zone_0_name":   {name},
			"zone_0_rpm":    {"10"},
			"zone_0_burst":  {"1"},
			"zone_0_window": {"60"},
			"zone_0_on":     {"1"},
		})); err == nil {
			t.Errorf("reserved zone name %q must be refused", name)
		}
	}
}

// Primary migration: disabling the IP row while JA4 stays on makes JA4 the
// primary -- Key + Default take its values (so an older binary still reads
// the enforced limit) and the JA4 struct clears, while the IP row's tuning
// parks in ip_limit for the day it is switched back on.
func TestApplyRateLimitFormPrimaryFlip(t *testing.T) {
	var c settings.RateLimitConfig
	c.Default = settings.RateLimitValues{Name: "unmask_rate", RequestsPerMin: 100, Burst: 50, ChallengeMode: "pow_then_captcha"}
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=rate-limit",
		strings.NewReader(url.Values{
			"axis_ip_rpm":     {"100"},
			"axis_ip_burst":   {"50"},
			"axis_ja4_on":     {"1"},
			"axis_ja4_rpm":    {"600"},
			"axis_ja4_burst":  {"100"},
			"axis_ja4_chmode": {"pow_only"},
		}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	_ = r.ParseForm()
	if err := applyRateLimitForm(&c, r); err != nil {
		t.Fatalf("save: %v", err)
	}
	if c.Key != settings.RateLimitKeyJA4 {
		t.Errorf("JA4 should have become the primary, key = %q", c.Key)
	}
	if c.Default.RequestsPerMin != 600 || c.Default.ChallengeMode != "pow_only" {
		t.Errorf("Default should carry the JA4 row's values, got %+v", c.Default)
	}
	if !c.JA4Limit.IsZero() {
		t.Errorf("the primary's struct must clear, got %+v", c.JA4Limit)
	}
	if c.IPLimit.IsZero() || c.IPLimit.Enabled || c.IPLimit.RequestsPerMin != 100 {
		t.Errorf("the IP row's tuning should park disabled in ip_limit, got %+v", c.IPLimit)
	}
	// Round-trip: the rows read back exactly as saved.
	rows := c.DefaultAxisRows()
	if !rows[1].On || !rows[1].Primary || rows[1].RequestsPerMin != 600 {
		t.Errorf("JA4 row wrong after flip: %+v", rows[1])
	}
	if rows[0].On || rows[0].RequestsPerMin != 100 {
		t.Errorf("IP row wrong after flip: %+v", rows[0])
	}
}

// nginx takes no burst of 0 and the render put the default's fifty in its
// place, while the page went on saying 0: a sign-in page capped at "five a
// minute, no burst" let fifty tries through at once.  A 0 is refused, and a
// zone config.yml gives no burst shows the figure it runs with.
func TestBurstOfZero(t *testing.T) {
	form := func(vals url.Values) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=rate-limit",
			strings.NewReader(vals.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		_ = r.ParseForm()
		return r
	}
	zone := func(burst string) url.Values {
		return url.Values{"axis_ip_on": {"1"}, "zone_0_name": {"login"}, "zone_0_paths": {"^/login"}, "zone_0_rpm": {"5"}, "zone_0_burst": {burst}, "zone_0_on": {"1"}}
	}
	var c settings.RateLimitConfig
	for name, vals := range map[string]url.Values{
		"a named zone":     zone("0"),
		"the default row":  {"axis_ip_on": {"1"}, "axis_ip_burst": {"0"}},
		"a second row":     {"axis_ip_on": {"1"}, "axis_ja4_on": {"1"}, "axis_ja4_burst": {"0"}},
		"a zone without":   zone(""),
		"a zone, negative": zone("-1"),
	} {
		if err := applyRateLimitForm(&c, form(vals)); err == nil || !strings.Contains(err.Error(), "1-100000") {
			t.Errorf("%s: %v, want a refusal that names the range", name, err)
		}
	}
	if err := applyRateLimitForm(&c, form(zone("1"))); err != nil || c.Zones[0].Burst != 1 {
		t.Errorf("a burst of 1: %v, %+v", err, c.Zones)
	}

	var s settings.Settings
	s.Server.BasePath = "/unmask"
	s.RateLimit.Default = settings.RateLimitValues{Name: "unmask_rate", RequestsPerMin: 100, Burst: 30}
	s.RateLimit.Zones = []settings.RateZone{{Name: "login", PathPatterns: []string{"^/login"}, RequestsPerMin: 5}}
	h := newTestHandler(t)
	h.SetSettings(s)
	r := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/?tab=rate-limit", nil)
	r.SetPathValue("tab", "rate-limit")
	rr := httptest.NewRecorder()
	h.AdminSettingsIndex(rr, r)
	page := rr.Body.String()
	if !strings.Contains(page, `<span class="z-view z-mono zv-burst">30</span>`) ||
		!regexp.MustCompile(`name="zone_0_burst" min="1" max="100000" value="30"`).MatchString(page) {
		t.Error("the page does not show the burst the zone runs with (the default row's 30)")
	}
}

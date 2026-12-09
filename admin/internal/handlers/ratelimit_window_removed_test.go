package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The window went with forward-auth (the nginx module counts per minute): a
// page or client that still posts one is not refused, and nothing of it is
// kept -- the saved config carries no window_sec.
func TestRateLimitSaveIgnoresAPostedWindow(t *testing.T) {
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=rate-limit",
		strings.NewReader(url.Values{
			"axis_ip_on":      {"1"},
			"axis_ip_window":  {"20"},
			"axis_ja4_on":     {"1"},
			"axis_ja4_rpm":    {"600"},
			"axis_ja4_burst":  {"100"},
			"axis_ja4_window": {"not a number"},
			"axis_ja4_chmode": {"pow_only"},
			"zone_0_name":     {"api"},
			"zone_0_paths":    {"^/api/"},
			"zone_0_rpm":      {"5"},
			"zone_0_burst":    {"3"},
			"zone_0_window":   {"15"},
			"zone_0_on":       {"1"},
		}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if err := r.ParseForm(); err != nil {
		t.Fatal(err)
	}
	var c settings.RateLimitConfig
	if err := applyRateLimitForm(&c, r); err != nil {
		t.Fatalf("a posted window must not refuse the save: %v", err)
	}
	if len(c.Zones) != 1 || c.Zones[0].RequestsPerMin != 5 || c.JA4Limit.RequestsPerMin != 600 {
		t.Fatalf("the rest of the form was not taken: %+v", c)
	}
	out, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "window") {
		t.Errorf("the saved rate limits carry a window:\n%s", out)
	}
}

// The settings page no longer shows the window, nor badges the log feed as
// native-only (there is one mode to document now).
func TestSettingsPageDropsForwardAuthOnlyFields(t *testing.T) {
	var base settings.Settings
	base.Server.BasePath = "/unmask"
	base.RateLimit.Zones = []settings.RateZone{
		{Name: "api", PathPatterns: []string{"^/api/"}, RequestsPerMin: 5, Burst: 3},
	}
	h := newTestHandler(t)
	h.SetSettings(base)
	// Each tab's own section must be there, or the absences below prove nothing.
	present := map[string]string{"rate-limit": `name="axis_ip_rpm"`, "retention": `name="nginx_log_enabled"`}
	for _, tab := range []string{"rate-limit", "retention"} {
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/settings/"+tab, nil)
		req.SetPathValue("tab", tab)
		req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminSettingsIndex(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("%s tab: %d", tab, rr.Code)
		}
		body := rr.Body.String()
		if !strings.Contains(body, "</html>") {
			t.Fatalf("%s tab: the page did not render to the end", tab)
		}
		if !strings.Contains(body, present[tab]) {
			t.Fatalf("%s tab: %s is missing -- the section did not render", tab, present[tab])
		}
		for _, gone := range []string{"_window\"", "zv-window", "rl-window-help", "nginx native only", "forward-auth"} {
			if strings.Contains(body, gone) {
				t.Errorf("%s tab still carries %q", tab, gone)
			}
		}
	}
}

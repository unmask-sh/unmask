package handlers

import (
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A rate-limit zone takes the paths its own help shows.  A backslash was
// refused ("contains invalid characters"), and with it a zone written by hand
// in config.yml: no save of the tab went through any more.
func TestARateZoneTakesThePathsItsHelpShows(t *testing.T) {
	save := func(lines string) ([]string, error) {
		form := url.Values{"axis_ip_on": {"1"}, "zone_0_on": {"1"}, "zone_0_name": {"z"}, "zone_0_paths": {lines}, "zone_0_rpm": {"5"}, "zone_0_burst": {"3"}}
		r := httptest.NewRequest("POST", "/x", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", urlEncoded)
		var c settings.RateLimitConfig
		if err := applyRateLimitForm(&c, r); err != nil {
			return nil, err
		}
		return c.Zones[0].PathPatterns, nil
	}
	want := []string{`^/api/`, `^/(api|graphql)/`, `\.(php|cgi)$`, `^/wp-login\.php`, `[?&]s=`, `^/[a-z]{2}/`, `^/a#b`, `^/a;b`, `^/say"it`}
	if got, err := save(strings.Join(want, "\r\n") + "\r\n"); err != nil || !slices.Equal(got, want) {
		t.Errorf("saved %q, %v; want the lines as they are written", got, err)
	}
	// Two paths on one line match nothing between them; a control character is
	// left out of the pattern nginx gets, which then matches something else.
	for _, bad := range []string{"^/a\x00b", "^/a\rb", `^/a(`, `^/a\`, `(a+)+$`, "^/api/ ^/login/", "^/api/\t^/login/", "^/a\x01b"} {
		if got, err := save(bad); err == nil {
			t.Errorf("%q was saved as %q, want it refused", bad, got)
		} else if !strings.Contains(err.Error(), "zone z") {
			t.Errorf("%q: %v does not name the zone", bad, err)
		}
	}
}

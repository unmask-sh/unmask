package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Native mode must not emit a switched-off zone at all: leaving the
// limit_req_zone in the rendered config would keep enforcing what the UI
// shows as off.
func TestDisabledZoneIsNotRendered(t *testing.T) {
	conf := renderHTTPInc(t, func(s *settings.Settings) {
		s.RateLimit.Zones = []settings.RateZone{
			{Name: "off_zone", PathPatterns: []string{"/api/"}, RequestsPerMin: 5, Disabled: true},
			{Name: "on_zone", PathPatterns: []string{"/admin/"}, RequestsPerMin: 7},
		}
	})
	if strings.Contains(conf, "off_zone") {
		t.Error("a disabled zone was rendered into the nginx config; native mode would still enforce it")
	}
	if !strings.Contains(conf, "on_zone") {
		t.Error("the enabled zone is missing from the render")
	}
}

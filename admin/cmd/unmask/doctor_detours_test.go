package main

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Web Bot Auth and Privacy Pass are not rendered for an nginx older than
// 1.11.7: doctor names the ones that are turned on and do nothing.
func TestDoctorNamesTheChecksThisNginxIsTooOldFor(t *testing.T) {
	t.Cleanup(func() { nginxconf.SetNginxVersion("0.0.0") }) // "not known", as before
	for _, c := range []struct {
		nginx         string
		gate, wba, pp bool
		want          string
	}{
		{"1.10.3", true, true, true, "Web Bot Auth, Privacy Pass"},
		{"1.11.6", true, false, true, "Privacy Pass"},
		{"1.11.7", true, true, true, ""},
		{"1.10.3", true, false, false, ""},
		{"1.10.3", false, true, true, ""}, // the advanced features are off as a whole
	} {
		nginxconf.SetNginxVersion(c.nginx)
		var s settings.Settings
		s.Nginx.AdvancedEnabled, s.Nginx.WebBotAuth.Enabled, s.Nginx.PrivacyPass.Enabled = c.gate, c.wba, c.pp
		title, msg := "", ""
		checkDetoursNginx(s, c.nginx, func(tl, m string) { title, msg = tl, m })
		if title != c.want {
			t.Errorf("nginx %s, gate %v, web bot auth %v, privacy pass %v: %q, want %q", c.nginx, c.gate, c.wba, c.pp, title, c.want)
		}
		if title != "" && (!strings.Contains(msg, "1.11.7") || !strings.Contains(msg, c.nginx)) {
			t.Errorf("the line names neither the version it needs nor the one it found: %s", msg)
		}
	}
}

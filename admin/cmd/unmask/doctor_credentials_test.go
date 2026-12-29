package main

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Web Bot Auth and Privacy Pass are not rendered where nginx's gate is a
// rewrite: before 1.17.6, with nginx.rate_compose_mode "never", and where
// there is no nginx to ask.  doctor names the ones that are turned on and do
// nothing, and what to do about it.
func TestDoctorNamesTheChecksThatAreNotInForce(t *testing.T) {
	was := nginxconf.DryRunSupported()
	t.Cleanup(func() {
		nginxconf.SetDryRunSupported(was)
		nginxconf.SetNginxVersion("0.0.0") // "not known", as before
	})
	for _, c := range []struct {
		nginx, mode   string
		gate, wba, pp bool
		title, says   string
	}{
		{"1.10.3", "", true, true, true, "Web Bot Auth, Privacy Pass", "this host runs 1.10.3"},
		{"1.17.5", "auto", true, false, true, "Privacy Pass", "this host runs 1.17.5"},
		{"1.17.6", "auto", true, true, true, "", ""},
		{"1.30.9", "", true, true, true, "", ""},
		{"1.30.9", "never", true, true, false, "Web Bot Auth", "nginx.rate_compose_mode: never"},
		{"1.14.1", "never", true, true, false, "Web Bot Auth", "this host runs 1.14.1"}, // "auto" would not do there either
		{"", "", true, true, true, "Web Bot Auth, Privacy Pass", "nginx.rate_compose_mode: always"},
		{"", "always", true, true, true, "", ""},
		{"1.10.3", "", true, false, false, "", ""},
		{"1.10.3", "", false, true, true, "", ""}, // the advanced features are off as a whole
	} {
		nginxconf.SetNginxVersion("0.0.0")
		if c.nginx != "" {
			nginxconf.SetNginxVersion(c.nginx)
		}
		nginxconf.SetDryRunSupported(c.nginx == "1.17.6" || c.nginx == "1.30.9")
		var s settings.Settings
		s.Nginx.RateComposeMode = c.mode
		s.Nginx.AdvancedEnabled, s.Nginx.WebBotAuth.Enabled, s.Nginx.PrivacyPass.Enabled = c.gate, c.wba, c.pp
		title, msg := "", ""
		checkCredentials(s, c.nginx, func(tl, m string) { title, msg = tl, m })
		if title != c.title || !strings.Contains(msg, c.says) {
			t.Errorf("nginx %q, mode %q, gate %v, web bot auth %v, privacy pass %v: %q %q\nwant %q and %q",
				c.nginx, c.mode, c.gate, c.wba, c.pp, title, msg, c.title, c.says)
		}
	}
}

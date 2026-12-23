package main

import (
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// checkDetoursNginx: Web Bot Auth or Privacy Pass is on in the settings, and
// nothing of it is in what nginx reads, since this nginx is too old for it
// (nginxconf.DetoursReadable).  Their settings pages say so; whoever only runs
// doctor saw two features on and no word that neither does anything.
func checkDetoursNginx(s settings.Settings, ngxVer string, addWarn func(t, m string)) {
	if nginxconf.DetoursReadable() {
		return
	}
	var on []string
	if s.Nginx.WebBotAuthActive() {
		on = append(on, "Web Bot Auth")
	}
	if s.Nginx.PrivacyPassActive() {
		on = append(on, "Privacy Pass")
	}
	if len(on) == 0 {
		return
	}
	addWarn(strings.Join(on, ", "), "turned on, and not in force: the configuration for it needs nginx "+
		nginxconf.DetoursNginx+" or later, this host runs "+ngxVer+", and none of it is written into what nginx reads. "+
		"Update nginx and restart unmask to use it, or turn it off.")
}

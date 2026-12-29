package main

import (
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// checkCredentials: Web Bot Auth or Privacy Pass is on in the settings, and
// nothing of it is in what nginx reads (nginxconf.CredentialsOff).  Their
// settings pages say so; whoever only runs doctor saw two features on and no
// word that neither does anything.
func checkCredentials(s settings.Settings, ngxVer string, addWarn func(t, m string)) {
	why := nginxconf.CredentialsOff(s)
	if why == "" {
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
	msg := "turned on, and not in force: none of it is written into what nginx reads, since "
	switch why {
	case nginxconf.CredentialsOldNginx:
		msg += "it needs nginx " + nginxconf.CredentialsNginx + " or later, and this host runs " + ngxVer +
			". Update nginx and restart unmask to use it, or turn it off."
	case nginxconf.CredentialsComposeNever:
		msg += "config.yml says nginx.rate_compose_mode: never, and it does not work that way. " +
			"Set that to auto and restart unmask to use it, or turn it off."
	default:
		msg += "it needs nginx " + nginxconf.CredentialsNginx + " or later, and unmask found no nginx on this host to ask its version. " +
			"If yours is " + nginxconf.CredentialsNginx + " or later, set nginx.rate_compose_mode: always in config.yml and restart unmask to use it, or turn it off."
	}
	addWarn(strings.Join(on, ", "), msg)
}

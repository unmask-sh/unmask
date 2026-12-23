package main

import (
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// startBans starts the ban manager.  Start writes nginx's ban file at once,
// so what decides its lines is there before it, from the settings as they were
// loaded:
//   - the action of a row that has none of its own.  Without the resolver that
//     is "deny", and every restart wrote the honeypot's and the operator's bans
//     as a 403 whatever the settings said, until a ban added later wrote the
//     file again.
//   - the addresses that are a CDN's.  Without the lookup the automatic bans on
//     them came back into the file with every restart, and the site's own
//     images and scripts stopped coming through.
//
// The live ones take their place once the Handler is there (cmdServe), so a
// change in the settings applies without a restart.
func startBans(conn *db.DB, s settings.Settings) *ban.Manager {
	// A ban's length is per site in v2; the manager is a single writer, with
	// the install-wide default.  A length per site was considered and dropped:
	// the list is keyed on address and fingerprint, not on the visited host.
	length := time.Duration(s.Nginx.Honeypot.ResolvedBanDurationSec()) * time.Second
	m := ban.New(conn, s.Nginx.Honeypot.BanFilePath, length)
	m.SetActionResolver(s.BanAction)
	m.SetEgress(banEgress(func() settings.Nginx { return s.Nginx }))
	m.Start()
	return m
}

// banEgress is the ban manager's lookup of a CDN's origin-facing address
// (ban.Manager.SetEgress), by the settings now returns: the CDN list the hub
// sends or the one built in, and the operator's own ranges.  Nobody's address
// where the operator has it that such an address is banned like any other.
func banEgress(now func() settings.Nginx) func(ip string) (string, bool) {
	return func(ip string) (string, bool) {
		n := now()
		if n.CDNEgressBan {
			return "", false
		}
		return cdn.Match(ip, cdn.ParsePrefixes(n.CDNEgressExtra))
	}
}

package settings

import "testing"

// What unmask reads only when it starts asks for a restart after a change; what
// it follows as it changes does not, the place on the map in the server's own
// section included.
func TestWhatIsReadAtTheStart(t *testing.T) {
	base := defaults()
	base.Server.MapLocation = &MapLocation{Lat: 35.6, Lon: 139.7}
	for name, c := range map[string]struct {
		change  func(*Settings)
		restart bool
	}{
		"the address it listens on":      {func(s *Settings) { s.Server.Bind = "192.0.2.1" }, true},
		"the database":                   {func(s *Settings) { s.DB.MaxConns = 7 }, true},
		"the socket of the access log":   {func(s *Settings) { s.NginxLog.SocketPath = "/run/other.sock" }, true},
		"the length of a trap's ban":     {func(s *Settings) { s.Nginx.Honeypot.BanDurationSec = 3600 }, true},
		"the file of the bans":           {func(s *Settings) { s.Nginx.Honeypot.BanFilePath = "/srv/banned.txt" }, true},
		"the hub of the ranges":          {func(s *Settings) { s.Nginx.SyncHubURL = "https://hub.example" }, true},
		"the hub of the browsers":        {func(s *Settings) { s.Nginx.BrowserMajorsHubURL = "https://hub.example" }, true},
		"the check of their signature":   {func(s *Settings) { s.Nginx.SyncRequireSignature = true }, true},
		"nothing":                        {func(*Settings) {}, false},
		"the same length, not written":   {func(s *Settings) { s.Nginx.Honeypot.BanDurationSec = 0 }, false},
		"the place on the map, moved":    {func(s *Settings) { s.Server.MapLocation = &MapLocation{Lat: 1, Lon: 2} }, false},
		"the place on the map, no more":  {func(s *Settings) { s.Server.MapLocation = nil }, false},
		"the action of a trap's ban":     {func(s *Settings) { s.Nginx.Honeypot.DefaultAction = "deny" }, false},
		"the requests a minute it takes": {func(s *Settings) { s.RateLimit.Default.RequestsPerMin = 7 }, false},
	} {
		s := base
		c.change(&s)
		if same := SameStart(s, base); same == c.restart || same != SameStart(base, s) {
			t.Errorf("%s: SameStart is %t", name, same)
		}
	}
	if base.Server.MapLocation == nil {
		t.Error("the question took the place on the map away")
	}
}

// The settings of another server, taken over on this one: what is of the machine
// stays, and the rest is the other's.
func TestKeepNode(t *testing.T) {
	of := func(name string) Settings {
		s := defaults()
		s.Server.HostID, s.Server.Bind, s.DB.MariaDB.Host, s.NginxLog.SocketPath = name, name, name, name
		s.Nginx.OutputDir, s.Nginx.UpstreamAddr, s.Nginx.ConfPath, s.Nginx.RateComposeMode = name, name, name, name
		s.Nginx.Honeypot.BanFilePath, s.CommunityBans.MapDir = name, name
		s.IPGeo.MMDBPath, s.IPGeo.MMDBASNPath = name, name
		s.Nginx.AdminAllowedHosts, s.Nginx.AdminPublicURL = []string{name}, name
		s.Branding.Default = BrandingValues{LogoPath: name, LogoHeight: len(name), SiteName: name}
		s.Branding.Sites = map[string]BrandingValues{"both": s.Branding.Default, name: {LogoPath: name}}
		s.SMTP.Host, s.Nginx.Honeypot.DefaultAction, s.CommunityBans.Action = name, name, name
		return s
	}
	this, other := of("this"), of("other")
	s := other
	s.KeepNode(this)
	for what, got := range map[string]string{
		"the name": s.Server.HostID, "the bind": s.Server.Bind, "the database": s.DB.MariaDB.Host, "the log socket": s.NginxLog.SocketPath,
		"the output directory": s.Nginx.OutputDir, "the upstream": s.Nginx.UpstreamAddr, "nginx.conf": s.Nginx.ConfPath,
		"the rate mode": s.Nginx.RateComposeMode, "the ban file": s.Nginx.Honeypot.BanFilePath, "the shared bans": s.CommunityBans.MapDir,
		"the countries": s.IPGeo.MMDBPath, "the networks": s.IPGeo.MMDBASNPath,
		"the admin's names": s.Nginx.AdminAllowedHosts[0], "the admin's address": s.Nginx.AdminPublicURL,
		"the logo": s.Branding.Default.LogoPath, "a site's logo": s.Branding.Sites["both"].LogoPath,
	} {
		if got != "this" {
			t.Errorf("%s is the %s server's", what, got)
		}
	}
	for what, got := range map[string]string{
		"the mail server": s.SMTP.Host, "a trap's action": s.Nginx.Honeypot.DefaultAction, "the shared bans' action": s.CommunityBans.Action,
		"the name beside the logo": s.Branding.Default.SiteName, "a site's name": s.Branding.Sites["both"].SiteName,
		"the row's own logo": other.Branding.Sites["both"].LogoPath,
	} {
		if got != "other" {
			t.Errorf("%s is %s server's, not the row's", what, got)
		}
	}
	if logo := s.Branding.Sites["other"].LogoPath; logo != "" {
		t.Errorf("a site this server had not is given the logo %q, a file of the other's", logo)
	}
	if h, site := s.Branding.Default.LogoHeight, s.Branding.Sites["both"].LogoHeight; h != len("this") || site != h {
		t.Errorf("the logos are shown %d and %d pixels high, as the other server's", h, site)
	}
	// A gateway stays one with the settings of a server that is none, and a
	// server beside an nginx of the site's own does not become one.  Two gateways
	// share the names they serve.
	gateway, second, plain, direct := of("this"), of("other"), of("plain"), of("direct")
	gateway.Gateway.ServerName, second.Gateway.ServerName = "www.example.com", "shop.example.com"
	plain.Nginx.TrustedLBRealIP = true // a switch that a gateway has not
	for _, c := range []struct {
		row, on Settings
		want    string
		realIP  bool
	}{
		{plain, gateway, "www.example.com", false}, {gateway, plain, "", true}, {second, gateway, "shop.example.com", false},
		{plain, plain, "", true}, {direct, plain, "", false},
	} {
		if c.row.KeepNode(c.on); c.row.Gateway.ServerName != c.want || c.row.Nginx.TrustedLBRealIP != c.realIP {
			t.Errorf("the row of %q taken over on %q: the gateway serves %q, want %q; the address from the header: %t", c.row.SMTP.Host, c.on.Server.HostID,
				c.row.Gateway.ServerName, c.want, c.row.Nginx.TrustedLBRealIP)
		}
	}
}

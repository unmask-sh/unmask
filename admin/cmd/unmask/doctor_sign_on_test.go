package main

import (
	"slices"
	"strings"
	"testing"
)

// A server that lets a visitor in for the address or for being signed in keeps
// everybody without the address from the challenge: named, with the way out.
func TestDoctorNamesASignOnOrAnAddressAtServerLevel(t *testing.T) {
	const own = "location ^~ /unmask/ { proxy_pass http://unmask_daemon; auth_request off; }"
	const either = "satisfy any; allow 192.0.2.0/24; deny all; auth_request /sso;"
	for _, c := range []struct {
		name, dump string
		want       []string
	}{
		{"an address list, server.inc by its include", siteDump("server {\n    server_name shop.example;\n    include /var/lib/unmask/nginx/server.inc;\n    "+either+"\n    location / { GATE; }\n}",
			"/var/lib/unmask/nginx/server.inc", own), []string{"/etc/nginx/conf.d/site.conf:1 (shop.example)"}},
		{"a password", siteDump("server {\n    satisfy any; auth_basic \"Staff\"; auth_basic_user_file /etc/nginx/staff; auth_request /sso;\n    " + own + "\n}"),
			[]string{"/etc/nginx/conf.d/site.conf:1"}},
		{"above the server", siteDump(either + "\nserver { " + own + " }\nserver { satisfy all; " + own + " }"), []string{"/etc/nginx/conf.d/site.conf:2"}},
		{"both asked for", siteDump("server { allow 192.0.2.0/24; deny all; auth_request /sso; " + own + " }"), nil},
		{"the sign-on alone", siteDump("server { satisfy any; auth_request /sso; " + own + " }"), nil},
		{"in the site's location, as the line says", siteDump("server { " + own + " location / { " + either + " } }"), nil},
		{"a server without unmask", siteDump("server { " + either + " location / { } }"), nil},
		{"one rendered before its pages were taken out of the sign-on", siteDump("server { " + either + " location ^~ /unmask/ { } }"), nil},
		{"no dump", "", nil},
	} {
		if got := signOnOrAddress(c.dump); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		said := ""
		warnSignOnOrAddress(c.dump, func(_, m string) { said = m })
		if (said != "") != (len(c.want) > 0) || len(c.want) > 0 && !strings.Contains(said, c.want[0]) {
			t.Errorf("%s: doctor says %q", c.name, said)
		}
	}
}

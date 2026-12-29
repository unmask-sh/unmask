package main

import (
	"slices"
	"strings"
	"testing"
)

// Two ways of writing error pages do not go with a request that comes back from
// the challenge -- because the daemon is down, or because it has verified a
// signature or a token (Web Bot Auth, Privacy Pass).  One opens an `internal`
// location to it, the other answers it 502 or 403.  Each is named with its place
// and the line that puts it right, and the two features only where they are on.
// (What nginx does with them, and with that line: nginxconf,
// TestNginxHoldsACredentialToTheRulesOfTheSite and
// TestNginxLetsThroughToAGateFurtherOnWhileTheDaemonIsDown.)
func TestDoctorNamesTheErrorPagesARequestComesBackTo(t *testing.T) {
	const (
		down  = "location @unmask_daemon_down { set $unmask_failopen 1; try_files /__unmask_rejoin__ $unmask_round_path?$unmask_round_args; }"
		on    = down + " location @unmask_vouched_token { set $unmask_vouched token; recursive_error_pages on; error_page 403 = @unmask_rejoin; }"
		site  = "/etc/nginx/conf.d/site.conf:"
		files = "location /files/ { internal; root /srv; }"
		app   = "location @app { proxy_pass http://127.0.0.1:3000; }"
		gated = "location @app { GATE; proxy_pass http://127.0.0.1:3000; }"
	)
	for _, c := range []struct {
		name, dump      string
		opened, refused []string
	}{
		{"an internal location, recursive at server level", siteDump("server { " + on + " GATE; recursive_error_pages on; error_page 404 = @app;\n" + files + app + " }"), []string{site + "2 `location /files/`"}, nil},
		{"recursive above the server", siteDump("recursive_error_pages on; server { " + on + " GATE; error_page 404 500 = @app;\n" + files + app + " }"), []string{site + "2 `location /files/`"}, nil},
		{"the gate in the location with the name", siteDump("server { " + on + " recursive_error_pages on; error_page 404 = @app;\n" + files + gated + " }"), []string{site + "2 `location /files/`"}, nil},
		{"one inside an internal one", siteDump("server { " + on + " GATE; recursive_error_pages on; error_page 404 = @app;\nlocation /files/ { recursive_error_pages off; internal;\nlocation /files/a/ { recursive_error_pages on; } } " + app + " }"),
			[]string{site + "3 `location /files/a/`"}, nil},
		{"turned off in the location, as the line says", siteDump("server { " + on + " GATE; recursive_error_pages on; error_page 404 = @app; location /files/ { internal; recursive_error_pages off; } " + app + " }"), nil, nil},
		{"one error page for each request, as nginx has it", siteDump("server { " + on + " GATE; error_page 404 = @app; " + files + app + " }"), nil, nil},
		{"no challenge behind the error page", siteDump("server { " + on + " recursive_error_pages on; error_page 404 = @app; " + files + app + " }"), nil, nil},
		{"an error page for something else", siteDump("server { " + on + " GATE; recursive_error_pages on; error_page 500 = @app; " + files + app + " }"), nil, nil},
		{"an error page with an address", siteDump("server { " + on + " GATE; recursive_error_pages on; error_page 404 /404.html; " + files + app + " }"), nil, nil},
		{"the challenge after the error page alone", siteDump("server { " + on + "\nlocation / { root /srv/www; error_page 404 = @app; }\n" + gated + " }"), nil, []string{site + "2 `location /`"}},
		{"recursive in the location, as the line says", siteDump("server { " + on + " location / { root /srv/www; error_page 404 = @app; recursive_error_pages on; } " + gated + " }"), nil, nil},
		{"the challenge ahead of it as well", siteDump("server { " + on + " location / { GATE; root /srv/www; error_page 404 = @app; } " + gated + " }"), nil, nil},
		{"the challenge at server level", siteDump("server { " + on + " GATE; location / { root /srv/www; error_page 404 = @app; } " + app + " }"), nil, nil},
		{"the challenge after try_files", siteDump("server { " + on + " location / { root /srv/www; try_files $uri @app; } " + gated + " }"), nil, nil},
		{"a server without unmask", siteDump("server { recursive_error_pages on; GATE; error_page 404 = @app; " + files + app + " }"), nil, nil},
		{"no dump", "", nil, nil},
	} {
		for _, features := range []bool{true, false} {
			dump := c.dump
			if !features {
				dump = strings.ReplaceAll(dump, on, down)
			}
			opened, refused, vouched := errorPagesMet(dump)
			if !slices.Equal(opened, c.opened) || !slices.Equal(refused, c.refused) {
				t.Errorf("%s: opened %q, refused %q; want %q and %q", c.name, opened, refused, c.opened, c.refused)
			}
			if want := strings.Contains(dump, "@unmask_vouched_"); vouched != want {
				t.Errorf("%s: vouched %v, want %v", c.name, vouched, want)
			}
			var said []string
			warnErrorPages(dump, func(_, m string) { said = append(said, m) })
			want := map[string]string{}
			for _, at := range c.opened {
				want[at] = "`recursive_error_pages off;`"
			}
			for _, at := range c.refused {
				want[at] = "`recursive_error_pages on;`"
			}
			if len(said) != len(want) {
				t.Errorf("%s: doctor says %q", c.name, said)
			}
			for at, line := range want {
				if !slices.ContainsFunc(said, func(m string) bool {
					return strings.Contains(m, at) && strings.Contains(m, line) && strings.Contains(m, "while the unmask daemon is down") &&
						strings.Contains(m, "Web Bot Auth") == features
				}) {
					t.Errorf("%s, the features on: %v: doctor says %q, want %s with %s", c.name, features, said, at, line)
				}
			}
		}
	}
}

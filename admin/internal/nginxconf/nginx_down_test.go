package nginxconf

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestNginxServesTheSiteItselfWhileTheDaemonIsDown: with the daemon down, a
// request unmask would have challenged is answered as it is without unmask --
// by the site's own rules, and not from a location nginx keeps for itself
// ("internal").  The request goes to the challenge first and comes back from
// there, and what comes back has to be judged by the site as the request itself
// would have been.
//
// One case is not.  Where the gate stands behind the site's own error page, the
// 502 goes out as it is: nginx follows one error_page for a request, and that
// was it.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxServesTheSiteItselfWhileTheDaemonIsDown(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	was := withAuthRequest
	withAuthRequest = func() bool { return true }
	t.Cleanup(func() { withAuthRequest = was })
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			d := newVouchingDaemon(t, false)
			d.Close()
			backend, seen := newSeenSite(t)
			ports, dir := credentialServers(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"rate_limit:\n  default: {requests_per_min: 600000, burst: 100000}\n  reuse: {disabled: true}\n"+
				"global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n", backend, d.port())
			c := &credentialAsk{seen: seen, daemon: d}
			cases := append(credentialCases("GET"), credentialCases("POST", "rules below both", "what a site says of its own backend")...)
			eachCredentialCase(t, cases, func(k credentialCase) (wrong []string) {
				if strings.HasPrefix(k.target, "/unmask/") && !strings.Contains(k.target, "/../") {
					return nil // unmask's own
				}
				if name := credentialSites[k.site].name; k.target == "/own/a" &&
					(name == "a password for the site, none for a part" || name == "closed to the address, open in a part") {
					return nil // what closes the site closes unmask's addresses, before the daemon is asked
				}
				plain, _ := c.send(ports[k.site][0], k.method, k.target, "")
				got, _ := c.send(ports[k.site][k.place], k.method, k.target, "")
				if got == "502 nginx's own page | " && slices.Contains(behindErrorPage, k.target) {
					return nil
				}
				if got != plain {
					wrong = append(wrong, fmt.Sprintf("with the daemon down:\n     answered %q\n without unmask %q", got, plain))
				}
				return wrong
			})
			if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") || strings.Contains(string(log), "cycle while") {
				t.Errorf("nginx's error log:\n%.2000s", log)
			}
		})
	}
}

// TestNginxLetsThroughToAGateFurtherOnWhileTheDaemonIsDown: protect.inc need not
// stand in the location a visitor's address belongs to.  A site often has it in
// the one its application is in, which nginx comes to by the site's try_files,
// by a rewrite or by an error page.  With the daemon down the request goes back
// to where it came from and takes the same way again.
//
// By an error page it does so where the site says recursive_error_pages on.
// Without it nginx follows one for a request, the site has had that one, and the
// 502 goes out as it is.  That is also what keeps a location closed that nginx
// has for itself (doctor, warnErrorPages).
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLetsThroughToAGateFurtherOnWhileTheDaemonIsDown(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			backend, _ := newSeenSite(t)
			d := newNamedDaemon(t)
			port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"rate_limit:\n  default: {requests_per_min: 600000, burst: 100000}\n"+
				"global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n", `
        location /tried/     { root DIR; try_files $uri $uri/ @app; }
        location /rewritten/ { rewrite ^/rewritten/(.*)$ /app/$1 last; }
        location /indexed/   { try_files /__none__ /app/of$uri?$args; }
        location /missed/    { root DIR; error_page 404 = @app; recursive_error_pages on; }
        location /answered/  { error_page 404 = @app; recursive_error_pages on; return 404; }
        location /closed/    { deny all; error_page 403 = @app; recursive_error_pages on; }
        location /once/      { root DIR; error_page 404 = @app; }
        location /own/       { root DIR; error_page 404 = @app; internal; }
        location /app/       { include DIR/protect.inc; proxy_pass http://`+backend+`; }
        location @app        { include DIR/protect.inc; proxy_pass http://`+backend+`; }
`, d.port())
			for _, name := range []string{"tried", "own"} {
				if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(dir, name, "a.txt"), []byte("A FILE\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			for _, down := range []bool{false, true} {
				if down {
					d.Close()
				}
				for _, c := range []struct{ target, at string }{
					{"/tried/a?x=1&y=%26", `"/tried/a" "x=1&y=%26"`},
					{"/tried/b%3Fc?x=1", `"/tried/b?c" "x=1"`},
					{"/rewritten/a?x=1", `"/app/a" "x=1"`},
					{"/indexed/a?x=1", `"/app/of/indexed/a" "x=1"`},
					{"/missed/a?x=1", `"/missed/a" "x=1"`},
					{"/answered/a?x=1", `"/answered/a" "x=1"`},
					{"/closed/a?x=1", `"/closed/a" "x=1"`},
				} {
					for method, size := range map[string]int{"GET": 0, "POST": len("name=a")} {
						got := askNamed(t, port, method, c.target, "127.0.0.5", "", "SomeAgent/1", "")
						want := "403 DAEMON /unmask/challenge/"
						if down {
							want = fmt.Sprintf("200 SITE %s %s, %d bytes", method, c.at, size)
						}
						if !strings.HasPrefix(got, want) {
							t.Errorf("the daemon down: %v, %s %s: answered %q, want %q", down, method, c.target, got, want)
						}
					}
				}
				if got := askNamed(t, port, "", "/tried/a.txt", "127.0.0.5", "", "SomeAgent/1", ""); !strings.HasPrefix(got, "200 A FILE") {
					t.Errorf("the daemon down: %v, a file ahead of the gate: answered %q", down, got)
				}
				want := "403 DAEMON /unmask/challenge/"
				if down {
					want = "502 <html>"
				}
				for _, target := range []string{"/once/a", "/own/a.txt"} {
					if got := askNamed(t, port, "", target, "127.0.0.5", "", "SomeAgent/1", ""); !strings.HasPrefix(got, want) {
						t.Errorf("the daemon down: %v, %s, behind the one error page: answered %q, want %q", down, target, got, want)
					}
				}
			}
		})
	}
}

// TestNginxStillStopsThemWhileTheDaemonIsDown: what is let through while the
// daemon is down is a request unmask would have challenged.  A banned client, a
// denied one and one refused at the gate get no page, wherever protect.inc
// stands -- above server.inc's line too, where the gate has seen the request
// before the ban has.  With the daemon up each gets the page it is due, there
// as well: the daemon is asked by the address of that page.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxStillStopsThemWhileTheDaemonIsDown(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	banFile := filepath.Join(t.TempDir(), "banned.txt")
	if err := os.WriteFile(banFile, []byte("127.0.0.2||manual|deny\n127.0.0.3||manual|captcha_only\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			ports := freePorts(t, 3)
			var more strings.Builder
			more.WriteString("    }\n")
			for i, lines := range []string{"include DIR/server.inc; include DIR/protect.inc;", "include DIR/protect.inc; include DIR/server.inc;"} {
				fmt.Fprintf(&more, "    server {\n        listen 127.0.0.1:%d;\n        server_name test.local;\n        %s\n"+
					"        location / { try_files /__no_such_file__ @site; }\n        location @site { return 200 \"SITE $uri\"; }\n    }\n", ports[i], lines)
			}
			fmt.Fprintf(&more, "    server {\n        listen 127.0.0.1:%d;\n", ports[2])
			d := newNamedDaemon(t)
			port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"  honeypot:\n    ban_file_path: \""+banFile+"\"\n    urls: [{path: \"trap-hard\", action: deny}]\n"+
				"  challenge_targets: {extra: [\"WorseTool\"], extra_action: [deny]}\n"+
				"global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n", more.String(), d.port())
			for _, down := range []bool{false, true} {
				if down {
					d.Close()
				}
				for at, p := range []int{port, ports[0], ports[1]} {
					where := []string{"a location", "the server block", "the server block, above server.inc"}[at]
					for _, c := range []struct{ what, from, ua, target, page string }{
						{"a client banned outright", "127.0.0.2", "SomeAgent/1", "/page", "/unmask/_ban/page "},
						{"a client banned to a CAPTCHA", "127.0.0.3", "SomeAgent/1", "/page", "/unmask/challenge/"},
						{"a denied name", "", "WorseTool/1", "/page", "/unmask/_deny/page "},
						{"a trap that refuses", "", "SomeAgent/1", "/trap-hard", "/unmask/_deny/trap-hard "},
						{"a visitor to be challenged", "", "SomeAgent/1", "/page", "/unmask/challenge/"},
					} {
						want := "403 DAEMON " + c.page
						switch {
						case down && c.what == "a visitor to be challenged":
							want = "200 SITE "
						case down && c.what == "a client banned outright":
							want = "403 <html>" // nginx's own: this ban needs no daemon
						case down:
							want = "503 "
						}
						if got := askNamed(t, p, "", c.target, c.from, "", c.ua, ""); !strings.HasPrefix(got, want) {
							t.Errorf("protect.inc in %s, the daemon down: %v, %s: answered %q, want %q", where, down, c.what, got, want)
						}
					}
				}
			}
		})
	}
}

// TestNginxTakesAClientOverALimitToTheRatePage: a client over a limit gets the
// rate page's address, whichever of the two takes it there, the module or
// limit_req with an error_page: ahead of the challenge it would get as well, and
// with the path it asked for.  With the daemon down there is no page to give.
// Where the module took it there it is let through like any other, and where
// limit_req did it gets nginx's 502: nginx follows one error_page for a request,
// and that was it.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTakesAClientOverALimitToTheRatePage(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			whole := freePorts(t, 1)[0]
			d := newNamedDaemon(t)
			port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"rate_limit:\n  default: {requests_per_min: 1, burst: 2}\n"+
				"global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n", fmt.Sprintf(`    }
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        include DIR/server.inc; include DIR/protect.inc;
        location / { try_files /__no_such_file__ @site; }
        location @site { return 200 "SITE $uri"; }
`, whole), d.port())
			for at, p := range []int{port, whole} {
				where, from := []string{"a location", "the server block"}[at], []string{"127.0.0.5", "127.0.0.6"}[at]
				var got []string
				for range 5 {
					got = append(got, askNamed(t, p, "", "/a%20page?q=1", from, "", "SomeAgent/1", ""))
				}
				if first, last := got[0], got[4]; !strings.Contains(first, "/unmask/challenge/") || !strings.Contains(last, "/unmask/_rl/a%20page?q=1") {
					t.Errorf("protect.inc in %s: five requests of one client answered\n%q", where, got)
				}
			}
			d.Close()
			want := map[string]string{"always": "200 SITE", "never": "502 <html>"}[flow]
			for at, p := range []int{port, whole} {
				for range 5 {
					if got := askNamed(t, p, "", "/a%20page?q=1", []string{"127.0.0.5", "127.0.0.6"}[at], "", "SomeAgent/1", ""); !strings.HasPrefix(got, want) {
						t.Errorf("the daemon down, protect.inc in %s: a client over the limit got %q, want %q", []string{"a location", "the server block"}[at], got, want)
					}
				}
			}
		})
	}
}

// TestNginxCountsNoneOfUnmasksOwnPages: no limit counts a request for unmask's
// own pages, files and API, whatever the limit counts by.  With protect.inc in
// the server block the limits hold there as well, and an nginx that has
// limit_req reject by itself gave a visitor over one the CAPTCHA page, and 429
// for the page's script and for the answer; a banned or a denied client got it
// in place of the page that says so.
//
// The admin UI is counted.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxCountsNoneOfUnmasksOwnPages(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	ban := filepath.Join(t.TempDir(), "banned.txt")
	if err := os.WriteFile(ban, []byte("127.0.0.2||manual|deny\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	limits := map[string]string{
		"the default":     "rate_limit:\n  default: {requests_per_min: 1, burst: 2}\n",
		"one that denies": "rate_limit:\n  zones: [{name: all, requests_per_min: 1, burst: 2, challenge_mode: deny}]\n",
		"one of a path":   "rate_limit:\n  zones: [{name: some, requests_per_min: 1, burst: 2, path_patterns: ['^/']}]\n",
		"a rule's":        "",
		"a pass's own":    "rate_limit:\n  reuse: {pass_requests: 2, pass_minutes: 60}\n",
		"an address's":    "rate_limit:\n  reuse: {per_day: 1440, burst: 2}\n",
	}
	for name, limit := range limits {
		for _, flow := range flows {
			t.Run(name+", rate_compose_mode="+flow, func(t *testing.T) {
				t.Parallel()
				rule := ""
				if name == "a rule's" {
					rule = "  custom_rules: [{id: craaa1, enabled: true, action: monitor, rate_per_min: 1, conditions: [{kind: ip, values: ['127.0.0.0/8']}]}]\n"
				}
				whole := freePorts(t, 1)[0]
				port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+rule+
					"  honeypot: {ban_file_path: "+ban+"}\n  challenge_targets: {extra: ['contains:DeniedBot'], extra_action: [deny]}\n"+limit+
					"global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n", fmt.Sprintf(`    }
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        include DIR/server.inc; include DIR/protect.inc;
        location / { try_files /__no_such_file__ @site; }
        location @site { return 200 "SITE $uri"; }
`, whole), newNamedDaemon(t).port())
				for at, p := range []int{port, whole} {
					where, from := []string{"a location", "the server block"}[at], []string{"127.0.0.7", "127.0.0.8"}[at]
					pass := ""
					if strings.HasPrefix(name, "a pass") || strings.HasPrefix(name, "an address") {
						pass = aPass(t, from)
					}
					for _, c := range []struct{ what, method, target, from, ua, want string }{
						{"the page's script", "GET", "/unmask/static/challenge.js", from, "SomeAgent/1", "403 DAEMON /unmask/static/challenge.js"},
						{"the visitor's answer", "POST", "/unmask/api/pow-verify", from, "SomeAgent/1", "403 DAEMON /unmask/api/pow-verify"},
						{"a banned client", "GET", "/page", "127.0.0.2", "SomeAgent/1", "403 DAEMON /unmask/_ban"},
						{"a denied client", "GET", "/page", "127.0.0.9", "DeniedBot/1", "403 DAEMON /unmask/_deny"},
					} {
						for n := range 5 {
							if got := askNamed(t, p, c.method, c.target, c.from, "", c.ua, pass); !strings.HasPrefix(got, c.want) {
								t.Errorf("protect.inc in %s, %s: request %d answered %q, want %q", where, c.what, n+1, got, c.want)
								break
							}
						}
					}
					// None of them was counted: the visitor's first page is
					// answered as a first page is, and the limit is there.
					for _, target := range []string{"/page", "/unmask/admin/"} {
						var got []string
						for range 5 {
							got = append(got, askNamed(t, p, "", target, from+map[string]string{"/page": "", "/unmask/admin/": "0"}[target], "", "SomeAgent/1", pass))
						}
						if pass != "" && target != "/page" {
							continue // a pass is good for one address
						}
						if over := "DAEMON /unmask/_rl" + target; strings.Contains(got[0], over) || !strings.Contains(got[4], over) {
							t.Errorf("protect.inc in %s: five requests for %s answered\n%q", where, target, got)
						}
					}
				}
			})
		}
	}
}

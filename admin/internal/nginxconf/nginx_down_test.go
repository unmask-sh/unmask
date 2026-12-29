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
// Two cases are not.  Where the gate stands behind the site's own error page,
// the 502 goes out as it is: nginx follows one error_page for a request, and
// that was it.  And where the challenge is a rewrite (nginx older than 1.17.6,
// or rate_compose_mode: never) a gate in the server block stops the request
// before nginx has looked at its location, so that an "internal" one is open to
// what comes back from there.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxServesTheSiteItselfWhileTheDaemonIsDown(t *testing.T) {
	internalTargets := []string{"/inner/a", "/files/index.html", "/missing", "/sso", "/unmask/../inner/a", "/unmask%2F..%2Finner/a"}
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
				if flow == "never" && k.place == 1 && slices.Contains(internalTargets, k.target) {
					return nil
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

// TestNginxStillStopsThemWhileTheDaemonIsDown: what is let through while the
// daemon is down is a request unmask would have challenged.  A banned client, a
// denied one and one refused at the gate get no page, wherever protect.inc
// stands -- above server.inc's line too, where the gate has seen the request
// before the ban has.  With the daemon up each gets the page it is due, there
// as well: the daemon is asked by the address of that page.  (Where the gate is
// a rewrite it comes first there, and it is the challenge's.)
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
						case flow == "never" && at == 2 && c.target == "/page":
							want = "403 DAEMON /unmask/challenge/"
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

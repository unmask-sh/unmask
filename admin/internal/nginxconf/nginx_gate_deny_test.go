package nginxconf

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestNginxRefusesWhatTheGateDenies runs a real nginx with the module on the
// render and asks for pages where the Operating mode, a trap or the
// stale-browser tier says "deny".
//
// Those three were judged behind the pass cookie, and the page they led to had
// no answer for "deny": a client without a pass was handed the proof of work,
// and one with a pass -- the one that had solved it -- the site.  The settings
// page says deny there, and the admin's own check said 403.
//
// Held here: they refuse with a pass and without one, the daemon is told which
// of the three it was, and everything the operator exempts stays let through.
// They refuse where the gate is and nowhere else: a location without
// protect.inc is not judged, and the admin UI is never refused.
//
// In both rate modes, where the nginx under test has both, and with protect.inc
// in a location and in the server block.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxRefusesWhatTheGateDenies(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	const (
		browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		old     = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.0.0 Safari/537.36"
		tool    = "SomeTool/1.0"
		// What the daemon is asked for: the challenge page, or the deny page
		// with the refusal's name.
		site, challenge = "200 SITE", "403 DAEMON /unmask/challenge/"
	)
	refused := func(by, target string) string { return "403 DAEMON /unmask/_deny" + target + " refusal=" + by }
	// The rules beside the one under test, the same in every run.
	const rules = "  bypass_ips: [\"127.0.0.2\"]\n" +
		"  bypass_paths:\n    paths:\n      - path: \"^/static/\"\n" +
		"  protected_paths:\n    paths:\n      - path: \"^/members/\"\n        mode: captcha\n      - path: \"^/desk/\"\n        mode: pow\n" +
		"  search_bots:\n    extra: [\"PartnerSync\"]\n" +
		"  challenge_targets:\n    extra: [\"SoftBot\"]\n    extra_action: [pow_only]\n" +
		"  custom_rules:\n    - id: crsoft\n      enabled: true\n      action: pow_only\n      conditions:\n        - kind: path\n          values: [\"^/ruled/\"]\n"

	type visit struct {
		what, target, ua string
		pass             bool   // a proof-of-work pass in hand
		from             string // "" is 127.0.0.1
		host             string // "" is test.local
		method           string // "" is GET
		want             string
		only             int // the one server it is asked at; 0 is both
	}
	for _, run := range []struct {
		name, yaml string
		visits     []visit
	}{
		{
			name: "the Operating mode",
			yaml: "  honeypot:\n    urls:\n      - path: \"trap-zz\"\n        action: captcha_only\n" +
				"global:\n  known_browser_action: pow_only\n  unknown_ua_action: deny\n  header_integrity: false\n  stale_browser_challenge: false\n",
			visits: []visit{
				{what: "no pass", target: "/page?x=1&y=2", ua: tool, want: refused("posture", "/page")},
				{what: "a pass", target: "/page", ua: tool, pass: true, want: refused("posture", "/page")},
				{what: "a form, a pass", target: "/page", ua: tool, pass: true, method: "POST", want: refused("posture", "/page")},
				{what: "a path that leaves /unmask/", target: "/unmask/../page", ua: tool, pass: true, want: refused("posture", "/page")},
				// What looks worse than an unknown tool is not let off with a page.
				{what: "a trap that challenges, a pass", target: "/trap-zz", ua: tool, pass: true, want: refused("posture", "/trap-zz")},
				// The other bucket.
				{what: "a browser, no pass", target: "/page", ua: browser, want: challenge},
				{what: "a browser, a pass", target: "/page", ua: browser, pass: true, want: site},
				// What the operator exempts.
				{what: "a bypass path", target: "/static/a.js", ua: tool, want: site},
				{what: "a bypass address", target: "/page", ua: tool, from: "127.0.0.2", want: site},
				{what: "a name on the pass list", target: "/page", ua: "PartnerSync/2", want: site},
				// Rules that name the request decide it in the Operating mode's place.
				{what: "a name on the stop list, no pass", target: "/page", ua: "SoftBot/1", want: challenge},
				{what: "a name on the stop list, a pass", target: "/page", ua: "SoftBot/1", pass: true, want: site},
				{what: "a protected path, no pass", target: "/desk/a", ua: tool, want: challenge},
				{what: "a protected path, a pass", target: "/desk/a", ua: tool, pass: true, want: site},
				{what: "a custom rule that challenges, no pass", target: "/ruled/a", ua: tool, want: challenge},
				{what: "a custom rule that challenges, a pass", target: "/ruled/a", ua: tool, pass: true, want: site},
				// Not where no gate is, and never the operator's own pages.
				{what: "a location without the gate", target: "/open/a", ua: tool, want: site, only: 1},
				{what: "a script behind an open location", target: "/app/a?b=1", ua: tool, pass: true, want: refused("posture", "/app/a"), only: 1},
				{what: "the admin UI", target: "/unmask/admin/", ua: tool, want: challenge},
				{what: "the challenge page's script", target: "/unmask/static/challenge.js", ua: tool, want: "403 DAEMON /unmask/static/challenge.js refusal=no"},
			},
		},
		{
			name: "a trap",
			yaml: "  honeypot:\n    default_action: captcha_only\n    disabled_presets: [secrets]\n    preset_action: {wordpress: deny}\n    urls:\n" +
				"      - path: \"/both/\"\n      - path: \"/both/hard\"\n        action: deny\n      - path: \"trap-hard\"\n        action: deny\n" +
				"      - path: \"^/phpmyadmin/\"\n        action: deny\n" +
				"      - path: \"/shop-trap\"\n        action: deny\n        site: shop.local\n" +
				"global:\n  known_browser_action: pow_only\n  unknown_ua_action: pow_only\n  header_integrity: false\n  stale_browser_challenge: false\n",
			visits: []visit{
				{what: "a row that denies, no pass", target: "/trap-hard?q=1", ua: browser, want: refused("honeypot", "/trap-hard")},
				{what: "a row that denies, a pass", target: "/trap-hard", ua: browser, pass: true, want: refused("honeypot", "/trap-hard")},
				{what: "a preset that denies, a pass", target: "/blog/xmlrpc.php", ua: browser, pass: true, want: refused("honeypot", "/blog/xmlrpc.php")},
				{what: "a row on the tab's action, no pass", target: "/both/a", ua: browser, want: challenge},
				{what: "a row on the tab's action, a pass that is no CAPTCHA's", target: "/both/a", ua: browser, pass: true, want: challenge},
				// One rule that denies is enough, as it is in the daemon: a row
				// that challenges stands before it, or the client's query
				// matches one, or a preset has the path as well.
				{what: "two rows, the first one challenges", target: "/both/hard", ua: browser, pass: true, want: refused("honeypot", "/both/hard")},
				{what: "a query another trap matches", target: "/trap-hard?id=1+union+select+1", ua: browser, pass: true, want: refused("honeypot", "/trap-hard")},
				{what: "a row that denies under a preset that challenges", target: "/phpmyadmin/", ua: browser, pass: true, want: refused("honeypot", "/phpmyadmin/")},
				{what: "another site's row", target: "/shop-trap", ua: browser, pass: true, want: site},
				{what: "a site's own row", target: "/shop-trap", ua: browser, host: "shop.local", want: refused("honeypot", "/shop-trap")},
				{what: "a preset on a site with rows", target: "/xmlrpc.php", ua: browser, host: "shop.local", want: refused("honeypot", "/xmlrpc.php")},
				{what: "no trap", target: "/page", ua: browser, pass: true, want: site},
				{what: "a name on the pass list", target: "/trap-hard", ua: "PartnerSync/2", want: refused("honeypot", "/trap-hard")}, // a trap applies to a name
				{what: "a bypass path", target: "/static/trap-hard", ua: browser, want: site},
				{what: "a bypass address", target: "/trap-hard", ua: browser, from: "127.0.0.2", want: site},
				{what: "a protected path, whose own mode decides", target: "/desk/trap-hard", ua: browser, pass: true, want: site},
				{what: "a location without the gate", target: "/open/trap-hard", ua: browser, want: site, only: 1},
				{what: "the admin UI", target: "/unmask/admin/trap-hard", ua: browser, want: challenge},
			},
		},
		{
			name: "every trap",
			yaml: "  honeypot:\n    default_action: deny\n    urls:\n      - path: \"trap-hard\"\n" +
				"global:\n  known_browser_action: pow_only\n  unknown_ua_action: pow_only\n  header_integrity: false\n  stale_browser_challenge: false\n",
			visits: []visit{
				{what: "a row on the tab's deny, a pass", target: "/trap-hard", ua: browser, pass: true, want: refused("honeypot", "/trap-hard")},
				{what: "a protected path, whose own mode decides", target: "/desk/trap-hard", ua: browser, pass: true, want: site},
				{what: "no trap", target: "/page", ua: browser, pass: true, want: site},
			},
		},
		{
			name: "an old browser",
			yaml: "global:\n  known_browser_action: pow_only\n  unknown_ua_action: pow_only\n  header_integrity: false\n  stale_browser_challenge: true\n  stale_browser_action: deny\n",
			visits: []visit{
				{what: "no pass", target: "/page", ua: old, want: refused("stale", "/page")},
				{what: "a pass", target: "/page", ua: old, pass: true, want: refused("stale", "/page")},
				// The tier's page is the one shown whatever rule named the request.
				{what: "a protected path, a pass", target: "/desk/a", ua: old, pass: true, want: refused("stale", "/desk/a")},
				{what: "a custom rule, a pass", target: "/ruled/a", ua: old, pass: true, want: refused("stale", "/ruled/a")},
				{what: "a current one, no pass", target: "/page", ua: browser, want: challenge},
				{what: "a current one, a pass", target: "/page", ua: browser, pass: true, want: site},
				{what: "a name on the pass list", target: "/page", ua: "PartnerSync/2 " + old, want: site},
				{what: "a bypass path", target: "/static/a.js", ua: old, want: site},
				{what: "a bypass address", target: "/page", ua: old, from: "127.0.0.2", want: site},
				{what: "the admin UI", target: "/unmask/admin/", ua: old, want: challenge},
			},
		},
		{
			// Until the upgrade is reviewed, what it was before it.
			name: "all of them, before the review",
			yaml: "  upgrade_review_policy: review\n  enforcement_reviewed_version: v0.1.63\n" +
				"  honeypot:\n    default_action: deny\n    urls:\n      - path: \"trap-hard\"\n" +
				"global:\n  known_browser_action: deny\n  unknown_ua_action: deny\n  header_integrity: false\n  stale_browser_challenge: true\n  stale_browser_action: deny\n",
			visits: []visit{
				{what: "an unknown tool, no pass", target: "/page", ua: tool, want: challenge},
				{what: "an unknown tool, a pass", target: "/page", ua: tool, pass: true, want: site},
				{what: "a browser, no pass", target: "/page", ua: browser, want: challenge},
				{what: "a browser, a pass", target: "/page", ua: browser, pass: true, want: site},
				{what: "a trap, no pass", target: "/trap-hard", ua: browser, want: challenge},
				{what: "a trap, a pass", target: "/trap-hard", ua: browser, pass: true, want: site},
				{what: "an old browser, no pass", target: "/page", ua: old, want: challenge},
				{what: "an old browser, a pass", target: "/page", ua: old, pass: true, want: site},
			},
		},
	} {
		for _, flow := range flows {
			t.Run(run.name+"/rate_compose_mode="+flow, func(t *testing.T) {
				d := newNamedDaemon(t)
				second := freePorts(t, 1)[0]
				port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+rules+run.yaml, twoGateSite(second), d.port())
				pass := mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix())
				for server, at := range []int{port, second} {
					for _, v := range run.visits {
						if v.only != 0 && v.only != server+1 {
							continue
						}
						hdr := ""
						if v.pass {
							hdr = "Cookie: _bv=" + pass + "\r\n"
						}
						got := askNamed(t, at, v.method, v.target, v.from, v.host, v.ua, hdr)
						if !strings.HasPrefix(got, v.want) || strings.HasPrefix(v.want, "403 DAEMON /unmask/_deny") && got != v.want {
							t.Errorf("protect.inc in %s, %s: answered %q, want %q", []string{"a location", "the server block"}[server], v.what, got, v.want)
						}
					}
				}
				// The daemon gone: a refusal holds, as a deny rule's does, and
				// what is only challenged goes to the site.
				d.Close()
				v := run.visits[0]
				if got := askNamed(t, port, "", v.target, "", "", v.ua, ""); !strings.HasPrefix(got, "503 ") && v.want != challenge {
					t.Errorf("the daemon down, %s: answered %q, want 503", v.what, got)
				}
				if got := askNamed(t, port, "", "/page", "", "", browser, ""); !strings.HasPrefix(got, site) {
					t.Errorf("the daemon down, a visitor to be challenged: answered %q, want the site", got)
				}
				if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
					t.Errorf("nginx read a variable nothing had set:\n%s", log)
				}
			})
		}
	}
}

// TestNginxMeetsItsOwnRequestsAsTheChallengeDoes: a location without the gate
// may ask another one, with it, on a visitor's behalf (the site's own
// auth_request, an SSI include).  A refusal goes as far as the challenge does,
// which leaves such a subrequest alone in compose mode, and in the classic flow
// does not.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxMeetsItsOwnRequestsAsTheChallengeDoes(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	for _, flow := range flows {
		for _, c := range []struct{ rule, target string }{
			{"global:\n  unknown_ua_action: %s\n  header_integrity: false\n  stale_browser_challenge: false\n", "/api/a?b=1"},
			{"  honeypot:\n    urls:\n      - path: \"trap-zz\"\n        action: %s\n" +
				"global:\n  unknown_ua_action: deny\n  header_integrity: false\n  stale_browser_challenge: false\n", "/api/trap-zz"},
		} {
			want := map[string]string{"always": "200 SITE", "never": "403 "}[flow]
			for _, action := range []string{"pow_only", "deny"} {
				d := newNamedDaemon(t)
				port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+fmt.Sprintf(c.rule, action), `
        location /api/ { auth_request /who; try_files /__no_such_file__ @site; }
        location = /who { include DIR/protect.inc; try_files /__no_such_file__ @known; }
        location @known { return 204; }
`, d.port())
				if got := askNamed(t, port, "", c.target, "", "", "SomeTool/1.0", ""); !strings.HasPrefix(got, want) {
					t.Errorf("rate_compose_mode=%s, %s: %s answered %.40q, want %q", flow, action, c.target, got, want)
				}
				d.Close()
			}
		}
	}
}

// TestNginxLetsASignedAgentPastADeny: an agent whose signature the daemon has
// verified and the operator allows (Web Bot Auth) is let through where the
// Operating mode would refuse it by its name: that is what the operator turned
// the feature on for, and what a challenge did for it.  A signature that does
// not verify, and a Privacy Pass token, which stands for a pass, change nothing.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLetsASignedAgentPastADeny(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	if nginxCode.Load() < 1_011_007 {
		// See TestNginxVerifiesAnUploadOfAnySize.
		t.Log("nginx before 1.11.7 takes neither a signature nor a token")
		return
	}
	const (
		good  = "Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n"
		bad   = "Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n"
		token = "Authorization: PrivateToken token=good\r\n"
		deny  = "403 DAEMON /unmask/_deny/page refusal=posture"
	)
	cookie := "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix()) + "\r\n"
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			d := newNamedDaemon(t)
			second := freePorts(t, 1)[0]
			port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n"+
				"global:\n  known_browser_action: pow_only\n  unknown_ua_action: deny\n", twoGateSite(second), d.port())
			for server, at := range []int{port, second} {
				for _, v := range []struct{ what, hdr, want string }{
					{"verified", good, "200 SITE"},
					{"verified, and a pass", good + cookie, "200 SITE"},
					{"not verified", bad, deny},
					{"not verified, and a pass", bad + cookie, deny},
					{"a token", token, deny},
					{"none", "", deny},
				} {
					if got := askNamed(t, at, "", "/page?x=1", "", "", "SomeAgent/1.0", v.hdr); !strings.HasPrefix(got, v.want) {
						t.Errorf("protect.inc in %s, %s: answered %q, want %q", []string{"a location", "the server block"}[server], v.what, got, v.want)
					}
				}
			}
		})
	}
}

// namedDaemon stands in for the admin daemon and answers with what it was
// asked for: the address, and what nginx says of a refusal.  At the address the
// detours ask it vouches for what says "good".
type namedDaemon struct{ *httptest.Server }

func newNamedDaemon(t *testing.T) namedDaemon {
	t.Helper()
	d := namedDaemon{httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/unmask/api/check" {
			switch {
			case strings.Contains(r.Header.Get("Signature-Input"), "good"):
				w.Header().Set("X-Unmask-Action", "pass")
				w.Header().Set("X-Unmask-Reason", "signed_agent:test")
			case strings.HasSuffix(r.Header.Get("Authorization"), "good"):
				w.Header().Set("X-Unmask-Action", "pass")
				w.Header().Set("X-Unmask-Reason", "privacy_pass:test")
			default:
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "DAEMON %s refusal=%s\n", r.URL.RequestURI(), r.Header.Get("X-Unmask-Refusal"))
	}))}
	t.Cleanup(d.Close)
	return d
}

func (d namedDaemon) port() int { return d.Listener.Addr().(*net.TCPAddr).Port }

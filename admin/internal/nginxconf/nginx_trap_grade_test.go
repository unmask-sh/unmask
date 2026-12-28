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

	"github.com/unmask-sh/unmask/admin/internal/cookies"
)

// TestNginxAsksForACaptchaPassAtATrap runs a real nginx with the module on the
// render and asks for what traps catch, with each kind of pass in hand.
//
// Any pass opened every trap that did not deny.  The ban was to make up for it,
// and does not reach a request that says a browser sent it, for its user or for
// a page: nobody is to be banned for a link they were sent, and the words are
// the client's to write.  One proof of work and two headers were enough for a
// scanner to have the site's own answer to every SQL injection it tried, on an
// install as it comes and on one whose traps were set to a CAPTCHA.
//
// Held here: a trap whose action ends in a CAPTCHA is opened by a CAPTCHA
// solved at the address and by nothing less, whatever the request says of
// itself; the daemon is told so, which is what makes its page end in one; and
// everything else a proof of work opens, it still opens.
//
// In both rate modes, where the nginx under test has both, and with protect.inc
// in a location and in the server block.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxAsksForACaptchaPassAtATrap(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	const (
		secret  = "0123456789abcdef0123456789abcdef"
		browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		// What the site is asked with: an injection in the query of a page it has.
		sql = "/item?id=1+union+select+1"
		// What the daemon is asked for, and whether the gate wants a CAPTCHA.
		site, any, captcha = "200 SITE", "403 DAEMON needs=0", "403 DAEMON needs=1"
		opened             = "Sec-Fetch-Site: none\r\nSec-Fetch-Mode: navigate\r\nSec-Fetch-Dest: document\r\n"
		fetched            = "Sec-Fetch-Site: same-origin\r\nSec-Fetch-Mode: cors\r\nSec-Fetch-Dest: empty\r\n"
	)
	type visit struct {
		what, target string
		pass         string // "" is none; "pow", "captcha", "rebind"
		says         string // headers beside the pass
		from         string // "" is 127.0.0.1
		host         string // "" is test.local
		method       string // "" is GET
		want         string
		only         int // the one server it is asked at; 0 is both
	}
	const calm = "global:\n  known_browser_action: pow_only\n  unknown_ua_action: pow_only\n  header_integrity: false\n  stale_browser_challenge: false\n"
	for _, run := range []struct {
		name, yaml string
		visits     []visit
	}{
		{
			name: "a new install",
			visits: []visit{
				{what: "an injection, no pass", target: sql, want: captcha},
				{what: "an injection, a proof of work", target: sql, pass: "pow", want: captcha},
				{what: "...in a request that says its user sent it", target: sql, pass: "pow", says: opened, want: captcha},
				{what: "...that a page sent", target: sql, pass: "pow", says: fetched, want: captcha},
				{what: "...that is posted", target: sql, pass: "pow", says: opened, method: "POST", want: captcha},
				{what: "an injection, a pass handed on to another address", target: sql, pass: "rebind", want: captcha},
				{what: "an injection, a CAPTCHA", target: sql, pass: "captcha", want: site},
				{what: "the page itself, no pass", target: "/item?id=1", want: any},
				{what: "the page itself, a proof of work", target: "/item?id=1", pass: "pow", want: site},
				// No trap until the operator says that the site has no such page.
				{what: "a path of a preset that is off", target: "/wp-login.php", pass: "pow", want: site},
			},
		},
		{
			name: "traps of their own",
			yaml: "  bypass_ips: [\"127.0.0.2\"]\n  bypass_paths:\n    paths:\n      - path: \"^/static/\"\n" +
				"  protected_paths:\n    paths:\n      - path: \"^/members/\"\n        mode: captcha\n      - path: \"^/desk/\"\n        mode: pow\n" +
				"  honeypot:\n    default_action: pow_only\n    preset_action: {sql-injection: pow_then_captcha}\n    urls:\n" +
				"      - path: \"/soft\"\n      - path: \"/soft/hard\"\n        action: captcha_only\n" +
				"      - path: \"/shut\"\n        action: deny\n" +
				"      - path: \"/shop-trap\"\n        action: captcha_only\n        site: shop.local\n" + calm,
			visits: []visit{
				{what: "a trap on the proof of work, no pass", target: "/soft", want: any},
				{what: "a trap on the proof of work, one in hand", target: "/soft", pass: "pow", want: site},
				{what: "a trap on a CAPTCHA, a proof of work", target: "/soft/hard", pass: "pow", want: captcha},
				{what: "a trap on a CAPTCHA, one in hand", target: "/soft/hard", pass: "captcha", want: site},
				// One rule that asks for a CAPTCHA is enough: the query is the client's.
				{what: "two traps, the first on the proof of work", target: "/soft?id=1+union+select+1", pass: "pow", want: captcha},
				{what: "a preset with an action of its own", target: sql, pass: "pow", want: captcha},
				{what: "a trap that refuses", target: "/shut", pass: "captcha", want: "403 DAEMON"},
				{what: "another site's trap", target: "/shop-trap", pass: "pow", want: site},
				{what: "a site's own trap", target: "/shop-trap", pass: "pow", host: "shop.local", want: captcha},
				{what: "a site's own trap, a CAPTCHA", target: "/shop-trap", pass: "captcha", host: "shop.local", want: site},
				{what: "a trap for every site, on one with its own", target: "/soft/hard", pass: "pow", host: "shop.local", want: captcha},
				{what: "...and on the proof of work", target: "/soft", pass: "pow", host: "shop.local", want: site},
				{what: "a protected path, whose own mode decides", target: "/desk/soft/hard", pass: "pow", want: site},
				{what: "a protected path on a CAPTCHA", target: "/members/a", pass: "pow", want: captcha},
				{what: "a bypass path", target: "/static/soft/hard", want: site},
				{what: "a bypass address", target: "/soft/hard", from: "127.0.0.2", want: site},
				{what: "no trap", target: "/page", pass: "pow", want: site},
				{what: "a location without the gate", target: "/open/soft/hard", want: site, only: 1},
				{what: "a script behind an open location", target: "/app/soft/hard", pass: "pow", want: captcha, only: 1},
			},
		},
		{
			// A site that is only watched answers everyone.
			name: "monitor mode",
			yaml: calm + "challenge:\n  default:\n    observe_only: true\n",
			visits: []visit{
				{what: "an injection, no pass", target: sql, want: site},
				{what: "an injection, a proof of work", target: sql, pass: "pow", want: site},
			},
		},
	} {
		for _, flow := range flows {
			t.Run(run.name+"/rate_compose_mode="+flow, func(t *testing.T) {
				d := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					w.WriteHeader(http.StatusForbidden)
					_, _ = fmt.Fprintf(w, "DAEMON needs=%s\n", r.Header.Get("X-Unmask-Needs-Captcha"))
				}))
				t.Cleanup(d.Close)
				second := freePorts(t, 1)[0]
				port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+run.yaml, twoGateSite(second), d.Listener.Addr().(*net.TCPAddr).Port)
				now, passes := time.Now().Unix(), map[string]string{}
				for server, at := range []int{port, second} {
					for _, v := range run.visits {
						if v.only != 0 && v.only != server+1 {
							continue
						}
						hdr := v.says
						if v.pass != "" {
							host := v.host
							if host == "" {
								host = "test.local"
							}
							key := v.pass + " " + host
							if passes[key] == "" {
								if passes[key] = cookies.IssueValueAt(secret, "127.0.0.1", host, v.pass, now); v.pass == "pow" {
									passes[key] = mintPowPass(t, secret, "127.0.0.1", host, now)
								}
							}
							hdr += "Cookie: _bv=" + passes[key] + "\r\n"
						}
						if got := askNamed(t, at, v.method, v.target, v.from, v.host, browser, hdr); !strings.HasPrefix(got, v.want) {
							t.Errorf("protect.inc in %s, %s: answered %q, want %q", []string{"a location", "the server block"}[server], v.what, got, v.want)
						}
					}
				}
				if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
					t.Errorf("nginx read a variable nothing had set:\n%s", log)
				}
			})
		}
	}
}

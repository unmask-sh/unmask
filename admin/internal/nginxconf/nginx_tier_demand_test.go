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

// TestNginxSaysWhatATierAsksFor runs a real nginx with the module on the render
// and asks with what each of the tiers that judge the browser stops: a version
// years behind, a Chrome without its client hints, a Firefox with the TLS of a
// Chrome.
//
// Those tiers ask for a CAPTCHA in keys of their own, and what the daemon is
// told of it (X-Unmask-Needs-Captcha) was made of the other rules alone.  The
// daemon made up for it out of its settings, which are not nginx's between a save
// and the reload: a tier turned off, or down to a proof of work, went on asking
// for its CAPTCHA, the page was a proof of work, and whoever the tier names got
// it again and again.
//
// Held here: the word is 1 wherever a proof of work does not get past a tier and
// a CAPTCHA does, and 0 where a tier takes either, is silent, or stands back for
// an exemption.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxSaysWhatATierAsksFor(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	const (
		secret  = "0123456789abcdef0123456789abcdef"
		webkit  = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/%d.0.0.0 Safari/537.36"
		firefox = "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"
		// Behind a load balancer: the scheme and the fingerprint are what it
		// says they are, so neither takes a TLS connection here.
		overTLS  = "X-Forwarded-Proto: https\r\n"
		hints    = overTLS + "Sec-CH-UA: \"Chromium\";v=\"140\"\r\n"
		chromium = overTLS + "X-Client-JA4: t13d1516h2_8daaf6152771_d8a2da3f94cd\r\n"
		// What the site is asked with, and whether the gate wants a CAPTCHA.
		site, any, captcha = "200 SITE", "403 DAEMON needs=0", "403 DAEMON needs=1"
	)
	current, old, older := fmt.Sprintf(webkit, 140), fmt.Sprintf(webkit, 100), fmt.Sprintf(webkit, 60)
	type visit struct {
		what, ua, says string
		target         string // "" is /page
		from           string // "" is 127.0.0.1
		// What it is answered without a pass, with a proof of work and with a
		// CAPTCHA, each solved at its address; "" is not asked.
		bare, pow, solved string
	}
	const base = "  trusted_lb_extra: [{id: local, cidrs: [\"127.0.0.0/8\"], header: \"$http_x_client_ja4\"}]\n" +
		"  bypass_ips: [\"127.0.0.2\"]\n  bypass_paths:\n    paths:\n      - path: \"^/static/\"\n" +
		"  protected_paths:\n    paths:\n      - path: \"^/members/\"\n        mode: captcha\n      - path: \"^/desk/\"\n        mode: pow\n" +
		"global:\n  known_browser_action: pow_only\n  unknown_ua_action: pow_only\n  current_chrome_major: 140\n  current_firefox_major: 140\n"
	for _, run := range []struct {
		name, yaml string
		visits     []visit
	}{
		{
			name: "every tier on a CAPTCHA",
			yaml: "  stale_browser_challenge: true\n  stale_browser_action: captcha_only\n  header_integrity: true\n  header_integrity_action: pow_then_captcha\n  ua_tls_consistency_action: captcha_only\n",
			visits: []visit{
				{what: "a browser that is what it says", ua: current, says: hints, bare: any, pow: site, solved: site},
				{what: "an old one", ua: older, bare: captcha, pow: captcha, solved: site},
				{what: "one without its hints", ua: current, says: overTLS, bare: captcha, pow: captcha, solved: site},
				{what: "one with another's TLS", ua: firefox, says: chromium, bare: captcha, pow: captcha, solved: site},
				{what: "an old one without its hints", ua: old, says: overTLS, bare: captcha, pow: captcha, solved: site},
				{what: "an old one on a path of the proof of work", ua: older, target: "/desk/a", bare: captcha, pow: captcha, solved: site},
				{what: "a browser that is what it says, on a path of a CAPTCHA", ua: current, says: hints, target: "/members/a", bare: captcha, pow: captcha, solved: site},
				{what: "an old one on a bypass path", ua: older, target: "/static/a", bare: site},
				{what: "an old one from a bypass address", ua: older, from: "127.0.0.2", bare: site},
				// The daemon's own address, which no gate is in front of.
				{what: "the page itself, asked for by an old one", ua: older, target: "/unmask/challenge/", bare: captcha},
				{what: "the page itself, from a bypass address", ua: older, from: "127.0.0.2", target: "/unmask/challenge/", bare: any},
			},
		},
		{
			name: "every tier on the proof of work",
			yaml: "  stale_browser_challenge: true\n  stale_browser_action: pow_only\n  header_integrity: true\n  header_integrity_action: pow_only\n  ua_tls_consistency_action: pow_only\n",
			visits: []visit{
				{what: "an old one", ua: older, bare: any, pow: site, solved: site},
				{what: "one without its hints", ua: current, says: overTLS, bare: any, pow: site, solved: site},
				{what: "one with another's TLS", ua: firefox, says: chromium, bare: any, pow: site, solved: site},
				{what: "a path of a CAPTCHA", ua: older, target: "/members/a", bare: captcha, pow: captcha, solved: site},
			},
		},
		{
			// Two tiers name the same visitor, and the one that asks for less
			// is the one whose page the daemon would show.
			name: "one tier on a CAPTCHA, the others on the proof of work",
			yaml: "  stale_browser_challenge: true\n  stale_browser_action: captcha_only\n  header_integrity: true\n  header_integrity_action: pow_only\n  ua_tls_consistency_action: pow_only\n",
			visits: []visit{
				{what: "an old one", ua: older, bare: captcha, pow: captcha, solved: site},
				{what: "an old one without its hints", ua: old, says: overTLS, bare: captcha, pow: captcha, solved: site},
				{what: "one without its hints", ua: current, says: overTLS, bare: any, pow: site, solved: site},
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
				port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+base+run.yaml, "", d.Listener.Addr().(*net.TCPAddr).Port)
				now := time.Now().Unix()
				passes := map[string]string{
					"a proof of work": mintPowPass(t, secret, "127.0.0.1", "test.local", now),
					"a CAPTCHA":       cookies.IssueValueAt(secret, "127.0.0.1", "test.local", "captcha", now),
				}
				for _, v := range run.visits {
					target := v.target
					if target == "" {
						target = "/page"
					}
					for _, w := range []struct{ pass, want string }{{"no pass", v.bare}, {"a proof of work", v.pow}, {"a CAPTCHA", v.solved}} {
						if w.want == "" {
							continue
						}
						hdr := v.says
						if passes[w.pass] != "" {
							hdr += "Cookie: _bv=" + passes[w.pass] + "\r\n"
						}
						if got := askNamed(t, port, "GET", target, v.from, "", v.ua, hdr); !strings.HasPrefix(got, w.want) {
							t.Errorf("%s, %s: answered %q, want %q", v.what, w.pass, got, w.want)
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

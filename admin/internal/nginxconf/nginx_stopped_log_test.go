package nginxconf

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxLogsWhatUnmaskStopped runs a real nginx with the module on the
// render and reads what the daemon's log line says of a request, for every way
// unmask stops one and for the ways it lets one through.
//
// The dashboards count a request by that line: fc=1 is one unmask stopped,
// whatever pass it carried (kind=).  A ban, a deny rule, a trap or an old
// browser that is refused, a rate limit and a path that asks for a CAPTCHA
// stop a client with a valid pass too, and all but the last show in no
// judgement: a line that said what was judged counted a visitor who got a
// "blocked" page among those who passed.  The stand-in for the daemon answers
// CHALLENGE and the site answers SITE, so the answer itself tells which of the
// two the line has to say.
//
// And pa=1 is one of those whose answer was the 403 a page's own part gets, an
// image or a fetch: no challenge was served there, and the daemon records it
// apart.  Not where the client itself is what was refused, and not over a
// rate limit: the daemon records those as it does a page.
//
// In both rate modes, where the nginx under test has both, and with
// protect.inc in a location and in the server block.  In the server block it
// sees unmask's own files as well, and a visitor fetching the challenge page's
// script was no challenge fired.
//
// And on a site in monitor mode, where the site answers every one of them and
// the line has to say the same: it is what tells the operator how much going
// live would stop.  Only a rate limit is not in it, which counts nobody there.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLogsWhatUnmaskStopped(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	vOut, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, vOut)
	}
	composeOK, version, ok := parseNginxDryRun(string(vOut))
	if !ok {
		t.Fatalf("no version in %q", vOut)
	}
	was := nginxCode.Load()
	SetNginxVersion(version)
	t.Cleanup(func() { nginxCode.Store(was) })
	modes := []string{"never"}
	if composeOK {
		modes = append(modes, "always")
	}

	const (
		secret  = "0123456789abcdef0123456789abcdef"
		host    = "test.local"
		browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
		old     = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/60.0.0.0 Safari/537.36"
	)
	// The two servers of the configuration share the zones and the ban list,
	// so each has addresses of its own: 10.1.1.x and 10.1.2.x.  Those from .1
	// to .5, and .8, have a proof of work's pass, good for ten visits: with
	// protect.inc in the server block a refused one counts as well.  .9 has a
	// CAPTCHA's.
	addrIn := func(server, n int) string { return fmt.Sprintf("10.1.%d.%d", server, n) }
	passes := map[string]string{}
	for server := 1; server <= 2; server++ {
		for _, n := range []int{1, 2, 3, 4, 5, 8} {
			passes[addrIn(server, n)] = mintPowPass(t, secret, addrIn(server, n), host, time.Now().Unix())
		}
		passes[addrIn(server, 9)] = cookies.IssueValueAt(secret, addrIn(server, 9), host, "captcha", time.Now().Unix())
	}

	type visit struct {
		what     string
		from     int // the last number of the address; with a pass from 1 to 5, 8 and 9
		path, ua string
		times    int    // the visit under test is the last of these; the ones before it are let in
		answer   string // what the body says answered: SITE, or the daemon's CHALLENGE
		kind     string // kind=, the pass the line says it carried
		fc, bp   string
		only     int  // the one server it is asked at; 0 is both
		counted  bool // stopped by a rate limit
		image    bool // asked for as an image of a page
		gone     bool // hangs up without waiting for the answer
		pa       string
		st       string // st=, where the case is about it
	}
	visits := []visit{
		// Let through.
		{what: "a pass", from: 3, path: "/page", answer: "SITE", kind: "pow", fc: "0", bp: "0"},
		{what: "a pass, on a bypass path", from: 3, path: "/static/a.png", answer: "SITE", kind: "pow", fc: "0", bp: "1"},
		{what: "a bypass path", from: 20, path: "/static/a.png", answer: "SITE", fc: "0", bp: "1"},
		{what: "a browser the Operating mode lets through", from: 21, path: "/page", ua: browser, answer: "SITE", fc: "0", bp: "0"},
		{what: "a trap, a CAPTCHA's pass", from: 9, path: "/trap-zz/a", answer: "SITE", kind: "captcha", fc: "0", bp: "0"}, // the ban it earns comes after
		// Stopped with a pass in hand.
		{what: "a ban that denies, a pass", from: 1, path: "/shop", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a ban that challenges, a pass", from: 2, path: "/shop", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a denied User-Agent, a pass", from: 3, path: "/shop", ua: "DenyBot/1.0", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a custom rule that denies, a pass", from: 3, path: "/ruled/x", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a trap that denies, a pass", from: 8, path: "/trap-no/a", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an old browser, which the tier denies, a pass", from: 8, path: "/shop", ua: old, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a path that asks for a CAPTCHA, a proof-of-work pass", from: 3, path: "/members/a", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "a trap that asks for a CAPTCHA, a proof-of-work pass", from: 8, path: "/trap-zz/a", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "the reuse cap of a pass", from: 4, path: "/page", times: 12, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", counted: true},
		{what: "a rate limit that denies, a pass", from: 5, path: "/capped/x", times: 3, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", counted: true},
		// Stopped without one, where the judgement does not say so either.
		{what: "a ban on a browser the Operating mode lets through", from: 6, path: "/shop", ua: browser, answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "a custom rule that denies such a browser", from: 21, path: "/ruled/x", ua: browser, answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "a ban on a bypass address", from: 7, path: "/shop", answer: "CHALLENGE", fc: "1", bp: "1"},
		// Where no gate is: a ban and a deny rule answer ahead of every location,
		// and a trap or an old browser is judged by the gate alone.
		{what: "no pass, no gate", from: 20, path: "/open/a", answer: "SITE", fc: "0", bp: "1", only: 1},
		{what: "a ban, no gate", from: 1, path: "/open/a", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", only: 1},
		{what: "a denied User-Agent, no gate", from: 3, path: "/open/a", ua: "DenyBot/1.0", answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", only: 1},
		{what: "a trap that denies, no gate", from: 8, path: "/open/trap-no", ua: old, answer: "SITE", kind: "pow", fc: "0", bp: "1", only: 1},
		// And where it does.
		{what: "no pass", from: 20, path: "/page", answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "a trap, no pass", from: 21, path: "/trap-zz/a", ua: browser, answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "the admin UI, no pass", from: 20, path: "/unmask/admin/", answer: "CHALLENGE", fc: "1", bp: "0"},
		// A page's own parts.
		{what: "an image, no pass", from: 20, path: "/a.png", image: true, answer: "CHALLENGE", fc: "1", bp: "0", pa: "1"},
		{what: "an image, a pass", from: 3, path: "/a.png", image: true, answer: "SITE", kind: "pow", fc: "0", bp: "0"},
		{what: "an image, a path that asks for a CAPTCHA, a proof-of-work pass", from: 3, path: "/members/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", pa: "1"},
		{what: "an image, that path and a ban that challenges", from: 2, path: "/members/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", pa: "1"},
		{what: "an image, a ban that challenges", from: 2, path: "/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, a ban that denies", from: 1, path: "/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, a trap", from: 23, path: "/trap-zz/a.png", image: true, answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "an image, a trap that asks for a CAPTCHA, a proof-of-work pass", from: 8, path: "/trap-zz/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, a denied User-Agent", from: 3, path: "/a.png", ua: "DenyBot/1.0", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, a trap that denies", from: 8, path: "/trap-no/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, an old browser", from: 20, path: "/a.png", ua: old, image: true, answer: "CHALLENGE", fc: "1", bp: "0"},
		{what: "an image, a custom rule that denies", from: 3, path: "/ruled/x.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0"},
		{what: "an image, the reuse cap of a pass, still over it", from: 4, path: "/a.png", image: true, answer: "CHALLENGE", kind: "pow", fc: "1", bp: "0", counted: true},
		// unmask's own files, which nobody is kept from.
		{what: "the challenge page's script, no pass", from: 20, path: "/unmask/static/challenge.js", answer: "CHALLENGE", fc: "0", bp: "1"},
		{what: "the challenge page's own call, a pass", from: 3, path: "/unmask/api/event", answer: "CHALLENGE", kind: "pow", fc: "0", bp: "1"},
	}
	// Two more ways an image's request can end.  A visitor whose address has
	// changed is handed over, not refused: the answer has the browser ask
	// again.  One who left before the answer was refused all the same, and the
	// daemon has it on record.
	moved := visit{what: "an image, a visitor whose address has changed", from: 20, path: "/a.png", image: true, answer: "HANDOVER", fc: "1", bp: "0", st: "307"}
	left := visit{what: "an image, a visitor who left before the answer", from: 20, path: "/a.png", image: true, gone: true, fc: "1", bp: "0", pa: "1", st: "499"}
	// The daemon gone: what is only judged goes to the site, and a ban, a deny
	// rule and a refusal at the gate hold.  The first is asked where protect.inc
	// is in a location, which the request passes again on its way to the site.
	// A gate in the server block has run by the time the daemon is found gone.
	down := []visit{
		{what: "no pass, the daemon down", from: 22, path: "/page", answer: "SITE", fc: "0", bp: "1", only: 1},
		{what: "an image, the daemon down", from: 22, path: "/a.png", image: true, answer: "SITE", fc: "0", bp: "1", only: 1},
		{what: "a ban that denies, a pass, the daemon down", from: 1, path: "/shop", answer: "403 Forbidden", kind: "pow", fc: "1", bp: "0"},
		{what: "a denied User-Agent, a pass, the daemon down", from: 3, path: "/shop", ua: "DenyBot/1.0", answer: "unmask admin temporarily unavailable", kind: "pow", fc: "1", bp: "0"},
		{what: "a trap that denies, a pass, the daemon down", from: 8, path: "/trap-no/a", answer: "unmask admin temporarily unavailable", kind: "pow", fc: "1", bp: "0"},
		{what: "an old browser, no pass, the daemon down", from: 22, path: "/page", ua: old, answer: "unmask admin temporarily unavailable", fc: "1", bp: "0"},
	}

	runs := slices.Clone(modes)
	for _, mode := range modes {
		runs = append(runs, mode+", monitor mode")
	}
	for _, run := range runs {
		mode, _, watched := strings.Cut(run, ", ")
		t.Run("rate_compose_mode="+run, func(t *testing.T) {
			d := newScriptedDaemon(t)
			dir := t.TempDir()
			banFile := filepath.Join(dir, "banned.txt")
			bans := ""
			for server := 1; server <= 2; server++ {
				bans += addrIn(server, 1) + "||manual|deny\n" + addrIn(server, 2) + "||manual|captcha_only\n" +
					addrIn(server, 6) + "||manual|deny\n" + addrIn(server, 7) + "||manual|deny\n"
			}
			if err := os.WriteFile(banFile, []byte(bans), 0o644); err != nil {
				t.Fatal(err)
			}
			s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + secret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" +
				"server:\n  bind: 127.0.0.1\n  port: " + strconv.Itoa(d.port) + "\n" +
				"challenge:\n  default:\n    observe_only: " + strconv.FormatBool(watched) + "\n" +
				"global:\n  known_browser_action: pass\n  unknown_ua_action: pow_only\n  header_integrity: false\n  stale_browser_challenge: true\n  stale_browser_action: deny\n" +
				"rate_limit:\n  reuse:\n    per_day: 1440\n    burst: 10\n" +
				"  zones:\n    - name: capped\n      requests_per_min: 1\n      burst: 1\n      path_patterns: [\"^/capped/\"]\n      challenge_mode: deny\n" +
				"nginx:\n  rate_compose_mode: " + mode + "\n" +
				"  honeypot:\n    ban_file_path: \"" + banFile + "\"\n    urls:\n      - path: \"trap-zz\"\n      - path: \"trap-no\"\n        action: deny\n" +
				"  bypass_ips: [\"" + addrIn(1, 7) + "\", \"" + addrIn(2, 7) + "\"]\n" +
				"  bypass_paths:\n    paths:\n      - path: \"^/static/\"\n" +
				"  protected_paths:\n    paths:\n      - path: \"^/members/\"\n        mode: captcha\n" +
				"  challenge_targets:\n    extra: [\"DenyBot\"]\n    default_action: deny\n" +
				"  custom_rules:\n    - id: crdeny\n      enabled: true\n      action: deny\n      conditions:\n        - kind: path\n          values: [\"^/ruled/\"]\n")
			if err != nil {
				t.Fatalf("config.yml: %v", err)
			}
			ports := freePorts(t, 2)
			logFile := filepath.Join(dir, "minimal.log")
			var b strings.Builder
			b.WriteString("load_module " + mod + ";\n")
			b.WriteString("daemon off;\nmaster_process off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
			for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
				b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
			}
			b.WriteString("    access_log off;\n")
			b.WriteString("    set_real_ip_from 127.0.0.1;\n    real_ip_header X-Forwarded-For;\n")
			b.WriteString("    include " + dir + "/http.inc;\n")
			b.WriteString("    include " + dir + "/upstream.conf;\n")
			for i, port := range ports {
				fmt.Fprintf(&b, "    server {\n        listen 127.0.0.1:%d;\n        server_name %s;\n", port, host)
				b.WriteString("        include " + dir + "/server.inc;\n")
				b.WriteString("        access_log " + logFile + " unmask_minimal;\n")
				if i == 0 { // the gate in the locations the operator protects
					b.WriteString("        location / {\n            include " + dir + "/protect.inc;\n            try_files /__no_such_file__ @site;\n        }\n")
					b.WriteString("        location /open/ { return 200 \"SITE\"; }\n")
				} else { // the whole site
					b.WriteString("        include " + dir + "/protect.inc;\n")
					b.WriteString("        location / { try_files /__no_such_file__ @site; }\n")
				}
				b.WriteString("        location @site { return 200 \"SITE\"; }\n    }\n")
			}
			b.WriteString("}\n")
			conf := filepath.Join(dir, "nginx.conf")
			if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
				t.Fatal(err)
			}
			s.Nginx.OutputDir = dir
			s.Nginx.ConfPath = conf
			if err := Render(s, dir, "test"); err != nil {
				t.Fatalf("Render: %v", err)
			}
			d.reset("answer", "answer")
			cmd := exec.Command(bin, "-p", dir, "-c", conf)
			var stderr strings.Builder
			cmd.Stderr = &stderr
			if err := cmd.Start(); err != nil {
				t.Fatalf("nginx: %v", err)
			}
			t.Cleanup(func() {
				_ = cmd.Process.Kill()
				_ = cmd.Wait()
			})
			deadline := time.Now().Add(10 * time.Second)
			for {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(ports[0]), 200*time.Millisecond)
				if err == nil {
					_ = c.Close()
					break
				}
				if time.Now().After(deadline) {
					_ = cmd.Process.Kill()
					_ = cmd.Wait()
					log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
					t.Fatalf("nginx did not come up: %v\nstderr: %s\nerror.log: %s", err, stderr.String(), log)
				}
				time.Sleep(50 * time.Millisecond)
			}

			// ask sends one GET through a proxy on loopback that names the
			// visitor in X-Forwarded-For, and returns the answer's body and the
			// line nginx wrote for it, found by the end of its User-Agent.
			sent := 0
			ask := func(port int, from string, v visit) (body, line string) {
				t.Helper()
				sent++
				path, tag := v.path, fmt.Sprintf("t-stop-%s-%d", mode, sent)
				if v.ua != "" {
					tag = v.ua + " " + tag
				}
				more := ""
				if p := passes[from]; p != "" {
					more = "Cookie: _bv=" + p + "\r\n"
				}
				if v.image {
					more += "Sec-Fetch-Mode: no-cors\r\nSec-Fetch-Dest: image\r\nAccept: image/webp,*/*\r\n"
				}
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
				if err != nil {
					t.Fatalf("GET %s: %v", path, err)
				}
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nX-Forwarded-For: %s\r\nUser-Agent: %s\r\n%sConnection: close\r\n\r\n", path, host, from, tag, more)
				var raw []byte
				if !v.gone {
					raw, _ = io.ReadAll(c)
				}
				// Hung up before the line is looked for: nginx writes it once
				// the connection is done with, and an old one waits seconds
				// for the client to go first.
				_ = c.Close()
				_, body, ok := strings.Cut(string(raw), "\r\n\r\n")
				if !ok && !v.gone {
					t.Fatalf("GET %s: nginx answered %q", path, raw)
				}
				for i := 0; i < 80; i++ {
					written, _ := os.ReadFile(logFile)
					for _, l := range strings.Split(string(written), "\n") {
						if strings.HasSuffix(l, " ua="+tag) {
							return body, l
						}
					}
					time.Sleep(25 * time.Millisecond)
				}
				t.Fatalf("GET %s: no line for %q", path, tag)
				return "", ""
			}
			check := func(server int, v visit) {
				t.Helper()
				if v.only != 0 && v.only != server {
					return
				}
				at := fmt.Sprintf("protect.inc in %s: %s", []string{"a location", "the server block"}[server-1], v.what)
				if watched && !strings.HasPrefix(v.path, "/unmask/") {
					v.answer = "SITE"
					if v.counted {
						v.fc = "0"
					}
					v.pa = "" // the daemon was not asked
				}
				for i := 1; i < v.times; i++ {
					if body, line := ask(ports[server-1], addrIn(server, v.from), v); !strings.Contains(body, "SITE") || !strings.Contains(line, " fc=0 ") {
						t.Errorf("%s: visit %d of %d answered %q and logged %q, want the site and fc=0", at, i, v.times, body, line)
					}
				}
				body, line := ask(ports[server-1], addrIn(server, v.from), v)
				if !strings.Contains(body, v.answer) {
					t.Errorf("%s: answered %q, want %s", at, body, v.answer)
				}
				wants := []string{" kind=" + v.kind + " fc=" + v.fc + " ", " bp=" + v.bp + " ", " pa=" + v.pa + " ua="}
				if v.st != "" {
					wants = append(wants, " st="+v.st+" ")
				}
				for _, want := range wants {
					if !strings.Contains(line, want) {
						t.Errorf("%s: the line is %q, want%s", at, line, want)
					}
				}
				if strings.HasPrefix(v.path, "/unmask/") {
					return
				}
				if got, want := strings.Contains(line, " why=watch "), watched && v.fc == "1"; got != want {
					t.Errorf("%s: the line gives monitor mode as the reason: %v, want %v: %q", at, got, want, line)
				}
			}
			for server := 1; server <= 2; server++ {
				for _, v := range visits {
					check(server, v)
				}
			}
			if watched {
				return // the daemon is asked for no page there
			}
			for _, how := range []struct {
				script string
				visit
			}{{"handover", moved}, {"late", left}} {
				d.reset(how.script, how.script)
				for server := 1; server <= 2; server++ {
					check(server, how.visit)
				}
			}
			d.reset("", "")
			for server := 1; server <= 2; server++ {
				for _, v := range down {
					check(server, v)
				}
			}
		})
	}
}

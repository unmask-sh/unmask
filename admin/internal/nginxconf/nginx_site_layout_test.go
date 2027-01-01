package nginxconf

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// startSite starts the nginx under test (UNMASK_TEST_NGINX, with the module)
// on the render of yaml around a site of the test's own: serverLines are the
// server block after server.inc, httpLines stand beside it, and in either DIR
// is the directory of the rendered files and LISTEN what a server block of the
// test's own listens on to be reached.  The daemon is a stand-in that
// answers every request with a 403 and the body "DAEMON".  The function it
// returns sends a GET from the address from, with the headers given, and
// gives back the status and the body.
func startSite(t *testing.T, yaml, httpLines, serverLines string) func(from, target string, headers ...string) (status, body string) {
	t.Helper()
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	dir := t.TempDir()
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "DAEMON")
	}))
	t.Cleanup(daemon.Close)
	if !strings.Contains(yaml, "community_bans:") {
		yaml = "community_bans:\n  subscribe_mode: \"off\"\n" + yaml
	}
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + siteSecret + "\"\nnginx_log:\n  enabled: false\n" + strings.ReplaceAll(yaml, "DIR", dir))
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	s.Nginx.UpstreamAddr = strings.TrimPrefix(daemon.URL, "http://")
	at := fmt.Sprintf("127.0.0.1:%d", freePorts(t, 1)[0])
	place := strings.NewReplacer("DIR", dir, "LISTEN", at)
	var b strings.Builder
	fmt.Fprintf(&b, "load_module %s;\ndaemon off;\nmaster_process off;\npid %s/nginx.pid;\nerror_log %s/error.log notice;\nevents { worker_connections 64; }\nhttp {\n", mod, dir, dir)
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&b, "    %s_temp_path %s/tmp-%s;\n", p, dir, p)
	}
	fmt.Fprintf(&b, "    access_log off;\n    include %s/http.inc;\n    include %s/upstream.conf;\n%s", dir, dir, place.Replace(httpLines))
	fmt.Fprintf(&b, "    server {\n        listen %s;\n        server_name %s;\n        include %s/server.inc;\n%s    }\n}\n", at, siteHost, dir, place.Replace(serverLines))
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Nginx.OutputDir, s.Nginx.ConfPath = dir, conf
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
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
	for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", at, 200*time.Millisecond); err == nil {
			_ = c.Close()
			break
		} else if time.Now().After(deadline) {
			// Stopped first: stderr is the process's to write until it is.
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("nginx did not come up: %v\nstderr: %s\nerror.log: %s", err, stderr.String(), log)
		}
	}
	return func(from, target string, headers ...string) (string, string) {
		t.Helper()
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", at)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		// A User-Agent among the headers stands in for the visitor's own, and
		// an empty one for none at all.
		if len(headers) == 0 || !strings.HasPrefix(headers[0], "User-Agent:") {
			headers = append([]string{"User-Agent: Mozilla/5.0 test"}, headers...)
		} else if headers[0] == "User-Agent:" {
			headers = headers[1:]
		}
		fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: %s\r\n%s\r\n", target, siteHost, strings.Join(append(headers, ""), "\r\n"))
		raw, _ := io.ReadAll(c)
		head, body, ok := strings.Cut(string(raw), "\r\n\r\n")
		if !ok || len(head) < len("HTTP/1.1 200") {
			t.Fatalf("GET %s: nginx answered %q", target, raw)
		}
		return head[len("HTTP/1.1 "):len("HTTP/1.1 200")], body
	}
}

// The site startSite runs, and the visitor most of its requests are from.
const (
	siteSecret  = "0123456789abcdef0123456789abcdef"
	siteHost    = "test.local"
	siteVisitor = "127.0.0.1"
)

// sitePass is a proof-of-work pass of siteVisitor's, as a header.
func sitePass(t *testing.T) string {
	t.Helper()
	return "Cookie: _bv=" + mintPowPass(t, siteSecret, siteVisitor, siteHost, time.Now().Unix())
}

// TestNginxLeavesTheSiteItsCaptures: a server_name with a numbered capture
// that names the document root is nginx's own example.  A pattern of a map
// takes $1 when it matches, so server.inc, which is there for every location,
// holds the path against none: read there, a robots.txt or a certificate's
// token was looked for in /srv/.
//
// Nor against the operator's own User-Agent rows, where something denies: a
// visitor on one of them lost the site's files outside protect.inc.  In monitor
// mode every visitor did.
func TestNginxLeavesTheSiteItsCaptures(t *testing.T) {
	const denies = "  challenge_targets: {extra: [\"WorseTool\"], extra_action: [deny]}\n"
	for _, c := range []struct{ watch, own string }{
		{own: ""},
		{own: "  search_bots: {extra: [\"partner-sync\"]}\n  challenge_targets: {extra: [\"Mozilla/5\", \"WorseTool\"], extra_action: [captcha_only, deny]}\n"},
		{watch: "challenge: {default: {observe_only: true}}\n"},
		{watch: "challenge: {default: {observe_only: true}}\n", own: denies},
	} {
		ask := startSite(t, c.watch+"nginx:\n  protected_paths:\n    enabled_presets: [common-admin]\n"+c.own+
			"rate_limit:\n  zones: [{name: search, path_patterns: [\"^/search\"], requests_per_min: 600}]\n", "",
			"        server_name ~^(.+)\\.sites$;\n        location / { return 200 \"/srv/$1\"; }\n")
		for _, ua := range []string{"Mozilla/5.0 test", "partner-sync/1.2"} {
			for _, target := range []string{"/style.css", "/robots.txt", "/favicon.ico", "/.well-known/acme-challenge/x", "/admin/logo.png", "/search?q=x"} {
				if status, body := ask(siteVisitor, "http://abc.sites"+target, "User-Agent: "+ua); status != "200" || body != "/srv/abc" {
					t.Errorf("%s, %s: %s %q, want 200 \"/srv/abc\"\n%s", target, ua, status, body, c.watch+c.own)
				}
			}
		}
		want := "200"
		if c.own != "" && c.watch == "" {
			want = "403"
		}
		if status, _ := ask(siteVisitor, "http://abc.sites/style.css", "User-Agent: WorseTool/1"); status != want {
			t.Errorf("a denied name got %s outside protect.inc, want %s\n%s", status, want, c.watch+c.own)
		}
	}
}

// TestNginxHoldsThePathRulesOfTheRequestedPath: a site that hands every URL
// it has no file for to one script, with protect.inc in the script's location
// alone, has moved to /index.php by the time the gate reads the path rules.
// They were held against that: a page kept for a solved CAPTCHA was opened by
// a proof-of-work pass, a bypass path was challenged and an exempt one judged.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsThePathRulesOfTheRequestedPath(t *testing.T) {
	ask := startSite(t, "nginx:\n  protected_paths:\n    enabled_presets: [common-admin]\n"+
		"  bypass_paths:\n    paths: [{path: \"^/api/\"}]\n"+
		"  geo: {exempt_paths: [{path: \"^/feed/\"}]}\n  asn: {exempt_paths: [{path: \"^/feed/\"}]}\n", "",
		"        location / { try_files /__none__ /index.php?$args; }\n"+
			"        location ~ \\.php$ { include DIR/protect.inc; try_files /__none__ @site; }\n"+
			"        location @site { return 200 \"$uri $protected_mode:$is_bypass_path:$is_geo_exempt_path:$is_asn_exempt_path\"; }\n")
	pass := sitePass(t)
	for _, c := range []struct {
		what, target, header string
		status, body         string
	}{
		{"a page no rule names", "/shop/list", pass, "200", "/index.php :0:0:0"},
		{"...without a pass", "/shop/list", "X-None: 1", "403", "DAEMON"},
		{"a page kept for a solved CAPTCHA", "/admin/login", pass, "403", "DAEMON"},
		{"...that is a script itself", "/wp-login.php", pass, "403", "DAEMON"},
		{"a bypass path", "/api/list", "X-None: 1", "200", "/index.php :1:0:0"},
		{"a path exempt from the country and the ASN rules", "/feed/list", pass, "200", "/index.php :0:1:1"},
	} {
		if status, body := ask(siteVisitor, c.target, c.header); status != c.status || body != c.body {
			t.Errorf("%s: GET %s answered %s %q, want %s %q", c.what, c.target, status, body, c.status, c.body)
		}
	}
}

// TestNginxTakesTheStrongestProtectedMode: where protected rows overlap, the
// strongest of their modes is what nginx asks for, whatever the order of the
// patterns' text and whether the row is the site's own or for every site.
// The daemon's answers for the same rules: TestOverlappingProtectedRules in
// the handlers package.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTakesTheStrongestProtectedMode(t *testing.T) {
	ask := startSite(t, "nginx:\n  protected_paths:\n    enabled_presets: [common-admin]\n    paths:\n"+
		"      - {path: \"^/\", mode: pow}\n"+
		"      - {path: \"^/members/login\", mode: captcha}\n"+
		"      - {path: \"contains:/vault/\", mode: captcha}\n"+
		"      - {path: \"^/admin/\", mode: pow, site: "+siteHost+"}\n"+
		"      - {path: \"^/shop/\", mode: captcha, site: "+siteHost+"}\n"+
		"      - {path: \"^/list\", mode: pow_then_captcha, site: other.example}\n"+
		"      - {path: \"^/twice/\", mode: pow}\n"+
		"      - {path: \"^/twice/\", mode: captcha}\n"+
		"      - {path: \"^/off/\", mode: pow_then_captcha, disabled: true}\n", "",
		"        location / { return 200 \"$protected_mode:$unmask_needs_captcha_grade\"; }\n")
	for path, want := range map[string]string{
		"/list":          "pow:0",
		"/members/login": "captcha:1",
		"/a/VAULT/b":     "captcha:1",
		"/wp-login.php":  "pow_then_captcha:1",
		"/admin/login":   "pow_then_captcha:1",
		"/shop/cart":     "captcha:1",
		"/twice/x":       "captcha:1",
		"/off/x":         "pow:0",
	} {
		if _, got := ask(siteVisitor, path); got != want {
			t.Errorf("GET %s: mode and grade %q, want %q", path, got, want)
		}
	}
}

// TestNginxAnswersForUnmaskFromNoCacheOfTheSites: a proxy_cache the site
// names for the whole server reached unmask's own locations as well.  Keyed
// by the URL the visitor asked for -- $request_uri stays what it was when the
// request is sent on to the challenge -- it answered whoever was challenged
// or banned with the page a pass holder had left in it.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxAnswersForUnmaskFromNoCacheOfTheSites(t *testing.T) {
	const banned = "127.0.0.2"
	banFile := filepath.Join(t.TempDir(), "banned.txt")
	if err := os.WriteFile(banFile, []byte(banned+"||manual|deny\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	site := freePorts(t, 1)[0]
	ask := startSite(t, "nginx:\n  honeypot:\n    ban_file_path: \""+banFile+"\"\n",
		"    proxy_cache_path DIR/pages keys_zone=pages:1m;\n"+
			fmt.Sprintf("    server { listen 127.0.0.1:%d; location / { return 200 \"PAGE\"; } }\n", site),
		"        proxy_cache pages;\n        proxy_cache_valid 200 1m;\n        proxy_cache_key \"$host$request_uri\";\n"+
			fmt.Sprintf("        location / { include DIR/protect.inc; proxy_pass http://127.0.0.1:%d; }\n", site))
	for _, c := range []struct{ what, from, header, status, body string }{
		{"no pass, nothing stored", siteVisitor, "X-None: 1", "403", "DAEMON"},
		{"a pass holder", siteVisitor, sitePass(t), "200", "PAGE"},
		{"no pass, the page stored", siteVisitor, "X-None: 1", "403", "DAEMON"},
		{"a banned address, the page stored", banned, "X-None: 1", "403", "DAEMON"},
	} {
		if status, body := ask(c.from, "/list", c.header); status != c.status || body != c.body {
			t.Errorf("%s: answered %s %q, want %s %q", c.what, status, body, c.status, c.body)
		}
	}
}

// Every location of server.inc that asks the daemon turns the site's cache
// off: an answer of the site's for the same URL is not the daemon's, and with
// Web Bot Auth or Privacy Pass on the daemon's may be a word to nginx alone.
func TestEveryDaemonLocationTurnsTheSitesCacheOff(t *testing.T) {
	srv := renderServerInc(t, withCredentials)
	asks := 0
	for _, block := range strings.Split(srv, "\n}") {
		if !strings.Contains(block, "proxy_pass http://unmask_daemon") && !strings.Contains(block, "proxy_pass         http://unmask_daemon") {
			continue
		}
		asks++
		if !strings.Contains(block, "proxy_cache off;") && !strings.Contains(block, "proxy_cache        off;") {
			t.Errorf("a location asks the daemon with the site's cache in between:\n%s", block)
		}
	}
	if asks != 4 {
		t.Errorf("%d locations ask the daemon, want the admin's, the ban's, the catch-all and the one for large uploads", asks)
	}
}

// An nginx built without its cache (--without-http-cache) knows no
// proxy_cache, and refused the whole configuration for the line that turns it
// off.
func TestNoDirectiveOfAModuleNginxIsWithout(t *testing.T) {
	var s settings.Settings
	s.Nginx.OutputDir = t.TempDir()
	s.Nginx.AdvancedEnabled = true
	s.Nginx.WebBotAuth.Enabled = true
	s.Nginx.PrivacyPass.Enabled = true
	d, err := buildRenderData(s, s.Nginx.OutputDir, "test")
	if err != nil {
		t.Fatal(err)
	}
	for directive, has := range map[string]*bool{
		"proxy_cache": &d.ProxyCache,
	} {
		for _, *has = range []bool{false, true} {
			srv, err := renderToString("templates/server.inc.tmpl", d)
			if err != nil {
				t.Fatal(err)
			}
			if n := strings.Count(withoutComments(srv), directive); (n > 0) != *has {
				t.Errorf("nginx knows %q: %v, and %d lines name it", strings.TrimSpace(directive), *has, n)
			}
		}
	}
}

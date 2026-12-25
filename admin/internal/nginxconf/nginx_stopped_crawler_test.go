package nginxconf

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The User-Agents of the crawlers these tests send.
const (
	uaGooglebot  = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	uaAdsBot     = "AdsBot-Google (+http://www.google.com/adsbot.html)"
	uaGPTBot     = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; GPTBot/1.3; +https://openai.com/gptbot)"
	uaOAISearch  = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot)"
	uaClaudeBot  = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)"
	uaClaudeUser = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-User/1.0; +Claude-User@anthropic.com)"
	uaUptime     = "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)"
	uaPlain      = "curl/8.5.0"
)

// publishedAddr: an IPv4 address of the list id that is on none of the lists
// named in not.
func publishedAddr(t *testing.T, id string, not ...string) string {
	t.Helper()
	grp := bypassIPGroupByID(id)
	if grp == nil {
		t.Fatalf("no %s list", id)
	}
	others := newPrefixIndex(FlattenBypassPresets(not))
	for _, p := range grp.Prefixes() {
		a, err := netip.ParseAddr(strings.SplitN(p, "/", 2)[0])
		if err == nil && a.Is4() && !others.contains(a) {
			return a.String()
		}
	}
	t.Fatalf("every IPv4 prefix of %s is on one of %v as well", id, not)
	return ""
}

// sharedAddr: an IPv4 address both lists have.
func sharedAddr(t *testing.T, a, b string) string {
	t.Helper()
	other := newPrefixIndex(FlattenBypassPresets([]string{b}))
	for _, p := range bypassIPGroupByID(a).Prefixes() {
		if ad, err := netip.ParseAddr(strings.SplitN(p, "/", 2)[0]); err == nil && ad.Is4() && other.contains(ad) {
			return ad.String()
		}
	}
	t.Fatalf("%s and %s share no address", a, b)
	return ""
}

// crawlerNginx is a real nginx with the module, started on a render, with a
// stand-in for the daemon behind it: every request nginx passes on is answered
// with a challenge.
type crawlerNginx struct {
	t          *testing.T
	dir        string
	port       int
	daemonPort int
}

func startCrawlerNginx(t *testing.T, yaml string) *crawlerNginx {
	t.Helper()
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	vOut, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, vOut)
	}
	_, version, ok := parseNginxDryRun(string(vOut))
	if !ok {
		t.Fatalf("no version in %q", vOut)
	}
	was := nginxCode.Load()
	SetNginxVersion(version)
	t.Cleanup(func() { nginxCode.Store(was) })

	n := &crawlerNginx{t: t, dir: t.TempDir(), port: freePorts(t, 1)[0]}
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "CHALLENGE")
	}))
	t.Cleanup(daemon.Close)
	n.daemonPort = daemon.Listener.Addr().(*net.TCPAddr).Port
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	if os.Getuid() == 0 {
		b.WriteString("user root;\n") // the worker reads the bypass list out of the test's directory
	}
	b.WriteString("daemon off;\nworker_processes 1;\npid " + n.dir + "/nginx.pid;\nerror_log " + n.dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + n.dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n    set_real_ip_from 127.0.0.1;\n    real_ip_header X-Forwarded-For;\n")
	b.WriteString("    include " + n.dir + "/http.inc;\n    include " + n.dir + "/upstream.conf;\n")
	fmt.Fprintf(&b, "    server {\n        listen 127.0.0.1:%d;\n        server_name test.local;\n", n.port)
	b.WriteString("        include " + n.dir + "/server.inc;\n")
	b.WriteString("        location / {\n            include " + n.dir + "/protect.inc;\n            try_files /__no_such_file__ @site;\n        }\n")
	b.WriteString("        location @site { return 200 \"SITE\"; }\n    }\n}\n")
	conf := filepath.Join(n.dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	n.save(yaml)
	cmd := exec.Command(bin, "-p", n.dir, "-c", conf)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("nginx: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Signal(syscall.SIGTERM)
		_ = cmd.Wait()
	})
	for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(50 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(n.port), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return n
		}
		if time.Now().After(deadline) {
			t.Fatalf("nginx did not come up: %v\nstderr: %s\nerror.log: %s", err, stderr.String(), n.errorLog())
		}
	}
}

func (n *crawlerNginx) errorLog() string {
	b, _ := os.ReadFile(filepath.Join(n.dir, "error.log"))
	return string(b)
}

// config: yaml, the nginx: section's own lines, as the settings of this
// nginx.
func (n *crawlerNginx) config(yaml string) settings.Settings {
	n.t.Helper()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\nnginx_log:\n  enabled: false\n" +
		"community_bans:\n  subscribe_mode: \"off\"\nserver:\n  bind: 127.0.0.1\n  port: " + strconv.Itoa(n.daemonPort) + "\nnginx:\n" + yaml)
	if err != nil {
		n.t.Fatalf("config.yml: %v", err)
	}
	s.Nginx.OutputDir = n.dir
	s.Nginx.ConfPath = filepath.Join(n.dir, "nginx.conf")
	s.Nginx.Honeypot.BanFilePath = filepath.Join(n.dir, "ban", "banned.txt")
	return s
}

// save renders the settings where nginx reads them.  nginx itself is told
// nothing: that is the operator's reload.
func (n *crawlerNginx) save(yaml string) {
	n.t.Helper()
	if err := Render(n.config(yaml), n.dir, "test"); err != nil {
		n.t.Fatalf("Render: %v", err)
	}
}

// ask sends one request from ip, named by the proxy on loopback, and says who
// answered it: "site", or "unmask" (the challenge page, a refusal).
func (n *crawlerNginx) ask(method, ip, ua string) string {
	n.t.Helper()
	c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(n.port), 5*time.Second)
	if err != nil {
		n.t.Fatalf("%s from %s: %v", method, ip, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	fmt.Fprintf(c, "%s /page HTTP/1.1\r\nHost: test.local\r\nX-Forwarded-For: %s\r\nUser-Agent: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", method, ip, ua)
	raw, _ := io.ReadAll(c)
	switch {
	case strings.Contains(string(raw), "SITE"):
		return "site"
	case strings.Contains(string(raw), "CHALLENGE"), strings.HasPrefix(string(raw), "HTTP/1.1 403 "):
		return "unmask"
	}
	n.t.Fatalf("%s from %s as %q: nginx answered %q\n%s", method, ip, ua, raw, n.errorLog())
	return ""
}

// presetsYAML: the published lists a new install has on, and more.
func presetsYAML(t *testing.T, more ...string) string {
	t.Helper()
	def, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	return "  bypass_ip_enabled_presets: [" + strings.Join(append(append([]string{}, def.Nginx.BypassIPEnabledPresets...), more...), ", ") + "]\n"
}

// A crawler the UA filter stops is stopped where it comes from its vendor's
// own published addresses too.  The addresses used to win over everything, so
// "stop" caught only those who borrowed the name.
//
// What it does not do: a crawler of the same list that is not stopped goes on
// passing, by its name and its address; a search engine whose list another
// stopped name shares goes on as if nothing had been set; and the operator's
// own bypass rows and pass rows still win.
func TestNginxStopsAVendorsOwnCrawler(t *testing.T) {
	pinDataAge(t, time.Hour)
	const elsewhere = "203.0.113.77"
	var (
		google    = publishedAddr(t, "google-common")
		gpt       = publishedAddr(t, "openai-gptbot", "openai-searchbot")
		search    = publishedAddr(t, "openai-searchbot", "openai-gptbot")
		gptSearch = sharedAddr(t, "openai-gptbot", "openai-searchbot")
		claude    = publishedAddr(t, "claude")
		uptime    = publishedAddr(t, "uptimerobot")
	)
	type ask struct{ what, method, ip, ua, want string }
	for _, c := range []struct {
		name, yaml string
		asks       []ask
	}{
		{"nothing stopped", presetsYAML(t), []ask{
			{"GPTBot from OpenAI", "GET", gpt, uaGPTBot, "site"},
			{"GPTBot from elsewhere", "GET", elsewhere, uaGPTBot, "unmask"},
			{"ClaudeBot from Anthropic", "GET", claude, uaClaudeBot, "site"},
			{"a plain request from Anthropic", "GET", claude, uaPlain, "site"},
			{"Googlebot from Google", "GET", google, uaGooglebot, "site"},
		}},
		{"GPTBot stopped", presetsYAML(t) + "  search_bots:\n    upstream_pattern_mode: {GPTBot: black}\n", []ask{
			{"GPTBot from OpenAI", "GET", gpt, uaGPTBot, "unmask"},
			{"GPTBot from an address OAI-SearchBot has too", "GET", gptSearch, uaGPTBot, "unmask"},
			{"GPTBot from elsewhere", "GET", elsewhere, uaGPTBot, "unmask"},
			{"a plain request from GPTBot's addresses", "GET", gpt, uaPlain, "unmask"},
			{"OAI-SearchBot from OpenAI", "GET", search, uaOAISearch, "site"},
			{"OAI-SearchBot from an address GPTBot has too", "GET", gptSearch, uaOAISearch, "site"},
			{"Googlebot from Google", "GET", google, uaGooglebot, "site"},
			{"a plain request from Google", "GET", google, uaPlain, "site"},
		}},
		{"GPTBot stopped, by deny", presetsYAML(t) + "  search_bots:\n    upstream_pattern_mode: {GPTBot: black}\n  challenge_targets:\n    default_action: deny\n", []ask{
			{"GPTBot from OpenAI", "GET", gpt, uaGPTBot, "unmask"},
			{"GPTBot from an address OAI-SearchBot has too", "GET", gptSearch, uaGPTBot, "unmask"},
			{"OAI-SearchBot from OpenAI", "GET", search, uaOAISearch, "site"},
		}},
		{"ClaudeBot stopped, one of a list", presetsYAML(t) + "  search_bots:\n    upstream_pattern_mode: {'[cC]laude[bB]ot': black}\n", []ask{
			{"ClaudeBot from Anthropic", "GET", claude, uaClaudeBot, "unmask"},
			{"Claude-User from Anthropic", "GET", claude, uaClaudeUser, "site"},
			{"Claude-User from elsewhere", "GET", elsewhere, uaClaudeUser, "unmask"},
			{"a POST of Claude-User's from Anthropic", "POST", claude, uaClaudeUser, "unmask"},
			{"a plain request from Anthropic", "GET", claude, uaPlain, "unmask"},
		}},
		{"the training crawlers stopped, the one-click choice", presetsYAML(t) + "  search_bots:\n    upstream_group_mode: {ai-training: black}\n", []ask{
			{"GPTBot from OpenAI", "GET", gpt, uaGPTBot, "unmask"},
			{"ClaudeBot from Anthropic", "GET", claude, uaClaudeBot, "unmask"},
			{"Claude-User from Anthropic", "GET", claude, uaClaudeUser, "site"},
			{"Googlebot from Google", "GET", google, uaGooglebot, "site"},
			{"a POST of Googlebot's", "POST", google, uaGooglebot, "site"},
			{"a plain request from Google", "GET", google, uaPlain, "site"},
			{"Googlebot from elsewhere", "GET", elsewhere, uaGooglebot, "unmask"},
		}},
		{"one of Google's stopped, Googlebot not", presetsYAML(t) + "  search_bots:\n    upstream_pattern_mode: {'AdsBot-Google([^-]|$)': black}\n", []ask{
			{"AdsBot-Google from Google", "GET", google, uaAdsBot, "unmask"},
			{"Googlebot from Google", "GET", google, uaGooglebot, "site"},
			{"a POST of Googlebot's", "POST", google, uaGooglebot, "site"},
			{"a plain request from Google", "GET", google, uaPlain, "site"},
		}},
		{"the same, and that address in the operator's own list", presetsYAML(t) + "  bypass_ips: [" + google + "]\n  search_bots:\n    upstream_pattern_mode: {'AdsBot-Google([^-]|$)': black}\n", []ask{
			{"AdsBot-Google from the operator's address", "GET", google, uaAdsBot, "site"},
		}},
		{"a list the operator turned on, its crawler stopped", presetsYAML(t, "uptimerobot") + "  search_bots:\n    upstream_pattern_mode: {UptimeRobot: black}\n", []ask{
			{"UptimeRobot from its addresses", "GET", uptime, uaUptime, "unmask"},
			{"a plain request from them", "GET", uptime, uaPlain, "unmask"},
		}},
		{"stopped, and passed by a rule of the operator's own", presetsYAML(t) + "  search_bots:\n    extra: [GPTBot]\n    upstream_pattern_mode: {GPTBot: black}\n", []ask{
			{"GPTBot from OpenAI", "GET", gpt, uaGPTBot, "site"},
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := startCrawlerNginx(t, c.yaml)
			for _, a := range c.asks {
				if got := n.ask(a.method, a.ip, a.ua); got != a.want {
					t.Errorf("%s (%s): answered by %s, want %s", a.what, a.ip, got, a.want)
				}
			}
		})
	}
}

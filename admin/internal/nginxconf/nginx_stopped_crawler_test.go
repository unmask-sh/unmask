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
	"slices"
	"strconv"
	"strings"
	"sync"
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
// with a challenge, and the render it names is kept.  A save renders into the
// directory nginx reads and does not tell it, as a save in the admin does.
type crawlerNginx struct {
	t          *testing.T
	dir        string
	port       int
	daemonPort int

	mu      sync.Mutex
	render  string   // the render id of the last request passed on
	renders []string // and of each since a test emptied it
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
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.mu.Lock()
		n.render = r.Header.Get("X-Unmask-Render")
		n.renders = append(n.renders, n.render)
		n.mu.Unlock()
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

// reload has nginx load what is on disk, and returns once it runs that and
// nothing else.
func (n *crawlerNginx) reload() {
	n.t.Helper()
	raw, _ := os.ReadFile(filepath.Join(n.dir, "nginx.pid"))
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		n.t.Fatalf("nginx wrote no pid: %v", err)
	}
	was := n.errorLog()
	if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
		n.t.Fatal(err)
	}
	for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(20 * time.Millisecond) {
		said := strings.TrimPrefix(n.errorLog(), was)
		if strings.Contains(said, "[emerg]") {
			n.t.Fatalf("nginx refused the reload:\n%s", said)
		}
		if strings.Contains(said, "exited with code 0") {
			return
		}
		if time.Now().After(deadline) {
			n.t.Fatalf("nginx did not finish the reload:\n%s", said)
		}
	}
}

// running: the id of the render nginx runs, as it says itself on a request it
// passes on to the daemon.
func (n *crawlerNginx) running() string {
	n.t.Helper()
	if got := n.ask("GET", "203.0.113.90", uaPlain); got != "unmask" {
		n.t.Fatalf("a plain request was answered by %s", got)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.render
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

// A published list turned off takes the crawlers it passed back to passing by
// name, and the names reach nginx with a reload only.  The addresses used to
// go within a second of the save: from then to the reload -- which is the
// operator's, and can be days away -- the vendor's own crawler was given the
// check page.
func TestNginxKeepsPassingAVendorUntilItReloads(t *testing.T) {
	pinDataAge(t, time.Hour)
	const elsewhere = "203.0.113.78"
	google := publishedAddr(t, "google-common")
	off := "  bypass_ip_auto_excluded: [google-common, google-special, google-user-triggered]\n"
	n := startCrawlerNginx(t, "  bypass_ip_enabled_presets: [google-common, google-special, google-user-triggered]\n  bypass_ips: [198.51.100.7]\n")
	if got := n.ask("GET", google, uaGooglebot); got != "site" {
		t.Fatalf("Googlebot, its list on: answered by %s", got)
	}
	if got := n.ask("GET", elsewhere, uaGooglebot); got != "unmask" {
		t.Fatalf("a borrowed Googlebot, the list on: answered by %s", got)
	}

	// Saved, and nginx not reloaded.  A row of the operator's own goes at
	// once, and one they add is there at once.
	n.save("  bypass_ip_enabled_presets: []\n" + off + "  bypass_ips: [198.51.100.8]\n")
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); time.Sleep(200 * time.Millisecond) {
		if got := n.ask("GET", google, uaGooglebot); got != "site" {
			t.Fatalf("the list turned off, nginx not reloaded yet: Googlebot from Google is answered by %s", got)
		}
	}
	if got := n.ask("GET", "198.51.100.7", uaPlain); got != "unmask" {
		t.Errorf("a row the operator removed still passes: answered by %s", got)
	}
	if got := n.ask("GET", "198.51.100.8", uaPlain); got != "site" {
		t.Errorf("a row the operator added does not pass yet: answered by %s", got)
	}

	n.reload()
	if got := n.ask("GET", google, uaGooglebot); got != "site" {
		t.Errorf("the list off and nginx reloaded: Googlebot from Google is answered by %s", got)
	}
	if got := n.ask("GET", elsewhere, uaGooglebot); got != "site" {
		t.Errorf("the list off and nginx reloaded: the name passes from anywhere, answered by %s", got)
	}
}

// The addresses of that list go once nginx runs the render without it, which
// nginx says itself on the requests it passes on to the daemon -- so also
// where it sends the daemon no access log, as here.  Until then every render
// leaves them, and the crawler is let through all along.
func TestNginxLetsAListGoWithTheRenderItRuns(t *testing.T) {
	pinDataAge(t, time.Hour)
	google := publishedAddr(t, "google-common")
	n := startCrawlerNginx(t, "  bypass_ip_enabled_presets: [google-common, google-special, google-user-triggered]\n")
	// The daemon's part (renderwatch.Watch.Loaded), without its minute.
	SetLoadedRender(func() string {
		if id, _ := RenderIDOnDisk(n.dir); n.running() == id {
			return id
		}
		return ""
	})
	t.Cleanup(func() { SetLoadedRender(nil) })
	first, _ := RenderIDOnDisk(n.dir)
	if got := n.running(); got == "" || got != first {
		t.Fatalf("nginx names the render %q on the requests it passes on, and loaded %q", got, first)
	}

	off := "  bypass_ip_enabled_presets: []\n  bypass_ip_auto_excluded: [google-common, google-special, google-user-triggered]\n"
	passes := func(when string, plain string) {
		t.Helper()
		// Two seconds: the module looks at its list once a second.
		for until := time.Now().Add(2 * time.Second); time.Now().Before(until); time.Sleep(150 * time.Millisecond) {
			if got := n.ask("GET", google, uaGooglebot); got != "site" {
				t.Fatalf("%s: Googlebot from Google is answered by %s", when, got)
			}
		}
		if got := n.ask("GET", google, uaPlain); got != plain {
			t.Errorf("%s: a plain request from Google is answered by %s, want %s", when, got, plain)
		}
	}
	n.save(off)
	if id, _ := RenderIDOnDisk(n.dir); id == first || n.running() != first {
		t.Fatalf("saved, and not reloaded: nginx runs %q, the render on disk is %q, the first was %q", n.running(), id, first)
	}
	passes("saved", "site")
	n.save(off)
	passes("rendered again", "site")
	n.reload()
	if id, _ := RenderIDOnDisk(n.dir); n.running() != id {
		t.Fatalf("reloaded: nginx names the render %q, the one on disk is %q", n.running(), id)
	}
	passes("reloaded", "site")
	n.save(off)
	passes("rendered once nginx runs it", "unmask")
	if got := HeldBypassLists(n.config(off)); len(got) != 0 {
		t.Errorf("still kept: %v", got)
	}
}

// Which configuration nginx runs is nginx's to say.  A client that names one
// on a request whose signature or token the daemon is asked about would keep
// the lists that were turned off in use, for as long as it goes on asking.
func TestNginxLetsNoVisitorSayWhatItRuns(t *testing.T) {
	pinDataAge(t, time.Hour)
	n := startCrawlerNginx(t, presetsYAML(t)+"  advanced_enabled: true\n  web_bot_auth: {enabled: true}\n  privacy_pass: {enabled: true}\n")
	id, _ := RenderIDOnDisk(n.dir)
	for _, header := range []string{
		"X-None: 1",
		"Signature-Input: sig1=()\r\nSignature: sig1=:AAAA:",
		"Authorization: PrivateToken token=\"AAAA\"",
	} {
		n.mu.Lock()
		n.renders = nil
		n.mu.Unlock()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(n.port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		fmt.Fprintf(c, "GET /page HTTP/1.1\r\nHost: test.local\r\nX-Forwarded-For: 203.0.113.50\r\nX-Unmask-Local-Port: 443\r\nX-Unmask-Render: aaaaaaaaaaaa\r\n%s\r\nConnection: close\r\n\r\n", header)
		raw, _ := io.ReadAll(c)
		_ = c.Close()
		n.mu.Lock()
		said := slices.Clone(n.renders)
		n.mu.Unlock()
		if len(said) == 0 {
			t.Fatalf("%s: the daemon was not asked, and nginx answered %.60q", header, raw)
		}
		for _, r := range said {
			if r != id && r != "" {
				t.Errorf("%s: the daemon is told that nginx runs %q, and it runs %q", header, r, id)
			}
		}
	}
}

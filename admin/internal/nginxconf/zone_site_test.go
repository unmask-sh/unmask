package nginxconf

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A rate-limit row with a site counts the requests of that site and of no
// other: the page says so, and the daemon reads the row's answer that way.
// nginx counted every site's requests in the zone, so a row for one site
// limited them all, and the visitors of the others were answered by the
// default row.

// siteZones: rows of every kind that has a site, and one that has none.
const siteZones = `rate_limit:
  zones:
    - {name: plain, site: shop.example.com, requests_per_min: 60, burst: 5}
    - {name: paths, site: shop.example.com, requests_per_min: 60, burst: 5, path_patterns: ['^/wp-login\.php', '[?&]s=']}
    - {name: denied, site: shop.example.com, requests_per_min: 60, burst: 5, path_patterns: ['^/api/'], challenge_mode: deny}
    - {name: everywhere, requests_per_min: 60, burst: 5}
    - {name: everypath, requests_per_min: 60, burst: 5, path_patterns: ['^/wp-login\.php']}
`

// zoneKeyOf is the variable a row of a site counts by.
func zoneKeyOf(site, row string) string {
	return "$rl_" + zoneVarName(hostToNginxVarSegment(site)+"__"+row) + "_key"
}

func TestASitesZoneIsKeyedOnItsSite(t *testing.T) {
	s, err := settings.LoadFromYAML("secret: {bv_secret: \"0123456789abcdef0123456789abcdef\"}\n" + siteZones)
	if err != nil {
		t.Fatal(err)
	}
	inc := renderHTTP(t, s)
	for _, zone := range []string{"plain", "paths", "denied"} {
		source, rows := renderedMap(t, inc, zoneKeyOf("shop.example.com", zone))
		if source != "$unmask_rate_site" || len(rows) != 2 || rows[0] != (mapRow{"default", `""`}) || rows[1].pattern != `"shop.example.com"` {
			t.Errorf("zone %s: map %s %v, want one on $unmask_rate_site that names the site and is empty for every other", zone, source, rows)
		}
	}
	// A host the settings name is the site itself, and any other counts for
	// the server block's first name.
	if source, rows := renderedMap(t, inc, "$unmask_rate_site"); source != "$host" || !slices.Equal(rows, []mapRow{{"default", "$server_name"}, {`"shop.example.com"`, "$host"}}) {
		t.Errorf("$unmask_rate_site is a map %s %v", source, rows)
	}
	// A string map, not one more pattern to match for each request.
	for _, row := range []string{`"~shop`, `"~*shop`, `"~^shop`} {
		if strings.Contains(inc, row) {
			t.Errorf("the site is matched as a pattern: %s", row)
		}
	}
	// The rows without a site stay as they were.
	for _, want := range []string{
		"map \"\" $rl_everywhere_key {\n    default $rate_limit_key;\n}",
		"map $rl_everypath_match $rl_everypath_key {\n    default \"\";\n    \"1\" $rate_limit_key;\n}",
	} {
		if !strings.Contains(inc, want) {
			t.Errorf("a row without a site changed; http.inc lacks\n%s", want)
		}
	}
}

// The daemon is told which site that was, and nothing a client says of it.
func TestTheDaemonIsToldTheSiteARequestCountsFor(t *testing.T) {
	for site, want := range map[string]string{"shop.example.com": "$unmask_rate_site", "": `""`} {
		_, serverInc, _ := renderIncs(t, func(s *settings.Settings) {
			s.RateLimit.Zones = []settings.RateZone{{Name: "a", Site: site, RequestsPerMin: 60, Burst: 5}}
		})
		if line := "proxy_set_header   X-Unmask-Rate-Site " + want + ";"; !strings.Contains(serverInc, line) {
			t.Errorf("a row of site %q: server.inc lacks %q", site, line)
		}
	}
}

// TestNginxCountsASitesZoneOnItsSiteOnly asks a real nginx what each row
// counts a request by, "" for not at all.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxCountsASitesZoneOnItsSiteOnly(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	long := strings.Repeat("a", 60) + ".example.com"
	ask := startSite(t, siteZones+
		"    - {name: six, site: '[::1]', requests_per_min: 60, burst: 5}\n"+
		"    - {name: spelled, site: 'Shop.Example.COM.', requests_per_min: 60, burst: 5}\n"+
		"    - {name: long, site: "+long+", requests_per_min: 60, burst: 5}\n",
		"", `        location / { return 200 "p=`+zoneKeyOf("shop.example.com", "plain")+
			`:l=`+zoneKeyOf("shop.example.com", "paths")+
			`:d=`+zoneKeyOf("shop.example.com", "denied")+
			`:a=$rl_everywhere_key:b=$rl_everypath_key`+
			`:6=`+zoneKeyOf("[::1]", "six")+
			`:s=`+zoneKeyOf("shop.example.com", "spelled")+
			`:o=`+zoneKeyOf(long, "long")+`"; }`+"\n")
	const net = "\x7f\x00\x00\x01" // 127.0.0.1 as $unmask_client_net has it
	// counted lists the rows that count the request.
	counted := func(target string) string {
		_, body := ask(siteVisitor, target)
		var in []string
		for _, f := range strings.Split(body, ":") {
			row, key, _ := strings.Cut(f, "=")
			switch key {
			case net:
				in = append(in, row)
			case "":
			default:
				t.Errorf("%s: row %s counts by %q", target, row, key)
			}
		}
		return strings.Join(in, " ")
	}
	for _, c := range []struct{ target, want, why string }{
		{"http://shop.example.com/", "p a s", "the site's front page"},
		{"http://shop.example.com/wp-login.php", "p l a b s", "the path of the site's row"},
		{"http://shop.example.com/wp-login%2Ephp", "p l a b s", "the same path, as nginx routes it"},
		{"http://shop.example.com/?s=shoes", "p l a s", "the query of the site's row, as sent"},
		{"http://shop.example.com/api/v1", "p d a s", "the path of the site's deny row"},
		{"http://SHOP.example.com:8080/wp-login.php", "p l a b s", "the site in capitals, with a port"},
		{"http://shop.example.com./", "p a s", "the site with the root's dot"},
		{"http://blog.example.com/", "a", "another site"},
		{"http://blog.example.com/wp-login.php", "a b", "another site, on the path of the site's row"},
		{"http://blog.example.com/api/v1", "a", "another site, on the path of its deny row"},
		{"http://www.shop.example.com/api/v1", "a", "a name under the site's"},
		{"http://test.local/?s=shoes", "a", "the server's own name"},
		{"http://[::1]/", "a 6", "an address for a site"},
		{"http://" + long + "/", "a o", "a site of a long name"},
	} {
		if got := counted(c.target); got != c.want {
			t.Errorf("GET %s (%s): counted by %q, want %q", c.target, c.why, got, c.want)
		}
	}
}

// TestNginxCountsWhateverASitesServerAnswersTo: a server block serves its site
// under every name it answers to, and the default one under any Host a client
// makes up.  Counted by the Host alone, the row of the site was passed with
// another one, on the very pages it limits.
func TestNginxCountsWhateverASitesServerAnswersTo(t *testing.T) {
	const rows = `rate_limit:
  zones:
    - {name: own, site: test.local, requests_per_min: 60, burst: 5}
    - {name: ownpath, site: test.local, requests_per_min: 60, burst: 5, path_patterns: ['^/login']}
    - {name: second, site: second.test, requests_per_min: 60, burst: 5}
    - {name: dotted, site: dotted.test, requests_per_min: 60, burst: 5}
sites: {mode: defined, defined: [test.local, declared.test]}
`
	answer := `        location / { return 200 "o=` + zoneKeyOf("test.local", "own") +
		`:l=` + zoneKeyOf("test.local", "ownpath") +
		`:s=` + zoneKeyOf("second.test", "second") +
		`:d=` + zoneKeyOf("dotted.test", "dotted") + `"; }` + "\n"
	ask := startSite(t, rows, "", "        server_name www.test.local second.test declared.test;\n"+answer+
		"    }\n    server {\n        listen LISTEN;\n        server_name .dotted.test;\n        include DIR/server.inc;\n"+answer)
	for _, c := range []struct{ target, want, why string }{
		{"/", "o", "the site"},
		{"http://test.local/login", "ol", "the site, on the path of a row"},
		{"http://www.test.local/", "o", "an alias"},
		{"http://junk.example/login", "ol", "a name nobody gave the server, on the default one"},
		{"http://127.0.0.1/login", "ol", "the address"},
		{"http://[::1]/", "o", "an address of the other kind"},
		{"http://second.test/login", "s", "a second site in the same block, with a row of its own"},
		{"http://declared.test/login", "", "a second site in the same block, without one"},
		{"http://dotted.test/", "d", "a site served with all names under it"},
		{"http://www.dotted.test/", "d", "a name under it"},
	} {
		_, body := ask(siteVisitor, c.target)
		got := ""
		for _, f := range strings.Split(body, ":") {
			if row, key, _ := strings.Cut(f, "="); key != "" {
				got += row
			}
		}
		if got != c.want {
			t.Errorf("GET %s (%s): counted by %q, want %q", c.target, c.why, got, c.want)
		}
	}
}

// TestASiteOfTwoLinesWritesNone: a site is written into the comment above its
// maps, and one with a line break in it wrote the rest of itself as lines of
// the configuration.  The form takes no such site; a config.yml written by hand
// may have one, and so may a row saved by 0.1.56 or before.
func TestASiteOfTwoLinesWritesNone(t *testing.T) {
	for _, zone := range []settings.RateZone{
		{Name: "plain", RequestsPerMin: 60, Burst: 5},
		{Name: "paths", RequestsPerMin: 60, Burst: 5, PathPatterns: []string{"^/login"}},
		{Name: "denied", RequestsPerMin: 60, Burst: 5, PathPatterns: []string{"^/api/"}, ChallengeMode: settings.RateChallengeDeny},
	} {
		zone.Site = "a.example\nadd_header X-Injected yes always;\n#"
		s := settings.Settings{}
		s.RateLimit.Zones = []settings.RateZone{zone}
		dir := t.TempDir()
		if err := Render(s, dir, "test"); err != nil {
			t.Fatal(err)
		}
		files, err := filepath.Glob(filepath.Join(dir, "*"))
		if err != nil || len(files) == 0 {
			t.Fatalf("no files rendered (%v)", err)
		}
		for _, f := range files {
			b, _ := os.ReadFile(f)
			for i, line := range strings.Split(string(b), "\n") {
				if line = strings.TrimSpace(line); strings.HasPrefix(line, "add_header X-Injected") {
					t.Errorf("zone %s: %s:%d: the site wrote %q", zone.Name, filepath.Base(f), i+1, line)
				}
			}
		}
	}
}

// TestNginxLimitsASitesZoneOnItsSiteOnly has a real nginx go over the limit:
// the other site's requests neither use the site's allowance up nor meet its
// limit.
func TestNginxLimitsASitesZoneOnItsSiteOnly(t *testing.T) {
	for _, row := range []string{
		"{name: login, site: shop.example.com, requests_per_min: 1, burst: 2}",
		"{name: login, site: shop.example.com, requests_per_min: 1, burst: 2, path_patterns: ['^/login']}",
		"{name: login, site: shop.example.com, requests_per_min: 1, burst: 2, path_patterns: ['^/login'], challenge_mode: deny}",
	} {
		ask := startSite(t, "global: {known_browser_action: pass, unknown_ua_action: pass, header_integrity: false, stale_browser_challenge: false}\nrate_limit:\n  zones:\n    - "+row+"\n",
			"",
			"        location / { include DIR/protect.inc; try_files /__none__ @site; }\n        location @site { return 200 SITE; }\n")
		send := func(host string, n int) string {
			var got []string
			for range n {
				_, body := ask(siteVisitor, "http://"+host+"/login")
				got = append(got, body)
			}
			return strings.Join(got, " ")
		}
		if got := send("blog.example.com", 6); got != "SITE SITE SITE SITE SITE SITE" {
			t.Errorf("%s: another site's requests got %s", row, got)
		}
		if got := send("shop.example.com", 5); got != "SITE SITE SITE DAEMON DAEMON" {
			t.Errorf("%s: the site's own requests got %s, want three let through (one and a burst of two)", row, got)
		}
		if got := send("blog.example.com", 1); got != "SITE" {
			t.Errorf("%s: another site's request got %s once the site's limit was used up", row, got)
		}
	}
}

// TestNginxReloadsIntoASitesOwnZone: the upgrade.  A row that counted every
// site is keyed on its own from the next reload on, and what else changes of
// it later is one more reload nginx takes.  A key variable that changed would
// have nginx refuse the whole configuration, with `nginx -t` passing.
func TestNginxReloadsIntoASitesOwnZone(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const (
		site   = "site: shop.example.com, requests_per_min: 60, burst: 10"
		rows   = "rate_limit: {zones: [{name: api, " + site + "}, {name: login, " + site + ", path_patterns: ['^/']}]}\n"
		turned = "rate_limit: {zones: [{name: api, " + site + ", path_patterns: ['^/']}, {name: login, " + site + "}]}\n"
		denied = "rate_limit: {zones: [{name: api, " + site + ", key: ip+ja4}, {name: login, " + site + ", path_patterns: ['^/'], challenge_mode: deny}]}\n"

		client = "\x7f\x00\x00\x01"
	)
	api, login := zoneKeyOf("shop.example.com", "api"), zoneKeyOf("shop.example.com", "login")
	ask, dir := startNginxToReload(t, bin, mod, rows, api+"|"+login)
	r := newReloader(t, dir)
	expect := func(step, ofShop, ofBlog string) {
		t.Helper()
		if said := r.reload(); strings.Contains(said, "[emerg]") {
			t.Fatalf("%s: nginx refused the reload:\n%s", step, said)
		}
		if got := ask(false, map[string]string{"Host": "shop.example.com"}); got != ofShop {
			t.Errorf("%s: the site's request counts by %q, want %q", step, got, ofShop)
		}
		if got := ask(false, map[string]string{"Host": "blog.example.com"}); got != ofBlog {
			t.Errorf("%s: another site's request counts by %q, want %q", step, got, ofBlog)
		}
	}
	both := client + "|" + client

	// The maps as 0.1.63 and the 0.1.64 candidates wrote them, without a word
	// of the site.
	r.rewrite("http.inc", func(body string) string {
		body = replaceBlock(t, body, api, "map \"\" "+api+" {\n    default $rate_limit_key;\n}")
		match := strings.TrimSuffix(login, "_key") + "_match"
		return replaceBlock(t, body, login, "map "+match+" "+login+" {\n    default \"\";\n    \"1\" $rate_limit_key;\n}")
	})
	expect("the release before", both, both)
	r.render(rows)
	expect("the upgrade", both, "|")
	r.render(turned)
	expect("a path given to the one row and taken from the other", both, "|")
	r.render(denied)
	expect("another count key, and the answer deny", both, "|")
}

// reloader is a running nginx (startNginxToReload) and the files it reads.
type reloader struct {
	t   *testing.T
	dir string
	pid int
}

func newReloader(t *testing.T, dir string) *reloader {
	t.Helper()
	r := &reloader{t: t, dir: dir}
	// nginx answers on its port a moment before it writes the file.
	for deadline := time.Now().Add(nginxUpWait); r.pid == 0; time.Sleep(20 * time.Millisecond) {
		raw, _ := os.ReadFile(filepath.Join(dir, "nginx.pid"))
		r.pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		if r.pid == 0 && time.Now().After(deadline) {
			t.Fatal("nginx wrote no pid")
		}
	}
	return r
}

// render writes the files of yaml in place of the ones there.
func (r *reloader) render(yaml string) {
	r.t.Helper()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" + yaml)
	if err != nil {
		r.t.Fatal(err)
	}
	s.Nginx.OutputDir, s.Nginx.ConfPath = r.dir, filepath.Join(r.dir, "nginx.conf")
	if err := Render(s, r.dir, "test"); err != nil {
		r.t.Fatal(err)
	}
}

// rewrite has edit change one of the rendered files.
func (r *reloader) rewrite(name string, edit func(string) string) {
	r.t.Helper()
	path := filepath.Join(r.dir, name)
	b, err := os.ReadFile(path)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(edit(string(b))), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// reload has nginx read the files again and returns what it logged: up to the
// refusal, or to the end of the worker that had the files before.
func (r *reloader) reload() string {
	r.t.Helper()
	errorLog := func() string {
		b, _ := os.ReadFile(filepath.Join(r.dir, "error.log"))
		return string(b)
	}
	was := errorLog()
	if err := syscall.Kill(r.pid, syscall.SIGHUP); err != nil {
		r.t.Fatal(err)
	}
	for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(20 * time.Millisecond) {
		said := strings.TrimPrefix(errorLog(), was)
		if strings.Contains(said, "[emerg]") || strings.Contains(said, "exited with code 0") {
			return said
		}
		if time.Now().After(deadline) {
			r.t.Fatalf("nginx did not finish the reload:\n%s", said)
		}
	}
}

// replaceBlock puts block in the place of the map or geo block of body that
// defines variable.
func replaceBlock(t *testing.T, body, variable, block string) string {
	t.Helper()
	at := strings.Index(body, " "+variable+" {")
	if at < 0 {
		t.Fatalf("no block defines %s", variable)
	}
	start := strings.LastIndex(body[:at], "\n") + 1
	end := strings.Index(body[at:], "\n}")
	if end < 0 {
		t.Fatalf("the block of %s is not closed", variable)
	}
	return body[:start] + block + body[at+end+len("\n}"):]
}

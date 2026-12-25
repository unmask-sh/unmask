package nginxconf

import (
	"cmp"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxGatewayAnswersOnlyTheListedHostnames runs a real nginx on the
// gateway image's own templates (docker/nginx) around the render, and asks
// for hostnames that are on the list of settings > Gateway and for others.
//
// The list was enforced at the TLS handshake alone.  With https off nothing
// looked at it -- every name was served -- and with both, :80 took any name:
// it redirected to a :443 that refuses it, and a request a load balancer
// forwards (X-Forwarded-Proto: https) went on to the site.
//
// The stand-ins for the site and the daemon say which of them answered, and
// count: a refused request reaches neither.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxGatewayAnswersOnlyTheListedHostnames(t *testing.T) {
	const listed = "example.test *.wild.test .both.test tail.* 192.0.2.7"
	const (
		forwarded = "X-Forwarded-Proto: https"
		checker   = "User-Agent: GoogleHC/1.0"
	)
	type ask struct {
		what    string
		from    string // the connection's address; 127.0.0.1 unless given
		host    string // the Host header, "" for a request without one
		path    string // "/" unless given
		headers []string
		want    string // site, daemon, https (the redirect to it) or refused
	}
	// What a client that is no health checker is told, by the name it asks
	// for: over plain HTTP, and the way a load balancer that ended TLS
	// forwards it.
	names := func(plain, fwd string, hosts ...string) []ask {
		var out []ask
		for _, h := range hosts {
			out = append(out, ask{what: "plain", host: h, want: plain}, ask{what: "forwarded", host: h, headers: []string{forwarded}, want: fwd})
		}
		return out
	}
	on := []string{"example.test", "example.test:80", "example.test:8080", "EXAMPLE.Test", "example.test.",
		"a.wild.test", "a.b.wild.test", "both.test", "x.both.test", "tail.example", "tail.co.example", "192.0.2.7", "192.0.2.7:80"}
	off := []string{"other.test", "wild.test", "www.example.test", "notexample.test", "exampleXtest", "example.test.other.test",
		"tail", "a.tail.example", "_"}
	// No name at all.  Over plain HTTP the redirect to https answers, as it
	// did: a balancer's health check that nothing tells apart from a visitor
	// may go by that answer.
	bare := []string{"192.0.2.70", "203.0.113.9", "203.0.113.9:80", "localhost", "localhost:80", "[2001:db8::1]", "[2001:db8::1]:80", ""}

	// What has to go on working whatever the Host says.  A health checker
	// asks by address, by "localhost" or by no name at all; what it gets is
	// what it got before there was a list.
	checks := []ask{
		{what: "the liveness path, forwarded", host: "203.0.113.9", path: "/unmask/healthz", headers: []string{forwarded}, want: "daemon"},
		{what: "the liveness path, a health checker", host: "203.0.113.9:80", path: "/unmask/healthz", headers: []string{checker}, want: "daemon"},
		{what: "the liveness path, another name", host: "lb.internal", path: "/unmask/healthz", headers: []string{forwarded}, want: "daemon"},
		{what: "the liveness path, no name", path: "/unmask/healthz", headers: []string{forwarded}, want: "daemon"},
		{what: "the liveness path with a query", host: "localhost", path: "/unmask/healthz?probe=1", headers: []string{forwarded}, want: "daemon"},
		{what: "the liveness path over plain HTTP", host: "203.0.113.9", path: "/unmask/healthz", want: "daemon"},
		{what: "the liveness path over plain HTTP, another name", host: "lb.internal", path: "/unmask/healthz", want: "daemon"},
		{what: "the readiness path over plain HTTP, no name", path: "/unmask/readyz", want: "daemon"},
		{what: "the readiness path", host: "localhost", path: "/unmask/readyz", headers: []string{forwarded}, want: "daemon"},
		{what: "a health checker by address", host: "10.0.0.5", headers: []string{checker}, want: "site"},
		{what: "a health checker by IPv6 address", host: "[fd00::5]:80", headers: []string{checker}, want: "site"},
		{what: "a health checker, localhost", host: "localhost", headers: []string{checker}, want: "site"},
		{what: "a health checker, no name", headers: []string{checker}, want: "site"},
		{what: "a path of the operator's own that is not redirected, by address", host: "10.0.0.5", path: "/lb-check", want: "site"},
		{what: "a user agent of the operator's own that is not redirected, by address", host: "10.0.0.5", headers: []string{"User-Agent: OurMonitor/2"}, want: "site"},
		{what: "the trusted load balancer's own request, by address", from: "127.0.0.2", host: "10.0.0.5", headers: []string{forwarded}, want: "site"},
		{what: "the trusted load balancer's own request, no name", from: "127.0.0.2", headers: []string{forwarded}, want: "site"},
		{what: "an Azure balancer's check, by address", host: "10.0.0.5", headers: []string{"User-Agent: Load Balancer Agent"}, want: "site"},
		{what: "a certificate's token, a listed name", host: "example.test", path: "/.well-known/acme-challenge/x", want: "site"},
		// A certificate the server behind renews by itself, for a name that is
		// not the gateway's to answer for: only the authority asks for it here.
		{what: "a certificate's token, another name", host: "mail.test", path: "/.well-known/acme-challenge/Ab-9_x", want: "site"},
		{what: "a certificate's token, another name, forwarded", host: "mail.test", path: "/.well-known/acme-challenge/Ab-9_x", headers: []string{forwarded}, want: "site"},
	}
	// ... and what the exceptions are no way in for: another name, whoever
	// asks and whatever for, and an address asked for by a visitor.
	refused := []ask{
		{what: "a health checker, another name", host: "other.test", headers: []string{checker}},
		{what: "the operator's own path, another name", host: "other.test", path: "/lb-check"},
		{what: "beside a certificate's token", host: "other.test", path: "/.well-known/acme-challenge/"},
		{what: "beneath a certificate's token", host: "other.test", path: "/.well-known/acme-challenge/x/y"},
		{what: "out of the certificate's tokens", host: "other.test", path: "/.well-known/acme-challenge/../../admin", headers: []string{forwarded}},
		{what: "out of the certificate's tokens, encoded", host: "other.test", path: "/.well-known/acme-challenge/x%2f..%2f..%2fadmin", headers: []string{forwarded}},
		{what: "the trusted load balancer's own request, another name", from: "127.0.0.2", host: "other.test"},
		{what: "a visitor the load balancer forwards, by address", from: "127.0.0.2", host: "203.0.113.9", headers: []string{forwarded, "X-Forwarded-For: 127.0.0.9"}},
		{what: "a visitor the load balancer forwards, another name", from: "127.0.0.2", host: "other.test", headers: []string{forwarded, "X-Forwarded-For: 127.0.0.9"}},
		{what: "a peer that is not the load balancer", from: "127.0.0.3", host: "10.0.0.5", headers: []string{forwarded}},
		{what: "beside the liveness path", host: "203.0.113.9", path: "/unmask/healthz/../admin/", headers: []string{forwarded}},
		{what: "the admin UI", host: "203.0.113.9", path: "/unmask/admin/", headers: []string{forwarded}},
		{what: "the metrics", host: "203.0.113.9", path: "/unmask/metrics", headers: []string{forwarded}},
	}
	for i := range refused {
		refused[i].want = "refused"
	}
	visitor := ask{what: "a visitor the load balancer forwards", from: "127.0.0.2", host: "example.test", headers: []string{forwarded, "X-Forwarded-For: 127.0.0.9"}, want: "site"}

	custom := settings.GatewayHostnames{Mode: settings.GatewayHostsCustom, Names: listed}
	for _, layout := range []string{"http", "http, https"} {
		run := func(name string, hosts settings.GatewayHostnames, asks []ask, edit ...func(*settings.Settings)) {
			t.Run(name+" ("+layout+")", func(t *testing.T) {
				g := startGateway(t, hosts, layout, edit...)
				for _, a := range asks {
					a.from, a.path = cmp.Or(a.from, "127.0.0.1"), cmp.Or(a.path, "/")
					before := g.answered()
					got, raw := g.ask(t, a.from, a.host, a.path, a.headers...)
					if got != a.want {
						t.Errorf("%s: Host %q %s %q: answered %q, want %q\n%.300s", a.what, a.host, a.path, a.headers, got, a.want, raw)
					}
					if a.want != "refused" {
						continue
					}
					if n := g.answered(); n != before {
						t.Errorf("%s: Host %q %s %q: a refused request reached the site or the daemon", a.what, a.host, a.path, a.headers)
					}
					// Whoever asks by an address, or by a name of their own, is
					// not told which names there are.
					if s := strings.ToLower(raw); strings.Contains(s, "example.test") && !strings.Contains(a.host, "example.test") || strings.Contains(s, "wild.test") && a.host != "wild.test" {
						t.Errorf("%s: Host %q: the refusal names a listed hostname:\n%s", a.what, a.host, raw)
					}
				}
				if log := g.errorLog(); strings.Contains(log, "[warn]") || strings.Contains(log, "[error]") {
					t.Errorf("nginx warns:\n%s", log)
				}
			})
		}
		run("a list", custom, slices.Concat(names("https", "site", on...), names("refused", "refused", off...), names("https", "refused", bare...),
			checks, refused, []ask{visitor}))
		// "Any hostname" is what it was: every name of either kind, and none.
		anyHost := slices.Concat(names("https", "site", on...), names("https", "site", off...), names("https", "site", bare...), checks)
		run("any hostname", settings.GatewayHostnames{Mode: settings.GatewayHostsAll}, anyHost)
		// So is a list whose upgrade has not been reviewed.
		run("a list that waits for the review", custom, anyHost, func(s *settings.Settings) {
			s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
		})
	}

	// With the redirect to https off there is nothing to leave a request for
	// no name to: it would be served.
	t.Run("a list and no redirect", func(t *testing.T) {
		g := startGateway(t, custom, "http", func(s *settings.Settings) { s.Nginx.HTTPSRedirect = false })
		for _, a := range slices.Concat(names("site", "site", on...), names("refused", "refused", off...), names("refused", "refused", bare...), []ask{
			{what: "a health checker by address", host: "10.0.0.5", headers: []string{checker}, want: "site"},
			{what: "the trusted load balancer's own request, by address", from: "127.0.0.2", host: "10.0.0.5", want: "site"},
			{what: "the liveness path", host: "10.0.0.5", path: "/unmask/healthz", want: "daemon"},
			{what: "a certificate's token, another name", host: "mail.test", path: "/.well-known/acme-challenge/x", want: "site"},
		}) {
			if got, raw := g.ask(t, cmp.Or(a.from, "127.0.0.1"), a.host, cmp.Or(a.path, "/"), a.headers...); got != a.want {
				t.Errorf("%s: Host %q %s %q: answered %q, want %q\n%.300s", a.what, a.host, a.path, a.headers, got, a.want, raw)
			}
		}
	})

	// A refused request in the log the daemon counts by: answered here, and
	// so no request the site let through unchecked (why= empty), and no
	// challenge (fc=0).
	t.Run("the log line", func(t *testing.T) {
		g := startGateway(t, custom, "http")
		g.ask(t, "127.0.0.1", "other.test", "/a?b=c", forwarded)
		g.ask(t, "127.0.0.1", "example.test", "/a?b=c")
		lines := g.logLines(t, 2)
		for i, st := range []string{"421", "301"} {
			for _, want := range []string{" fc=0 ", " bp=1 ", " why= ", " lp= ", " st=" + st + " "} {
				if !strings.Contains(lines[i], want) {
					t.Errorf("line %d lacks %q: %s", i+1, want, lines[i])
				}
			}
		}
	})

	// :443 refuses a name at the handshake, by SNI.  A connection made for a
	// listed name can still ask for another one: that request is refused as
	// on :80, and not answered by nginx's own page.
	t.Run("https", func(t *testing.T) {
		if v := testNginxCode(t); v < 1019004 {
			t.Skip("ssl_reject_handshake is from nginx 1.19.4")
		}
		g := startGateway(t, custom, "http, https")
		for _, c := range []struct{ sni, host, want string }{
			{"example.test", "example.test", "site"},
			{"example.test", "EXAMPLE.test:443", "site"},
			{"example.test", "other.test", "refused"},
			{"example.test", "203.0.113.9", "refused"},
			{"other.test", "example.test", "no handshake"},
			{"", "example.test", "no handshake"},
		} {
			if got, raw := g.askTLS(t, c.sni, c.host); got != c.want {
				t.Errorf("SNI %q, Host %q: %q, want %q\n%.300s", c.sni, c.host, got, c.want, raw)
			}
		}
		refusals := 0
		for _, l := range g.logLines(t, 4) {
			if strings.Contains(l, " st=421 ") {
				refusals++
				if !strings.Contains(l, " why= ") {
					t.Errorf("a refusal is logged as a request that was let in: %s", l)
				}
			}
		}
		if refusals != 2 {
			t.Errorf("%d refusals in the log, want 2", refusals)
		}
		// The two ports read the list alike: here nginx matches it itself, as
		// the servers' names, and on :80 the pattern made of it does.
		for _, h := range slices.Concat(on, off, bare) {
			if strings.ContainsAny(h, ":_") || h == "" || net.ParseIP(h) != nil || strings.HasSuffix(h, ".") {
				continue // no name a handshake carries
			}
			byTLS, _ := g.askTLS(t, h, h)
			plain, _ := g.ask(t, "127.0.0.1", h, "/", forwarded)
			if (byTLS == "site") != (plain == "site") {
				t.Errorf("%q: %q on :443, %q on :80", h, byTLS, plain)
			}
		}
	})
}

// TestNginxGatewayTakesAListOfAnyLength: the names go into the configuration
// as they are typed, and nginx reads no word longer than 4096 bytes, keeps
// server names in buckets of a fixed size and refuses a map that names a key
// twice.  A list that is long, holds long names or says one twice has to
// leave an nginx that starts.
func TestNginxGatewayTakesAListOfAnyLength(t *testing.T) {
	names := []string{"twice.test", "twice.test", "*.twice.test", ".twice.test", "~shop", "~", ".",
		strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + "." + strings.Repeat("c", 60) + ".example.test"}
	for i := 0; i < 400; i++ {
		names = append(names, fmt.Sprintf("site-number-%d.example.test", i))
	}
	g := startGateway(t, settings.GatewayHostnames{Mode: settings.GatewayHostsCustom, Names: strings.Join(names, " ")}, "http")
	for host, want := range map[string]string{
		"twice.test": "site", "a.twice.test": "site", "my-shop.example": "site", names[7]: "site",
		"site-number-0.example.test": "site", "site-number-399.example.test": "site",
		"site-number-400.example.test": "refused", "example.test": "refused", "other.test": "refused", "": "refused",
	} {
		if got, raw := g.ask(t, "127.0.0.1", host, "/", "X-Forwarded-Proto: https"); got != want {
			t.Errorf("Host %q: answered %q, want %q\n%.300s", host, got, want, raw)
		}
	}
}

// testNginxCode is the version of the nginx under test, as nginx counts it
// (1019004 for 1.19.4).
func testNginxCode(t *testing.T) int {
	t.Helper()
	bin := os.Getenv("UNMASK_TEST_NGINX")
	if bin == "" {
		t.Skip("UNMASK_TEST_NGINX is not set")
	}
	out, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, out)
	}
	_, version, ok := parseNginxDryRun(string(out))
	if !ok {
		t.Fatalf("no version in %q", out)
	}
	code, ok := nginxVersionCode(version)
	if !ok {
		t.Fatalf("no version in %q", version)
	}
	return code
}

// testGateway is an nginx that runs the gateway image's template.
type testGateway struct {
	dir, plain, tls string
	hits            chan string
}

// startGateway starts the nginx under test the way the gateway container
// does: the image's template for what the gateway listens on, included from
// nginx.conf, around the render of a config.yml with hosts as its hostnames.
// The template's fixed places -- /etc/unmask, the includes the image's
// scripts write into /etc/nginx, ports 80 and 443 -- are put into a directory
// and on ports of the test's own.
func startGateway(t *testing.T, hosts settings.GatewayHostnames, layout string, edit ...func(*settings.Settings)) *testGateway {
	t.Helper()
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	was := nginxCode.Load()
	nginxCode.Store(int64(testNginxCode(t)))
	t.Cleanup(func() { nginxCode.Store(was) })

	g := &testGateway{dir: t.TempDir(), hits: make(chan string, 4096)}
	stand := func(who string) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			g.hits <- who
			_, _ = io.WriteString(w, "answered by "+who)
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	site, daemon := stand("site"), stand("daemon")
	ports := freePorts(t, 2)
	g.plain, g.tls = fmt.Sprintf("127.0.0.1:%d", ports[0]), fmt.Sprintf("127.0.0.1:%d", ports[1])

	// Nobody is challenged: which names are answered is the question here.
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + siteSecret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" +
		"nginx:\n  https_redirect: true\n  bypass_ips: [\"127.0.0.0/8\"]\n" +
		"  https_redirect_exempt:\n    rules:\n      - type: path\n        pattern: \"^/lb-check$\"\n      - type: ua\n        pattern: \"^OurMonitor/\"\n" +
		"  trusted_lb_extra:\n    - id: lb\n      cidrs: [\"127.0.0.2/32\"]\n")
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	cert, key := selfSigned(t, g.dir)
	s.Gateway = settings.GatewayConfig{Hostnames: hosts, Upstream: site.URL, Listen: strings.Split(layout, ", "),
		Certificates: []settings.GatewayCertificate{{Mode: settings.GatewayTLSFiles, CertPath: cert, KeyPath: key}}}
	if err := s.Gateway.Validate(); err != nil {
		t.Fatalf("the gateway's settings: %v", err)
	}
	s.Nginx.UpstreamAddr = strings.TrimPrefix(daemon.URL, "http://")
	s.Nginx.OutputDir, s.Nginx.ConfPath = g.dir, filepath.Join(g.dir, "nginx.conf")
	for _, e := range edit {
		e(&s)
	}
	if err := Render(s, g.dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}

	template := "gateway.conf.template"
	if layout == "http" {
		template = "gateway-http.conf.template"
	}
	conf, err := os.ReadFile(filepath.Join("..", "..", "..", "docker", "nginx", template))
	if err != nil {
		t.Fatal(err)
	}
	swap := []string{
		"/etc/unmask/", g.dir + "/", "/etc/nginx/", g.dir + "/",
		"listen 80;", "listen " + g.plain + ";", "    listen [::]:80;\n", "",
		"listen 443 ssl", "listen " + g.tls + " ssl",
		"    http2 on;\n", "", // the nginx under test is built without it
	}
	if testNginxCode(t) < 1019004 {
		// The image's nginx is never as old as this: its :80 server is asked
		// here, beside a :443 without what such an nginx has no word for.
		swap = append(swap, "ssl_reject_handshake on;", "ssl_certificate "+cert+"; ssl_certificate_key "+key+";", " TLSv1.3;", ";")
	}
	place := strings.NewReplacer(swap...)
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(g.dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("gateway.conf", place.Replace(string(conf)))
	for _, name := range []string{"gateway-server.inc", "gateway-vhosts.inc", "gateway-location.inc"} {
		b, err := os.ReadFile(filepath.Join(g.dir, name))
		if err != nil {
			t.Fatal(err)
		}
		body := regexp.MustCompile(`(?m)^    listen \[::\]:443 .*\n`).ReplaceAllString(string(b), "")
		write(name, place.Replace(body))
	}
	// What gateway-includes.sh writes.
	write("unmask-resolver.inc", "")
	write("unmask-gateway-location.inc", "include "+g.dir+"/gateway-location.inc;\n")
	write("unmask-gateway-proxies.inc", "include "+g.dir+"/gateway-proxies.inc;\n")
	var b strings.Builder
	fmt.Fprintf(&b, "load_module %s;\ndaemon off;\nmaster_process off;\npid %s/nginx.pid;\nerror_log %s/error.log notice;\nevents { worker_connections 64; }\nhttp {\n", mod, g.dir, g.dir)
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		fmt.Fprintf(&b, "    %s_temp_path %s/tmp-%s;\n", p, g.dir, p)
	}
	fmt.Fprintf(&b, "    include %s/gateway.conf;\n    access_log %s/minimal.log unmask_minimal;\n}\n", g.dir, g.dir)
	write("nginx.conf", b.String())

	cmd := exec.Command(bin, "-p", g.dir, "-c", s.Nginx.ConfPath)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("nginx: %v", err)
	}
	gone := make(chan struct{})
	go func() { _ = cmd.Wait(); close(gone) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-gone
	})
	for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(50 * time.Millisecond) {
		if c, err := net.DialTimeout("tcp", g.plain, 200*time.Millisecond); err == nil {
			_ = c.Close()
			return g
		}
		over := time.Now().After(deadline)
		select {
		case <-gone:
			over = true
		default:
		}
		if over {
			// Stopped first: stderr is the process's to write until it is.
			_ = cmd.Process.Kill()
			<-gone
			t.Fatalf("nginx did not come up\nstderr: %.3000s\nerror.log: %.3000s", stderr.String(), g.errorLog())
		}
	}
}

// answered is how many requests the site and the daemon have had.
func (g *testGateway) answered() int { return len(g.hits) }

func (g *testGateway) errorLog() string {
	b, _ := os.ReadFile(filepath.Join(g.dir, "error.log"))
	return string(b)
}

// logLines waits for n lines of the access log: nginx writes one after the
// client has its answer.
func (g *testGateway) logLines(t *testing.T, n int) []string {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		b, _ := os.ReadFile(filepath.Join(g.dir, "minimal.log"))
		if lines := strings.Split(strings.TrimSpace(string(b)), "\n"); len(lines) >= n && lines[0] != "" {
			return lines
		} else if time.Now().After(deadline) {
			t.Fatalf("%d log lines, want %d:\n%s", len(lines), n, b)
		}
	}
}

// ask sends one GET to the plain port from the address from, with the Host
// header as given (none for "": HTTP/1.0 lets a request do without), and says
// who answered.
func (g *testGateway) ask(t *testing.T, from, host, path string, headers ...string) (who, raw string) {
	t.Helper()
	d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := d.Dial("tcp", g.plain)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return g.exchange(t, c, host, path, headers)
}

// askTLS is ask over TLS, with sni in the handshake ("" sends none).
func (g *testGateway) askTLS(t *testing.T, sni, host string) (who, raw string) {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", g.tls, &tls.Config{ServerName: sni, InsecureSkipVerify: true}) //nolint:gosec // a certificate made for this test
	if err != nil {
		return "no handshake", err.Error()
	}
	return g.exchange(t, c, host, "/", nil)
}

func (g *testGateway) exchange(t *testing.T, c net.Conn, host, path string, headers []string) (who, raw string) {
	t.Helper()
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req := "GET " + path + " HTTP/1.0\r\n"
	if host != "" {
		req += "Host: " + host + "\r\n"
	}
	ua := "User-Agent: Mozilla/5.0 test\r\n"
	for _, h := range headers {
		if strings.HasPrefix(h, "User-Agent:") {
			ua = ""
		}
		req += h + "\r\n"
	}
	if _, err := io.WriteString(c, req+ua+"\r\n"); err != nil {
		t.Fatalf("Host %q %s: %v", host, path, err)
	}
	b, _ := io.ReadAll(c)
	raw = string(b)
	head, body, _ := strings.Cut(raw, "\r\n\r\n")
	switch {
	case raw == "":
		return "closed", raw
	case strings.HasPrefix(head, "HTTP/1.1 421"):
		return "refused", raw
	case strings.HasPrefix(head, "HTTP/1.1 301") && strings.Contains(head, "\r\nLocation: https://"):
		return "https", raw
	case strings.HasPrefix(head, "HTTP/1.1 200") && strings.HasPrefix(body, "answered by "):
		return strings.TrimPrefix(body, "answered by "), raw
	}
	return head[:min(len(head), len("HTTP/1.1 200"))], raw
}

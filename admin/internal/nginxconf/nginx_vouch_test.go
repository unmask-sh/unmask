package nginxconf

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// aPass is the Cookie header of a visitor at from who has solved the challenge
// on test.local.
func aPass(t *testing.T, from string) string {
	t.Helper()
	return "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", from, "test.local", time.Now().Unix()) + "\r\n"
}

// TestNginxAsksAboutACredentialAtTheGate: a request that carries a signature
// (Web Bot Auth) or a token (Privacy Pass) goes the way of any other until the
// gate stops it, and the daemon is asked about it there, once, with the
// question whether to challenge it.  Held here, with protect.inc in a location
// and in the server block, as the README has it: what is verified reaches the
// site, by the address and the query it was sent with; what is not meets the
// challenge; a pass in hand is a pass, and nobody is asked; and with the daemon
// down the request is replayed like any other.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxAsksAboutACredentialAtTheGate(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	const (
		ua = "SomeAgent/1.0"
		// An address whose escapes and query must come back as they were.
		target = "/caf%C3%A9/a%3Fb?x=1&y=%26"
		site   = "200 SITE GET /caf\xc3\xa9/a?b x=1&y=%26"
		page   = "GET /unmask/challenge/ for " + target + ", 0 bytes"
	)
	cookie := aPass(t, "127.0.0.1")
	d := newAskedDaemon(t)
	second := freePorts(t, 1)[0]
	port, dir := nginxBeforeDaemon(t, bin, mod, on, twoGateSite(second), d.port())
	for server, at := range []int{port, second} {
		where := []string{"a location", "the server block"}[server]
		for _, v := range []struct{ what, hdr, want, asked string }{
			{"a signature, verified", goodSignature, site, page + ", signed?"},
			{"a signature, not verified", badSignature, "403 CHALLENGE", page + ", signed?"},
			{"a token, verified", goodToken, site, page + ", token?"},
			{"a token, not verified", badToken, "403 CHALLENGE", page + ", token?"},
			{"both", goodSignature + goodToken, site, page + ", signed,token?"},
			{"both, the token alone verified", badSignature + goodToken, site, page + ", signed,token?"},
			{"both, neither verified", badSignature + badToken, "403 CHALLENGE", page + ", signed,token?"},
			{"a signature, not verified, and a pass", badSignature + cookie, site, ""},
			{"a pass", cookie, site, ""},
			{"neither", "", "403 CHALLENGE", page},
			{"nginx's question, written by the visitor", "X-Unmask-Credential: signed\r\n", "403 CHALLENGE", page},
		} {
			if got := askNamed(t, at, "", target, "", "", ua, v.hdr); got != v.want {
				t.Errorf("protect.inc in %s, %s: answered %q, want %q", where, v.what, got, v.want)
			}
			if asked := d.take(); asked != v.asked {
				t.Errorf("protect.inc in %s, %s: the daemon was asked %q, want %q", where, v.what, asked, v.asked)
			}
		}
		for _, hdr := range []string{goodSignature, goodToken} {
			kind := map[string]string{goodSignature: "signed", goodToken: "token"}[hdr]
			// A site that hands every address to a script comes through the
			// server block a second time.  A token is good for one question,
			// and so is a signature that carries a nonce.
			if got, want := askNamed(t, at, "", "/app/x?y=1", "", "", ua, hdr), "200 SITE GET /front.php q=/app/x"; got != want {
				t.Errorf("protect.inc in %s, %s for a page a script makes: answered %q, want %q", where, kind, got, want)
			}
			if asked, want := d.take(), "GET /unmask/challenge/ for /app/x?y=1, 0 bytes, "+kind+"?"; asked != want {
				t.Errorf("protect.inc in %s, %s for a page a script makes: the daemon was asked %q, want %q", where, kind, asked, want)
			}
			// The challenge's own address has nothing to go on to.
			for _, own := range []string{"/unmask/challenge/", "/unmask/challenge/?_orig=/page", "/unmask/_deny/page", "/unmask/_rl/page", "/unmask/_ban/page"} {
				if got := askNamed(t, at, "", own, "", "", ua, hdr); got != "403 CHALLENGE" {
					t.Errorf("protect.inc in %s, %s for %s: answered %q", where, kind, own, got)
				}
				if asked := d.take(); strings.Contains(asked, "?,") || strings.HasSuffix(asked, "?") {
					t.Errorf("protect.inc in %s, %s for %s: the daemon was asked %q", where, kind, own, asked)
				}
			}
			// The admin's pages take a pass.
			if got := askNamed(t, at, "", "/unmask/admin/", "", "", ua, hdr); got != "403 CHALLENGE" {
				t.Errorf("protect.inc in %s, %s for the admin: answered %q", where, kind, got)
			}
			if asked, want := d.take(), "GET /unmask/challenge/ for /unmask/admin/, 0 bytes"; asked != want {
				t.Errorf("protect.inc in %s, %s for the admin: the daemon was asked %q, want %q", where, kind, asked, want)
			}
		}
	}
	d.Close()
	for server, at := range []int{port, second} {
		for _, hdr := range []string{goodSignature, badSignature, goodToken, ""} {
			if got := askNamed(t, at, "", target, "", "", ua, hdr); got != site {
				t.Errorf("protect.inc in %s, %.15q with the daemon down: answered %q, want %q", []string{"a location", "the server block"}[server], hdr, got, site)
			}
		}
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
		t.Errorf("nginx read a variable nothing had set:\n%s", log)
	}
}

// TestNginxTakesNoNoticeOfACredentialItIsToldNothingOf: where the daemon found no
// nginx to ask its version, what it renders has nothing of the two features
// (CredentialsOff), and a request that carries a signature or a token is a
// request without a pass.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTakesNoNoticeOfACredentialItIsToldNothingOf(t *testing.T) {
	bin, mod, _ := nginxFlows(t)
	nginxCode.Store(0) // nginxFlows puts it back
	d := newAskedDaemon(t)
	second := freePorts(t, 1)[0]
	port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: never\n"+credentialsOn, twoGateSite(second), d.port())
	for _, at := range []int{port, second} {
		for _, hdr := range []string{goodSignature, badSignature, goodToken, badToken, ""} {
			if got := askNamed(t, at, "", "/page?x=1", "", "", "SomeAgent/1.0", hdr); got != "403 CHALLENGE" {
				t.Errorf("%.15q: answered %q", hdr, got)
			}
			if asked, want := d.take(), "GET /unmask/challenge/ for /page?x=1, 0 bytes"; asked != want {
				t.Errorf("%.15q: the daemon was asked %q, want %q", hdr, asked, want)
			}
		}
	}
}

// TestNginxHoldsACredentialToTheRulesOfTheSite: what a site says itself of who
// may come in, and where, holds for a request with a signature or a token as it
// does for one without, whether the daemon verifies it or not.
//
// Until 0.1.64 nginx asked about a credential by a detour out of the server
// block, and the way back led to a location: a made-up one was a way past every
// rule the site had below server.inc in its server block, and into every
// location it had marked `internal`.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsACredentialToTheRulesOfTheSite(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	const (
		server, protect = "include DIR/server.inc;", "include DIR/protect.inc;"
		rule            = `if ($http_x_secret != "x") { return 403 "OWN RULE"; }`
		page            = "location / { try_files /none @site; }"
		inner           = `location /inner/ { internal; return 200 "INNER"; }`
	)
	type answers struct{ target, none, pass string }
	ownRule := []answers{{"/page", "403 OWN RULE", "403 OWN RULE"}}
	hidden := []answers{{"/inner/x", "404 ", "404 "}, {"/page", "403 CHALLENGE", "200 SITE /page"}}
	type form struct {
		what, body string
		want       []answers
	}
	forms := []form{
		{"a rule above server.inc", rule + server + protect + page, ownRule},
		{"a rule between server.inc and protect.inc", server + rule + protect + page, ownRule},
		{"a rule below protect.inc", server + protect + rule + page, ownRule},
		{"a rule below server.inc, the gate in the location", server + rule + "location / {" + protect + " try_files /none @site; }", ownRule},
		{"protect.inc above server.inc", protect + server + rule + page, ownRule},
		{"an internal location", server + protect + inner + page, hidden},
		{"an internal location, the gate in the others", server + inner + "location / {" + protect + " try_files /none @site; }", hidden},
		// The site's error page takes the request on, and the gate stops it
		// there.  Sent back to the address it asked for, a verified one would
		// be let into the location the visitor had been refused.
		{"an internal location, and an error page behind the gate", server + protect + inner + "error_page 404 = @app; location @app { try_files /none @site; }" + page,
			[]answers{{"/inner/x", "403 CHALLENGE", "200 SITE /inner/x"}, {"/page", "403 CHALLENGE", "200 SITE /page"}}},
		{"an internal location, and a gate on the error page alone", server + inner + "error_page 404 = @app; location @app {" + protect + " try_files /none @site; }" + page,
			[]answers{{"/inner/x", "403 CHALLENGE", "200 SITE /inner/x"}, {"/page", "200 SITE /page", "200 SITE /page"}}},
		// Where the site has nginx follow any number of error pages, a line in
		// the location keeps it at one (doctor, warnErrorPages); and where the
		// gate is behind an error page alone, a line lets a verified one in.
		{"an internal location that follows one error page, on a site that follows any", server + "recursive_error_pages on;" + protect +
			`location /inner/ { internal; recursive_error_pages off; return 200 "INNER"; } error_page 404 = @app; location @app { try_files /none @site; }` + page,
			[]answers{{"/inner/x", "403 CHALLENGE", "200 SITE /inner/x"}, {"/page", "403 CHALLENGE", "200 SITE /page"}}},
		{"a gate on a followed page alone", server + "location / { recursive_error_pages on; error_page 404 = @app; return 404; } location @app {" + protect + " try_files /none @site; }",
			[]answers{{"/page?x=1", "403 CHALLENGE", "200 SITE /page x=1"}}},
		// A page of the site's own that nginx goes on to is open to it, and to
		// a verified request as well.
		{"a gate on what the site hands every address to", server + "location / { try_files /none /app.php?q=$uri; } location = /app.php { internal; " + protect + " try_files /none @site; }",
			[]answers{{"/page?x=1", "403 CHALLENGE", "200 SITE /app.php q=/page"}, {"/app.php", "404 ", "404 "}}},
		{"a gate on an error page with an address", server + "error_page 404 /missing.html; location / { return 404; } location = /missing.html { internal; " + protect + " try_files /none @site; }",
			[]answers{{"/page?x=1", "404 CHALLENGE", "404 SITE /missing.html"}}},
		{"an address changed above server.inc", "rewrite ^/old/(.*)$ /new/$1; rewrite ^/new/(.*)$ /new/new/$1;" + server + protect + page,
			[]answers{{"/old/a?x=1", "403 CHALLENGE", "200 SITE /new/new/a x=1"}}},
	}
	if withAuthRequest() {
		// The sign-on is asked ahead of the gate here, and its question comes
		// through server.inc as well, with the variables of the request it is
		// for: the way back is that request's.
		forms = append(forms, form{"a sign-on, and the gate behind it", server + "location = /sso { internal; return 204; } location / { auth_request /sso; try_files /none @app; } location @app {" + protect + " try_files /none @site; }",
			[]answers{{"/page?x=1", "403 CHALLENGE", "200 SITE /page x=1"}}})
	}
	ports := freePorts(t, len(forms))
	servers := make([]string, len(forms))
	for i, f := range forms {
		servers[i] = fmt.Sprintf("    server {\n        listen 127.0.0.1:%d;\n        server_name test.local;\n        %s\n        location @site { return 200 \"SITE $uri $args\"; }\n", ports[i], f.body)
	}
	d := newAskedDaemon(t)
	_, dir := nginxBeforeDaemon(t, bin, mod, on, "    }\n"+strings.Join(servers, "    }\n"), d.port())
	cookie := aPass(t, "127.0.0.1")
	for i, f := range forms {
		for _, want := range f.want {
			ask := func(hdr string) string {
				t.Helper()
				// From an address for each form, so that none runs into unmask's
				// own limit; a pass is good for the one it was made for.
				from := fmt.Sprintf("127.0.1.%d", i+1)
				if hdr == cookie {
					from = "127.0.0.1"
				}
				return askNamed(t, ports[i], "", want.target, from, "", "SomeAgent/1.0", hdr)
			}
			if none, pass := ask(""), ask(cookie); !strings.HasPrefix(none, want.none) || !strings.HasPrefix(pass, want.pass) {
				t.Fatalf("%s, %s: answered %.50q, and %.50q with a pass; want %q and %q", f.what, want.target, none, pass, want.none, want.pass)
			}
			for _, bad := range []string{badSignature, badToken} {
				if got := ask(bad); !strings.HasPrefix(got, want.none) {
					t.Errorf("%s, %s, %.15q made up: answered %.50q, want %q", f.what, want.target, bad, got, want.none)
				}
			}
			verified := want.pass
			if strings.Contains(f.what, "error page") && want.target == "/inner/x" {
				// Nor to the page a pass holder gets: nginx cannot tell this
				// from the request it must not let in.
				verified = "403 "
			}
			for _, good := range []string{goodSignature, goodToken} {
				if got := ask(good); !strings.HasPrefix(got, verified) || strings.Contains(got, "INNER") {
					t.Errorf("%s, %s, %.15q verified: answered %.50q, want %q", f.what, want.target, good, got, verified)
				}
			}
		}
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
		t.Errorf("nginx read a variable nothing had set:\n%s", log)
	}
}

// TestNginxHoldsACredentialToTheLimitsOfTheSite: a limit the site keeps in its
// server block counts a request with a signature or a token as it does any
// other: over it, each is answered the same, and nobody is asked.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsACredentialToTheLimitsOfTheSite(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	d := newAskedDaemon(t)
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		arrived <- struct{}{}
		<-release
	}))
	defer slow.Close()
	let := sync.OnceFunc(func() { close(release) })
	defer let()
	ports, gates := freePorts(t, 2), []string{"include DIR/protect.inc;", ""}
	where := []string{"the server block", "a location"}
	servers := make([]string, len(ports))
	for i, p := range ports {
		servers[i] = fmt.Sprintf(`
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        limit_conn own 1;
        include DIR/server.inc;
        %s
        location / { %s try_files /__no_such_file__ @site; }
        location @site { return 200 "SITE"; }
        location /slow/ { proxy_pass http://%s; }
`, p, gates[i], gates[1-i], slow.Listener.Addr())
	}
	nginxBeforeDaemon(t, bin, mod, on, "    }\n    limit_conn_zone $server_port zone=own:1m;\n"+strings.Join(servers, "    }\n"), d.port())
	var held []net.Conn
	for _, p := range ports {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET /slow/ HTTP/1.0\r\nHost: test.local\r\nUser-Agent: SomeAgent/1.0\r\n%s\r\n", aPass(t, "127.0.0.1"))
		select {
		case <-arrived:
		case <-time.After(10 * time.Second):
			t.Fatal("the request that holds the connection did not get through")
		}
		held = append(held, c)
	}
	for i, p := range ports {
		for _, hdr := range []string{"", goodSignature, badSignature, goodToken, badToken} {
			if got := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", hdr); !strings.HasPrefix(got, "503 ") {
				t.Errorf("protect.inc in %s, over the site's limit, %.45q: answered %.40q, want the limit's 503", where[i], hdr, got)
			}
			if asked := d.take(); asked != "" {
				t.Errorf("protect.inc in %s, over the site's limit, %.45q: the daemon was asked %q", where[i], hdr, asked)
			}
		}
	}
	let()
	for _, c := range held {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		_, _ = io.Copy(io.Discard, c)
	}
	for i, p := range ports {
		for hdr, want := range map[string]string{goodSignature: "200 SITE", badSignature: "403 CHALLENGE", goodToken: "200 SITE", badToken: "403 CHALLENGE"} {
			if got := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", hdr); got != want {
				t.Errorf("protect.inc in %s, under the limit again, %.45q: answered %q, want %q", where[i], hdr, got, want)
			}
		}
	}
}

// TestNginxHoldsACredentialToTheRulesOfUnmask: who is banned, denied for the
// whole server by a rule (a UA filter, a country, an ASN) or over unmask's own
// limit is answered so with a signature or a token as without one, and nobody
// is asked about it.  Nor is anybody on a site in monitor mode, which stops no
// one.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsACredentialToTheRulesOfUnmask(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	const banned = "127.0.0.2"
	// Each request below from an address of its own: a limit in the server block
	// is there for unmask's own pages as well, and on an nginx before 1.17.6
	// answers for them by itself.
	from := func(what, server, hdr int) string { return fmt.Sprintf("127.0.%d.%d", 10*what+server, hdr+1) }
	var bans strings.Builder
	fmt.Fprintf(&bans, "%s||manual|deny\n", banned)
	for server := range 2 {
		for hdr := range 6 {
			fmt.Fprintf(&bans, "%s||manual|deny\n", from(1, server, hdr))
		}
	}
	banFile := filepath.Join(t.TempDir(), "banned.txt")
	if err := os.WriteFile(banFile, []byte(bans.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	rules := on + "  honeypot:\n    ban_file_path: " + banFile +
		"\n  challenge_targets:\n    extra: [\"contains:DeniedBot\"]\n    extra_action: [deny]\n"
	headers := []string{goodSignature, goodToken, goodSignature + goodToken, badSignature, badToken, ""}
	d := newAskedDaemon(t)
	second := freePorts(t, 1)[0]
	port, _ := nginxBeforeDaemon(t, bin, mod, rules+"rate_limit:\n  default:\n    requests_per_min: 1\n    burst: 1\n", twoGateSite(second), d.port())
	for server, at := range []int{port, second} {
		where := []string{"a location", "the server block"}[server]
		for i, hdr := range headers {
			over := from(3, server, i)
			for range 5 {
				askNamed(t, at, "", "/page?x=1", over, "", "SomeAgent/1.0", "")
			}
			d.take()
			for _, v := range []struct{ what, from, ua, asked string }{
				{"banned", from(1, server, i), "SomeAgent/1.0", "GET /unmask/_ban/page for /page?x=1, 0 bytes"},
				{"denied", from(2, server, i), "DeniedBot/1.0", "GET /unmask/_deny/page for /page?x=1, 0 bytes"},
				{"over the limit", over, "SomeAgent/1.0", "GET /unmask/_rl/page for /page?x=1, 0 bytes"},
			} {
				if got := askNamed(t, at, "", "/page?x=1", v.from, "", v.ua, hdr); got != "403 CHALLENGE" {
					t.Errorf("protect.inc in %s, %s, %.45q: answered %q", where, v.what, hdr, got)
				}
				if asked := d.take(); asked != v.asked {
					t.Errorf("protect.inc in %s, %s, %.45q: the daemon was asked %q, want %q", where, v.what, hdr, asked, v.asked)
				}
			}
		}
	}

	second = freePorts(t, 1)[0]
	port, _ = nginxBeforeDaemon(t, bin, mod, rules+"challenge:\n  default:\n    observe_only: true\n", twoGateSite(second), d.port())
	for server, at := range []int{port, second} {
		for _, hdr := range headers {
			for from, ua := range map[string]string{banned: "SomeAgent/1.0", "127.0.0.1": "DeniedBot/1.0", "127.0.0.3": "SomeAgent/1.0"} {
				if got := askNamed(t, at, "", "/page?x=1", from, "", ua, hdr); got != "200 SITE GET /page x=1" {
					t.Errorf("monitor mode, protect.inc in %s, %s from %s, %.45q: answered %q", []string{"a location", "the server block"}[server], ua, from, hdr, got)
				}
				if asked := d.take(); asked != "" {
					t.Errorf("monitor mode, protect.inc in %s, %s from %s, %.45q: the daemon was asked %q", []string{"a location", "the server block"}[server], ua, from, hdr, asked)
				}
			}
		}
	}
}

// TestNginxHoldsACredentialToWhoTheSiteLetsIn: what a site writes in its server
// block about who may come in holds for the challenge as well, and so for the
// question: where a visitor without a pass is not shown the challenge, a
// credential changes nothing.  A sign-on asked for by auth_request is not among
// it (server.inc turns it off for the challenge): it is asked in the location
// the request goes to, about a verified request as about a pass holder.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsACredentialToWhoTheSiteLetsIn(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	const (
		password = `auth_basic "x"; auth_basic_user_file /dev/null;`
		signOn   = "auth_request /sso; location = /sso { internal; return 204; }"
		signOff  = "auth_request /sso; location = /sso { internal; return 401; }"
	)
	forms := []struct{ server, location, none, verified string }{
		{"deny all;", "allow all;", "403 ", "403 "},
		{password, "auth_basic off;", "401 ", "401 "},
		{"satisfy any; allow all; " + password, "", "403 CHALLENGE", "200 SITE"},
		{signOn, "", "403 CHALLENGE", "200 SITE"},
		{signOff, "", "403 CHALLENGE", "401 "},
		{signOff, "auth_request off;", "403 CHALLENGE", "200 SITE"},
	}
	if !withAuthRequest() {
		forms = forms[:3]
	}
	ports, gates := freePorts(t, 2*len(forms)), []string{"include DIR/protect.inc;", ""}
	servers := make([]string, len(ports)) // each with protect.inc in the server block, and in the location
	for i, p := range ports {
		servers[i] = fmt.Sprintf(`
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        %s
        include DIR/server.inc;
        %s
        location / { %s %s try_files /__no_such_file__ @site; }
        location @site { %s return 200 "SITE $uri $args"; }
`, p, forms[i/2].server, gates[i%2], gates[1-i%2], forms[i/2].location, forms[i/2].location)
	}
	d := newAskedDaemon(t)
	_, dir := nginxBeforeDaemon(t, bin, mod, on, "    }\n"+strings.Join(servers, "    }\n"), d.port())
	for i, p := range ports {
		f, where := forms[i/2], []string{"it as well", "the location"}[i%2]
		for _, v := range []struct{ hdr, want string }{
			{"", f.none}, {badSignature, f.none}, {badToken, f.none}, {goodSignature, f.verified}, {goodToken, f.verified},
		} {
			from := fmt.Sprintf("127.0.1.%d", i+1) // each its own, for unmask's own limit
			if got := askNamed(t, p, "", "/page%3Fa?x=1", from, "", "SomeAgent/1.0", v.hdr); !strings.HasPrefix(got, v.want) || strings.HasPrefix(got, "200 ") && got != "200 SITE /page?a x=1" {
				t.Errorf("%q in the server block, protect.inc in %s, %.45q: answered %.40q, want %q; asked %q", f.server, where, v.hdr, got, v.want, d.take())
			}
		}
	}
	if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
		t.Errorf("nginx read a variable nothing had set:\n%s", log)
	}
}

// TestNginxHandsOnAVerifiedUploadWhole: the body of a verified request has been
// to the daemon by the time the site gets it, and gets there whole, whatever the
// site says to its own backend about bodies and about X-Accel-Redirect.  The
// site's answer goes out as it is.  An upload over the 4 MB the daemon takes is
// asked about without its body, and so not as one that carries anything: it
// meets the challenge.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHandsOnAVerifiedUploadWhole(t *testing.T) {
	bin, mod, on := credentialNginx(t)
	if on == "" {
		return
	}
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.New()
		n, err := io.Copy(sum, r.Body)
		w.Header().Set("Content-Type", "image/x-test")
		w.Header().Set("Cache-Control", "max-age=7")
		w.Header().Set("Expires", "Thu, 01 Jan 2037 00:00:00 GMT")
		fmt.Fprintf(w, "%s %s %d %x %v", r.Method, r.URL.RequestURI(), n, sum.Sum(nil), err)
	}))
	defer site.Close()
	d := newAskedDaemon(t)
	port, _ := nginxBeforeDaemon(t, bin, mod, on, fmt.Sprintf(`
        proxy_request_buffering off;
        proxy_ignore_headers X-Accel-Redirect;
        proxy_http_version 1.1;
        client_max_body_size 50m;
        location /up/ { include DIR/protect.inc; proxy_pass http://%s; }
`, site.Listener.Addr()), d.port())
	const target = "/up/a?x=1"
	for _, size := range []int{0, 10, 20 << 10, 300 << 10, 3 << 20} {
		for _, chunked := range []bool{false, true} {
			want := fmt.Sprintf("200 POST %s %d %x <nil>", target, size, sha256.Sum256([]byte(strings.Repeat("a", size))))
			for _, hdr := range []string{goodSignature, goodToken} {
				if got := sendUpload(t, port, target, size, hdr, chunked); got != want {
					t.Errorf("%d bytes, chunked %v, %.15q: answered %.90q, want %.90q", size, chunked, hdr, got, want)
				}
				if asked := d.take(); !strings.HasPrefix(asked, fmt.Sprintf("POST /unmask/challenge/ for %s, %d bytes, ", target, size)) || strings.Contains(asked, ";") {
					t.Errorf("%d bytes, chunked %v, %.15q: the daemon was asked %q", size, chunked, hdr, asked)
				}
			}
		}
	}
	const large = 5 << 20
	for _, hdr := range []string{goodSignature, goodToken, ""} {
		if got := sendUpload(t, port, target, large, hdr, false); got != "403 CHALLENGE" {
			t.Errorf("%d bytes, %.15q: answered %.60q, want the challenge", large, hdr, got)
		}
		if asked, want := d.take(), "POST /unmask/challenge/ for "+target+", 0 bytes"; asked != want {
			t.Errorf("%d bytes, %.15q: the daemon was asked %q, want %q", large, hdr, asked, want)
		}
	}

	// What the daemon says to nginx stays between the two.
	for _, hdr := range []string{goodSignature, goodToken} {
		req, err := http.NewRequest(http.MethodGet, "http://127.0.0.1:"+strconv.Itoa(port)+target, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "test.local"
		for _, line := range strings.Split(strings.TrimSpace(hdr), "\r\n") {
			name, value, _ := strings.Cut(line, ": ")
			req.Header.Set(name, value)
		}
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header; resp.StatusCode != 200 || got.Get("Content-Type") != "image/x-test" || got.Get("Cache-Control") != "max-age=7" ||
			got.Get("Expires") != "Thu, 01 Jan 2037 00:00:00 GMT" || got.Get("X-Accel-Redirect") != "" || got.Get("Location") != "" {
			t.Errorf("%.15q: answered %d %v, want the site's own headers", hdr, resp.StatusCode, got)
		}
	}
}

// twoGateSite: more of nginxBeforeDaemon's server -- a location the operator
// left without the gate, and one that hands what it has no file for to a script
// whose location has it -- and a second server at port with protect.inc in the
// server block.  The braces end where the helper goes on.
func twoGateSite(port int) string {
	return fmt.Sprintf(`
        location /open/ { return 200 "SITE"; }
        location /app/ { try_files /__no_such_file__ /front.php?q=$uri; }
        location = /front.php { include DIR/protect.inc; try_files /__no_such_file__ @site; }
    }
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        include DIR/server.inc;
        include DIR/protect.inc;
        error_page 404 = @app;
        location / { try_files /__no_such_file__ @site; }
        location @app { try_files /__no_such_file__ @site; }
        location /app/ { try_files /__no_such_file__ /front.php?q=$uri; }
        location @site { return 200 "SITE $request_method $uri $args"; }
`, port)
}

// askNamed sends one request for target and returns "<status> <body>"; "" for
// the method, the address it comes from and the host is GET, 127.0.0.1 and
// test.local.
func askNamed(t *testing.T, port int, method, target, from, host, ua, hdr string) string {
	t.Helper()
	or := func(s, def string) string {
		if s == "" {
			return def
		}
		return s
	}
	method = or(method, "GET")
	dialer := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(or(from, "127.0.0.1"))}}
	c, err := dialer.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
	if err != nil {
		t.Fatalf("%s %s: %v", method, target, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	body := ""
	if method != "GET" {
		body = "name=a"
	}
	// HTTP/1.0: an answer without chunks.
	fmt.Fprintf(c, "%s %s HTTP/1.0\r\nHost: %s\r\nUser-Agent: %s\r\n%sContent-Length: %d\r\n\r\n%s", method, target, or(host, "test.local"), ua, hdr, len(body), body)
	raw, _ := io.ReadAll(c)
	head, rest, ok := strings.Cut(string(raw), "\r\n\r\n")
	if !ok || len(head) < len("HTTP/1.1 200") {
		t.Fatalf("%s %s: nginx answered %q", method, target, raw)
	}
	return head[len("HTTP/1.1 "):len("HTTP/1.1 200")] + " " + strings.TrimSpace(rest)
}

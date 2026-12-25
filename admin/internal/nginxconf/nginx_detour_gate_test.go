package nginxconf

import (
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

// TestNginxJudgesADetouredRequestAtAServerWideGate: nginx asks the daemon about
// a signature (Web Bot Auth) or a token (Privacy Pass) by a detour out of the
// server block, and comes back to a location.  With protect.inc in the server
// block, as the README has it, there was then no gate to come back to:
//
//   - before nginx 1.17.6 (the classic flow) whoever sent the header reached the
//     site, whatever was in it: the question about it was itself sent to the
//     challenge, never to the daemon, and the request went on;
//   - after it the challenge had been settled before the answer came, and a
//     verified agent got the page all the same.
//
// Held here, with protect.inc in the server block and in a location: what is
// verified reaches the site, what is not meets the challenge, a pass in hand
// is a pass, the daemon is asked once at most, and with the daemon down the
// request is replayed to the address it was for.  And a visitor's own request
// for an address like the one nginx asks at is judged as any other.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxJudgesADetouredRequestAtAServerWideGate(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	if nginxCode.Load() < 1_011_007 {
		// See TestNginxVerifiesAnUploadOfAnySize.
		t.Log("nginx before 1.11.7 takes neither a signature nor a token")
		return
	}
	const (
		signed = "Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n"
		forged = "Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n"
		token  = "Authorization: PrivateToken token=good\r\n"
		fake   = "Authorization: PrivateToken token=bad\r\n"
		ua     = "SomeAgent/1.0"
		// An address whose escapes and query must come back as they were.
		target = "/caf%C3%A9/a%3Fb?x=1&y=%26"
		site   = "200 SITE GET /caf\xc3\xa9/a?b x=1&y=%26"
	)
	cookie := "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix()) + "\r\n"
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			d := newAskedDaemon(t)
			second := freePorts(t, 1)[0]
			port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n",
				twoGateSite(second), d.port())
			const check, page = "GET /unmask/api/check for " + target + ", 0 bytes", "GET /unmask/challenge/ for " + target + ", 0 bytes"
			for server, at := range []int{port, second} {
				where := []string{"a location", "the server block"}[server]
				for _, v := range []struct{ what, hdr, want, asked string }{
					{"a signature, verified", signed, site, check},
					{"a signature, not verified", forged, "403 CHALLENGE", check + "; " + page},
					{"a token, verified", token, site, check},
					{"a token, not verified", fake, "403 CHALLENGE", check + "; " + page},
					{"a signature, not verified, and a pass", forged + cookie, site, ""},
					{"a pass", cookie, site, ""},
					{"neither", "", "403 CHALLENGE", page},
				} {
					if got := askNamed(t, at, "", target, "", "", ua, v.hdr); got != v.want {
						t.Errorf("protect.inc in %s, %s: answered %q, want %q", where, v.what, got, v.want)
					}
					if asked := d.take(); asked != v.asked {
						t.Errorf("protect.inc in %s, %s: the daemon was asked %q, want %q", where, v.what, asked, v.asked)
					}
				}
				// A site that hands every address to a script comes through the
				// server block a second time.  A token is good for one question,
				// and so is a signature that carries a nonce.
				for _, hdr := range []string{signed, token} {
					if got, want := askNamed(t, at, "", "/app/x?y=1", "", "", ua, hdr), "200 SITE GET /front.php q=/app/x"; got != want {
						t.Errorf("protect.inc in %s, %.9s for a page a script makes: answered %q, want %q", where, hdr, got, want)
					}
					if asked, want := d.take(), "GET /unmask/api/check for /app/x?y=1, 0 bytes"; asked != want {
						t.Errorf("protect.inc in %s, %.9s for a page a script makes: the daemon was asked %q, want %q", where, hdr, asked, want)
					}
				}
				// nginx's own two addresses are not there for a visitor, and the
				// second server hands what is not there to the site.
				own := []string{"404 ", "403 CHALLENGE"}[server]
				for uri, want := range map[string]string{
					"/_unmask/page":               "403 CHALLENGE",
					"/_unmask/_signed_verify/":    "403 CHALLENGE",
					"/_unmask/_signed_verify%0A":  "403 CHALLENGE",
					"/_unmask/_pat_verify%0A?x=1": "403 CHALLENGE",
					"/_unmask/_signed_verify":     own,
					"/_unmask/_pat_verify?x=1":    own,
					"/%5Funmask/_pat_verify":      own,
				} {
					for _, hdr := range []string{"", signed, token} {
						if got := askNamed(t, at, "", uri, "", "", ua, hdr); !strings.HasPrefix(got, want) {
							t.Errorf("protect.inc in %s, %s asked for by a visitor (%.9s): answered %q, want %q", where, uri, hdr, got, want)
						}
					}
				}
				d.take()
			}
			d.Close()
			for server, at := range []int{port, second} {
				for _, hdr := range []string{signed, token} {
					if got := askNamed(t, at, "", target, "", "", ua, hdr); got != site {
						t.Errorf("protect.inc in %s, %q with the daemon down: answered %q, want %q", []string{"a location", "the server block"}[server], hdr[:9], got, site)
					}
				}
			}
			if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); strings.Contains(string(log), "uninitialized") {
				t.Errorf("nginx read a variable nothing had set:\n%s", log)
			}
		})
	}
}

// TestNginxHoldsASignedRequestToALimitOfTheSite: a limit the site keeps in the
// server block counts in the detour's location too, and nginx asks it once per
// request.  Its 503, or a 403 of the site's own, was taken for the daemon's word
// and the request sent on to the page: a made-up signature was a way past the
// limit, and past the gate as well with protect.inc in the server block, where
// nobody had asked yet.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxHoldsASignedRequestToALimitOfTheSite(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	if nginxCode.Load() < 1_011_007 {
		// See TestNginxVerifiesAnUploadOfAnySize.
		t.Log("nginx before 1.11.7 takes neither a signature nor a token")
		return
	}
	const (
		good  = "Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n"
		bad   = "Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n"
		token = "Authorization: PrivateToken token=bad\r\n"
	)
	cookie := "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix()) + "\r\n"
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			d := newAskedDaemon(t)
			arrived, release := make(chan struct{}, 1), make(chan struct{})
			slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				arrived <- struct{}{}
				<-release
			}))
			defer slow.Close()
			let := sync.OnceFunc(func() { close(release) })
			defer let()
			ports, gates := freePorts(t, 3), []string{"include DIR/protect.inc;", ""}
			rated := ports[2]
			ports = ports[:2]
			servers := make([]string, len(ports)) // protect.inc in the server block, and in the location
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
			// A rate, refused with a status of the site's own that is one of the daemon's too.
			servers = append(servers, fmt.Sprintf(`
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        limit_req zone=ownrate;
        limit_req_status 403;
        include DIR/server.inc;
        location / { %s try_files /__no_such_file__ @site; }
        location @site { return 200 "SITE"; }
`, rated, gates[0]))
			more := "    }\n    limit_conn_zone $server_port zone=own:1m;\n    limit_req_zone $server_port zone=ownrate:1m rate=1r/m;\n" + strings.Join(servers, "    }\n")
			nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n", more, d.port())
			var held []net.Conn
			for _, p := range ports {
				c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(p), 5*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				defer c.Close()
				fmt.Fprintf(c, "GET /slow/ HTTP/1.0\r\nHost: test.local\r\nUser-Agent: SomeAgent/1.0\r\n%s\r\n", cookie)
				select {
				case <-arrived:
				case <-time.After(10 * time.Second):
					t.Fatal("the request that holds the connection did not get through")
				}
				held = append(held, c)
			}
			for i, p := range ports {
				for _, hdr := range []string{good, bad, token} {
					if got := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", hdr); !strings.HasPrefix(got, "429 ") {
						t.Errorf("protect.inc in %s, over the site's limit, %.45q: answered %.40q, want a 429", []string{"the server block", "a location"}[i], hdr, got)
					}
				}
			}
			let()
			for _, c := range held {
				_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
				_, _ = io.Copy(io.Discard, c)
			}
			for i, p := range ports {
				for hdr, want := range map[string]string{good: "200 SITE", bad: "403 CHALLENGE", token: "403 CHALLENGE"} {
					if got := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", hdr); got != want {
						t.Errorf("protect.inc in %s, under the limit again, %.45q: answered %q, want %q", []string{"the server block", "a location"}[i], hdr, got, want)
					}
				}
			}
			for i, want := range []string{"403 CHALLENGE", "429 ", "429 "} {
				if got := askNamed(t, rated, "", "/page", "", "", "SomeAgent/1.0", []string{bad, bad, good}[i]); !strings.HasPrefix(got, want) {
					t.Errorf("request %d at one a minute: answered %.40q, want %q", i+1, got, want)
				}
			}
		})
	}
}

// TestNginxAsksAboutASignatureWhateverTheSiteAsksItself: what a site writes in
// its server block about who may come in counts in the detour's location too.
// Refused there, or let in by one rule of several, the request went on without
// the daemon having been asked: an agent whose signature is good was
// challenged, and with protect.inc in the server block a made-up signature was
// a way past it to every location that has rules of its own.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxAsksAboutASignatureWhateverTheSiteAsksItself(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	if nginxCode.Load() < 1_011_007 {
		// See TestNginxVerifiesAnUploadOfAnySize.
		t.Log("nginx before 1.11.7 takes neither a signature nor a token")
		return
	}
	rules := []struct{ server, location string }{
		{"deny all;", "allow all;"},
		{`auth_basic "x"; auth_basic_user_file /dev/null;`, "auth_basic off;"},
		{`satisfy any; allow all; auth_basic "x"; auth_basic_user_file /dev/null;`, ""},
		{"limit_conn own 1; limit_conn_status 403;", ""},
	}
	for _, flow := range flows {
		t.Run("rate_compose_mode="+flow, func(t *testing.T) {
			d := newAskedDaemon(t)
			ports, gates := freePorts(t, 2*len(rules)), []string{"include DIR/protect.inc;", ""}
			servers := make([]string, len(ports)) // each rule with protect.inc in the server block, and in the location
			for i, p := range ports {
				servers[i] = fmt.Sprintf(`
    server {
        listen 127.0.0.1:%d;
        server_name test.local;
        %s
        include DIR/server.inc;
        %s
        location / { %s %s try_files /__no_such_file__ @site; }
        location @site { return 200 "SITE"; }
`, p, rules[i/2].server, gates[i%2], gates[1-i%2], rules[i/2].location)
			}
			more := "    }\n    limit_conn_zone $server_port zone=own:1m;\n" + strings.Join(servers, "    }\n")
			nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+
				"  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n", more, d.port())
			for i, p := range ports {
				where := fmt.Sprintf("%q in the server block, protect.inc in %s", rules[i/2].server, []string{"it as well", "the location"}[i%2])
				// What the site asks holds for the page of the challenge too, so
				// a visitor without a pass may see the site's refusal instead.
				none := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", "")
				if strings.HasPrefix(none, "200 ") {
					t.Fatalf("%s: answered %.40q to a visitor without a pass", where, none)
				}
				for _, v := range []struct{ hdr, want string }{
					{"Signature-Input: sig1=();tag=\"good\"\r\nSignature: sig1=:AA==:\r\n", "200 SITE"},
					{"Signature-Input: sig1=();tag=\"bad\"\r\nSignature: sig1=:AA==:\r\n", none},
					{"Authorization: PrivateToken token=good\r\n", "200 SITE"},
					{"Authorization: PrivateToken token=bad\r\n", none},
				} {
					if got := askNamed(t, p, "", "/page", "", "", "SomeAgent/1.0", v.hdr); got != v.want {
						t.Errorf("%s, %.45q: answered %.40q, want %.40q", where, v.hdr, got, v.want)
					}
				}
			}
		})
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

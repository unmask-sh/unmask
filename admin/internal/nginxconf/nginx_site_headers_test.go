package nginxconf

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

// TestNginxKeepsTheSitesOwnHeadersOffTheDaemonsAnswers: what a site writes at
// server level about its own answers -- how long a browser keeps them, what
// becomes of their cookies, where their redirects lead -- reaches the
// locations of server.inc, and turned the answer that hands a pass on into one
// the browser kept, or one that sent it to another address, and the pass into
// a cookie the challenge page cannot write.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxKeepsTheSitesOwnHeadersOffTheDaemonsAnswers(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	const pass = "_bv=x; Path=/; Max-Age=31536000; SameSite=Lax"
	const again = "/page?a=1&b=2"
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Set-Cookie", pass)
		w.Header().Set("Location", again)
		_, _ = io.WriteString(w, "DAEMON\n")
	}))
	t.Cleanup(daemon.Close)
	u, err := url.Parse(daemon.URL)
	if err != nil {
		t.Fatal(err)
	}
	daemonPort, _ := strconv.Atoi(u.Port())
	const site = "        location = /own { return 200 SITE; }\n"
	lines := []string{
		"expires 1h;",
		`proxy_cookie_path / "/; HttpOnly";`,
		"proxy_hide_header Set-Cookie;",
		`proxy_hide_header Cache-Control; add_header Cache-Control "public, max-age=3600";`,
		"proxy_redirect / http://other.example/;",
	}
	if nginxCode.Load() >= cookieFlagsNginxCode {
		lines = append(lines, "proxy_cookie_flags ~ httponly secure;")
	}
	for _, flow := range flows {
		for _, line := range lines {
			port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+flow+"\n", "        "+line+"\n"+site, daemonPort)
			at := "http://127.0.0.1:" + strconv.Itoa(port)
			for _, path := range []string{"/page", "/unmask/admin/", "/unmask/api/verify"} {
				head, body := headOf(t, at+path)
				if !strings.HasPrefix(body, "DAEMON") {
					t.Fatalf("%s: %s answered %q, want the daemon's page", line, path, body)
				}
				if got := head["Cache-Control"]; len(got) == 0 || got[0] != "no-store" {
					t.Errorf("compose %s, %s, %s: Cache-Control %q, want the daemon's no-store", flow, line, path, got)
				}
				if got := head["Set-Cookie"]; len(got) != 1 || got[0] != pass {
					t.Errorf("compose %s, %s, %s: Set-Cookie %q, want the daemon's as it wrote it", flow, line, path, got)
				}
				if got := head["Location"]; len(got) != 1 || got[0] != again {
					t.Errorf("compose %s, %s, %s: Location %q, want the daemon's %q", flow, line, path, got, again)
				}
				if got := head["Expires"]; len(got) != 0 {
					t.Errorf("compose %s, %s, %s: Expires %q", flow, line, path, got)
				}
			}
			if head, body := headOf(t, at+"/own"); line == "expires 1h;" && (body != "SITE" || head.Get("Cache-Control") != "max-age=3600") {
				t.Errorf("the site's own answer: %q, Cache-Control %q, want what the site wrote", body, head.Get("Cache-Control"))
			}
		}
	}
}

// headOf asks for one page and hands back the header it came with, redirects
// not followed.
func headOf(t *testing.T, page string) (http.Header, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, page, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "test.local"
	req.Header.Set("User-Agent", "Mozilla/5.0 test")
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.Header, string(body)
}

package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// hostile is one way of making a request long: the values a client chooses,
// as nginx's proxy hands them to the daemon (server.inc's unmask_daemon_proxy
// sets Host, X-Original-Host and X-Forwarded-Host from the request's Host,
// X-Original-URI from its request line, X-Original-UA from its User-Agent;
// Referer and Cookie pass through as sent).  nginx takes a line of 8 KiB as
// shipped, so each value stays under that.
type hostile struct {
	name    string
	headers map[string]string
	query   string // appended to the path
}

func hostileRequests() []hostile {
	host := strings.Repeat("h", 3000) + ".example.com"
	uri := "/" + strings.Repeat("u", 7000)
	ua := strings.Repeat("Mozilla/5.0 ", 250)
	all := hostile{name: "everything at once", headers: map[string]string{}, query: "_orig=" + url.QueryEscape(uri)}
	list := []hostile{
		{name: "an ordinary request", headers: map[string]string{}},
		{name: "a long Host", headers: map[string]string{"Host": host, "X-Original-Host": host, "X-Forwarded-Host": host}},
		{name: "a long Referer", headers: map[string]string{"Referer": "https://example.com/" + strings.Repeat("r", 6000)}},
		{name: "a long address", headers: map[string]string{"X-Original-URI": uri}, query: "_orig=" + url.QueryEscape(uri)},
		{name: "a long pass cookie", headers: map[string]string{"Cookie": "_bv=" + strings.Repeat("A", 3500) + "; _bvj=" + strings.Repeat("B", 3500)}},
		{name: "a pass cookie of many entries", headers: map[string]string{"Cookie": "_bv=" + strings.Repeat(strings.Repeat("c", 80)+"~", 80)}},
		{name: "a long User-Agent", headers: map[string]string{"User-Agent": ua, "X-Original-UA": ua, "Origin": "https://" + strings.Repeat("o", 3000) + ".example"}},
	}
	for _, h := range list[1:] {
		for k, v := range h.headers {
			all.headers[k] = v
		}
	}
	return append(list, all)
}

// rawRequest sends one request over a connection of its own and returns the
// response's header block and what came after it, as they are on the wire.
func rawRequest(t *testing.T, addr, method, path string, headers map[string]string, body string) (head, rest string, complete bool) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s HTTP/1.1\r\n", method, path)
	if _, ok := headers["Host"]; !ok {
		b.WriteString("Host: example.com\r\n")
	}
	for k, v := range headers {
		fmt.Fprintf(&b, "%s: %s\r\n", k, v)
	}
	if body != "" {
		fmt.Fprintf(&b, "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: %d\r\n", len(body))
	}
	b.WriteString("Connection: close\r\n\r\n" + body)
	if _, err := io.WriteString(c, b.String()); err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	raw, _ := io.ReadAll(c)
	head, rest, complete = strings.Cut(string(raw), "\r\n\r\n")
	return head, rest, complete
}

// Every route, asked in every one of those ways: the answer's header fits
// the 4096 bytes nginx reads it into, and it is the handler's own answer --
// the guard's 500 for a header too long is what stands behind this, not what
// a request should be able to reach.  A header that did not fit was nginx's
// 502, and the rendered fail-open replayed the request to the site.
//
// Privacy Pass is on with every preset issuer, which puts the request's Host
// in the challenge page's header three times over.
func TestEveryAnswerFitsNginxsBufferWhateverTheRequestCarries(t *testing.T) {
	s, h, mux := routeFixture(t)
	s.Nginx.AdvancedEnabled = true
	s.Nginx.PrivacyPass.Enabled = true
	s.Nginx.PrivacyPass.EnabledIssuerPresets = []string{"cloudflare", "fastly", "cloudflare-prod"}
	on := true
	s.Challenge.Default.PublicTestPages = &on
	h.SetSettings(s)
	logged := quietLog(t)

	srv := httptest.NewUnstartedServer(withResponseGuard(mux))
	srv.Config.MaxHeaderBytes = 64 << 10 // the daemon's own (cmdServe)
	srv.Start()
	defer srv.Close()
	addr := srv.Listener.Addr().String()

	type route struct{ method, path string }
	var routes []route
	fill := map[string]string{"{$}": "", "{tab}": "sites", "{site}": "example.test", "{id}": "1", "{asset}": "challenge.js", "{name}": "jp.svg"}
	for _, pat := range routePatterns(t, mux) {
		method, path := "", pat
		if i := strings.IndexByte(pat, ' '); i > 0 {
			method, path = pat[:i], pat[i+1:]
		}
		path = wildcardRE.ReplaceAllStringFunc(path, func(w string) string {
			if v, ok := fill[w]; ok {
				return v
			}
			return "1"
		})
		if strings.HasSuffix(path, "/_rl/") || strings.HasSuffix(path, "/_ban/") || strings.HasSuffix(path, "/_deny/") {
			path += "shop/cart" // the mounts carry the page asked for behind them
		}
		if method == "" {
			routes = append(routes, route{http.MethodGet, path}, route{http.MethodPost, path})
			continue
		}
		routes = append(routes, route{method, path})
	}
	if len(routes) < 120 {
		t.Fatalf("only %d routes found; the walk missed some", len(routes))
	}

	const page = 4096
	asked, largest, largestOf := 0, 0, ""
	for _, rt := range routes {
		admin := strings.Contains(rt.path, "/admin/")
		for _, hq := range hostileRequests() {
			for _, kind := range []string{"a page", "a fetch"} {
				if admin && kind == "a fetch" && hq.name != "everything at once" {
					continue // the admin's routes: both callers at their worst, each alone as a page
				}
				headers := map[string]string{"X-Real-IP": "203.0.113.77", "X-Forwarded-Proto": "https"}
				if kind == "a page" {
					headers["Sec-Fetch-Dest"], headers["Sec-Fetch-Mode"], headers["Accept"] = "document", "navigate", "text/html"
				} else {
					headers["Sec-Fetch-Dest"], headers["Sec-Fetch-Mode"], headers["Accept"] = "empty", "cors", "application/json"
				}
				for k, v := range hq.headers {
					headers[k] = v
				}
				path := rt.path
				if hq.query != "" {
					path += "?" + hq.query
				}
				body := ""
				if rt.method != http.MethodGet && rt.method != http.MethodHead {
					body = "return=" + url.QueryEscape("/unmask/admin/"+strings.Repeat("p", 3000)) + "&token=" + strings.Repeat("t", 3000)
				}
				head, _, complete := rawRequest(t, addr, rt.method, path, headers, body)
				asked++
				what := fmt.Sprintf("%s %s as %s with %s", rt.method, rt.path, kind, hq.name)
				if !complete {
					t.Errorf("%s: no complete response header came back (%d bytes)", what, len(head))
					continue
				}
				n := len(head) + len("\r\n\r\n")
				if n > page {
					t.Errorf("%s: a response header of %d bytes; nginx reads it into %d", what, n, page)
				}
				if n > largest {
					largest, largestOf = n, what
				}
			}
		}
	}
	t.Logf("%d requests over %d routes; the largest response header: %d bytes (%s)", asked, len(routes), largest, largestOf)

	// The guard was not what kept them inside: no handler prepared a header
	// it had to refuse, and none panicked.
	for _, line := range strings.Split(logged.String(), "\n") {
		if strings.Contains(line, "not sent, answered 500") || strings.Contains(line, "PANIC serving") {
			t.Errorf("the guard stepped in: %s", line)
		}
	}
}

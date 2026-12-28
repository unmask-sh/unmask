package nginxconf

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxJudgesAnUntrustedHeaderByTheConnection runs a real nginx with the
// module over the rendered http.inc and asks it what fingerprint it judges a
// request by.
//
// With a trusted-LB preset on, a JA4 header from an address outside the
// trusted set is whatever the client wrote.  Every such request used to be
// given the sentinel "NOT_TRUSTED", which no JA4 rule and no "<ip>|<ja4>" ban
// matches: a client that reached the origin past the load balancer took
// itself out of all of them with one header.  It is judged by its own
// connection's fingerprint now, as if the header were not there; the
// sentinel is left for a connection that has none (plain HTTP).
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set (the
// fingerprint is the module's): `make test-nginx-accepts` sets both.
func TestNginxJudgesAnUntrustedHeaderByTheConnection(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}

	const forged = "t13d1516h2_8daaf6152771_02713d6af862"

	const answer = "$effective_ja4|$ja4_diag"
	hdr := func(v string) map[string]string {
		if v == "" {
			return nil
		}
		return map[string]string{"X-Client-JA4": v}
	}
	// The Google Cloud preset: its ranges are trusted, 127.0.0.1 is not.
	start := func(yaml string) func(bool, string) string {
		a := startNginx(t, bin, mod, yaml, answer)
		return func(tlsConn bool, v string) string { return a(tlsConn, hdr(v)) }
	}
	ask := start("nginx:\n  trusted_lb_presets: [gcp]\n")

	own := ask(true, "")
	ja4, diag, _ := strings.Cut(own, "|")
	if ja4 == "" || ja4 == "NOT_TRUSTED" || diag != "ok" {
		t.Fatalf("a TLS connection with no header: %q, want the connection's own fingerprint and diag ok (is the module computing JA4?)", own)
	}
	if got := ask(true, forged); got != ja4+"|untrusted_lb_header" {
		t.Errorf("a TLS connection that sends a JA4 header from an untrusted address is judged by %q, want its own fingerprint %q (and the diagnosis)", got, ja4+"|untrusted_lb_header")
	}
	if got := ask(true, "anything at all"); got != ja4+"|untrusted_lb_header" {
		t.Errorf("...whatever the header holds: %q", got)
	}
	// Plain HTTP: no fingerprint of the connection's own.  The sentinel
	// still marks the header as untrusted, and nothing is judged by it.
	if got := ask(false, forged); got != "NOT_TRUSTED|untrusted_lb_header" {
		t.Errorf("a plain connection with an untrusted header: %q, want the sentinel", got)
	}
	if got := ask(false, ""); got != "|ok" {
		t.Errorf("a plain connection with no header: %q, want no fingerprint and diag ok", got)
	}

	// A trusted load balancer's header is the visitor's fingerprint, as ever.
	ask = start("nginx:\n  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.1\"]\n      header: \"$http_x_client_ja4\"\n")
	if got := ask(true, forged); got != forged+"|ok" {
		t.Errorf("a trusted load balancer's header: %q, want %q", got, forged+"|ok")
	}
	if got := ask(false, forged); got != forged+"|ok" {
		t.Errorf("a trusted load balancer's header over plain HTTP: %q, want %q", got, forged+"|ok")
	}

	// A ban of the address -- its own row, or a prefix row over it -- holds
	// whatever fingerprint the header names, one too long to be any the
	// daemon wrote included.  Until 0.1.58 a fingerprint past the lookup's
	// key buffer ended the whole lookup, the address's rows with it: behind
	// a load balancer that passes the visitor's header through, a header of
	// 250 bytes stepped around an address ban.
	for _, row := range []string{"127.0.0.1||manual|deny", "127.0.0.0/8||manual|deny"} {
		banFile := filepath.Join(t.TempDir(), "ban.list")
		if err := os.WriteFile(banFile, []byte(row+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		banned := startNginx(t, bin, mod, "nginx:\n  honeypot:\n    ban_file_path: \""+banFile+"\"\n"+
			"  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.1\"]\n      header: \"$http_x_client_ja4\"\n",
			"$unmask_banned")
		for _, v := range []string{forged, strings.Repeat("t", 300)} {
			if got := banned(true, hdr(v)); got != "1" {
				t.Errorf("ban row %q, a JA4 header of %d bytes: $unmask_banned = %q, want 1", row, len(v), got)
			}
		}
	}
}

// TestNginxReadsPastTheLoadBalancersOwnAddress: what address nginx takes for
// the visitor's behind a Google load balancer, with the preset and the
// real_ip block.
//
// The load balancer ends X-Forwarded-For with its own address, so the header
// reads "<visitor>, <load balancer>".  nginx takes the rightmost address that
// is not a trusted one: the load balancer's has to be read past, and a
// visitor must not be.  Until 0.1.57 the preset trusted all of 35.227.0.0/16
// for that -- which read past a customer's machine in that range as well, so
// an address it wrote ahead of its own became its address.
//
// 127.0.0.1 stands in for one of the load balancer's proxies, and an IPv6
// load balancer address is listed the way the operator lists one: both in a
// trusted LB of the test's own.  The preset supplies 35.227.192.0/18.
func TestNginxReadsPastTheLoadBalancersOwnAddress(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	ask := startNginx(t, bin, mod,
		"nginx:\n  trusted_lb_presets: [gcp]\n  trusted_lb_realip: true\n  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.1\", \"2600:1901:0:1234::\"]\n      header: \"$http_x_client_ja4\"\n",
		"$remote_addr|$realip_remote_addr")
	for _, c := range []struct{ what, xff, want string }{
		{"the visitor, then the load balancer's own address", "198.51.100.7, 35.227.200.20", "198.51.100.7"},
		{"over IPv6, the load balancer's address listed by the operator", "2001:db8::7, 2600:1901:0:1234::", "2001:db8::7"},
		{"a load balancer address the preset does not cover and nobody listed is where the reading stops", "198.51.100.7, 34.120.9.9", "34.120.9.9"},
		{"an address the visitor wrote ahead of its own is not taken", "203.0.113.99, 198.51.100.7, 35.227.200.20", "198.51.100.7"},
		{"a customer's machine in 35.227.0.0/17 is a visitor, not a proxy", "203.0.113.99, 35.227.10.10, 35.227.200.20", "35.227.10.10"},
		{"...and one in 35.227.128.0/18", "203.0.113.99, 35.227.130.9, 35.227.200.20", "35.227.130.9"},
	} {
		if got := ask(false, map[string]string{"X-Forwarded-For": c.xff}); got != c.want+"|127.0.0.1" {
			t.Errorf("%s: X-Forwarded-For %q gives %q, want the visitor %q (and the peer 127.0.0.1)", c.what, c.xff, got, c.want)
		}
	}
	// No X-Forwarded-For: the peer itself.
	if got := ask(false, nil); got != "127.0.0.1|127.0.0.1" {
		t.Errorf("without X-Forwarded-For: %q", got)
	}
}

// TestNginxTakesNoWorkersWordForTheVisitor: what address nginx takes for the
// visitor's behind Cloudflare.  Anyone's Worker sends requests to other
// people's sites with an X-Forwarded-For of its own; Cloudflare appends the
// address it gives all of them, which is in its published ranges.  Until
// 0.1.64 nginx read past that as past a proxy's and took the Worker's word:
// one request for a trap URL banned whatever address it named.
//
// 127.0.0.1 stands in for one of Cloudflare's proxies.
func TestNginxTakesNoWorkersWordForTheVisitor(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const worker = "2a06:98c0:3600::103"
	check := func(ask nginxAsker, what string, headers map[string]string, want string) {
		t.Helper()
		if got := ask(false, headers); got != want+"|127.0.0.1" {
			t.Errorf("%s: %v gives %q, want the visitor %q (and the peer 127.0.0.1)", what, headers, got, want)
		}
	}
	xff := func(v string) map[string]string { return map[string]string{"X-Forwarded-For": v} }

	// Cloudflare beside a load balancer of the operator's: X-Forwarded-For,
	// and the reading stops at the Workers' address.
	mixed := startNginx(t, bin, mod,
		"nginx:\n  trusted_lb_presets: [cloudflare]\n  trusted_lb_realip: true\n  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.1\"]\n      header: \"$http_x_client_ja4\"\n",
		"$remote_addr|$realip_remote_addr")
	check(mixed, "a visitor through Cloudflare", xff("198.51.100.7, 172.64.1.1"), "198.51.100.7")
	check(mixed, "a visitor through Cloudflare over IPv6", xff("2001:db8::7, 2a06:98c0:3601::1"), "2001:db8::7")
	check(mixed, "a Worker that writes an address of its own", xff("203.0.113.5, "+worker), worker)
	check(mixed, "...with Cloudflare's proxy behind it", xff("203.0.113.5, "+worker+", 172.64.1.1"), worker)

	// Cloudflare alone: the header no Worker can write, and no other.
	for i := range LBIPRanges {
		if LBIPRanges[i].ID == "cloudflare" {
			published := LBIPRanges[i].CIDRs
			LBIPRanges[i].CIDRs = append([]string{"127.0.0.1/32"}, published...)
			t.Cleanup(func() { LBIPRanges[i].CIDRs = published })
		}
	}
	alone := startNginx(t, bin, mod, "nginx:\n  trusted_lb_presets: [cloudflare]\n  trusted_lb_realip: true\n", "$remote_addr|$realip_remote_addr")
	check(alone, "a visitor", map[string]string{"CF-Connecting-IP": "198.51.100.7", "X-Forwarded-For": "198.51.100.7"}, "198.51.100.7")
	check(alone, "a Worker that writes an address of its own", map[string]string{"CF-Connecting-IP": worker, "X-Forwarded-For": "203.0.113.5, " + worker}, worker)
	check(alone, "no CF-Connecting-IP: the peer, whatever X-Forwarded-For says", xff("203.0.113.5"), "127.0.0.1")
}

// TestNginxFindsTheVisitorBehindCloudFront: what address and what fingerprint
// nginx takes for the visitor's behind CloudFront, by the preset.
//
// A request comes from one of the addresses CloudFront reaches origins from,
// and X-Forwarded-For ends with the address the visitor connected to
// CloudFront from.  Where a load balancer of the site's own stands between,
// it appends CloudFront's address, which has to be read past.  The preset for
// a site whose function at CloudFront sets X-Client-JA4 knew few of those
// addresses: from the others the visitor was CloudFront, and the header
// somebody's own word.
//
// 127.0.0.1 stands in for one of CloudFront's addresses, in a list like the
// hub's; behind the load balancer they are the built-in list's own.
func TestNginxFindsTheVisitorBehindCloudFront(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const (
		visitor = "198.51.100.7"
		ja4     = "t13d1516h2_8daaf6152771_02713d6af862"
		answer  = "$remote_addr|$realip_remote_addr|$effective_ja4"
	)
	list, err := cdn.Compile(cdn.Doc{SchemaVersion: cdn.SchemaVersion, CDNs: map[string]cdn.Entry{
		"cloudfront": {Name: "CloudFront", Ranges: append([]string{"127.0.0.1/32"}, cdn.Snapshot().Ranges("cloudfront")...)}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cdn.Set(nil) })
	for _, c := range []struct {
		presets string
		header  bool // X-Client-JA4 is read
	}{
		{"cloudfront", false},
		{"aws_cloudfront", true},
		{"cloudfront, aws_cloudfront", false},
	} {
		t.Run(c.presets, func(t *testing.T) {
			check := func(ask nginxAsker, what, xff, want string, header bool) {
				t.Helper()
				headers := map[string]string{"X-Forwarded-For": xff, "X-Client-JA4": ja4}
				addr, fp, _ := strings.Cut(ask(false, headers), "|127.0.0.1|")
				if wantFP := map[bool]string{true: ja4}[header]; addr != want || fp != wantFP {
					t.Errorf("%s: X-Forwarded-For %q gives the visitor %q with the fingerprint %q, want %q with %q", what, xff, addr, fp, want, wantFP)
				}
			}
			cdn.Set(list)
			direct := startNginx(t, bin, mod, "nginx:\n  trusted_lb_presets: ["+c.presets+"]\n  trusted_lb_realip: true\n", answer)
			check(direct, "from CloudFront", visitor, visitor, c.header)
			check(direct, "from CloudFront, over IPv6", "2001:db8::7", "2001:db8::7", c.header)
			check(direct, "an address the visitor wrote ahead of its own", "203.0.113.99, "+visitor, visitor, c.header)

			cdn.Set(nil)
			behind := startNginx(t, bin, mod, "nginx:\n  trusted_lb_presets: ["+c.presets+"]\n  trusted_lb_realip: true\n"+
				"  trusted_lb_extra:\n    - id: local\n      cidrs: [\"127.0.0.1\"]\n      header: \"$http_x_client_ja4\"\n", answer)
			for _, edge := range []string{"15.158.1.9", "54.182.130.9", "130.176.1.9", "2600:9000:1000::9"} {
				if !slices.ContainsFunc(cdn.Snapshot().Ranges("cloudfront"), func(r string) bool { return netip.MustParsePrefix(r).Contains(netip.MustParseAddr(edge)) }) {
					t.Fatalf("%s is no address of the built-in list any more: take another", edge)
				}
				check(behind, "a load balancer behind CloudFront", visitor+", "+edge, visitor, true)
			}
			check(behind, "an address where visitors reach CloudFront is not one it reaches origins from", visitor+", 13.32.0.9", "13.32.0.9", true)
		})
	}
}

// The same rule as the rendered text says it, for the runs with no nginx at
// hand: the untrusted header's row of the map names the connection's own
// fingerprint (or the sentinel, where it has none), never the sentinel alone.
func TestUntrustedHeaderMapNamesTheConnectionsFingerprint(t *testing.T) {
	var s settings.Settings
	s.Nginx.TrustedLBPresets = []string{"gcp"}
	http := renderHTTP(t, s)
	for _, want := range []string{
		"map $client_ja4 $unmask_untrusted_ja4 {",
		`"untrusted_lb_header" $unmask_untrusted_ja4;`,
	} {
		if !strings.Contains(http, want) {
			t.Errorf("http.inc lacks %q", want)
		}
	}
	if strings.Contains(http, `"untrusted_lb_header" "NOT_TRUSTED";`) {
		t.Error("an untrusted header still makes every such request NOT_TRUSTED")
	}
}

// nginxAsker starts the nginx under test (UNMASK_TEST_NGINX, with the module)
// on the render of yaml and returns a function that sends it one request --
// over TLS or plain HTTP, with the given headers (a "Host" among them names
// the host asked for, test.local otherwise) -- and gives back the body.
// The one location answers with `answer`, a string of nginx variables: what
// nginx made of the request.
type nginxAsker func(tlsConn bool, headers map[string]string) string

func startNginx(t *testing.T, bin, mod, yaml, answer string) nginxAsker {
	t.Helper()
	ask, _ := startNginxWith(t, bin, mod, yaml, answer, "")
	return ask
}

// startNginxWith is startNginx with lines of the test's own at the top of the
// http block, ahead of http.inc, and the directory nginx runs in handed
// back: its error.log (at notice level) is there.
func startNginxWith(t *testing.T, bin, mod, yaml, answer, httpTop string) (nginxAsker, string) {
	t.Helper()
	plainPort, tlsPort, dir := startNginxOn(t, bin, mod, yaml, answer, httpTop, "off")
	return askNginx(t, plainPort, tlsPort, dir), dir
}

// startNginxToReload is startNginxWith for a test that has nginx read its
// files again.  That takes a master process: an nginx without one takes the
// signal, reads the files and answers nothing after it.
func startNginxToReload(t *testing.T, bin, mod, yaml, answer string) (nginxAsker, string) {
	t.Helper()
	plainPort, tlsPort, dir := startNginxOn(t, bin, mod, yaml, answer, "", "on")
	return askNginx(t, plainPort, tlsPort, dir), dir
}

// askNginx is the asker for an nginx startNginxOn started.
func askNginx(t *testing.T, plainPort, tlsPort int, dir string) nginxAsker {
	client := &http.Client{
		Timeout:   nginxUpWait,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DisableKeepAlives: true}, //nolint:gosec // a certificate made for this test
	}
	return func(tlsConn bool, headers map[string]string) string {
		t.Helper()
		u := fmt.Sprintf("http://127.0.0.1:%d/", plainPort)
		if tlsConn {
			u = fmt.Sprintf("https://127.0.0.1:%d/", tlsPort)
		}
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "test.local"
		for k, v := range headers {
			if k == "Host" {
				req.Host = v // another name on the same server: a site of its own
				continue
			}
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("GET %s: %v\n%s", u, err, log)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
}

// startNginxPaths is startNginx for a test that asks by the request line: the
// function it returns sends target as written -- no client in between to
// resolve a ".." or to rewrite an escape -- and gives back the body.
func startNginxPaths(t *testing.T, bin, mod, yaml, answer string) func(target string) string {
	t.Helper()
	plainPort, _, dir := startNginxOn(t, bin, mod, yaml, answer, "", "off")
	return func(target string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", plainPort), nginxUpWait)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(nginxUpWait))
		if _, err := fmt.Fprintf(c, "GET %s HTTP/1.0\r\nHost: test.local\r\n\r\n", target); err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		raw, _ := io.ReadAll(c)
		head, body, ok := strings.Cut(string(raw), "\r\n\r\n")
		if !ok || !strings.HasPrefix(head, "HTTP/1.1 200") && !strings.HasPrefix(head, "HTTP/1.0 200") {
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("GET %s: nginx answered %q\n%s", target, head, log)
		}
		return body
	}
}

// startNginxOn starts the nginx under test for the functions above, with
// master_process as given ("on" or "off"), and hands back the two ports it
// listens on (plain HTTP and TLS) and the directory it runs in.
func startNginxOn(t *testing.T, bin, mod, yaml, answer, httpTop, master string) (plainPort, tlsPort int, dir string) {
	t.Helper()
	dir = t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" + yaml)
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	certPath, keyPath := selfSigned(t, dir)
	ports := freePorts(t, 2)
	plainPort, tlsPort = ports[0], ports[1]
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	b.WriteString("daemon off;\nmaster_process " + master + ";\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n")
	b.WriteString(httpTop)
	b.WriteString("    include " + dir + "/http.inc;\n")
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n        listen 127.0.0.1:%d ssl;\n", plainPort, tlsPort)
	b.WriteString("        ssl_certificate " + certPath + ";\n        ssl_certificate_key " + keyPath + ";\n")
	b.WriteString("        server_name test.local;\n")
	b.WriteString("        location / { return 200 \"" + answer + "\"; }\n")
	b.WriteString("    }\n}\n")
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "-p", dir, "-c", conf)
	if master == "on" {
		// Asked to stop: a master that is killed leaves its worker behind.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = nginxUpWait
	}
	// What nginx says of a configuration it refuses goes to stderr, before
	// it has opened the error log named above.
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("nginx: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		_ = cmd.Wait()
	})
	// Up when the plain port answers.
	deadline := time.Now().Add(nginxUpWait)
	for {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", plainPort), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			// Stopped first: stderr is the process's to write until it is.
			cancel()
			_ = cmd.Wait()
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("nginx did not come up: %v\nstderr: %s\nerror.log: %s", err, stderr.String(), log)
		}
		time.Sleep(50 * time.Millisecond)
	}
	return plainPort, tlsPort, dir
}

// nginxUpWait is how long a test waits for the nginx it started: to come up,
// and to answer.  A machine that builds or runs other tests at the same time
// takes many seconds over a rendered configuration.  One that nginx refuses
// costs the wait once, and the failure then prints why.
const nginxUpWait = time.Minute

// freePorts returns n ports of 127.0.0.1 that nobody listens on, for the nginx
// a test is about to start.  A port seen to be free stays so only until
// someone takes it, and nginx takes it a moment later.  So none is given twice
// in a run -- nginx refuses a server told to listen on one port twice -- and
// none is of the range the kernel serves whoever asks for any port at all
// from: a stand-in daemon started after the port was picked got that very one
// now and then, and answered in nginx's place.
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	const lowest, span = 20000, 12000 // the kernel's own begin at 32768
	ports := make([]int, 0, n)
	for tries := 0; len(ports) < n; tries++ {
		if tries == span {
			t.Fatalf("no free port from %d to %d", lowest, lowest+span-1)
		}
		port := lowest + int(portsSeen.Add(1)%span)
		l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			continue
		}
		_ = l.Close()
		ports = append(ports, port)
	}
	return ports
}

// portsSeen counts the ports freePorts looked at, from a start of this run's
// own: two runs on one machine rarely ask for the same ones.
var portsSeen = func() *atomic.Uint32 {
	n := new(atomic.Uint32)
	n.Store(mathrand.Uint32N(1 << 20))
	return n
}()

// selfSigned writes a throwaway certificate and key for test.local into dir.
func selfSigned(t *testing.T, dir string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test.local"},
		DNSNames:     []string{"test.local"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

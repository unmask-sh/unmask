package nginxconf

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxTripsNoTrapOnABypassPath runs a real nginx with the module on the
// render and reads what both log formats say of a trap URL (hp=, and the
// daemon's hpuri=) on a bypass path and off one.
//
// The daemon bans from the log line alone: a line with hp=1 bans its client
// on every URL, bypass paths included.  nginx lets a bypass path through
// before it asks the trap, so a client calling an exempted API with a query
// that happens to match a trap pattern was answered by the site and then
// banned for it.  The line has to say what nginx did: no trap on a bypass
// path, gate or no gate, pass or no pass.  Off the bypass path the trap
// keeps its line, on a location without a gate too (the ban is the whole of
// the trap's effect there); a POST to a path exempted for GET, HEAD and
// OPTIONS only is judged and keeps it; and a bypass address changes nothing
// in the line (the ban manager refuses to ban one).
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTripsNoTrapOnABypassPath(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const secret, addr, bypassAddr, host = "0123456789abcdef0123456789abcdef", "127.0.0.1", "127.0.0.2", "test.local"
	dir := t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + secret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" +
		"nginx:\n  bypass_ips: [\"" + bypassAddr + "\"]\n" +
		"  honeypot:\n    ban_file_path: \"" + filepath.Join(dir, "banned.txt") + "\"\n    urls:\n      - path: \"trap-zz\"\n" +
		"  bypass_paths:\n    paths:\n      - path: \"^/api/\"\n      - path: \"^/open/api/\"\n      - path: \"^/moved/api/\"\n      - path: \"^/static/\"\n      - path: \"^/feed/\"\n        safe_methods_only: true\n")
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	port := freePorts(t, 1)[0]
	minimalLog, opsLog := filepath.Join(dir, "minimal.log"), filepath.Join(dir, "ops.log")
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	b.WriteString("daemon off;\nmaster_process off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n")
	b.WriteString("    include " + dir + "/http.inc;\n")
	b.WriteString("    include " + dir + "/upstream.conf;\n")
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n        server_name %s;\n", port, host)
	b.WriteString("        include " + dir + "/server.inc;\n")
	// The daemon's format and the operator's, each into a file the test reads.
	b.WriteString("        access_log " + minimalLog + " unmask_minimal;\n")
	b.WriteString("        access_log " + opsLog + " unmask;\n")
	// A protected location, and one the operator left without the gate.
	b.WriteString("        location / {\n            include " + dir + "/protect.inc;\n            try_files /__no_such_file__ @site;\n        }\n")
	b.WriteString("        location @site { return 200 \"SITE\"; }\n")
	b.WriteString("        location /open/ { try_files /__no_such_file__ =404; }\n")
	// Two more without it, whose requests end up at another path: a bypass
	// path that falls back to one that is none, and the other way round.
	b.WriteString("        location /moved/api/ { try_files /__no_such_file__ /fallback; }\n")
	b.WriteString("        location /moved/page/ { try_files /__no_such_file__ /static/none; }\n")
	b.WriteString("        location = /fallback { return 200 \"FALLBACK\"; }\n")
	b.WriteString("        location = /static/none { return 200 \"NONE\"; }\n")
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
	deadline := time.Now().Add(nginxUpWait)
	for {
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("nginx did not come up: %v\nstderr: %s\nerror.log: %s", err, stderr.String(), log)
		}
		time.Sleep(50 * time.Millisecond)
	}

	pass := mintPowPass(t, secret, addr, host, time.Now().Unix())
	// ask sends method for uri from the address from, with the pass or
	// without, the tag as its User-Agent, and returns the status.
	ask := func(method, uri, from, tag string, withPass bool) string {
		t.Helper()
		d := net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
		c, err := d.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			t.Fatalf("%s %s: %v", method, uri, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		cookie := ""
		if withPass {
			cookie = "Cookie: _bv=" + pass + "\r\n"
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n%sContent-Length: 0\r\nConnection: close\r\n\r\n", method, uri, host, tag, cookie)
		raw, _ := io.ReadAll(c)
		if len(raw) < len("HTTP/1.1 200") {
			t.Fatalf("%s %s: nginx answered %q", method, uri, raw)
		}
		return string(raw[len("HTTP/1.1 "):len("HTTP/1.1 200")])
	}
	// lineIn is the line of file whose User-Agent is tag (the operator's
	// format quotes it, the daemon's ends with it).
	lineIn := func(file, tag string) string {
		t.Helper()
		for i := 0; i < 40; i++ {
			body, _ := os.ReadFile(file)
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasSuffix(line, " ua="+tag) || strings.Contains(line, "\""+tag+"\"") {
					return line
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		body, _ := os.ReadFile(file)
		t.Fatalf("no line for %s in %s:\n%s", tag, filepath.Base(file), body)
		return ""
	}
	for i, c := range []struct {
		what, method, path, from string
		withPass                 bool
		status                   string // "" when the answer is not this test's subject
		trap                     bool
	}{
		// A trap URL under a bypass path: the site answers it, and the line
		// trips nothing.
		{"a bypass path behind the gate, no pass", "GET", "/api/search", addr, false, "200", false},
		{"a bypass path behind the gate, a pass holder", "GET", "/api/search", addr, true, "200", false},
		{"a bypass path without a gate", "GET", "/open/api/search", addr, false, "404", false},
		{"a GET to a path exempted for safe methods", "GET", "/feed/search", addr, true, "200", false},
		// The same pattern off the bypass path trips, gate or no gate.
		{"behind the gate, a pass holder", "GET", "/shop/search", addr, true, "", true},
		{"behind the gate, no pass", "GET", "/shop/search", addr, false, "", true},
		{"without a gate", "GET", "/open/search", addr, false, "404", true},
		// What counts is the path the request arrived with, not the one a
		// try_files made of it by the time the line is written.
		{"a bypass path that falls back to another path", "GET", "/moved/api/search", addr, false, "200", false},
		{"a path that falls back to a bypass path", "GET", "/moved/page/search", addr, false, "200", true},
		// A POST to a path exempted for GET, HEAD and OPTIONS only is judged.
		{"a POST to a path exempted for safe methods", "POST", "/feed/search", addr, true, "", true},
		// A bypass address is let through, and its line says what the URL
		// was: the ban manager, not the log, refuses to ban the address.
		{"a bypass address", "GET", "/shop/search", bypassAddr, false, "200", true},
	} {
		tag := "t-trap-" + strconv.Itoa(i)
		uri := c.path + "?q=1+trap-zz+2&tag=" + tag
		if got := ask(c.method, uri, c.from, tag, c.withPass); c.status != "" && got != c.status {
			t.Errorf("%s: answered %s, want %s", c.what, got, c.status)
		}
		wantHP, wantURI := " hp=0 ", " hpuri= "
		if c.trap {
			wantHP, wantURI = " hp=1 ", " hpuri="+uri+" "
		}
		if line := lineIn(minimalLog, tag); !strings.Contains(line, wantHP) || !strings.Contains(line, wantURI) {
			t.Errorf("%s: the daemon's line is %q, want%s and%s", c.what, line, wantHP, wantURI)
		}
		if line := lineIn(opsLog, tag); !strings.Contains(line, wantHP) {
			t.Errorf("%s: the operator's line is %q, want%s", c.what, line, wantHP)
		}
	}
}

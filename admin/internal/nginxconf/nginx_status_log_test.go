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

// TestNginxLogsWhatAPassHolderWasRefused runs a real nginx with the module
// on the render, and reads the line the daemon's log format writes for a
// request the site answered: the status it was answered with (st=), and the
// path beside it (lp=), and whether a bypass matched it whatever the gate
// did (bx=), and whether it carried an Origin header (og=).
//
// A pass holder's line carries no path -- nearly every line of a site is
// one, and the path is the long part -- except when the site answered 4xx:
// the automatic bans count the different paths a client was refused, and a
// client that solved the challenge and then works through a list of paths is
// one they are for.  The status is read when the line is written, which is
// what the map behind lp= has to do too (it is keyed on $status), on the
// oldest nginx supported as on the newest.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLogsWhatAPassHolderWasRefused(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const secret, addr, host = "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local"
	dir := t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + secret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" +
		"nginx:\n  bypass_paths:\n    paths:\n      - path: \"^/open/hook/\"\n")
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	port := freePorts(t, 1)[0]
	logFile := filepath.Join(dir, "access.log")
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
	// The daemon's format, into a file the test reads.
	b.WriteString("        access_log " + logFile + " unmask_minimal;\n")
	// A protected location whose pages are there, one whose pages are not,
	// and one the operator left without the gate.
	b.WriteString("        location / {\n            include " + dir + "/protect.inc;\n            try_files /__no_such_file__ @site;\n        }\n")
	b.WriteString("        location @site { return 200 \"SITE\"; }\n")
	b.WriteString("        location /gone/ {\n            include " + dir + "/protect.inc;\n            try_files /__no_such_file__ =404;\n        }\n")
	b.WriteString("        location /open/ { try_files /__no_such_file__ =404; }\n")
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
	// get asks for target under tag (the query, so the line can be found),
	// with the pass or without, with the header lines hdr, and returns the
	// status.
	get := func(target, tag string, withPass bool, hdr string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			t.Fatalf("GET %s: %v", target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		cookie := ""
		if withPass {
			cookie = "Cookie: _bv=" + pass + "\r\n"
		}
		fmt.Fprintf(c, "GET %s?%s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n%s%sConnection: close\r\n\r\n", target, tag, host, tag, cookie, hdr)
		raw, _ := io.ReadAll(c)
		if len(raw) < len("HTTP/1.1 200") {
			t.Fatalf("GET %s: nginx answered %q", target, raw)
		}
		return string(raw[len("HTTP/1.1 "):len("HTTP/1.1 200")])
	}
	// lineOf is the log's line for tag (the User-Agent the request sent).
	lineOf := func(tag string) string {
		t.Helper()
		for i := 0; i < 40; i++ {
			body, _ := os.ReadFile(logFile)
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasSuffix(line, " ua="+tag) {
					return line
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		body, _ := os.ReadFile(logFile)
		t.Fatalf("no line for %s in the log:\n%s", tag, body)
		return ""
	}
	for _, c := range []struct {
		what, target, tag string
		withPass          bool
		status, tail      string
		hdr               string
	}{
		// A pass holder, a page that is there: no path on the line.
		{"a pass holder's page", "/shop/cart", "t-ok", true, "200", " why=cookie lp= st=200 bx=0 og= rq=doc ai= pa= ua=t-ok", ""},
		// The same client, a path the site answers 404 for: the path is there.
		{"a pass holder's 404", "/gone/wp-login.php", "t-gone", true, "404", " why=cookie lp=/gone/wp-login.php st=404 bx=0 og= rq=doc ai= pa= ua=t-gone", ""},
		// A location with no gate: the line has always carried its path, and
		// carries the status now.
		{"an ungated 404, no pass", "/open/.env", "t-open", false, "404", " why=nogate lp=/open/.env st=404 bx=0 og= rq=doc ai= pa= ua=t-open", ""},
		{"an ungated 404, a pass holder", "/open/x.php", "t-open-pass", true, "404", " why=cookie lp=/open/x.php st=404 bx=0 og= rq=doc ai= pa= ua=t-open-pass", ""},
		// A bypass path on a location with no gate: why= is nogate (and bp=
		// 1) whatever the request was, and bx= says the operator exempts it.
		{"an ungated 404 on a bypass path", "/open/hook/x.php", "t-open-hook", false, "404", " why=nogate lp=/open/hook/x.php st=404 bx=1 og= rq=doc ai= pa= ua=t-open-hook", ""},
		// An Origin header, whatever its value: only its presence is logged.
		{"an ungated 404 with Origin: null", "/open/ws", "t-origin-null", false, "404", " why=nogate lp=/open/ws st=404 bx=0 og=1 rq=doc ai= pa= ua=t-origin-null", "Origin: null\r\n"},
		{"an ungated 404 with an Origin", "/open/ws2", "t-origin", false, "404", " why=nogate lp=/open/ws2 st=404 bx=0 og=1 rq=doc ai= pa= ua=t-origin", "Origin: https://elsewhere.example\r\n"},
	} {
		if got := get(c.target, c.tag, c.withPass, c.hdr); got != c.status {
			t.Errorf("%s: answered %s, want %s", c.what, got, c.status)
		}
		if line := lineOf(c.tag); !strings.HasSuffix(line, c.tail) {
			t.Errorf("%s: the line ends %q, want %q", c.what, line[strings.Index(line, " why="):], c.tail)
		}
	}
	// The path is cut at the query, as it was: a client's query is not the
	// daemon's to keep.
	if line := lineOf("t-gone"); strings.Contains(line, "?") {
		t.Errorf("the line carries the query: %q", line)
	}
}

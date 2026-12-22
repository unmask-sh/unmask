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

// TestNginxTellsThePageOfADownload runs a real nginx with the module on the
// render, behind it a site that answers with files and with pages, and reads
// the cookie http.inc adds to an answer that is a download ("A pass that
// ends as a download").
//
// The challenge page leaves a passed challenge with a mark, the cookie
// _bvd=<8 characters>, and stays on screen when the answer is a file: the
// browser tells it nothing.  nginx answers the mark on such a file with
// _bvd=a.<mark> (an attachment) or _bvd=f.<mark> (a type no browser shows),
// and the page reads it.  Held here, on the oldest nginx supported as on the
// newest:
//
//   - the answer is the page's own mark, and only for a file: a page, a PDF,
//     a refusal or a redirect is answered as it always was;
//   - only a navigation of the tab asks for it (Sec-Fetch-Dest: document, or
//     no such header, or one the site's service worker passed on), by GET;
//   - a request without the mark, or with anything else under that name, is
//     answered with nothing added -- and what a client writes in its own
//     header cannot stand in for what the answer was;
//   - the site's own cookies on the answer stay beside it;
//   - a location with an add_header of its own does not inherit the line,
//     and the same line there brings the answer back -- after the header
//     that makes the download, where the location sets that itself: the
//     line reads the answer's headers as nginx comes to it;
//   - a file nginx serves for the application (X-Accel-Redirect) is answered
//     as the application's own answer would be.
//
// The cookie's text reaches the answer through a capture in a map (a map's
// value takes text beside a variable only from nginx 1.11.0 on), and the maps
// read the answer's headers at the moment nginx writes them: both are what
// this test holds an nginx of 1.10 to.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTellsThePageOfADownload(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const secret, addr, host = "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local"
	const mark = "k3x9q0zt"
	dir := t.TempDir()
	// The ban file in the test's own directory: the render writes the bypass
	// list for the module beside it.
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + secret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" +
		"nginx:\n  honeypot:\n    ban_file_path: \"" + filepath.Join(dir, "banned.txt") + "\"\n")
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	ports := freePorts(t, 2)
	port, site := ports[0], ports[1]
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	b.WriteString("daemon off;\nmaster_process off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n")
	b.WriteString("    include " + dir + "/http.inc;\n")
	b.WriteString("    include " + dir + "/upstream.conf;\n")
	// The site.  Every location has an add_header of its own (X-Site), so
	// none inherits http.inc's: what the answers below carry was added on
	// the way out, by the server in front.
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n", site)
	for _, l := range []struct{ path, typ, extra string }{
		{"/att", "text/plain", "add_header Content-Disposition 'attachment; filename=\"x.txt\"';"},
		{"/ATT", "text/html", "add_header Content-Disposition \"ATTACHMENT; filename*=UTF-8''x.html\";"},
		{"/inline", "application/pdf", "add_header Content-Disposition 'inline; filename=\"x.pdf\"';"},
		{"/zip", "application/zip", ""},
		{"/zipcs", "\"Application/ZIP; charset=binary\"", ""},
		{"/zipx", "application/zipx", ""},
		{"/oct", "application/octet-stream", ""},
		{"/exe", "application/vnd.microsoft.portable-executable", ""},
		{"/pdf", "application/pdf", ""},
		{"/xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ""},
		{"/page", "\"text/html; charset=utf-8\"", ""},
		{"/text", "text/plain", ""},
		{"/cookie", "application/zip", "add_header Set-Cookie 'site=1; Path=/';"},
	} {
		fmt.Fprintf(&b, "        location = %s { default_type %s; add_header X-Site 1; %s return 200 \"SITE\"; }\n", l.path, l.typ, l.extra)
	}
	b.WriteString("        location = /gone { default_type application/zip; add_header X-Site 1 always; add_header Content-Disposition attachment always; return 404 \"GONE\"; }\n")
	b.WriteString("        location = /moved { add_header X-Site 1; return 302 /att; }\n")
	// An application that hands the file to nginx: headers only, and the
	// path of a file the server in front keeps.
	b.WriteString("        location = /handed { default_type text/plain; add_header X-Site 1; add_header X-Accel-Redirect /held/note.txt; " +
		"add_header Content-Disposition 'attachment; filename=\"note.txt\"'; return 200 \"\"; }\n")
	b.WriteString("        location = /handed-page { default_type text/html; add_header X-Site 1; add_header X-Accel-Redirect /held/note.txt; return 200 \"\"; }\n")
	b.WriteString("    }\n")
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n        server_name %s;\n", port, host)
	b.WriteString("        include " + dir + "/server.inc;\n")
	fmt.Fprintf(&b, "        location / {\n            include %s/protect.inc;\n            proxy_pass http://127.0.0.1:%d;\n        }\n", dir, site)
	// A location with a header of its own, and the same with the line that
	// UPGRADING.md gives for it.
	fmt.Fprintf(&b, "        location /own/ {\n            include %s/protect.inc;\n            add_header X-Own 1;\n            proxy_pass http://127.0.0.1:%d/;\n        }\n", dir, site)
	fmt.Fprintf(&b, "        location /line/ {\n            include %s/protect.inc;\n            add_header X-Own 1;\n            add_header Set-Cookie $unmask_dl_cookie;\n            proxy_pass http://127.0.0.1:%d/;\n        }\n", dir, site)
	// A location that makes a download of what it serves with an add_header
	// of its own, the line after that header and before it.
	fmt.Fprintf(&b, "        location /forced/ {\n            include %s/protect.inc;\n            add_header Content-Disposition attachment;\n"+
		"            add_header Set-Cookie $unmask_dl_cookie;\n            proxy_pass http://127.0.0.1:%d/;\n        }\n", dir, site)
	fmt.Fprintf(&b, "        location /forced-first/ {\n            include %s/protect.inc;\n            add_header Set-Cookie $unmask_dl_cookie;\n"+
		"            add_header Content-Disposition attachment;\n            proxy_pass http://127.0.0.1:%d/;\n        }\n", dir, site)
	// What the application hands over: a file only nginx reaches.
	fmt.Fprintf(&b, "        location /held/ {\n            internal;\n            alias %s/held/;\n        }\n", dir)
	b.WriteString("    }\n}\n")
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "held"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "held", "note.txt"), []byte("HELD\n"), 0o644); err != nil {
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
	// ask sends one request as a pass holder, with the cookies and the
	// header lines given, and returns the status, every Set-Cookie of the
	// answer that names _bvd, how many other Set-Cookie lines it has, and
	// the body.
	ask := func(method, target, cookies, hdr string) (status string, dl []string, others int, body string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		cookie := "Cookie: _bv=" + pass
		if cookies != "" {
			cookie += "; " + cookies
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: dl-test\r\n%s\r\n%sConnection: close\r\n\r\n", method, target, host, cookie, hdr)
		raw, _ := io.ReadAll(c)
		if len(raw) < len("HTTP/1.1 200") {
			t.Fatalf("%s %s: nginx answered %q", method, target, raw)
		}
		head := string(raw)
		if i := strings.Index(head, "\r\n\r\n"); i >= 0 {
			head, body = head[:i], head[i+4:]
		}
		for _, line := range strings.Split(head, "\r\n")[1:] {
			name, value, ok := strings.Cut(line, ": ")
			if !ok || !strings.EqualFold(name, "Set-Cookie") {
				continue
			}
			if strings.HasPrefix(value, "_bvd=") {
				dl = append(dl, value)
			} else {
				others++
			}
		}
		return string(raw[len("HTTP/1.1 "):len("HTTP/1.1 200")]), dl, others, body
	}
	// Whose body the answer must carry, where that tells which server gave
	// it: the file nginx keeps, and not the application's empty answer.
	served := map[string]string{"/handed": "HELD\n", "/handed-page": "HELD\n"}
	const tab = "Sec-Fetch-Dest: document\r\n"
	const navAccept = "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n"
	answer := func(kind string) string {
		return "_bvd=" + kind + "." + mark + "; Path=/; Max-Age=20; SameSite=Lax"
	}
	for _, c := range []struct {
		what, method, target, cookies, hdr string
		status, want                       string // want: the cookie, or "" for none
		others                             int
	}{
		// A file, asked for by the tab that carries the mark.
		{"an attachment", "GET", "/att", "_bvd=" + mark, tab, "200", answer("a"), 0},
		{"an attachment, from a browser that sends no Sec-Fetch-Dest", "GET", "/att", "_bvd=" + mark, "", "200", answer("a"), 0},
		{"an attachment written in capitals, of a type browsers show", "GET", "/ATT", "_bvd=" + mark, tab, "200", answer("a"), 0},
		{"a zip", "GET", "/zip", "_bvd=" + mark, tab, "200", answer("f"), 0},
		{"a zip whose type carries a parameter", "GET", "/zipcs", "_bvd=" + mark, tab, "200", answer("f"), 0},
		{"an octet-stream", "GET", "/oct", "_bvd=" + mark, tab, "200", answer("f"), 0},
		{"an executable", "GET", "/exe", "_bvd=" + mark, tab, "200", answer("f"), 0},
		{"the mark among other cookies", "GET", "/att", "a=1; _bvd=" + mark + "; z=2", tab, "200", answer("a"), 0},
		{"a zip with a cookie of the site's", "GET", "/cookie", "_bvd=" + mark, tab, "200", answer("f"), 1},
		// The same, where the site's service worker answers the tab.
		{"an attachment, passed on by a service worker", "GET", "/att", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: navigate\r\n" + navAccept, "200", answer("a"), 0},
		{"a zip, made anew by a service worker", "GET", "/zip", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: same-origin\r\n" + navAccept, "200", answer("f"), 0},

		// What a browser shows, or may: nothing is added.
		{"a page", "GET", "/page", "_bvd=" + mark, tab, "200", "", 0},
		{"a PDF", "GET", "/pdf", "_bvd=" + mark, tab, "200", "", 0},
		{"a PDF sent inline with a file name", "GET", "/inline", "_bvd=" + mark, tab, "200", "", 0},
		{"a spreadsheet", "GET", "/xlsx", "_bvd=" + mark, tab, "200", "", 0},
		{"a type that only begins as a zip's does", "GET", "/zipx", "_bvd=" + mark, tab, "200", "", 0},
		// Not an answer that carries a file.
		{"a 404 that says attachment", "GET", "/gone", "_bvd=" + mark, tab, "404", "", 0},
		{"a redirect on the way to a file", "GET", "/moved", "_bvd=" + mark, tab, "302", "", 0},
		// Not a navigation of the tab, or not a GET.
		{"an image request", "GET", "/att", "_bvd=" + mark, "Sec-Fetch-Dest: image\r\n", "200", "", 0},
		{"a fetch", "GET", "/zip", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\n", "200", "", 0},
		{"a fetch that names its mode", "GET", "/zip", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: cors\r\nAccept: */*\r\n", "200", "", 0},
		{"a fetch held to its own origin", "GET", "/zip", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: same-origin\r\nAccept: */*\r\n", "200", "", 0},
		{"a frame", "GET", "/zip", "_bvd=" + mark, "Sec-Fetch-Dest: iframe\r\n", "200", "", 0},
		{"a HEAD", "HEAD", "/att", "_bvd=" + mark, tab, "200", "", 0},
		// A header of the client's that spells out the fields before it.
		{"a Sec-Fetch-Dest written to pass for an attachment", "GET", "/page", "_bvd=" + mark, "Sec-Fetch-Dest: :GET:200:a-:1\r\n", "200", "", 0},
		{"a Sec-Fetch-Mode written so", "GET", "/page", "_bvd=" + mark, "Sec-Fetch-Dest: empty\r\nSec-Fetch-Mode: navigate:GET:200:a-:1\r\n", "200", "", 0},
		// No mark, or something else under its name.
		{"no mark", "GET", "/att", "", tab, "200", "", 0},
		{"a mark of nine characters", "GET", "/att", "_bvd=" + mark + "k", tab, "200", "", 0},
		{"a mark in capitals", "GET", "/att", "_bvd=K3X9Q0ZT", tab, "200", "", 0},
		{"an answer sent back as a mark", "GET", "/att", "_bvd=a." + mark, tab, "200", "", 0},
		{"a mark with a semicolon's worth more", "GET", "/att", "_bvd=" + mark + "%3B", tab, "200", "", 0},

		// Reach.
		{"a location with a header of its own", "GET", "/own/att", "_bvd=" + mark, tab, "200", "", 0},
		{"the same location with the line", "GET", "/line/att", "_bvd=" + mark, tab, "200", answer("a"), 0},
		{"the same location with the line, a page", "GET", "/line/page", "_bvd=" + mark, tab, "200", "", 0},
		{"a location that says attachment itself, the line after that", "GET", "/forced/text", "_bvd=" + mark, tab, "200", answer("a"), 0},
		{"the same with the line first", "GET", "/forced-first/text", "_bvd=" + mark, tab, "200", "", 0},
		{"the same with the line first, a zip", "GET", "/forced-first/zip", "_bvd=" + mark, tab, "200", answer("f"), 0},

		// A file nginx serves for the application.
		{"a file handed to nginx, with the application's attachment", "GET", "/handed", "_bvd=" + mark, tab, "200", answer("a"), 0},
		{"a file handed to nginx, shown as a page", "GET", "/handed-page", "_bvd=" + mark, tab, "200", "", 0},
		{"a file handed to nginx, to a request without the mark", "GET", "/handed", "", tab, "200", "", 0},
	} {
		status, dl, others, body := ask(c.method, c.target, c.cookies, c.hdr)
		if status != c.status {
			t.Errorf("%s: answered %s, want %s", c.what, status, c.status)
		}
		if want, ok := served[c.target]; ok && body != want {
			t.Errorf("%s: the body is %q, want %q", c.what, body, want)
		}
		switch {
		case c.want == "" && len(dl) != 0:
			t.Errorf("%s: the answer sets %q, want no _bvd cookie", c.what, dl)
		case c.want != "" && (len(dl) != 1 || dl[0] != c.want):
			t.Errorf("%s: the answer sets %q, want %q once", c.what, dl, c.want)
		}
		if others != c.others {
			t.Errorf("%s: %d other Set-Cookie lines, want %d", c.what, others, c.others)
		}
	}
}

package nginxconf

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxLogsWhatAnAIReadAndWhomItSent runs a real nginx with the module on
// the render and reads the two fields the "read by AI" page counts by: rq=,
// whether a page went out or something else, and ai=, the AI service whose
// link a visitor opened -- with the path beside it on a pass holder's line,
// which carries none otherwise.
//
// rq= rests on $sent_http_content_type and lp= on $status, both read as the
// line is written, on the oldest nginx supported as on the newest.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxLogsWhatAnAIReadAndWhomItSent(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const secret, addr, host = "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local"
	dir := t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"" + secret + "\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n")
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	root := filepath.Join(dir, "site")
	for _, sub := range []string{"open", "utf8"} {
		if err := os.MkdirAll(filepath.Join(root, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"open/page.html", "utf8/page.html", "open/style.css", "open/guide.md", "open/llms.txt", "open/paper.pdf", "open/feed.xml", "open/logo.png", "open/data.bin"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The daemon's side, which has only to answer the challenge.  Left at the
	// default address, the last lines would tell of whatever listens there: the
	// daemon of the machine this runs on, or nothing on a CI runner.
	var asked atomic.Int32
	daemon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked.Add(1)
		w.Header().Set("Connection", "close") // nothing kept open for the line after Close
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
	}))
	defer daemon.Close()
	port := freePorts(t, 1)[0]
	logFile := filepath.Join(dir, "access.log")
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	b.WriteString("daemon off;\nmaster_process off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 64; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n")
	b.WriteString("    types { text/html html; text/css css; text/markdown md; text/plain txt; application/pdf pdf; text/xml xml; image/png png; }\n")
	b.WriteString("    default_type application/octet-stream;\n")
	b.WriteString("    include " + dir + "/http.inc;\n")
	b.WriteString("    include " + dir + "/upstream.conf;\n")
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n        server_name %s;\n        root %s;\n        if_modified_since before;\n", port, host, root)
	b.WriteString("        include " + dir + "/server.inc;\n")
	b.WriteString("        access_log " + logFile + " unmask_minimal;\n")
	b.WriteString("        location / {\n            include " + dir + "/protect.inc;\n            default_type text/html;\n            try_files /__no_such_file__ @site;\n        }\n")
	b.WriteString("        location @site { default_type text/html; return 200 \"SITE\"; }\n")
	b.WriteString("        location /open/ { try_files $uri =404; }\n")
	b.WriteString("        location /utf8/ { charset utf-8; try_files $uri =404; }\n")
	b.WriteString("        location /moved/ { return 301 /open/page.html; }\n")
	b.WriteString("    }\n}\n")
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	s.Nginx.UpstreamAddr = daemon.Listener.Addr().String()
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
	deadline := time.Now().Add(10 * time.Second)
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
	// ask sends one request under tag, the User-Agent its line is found by.
	ask := func(method, target, tag string, withPass bool, hdr string) {
		t.Helper()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			t.Fatalf("%s %s: %v", method, target, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		cookie := ""
		if withPass {
			cookie = "Cookie: _bv=" + pass + "\r\n"
		}
		length := ""
		if method == "POST" {
			length = "Content-Length: 0\r\n"
		}
		fmt.Fprintf(c, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: %s\r\n%s%s%sConnection: close\r\n\r\n", method, target, host, tag, cookie, length, hdr)
		if raw, _ := io.ReadAll(c); len(raw) == 0 {
			t.Fatalf("%s %s: no answer", method, target)
		}
	}
	lineOf := func(tag string) string {
		t.Helper()
		var body []byte
		for i := 0; i < 80; i++ {
			body, _ = os.ReadFile(logFile)
			for _, line := range strings.Split(string(body), "\n") {
				if strings.HasSuffix(line, " ua="+tag) {
					return line
				}
			}
			time.Sleep(25 * time.Millisecond)
		}
		t.Fatalf("no line for %s in the log:\n%s", tag, body)
		return ""
	}
	const since = "If-Modified-Since: Fri, 31 Dec 2100 00:00:00 GMT\r\n"
	const chatgpt = "Referer: https://chatgpt.com/\r\n"
	type visit struct {
		what, method, target string
		withPass             bool
		hdr, tail            string
	}
	n := 0
	check := func(c visit) {
		t.Helper()
		n++
		tag := fmt.Sprintf("t-%d", n)
		ask(c.method, c.target, tag, c.withPass, c.hdr)
		line := lineOf(tag)
		if !strings.HasSuffix(line, c.tail+" pa= ua="+tag) {
			t.Errorf("%s: the line ends %q, want %q", c.what, line[strings.Index(line, " why="):], c.tail+" pa= ua="+tag)
		}
	}
	for _, c := range []visit{
		// What went out.
		{"a page", "GET", "/open/page.html", false, "", " why=nogate lp=/open/page.html st=200 bx=0 og= rq=doc ai="},
		{"a page with a charset", "GET", "/utf8/page.html", false, "", " lp=/utf8/page.html st=200 bx=0 og= rq=doc ai="},
		{"Markdown", "GET", "/open/guide.md", false, "", " st=200 bx=0 og= rq=doc ai="},
		{"plain text", "GET", "/open/llms.txt", false, "", " st=200 bx=0 og= rq=doc ai="},
		{"a PDF", "GET", "/open/paper.pdf", false, "", " st=200 bx=0 og= rq=doc ai="},
		{"a stylesheet", "GET", "/open/style.css", false, "", " st=200 bx=0 og= rq=file ai="},
		{"an image", "GET", "/open/logo.png", false, "", " st=200 bx=0 og= rq=file ai="},
		{"a feed", "GET", "/open/feed.xml", false, "", " st=200 bx=0 og= rq=file ai="},
		{"a download", "GET", "/open/data.bin", false, "", " st=200 bx=0 og= rq=file ai="},
		{"a HEAD", "HEAD", "/open/page.html", false, "", " st=200 bx=0 og= rq=head ai="},
		{"a POST", "POST", "/open/page.html", false, "", " st=405 bx=0 og= rq=other ai="},
		// No type on a 304: the status tells it.
		{"a page that has not changed", "GET", "/open/page.html", false, since, " lp=/open/page.html st=304 bx=0 og= rq=file ai="},
		{"a page that is gone", "GET", "/open/none.html", false, "", " lp=/open/none.html st=404 bx=0 og= rq=doc ai="},
		{"a redirect", "GET", "/moved/x", false, "", " lp=/moved/x st=301 bx=0 og= rq=doc ai="},
		// Who sent the visitor.
		{"a link in ChatGPT", "GET", "/open/page.html", false, chatgpt, " lp=/open/page.html st=200 bx=0 og= rq=doc ai=chatgpt"},
		{"a link in Perplexity, with www", "GET", "/open/page.html", false, "Referer: https://www.perplexity.ai/search/abc\r\n", " og= rq=doc ai=perplexity"},
		{"the ChatGPT app on Android", "GET", "/open/page.html", false, "Referer: android-app://com.openai.chatgpt/\r\n", " og= rq=doc ai=chatgpt"},
		{"ChatGPT's mark alone", "GET", "/open/page.html?utm_source=chatgpt.com", false, "", " lp=/open/page.html st=200 bx=0 og= rq=doc ai=chatgpt"},
		{"the mark in other letters", "GET", "/open/page.html?a=1&utm_source=ChatGPT.com", false, "", " og= rq=doc ai=chatgpt"},
		{"another page's link that carries the mark", "GET", "/open/page.html?utm_source=chatgpt.com", false, "Referer: https://blog.example/\r\n", " og= rq=doc ai=chatgpt"},
		{"a host that only starts like one", "GET", "/open/page.html", false, "Referer: https://chatgpt.com.example/\r\n", " og= rq=doc ai="},
		{"the mark in the Referer's own query", "GET", "/open/style.css", false, "Referer: http://test.local/open/page.html?utm_source=chatgpt.com\r\n", " og= rq=file ai="},
		{"a campaign of the site's own", "GET", "/open/page.html?utm_source=newsletter", false, "", " og= rq=doc ai="},
		// A pass holder's line: the path only when an AI sent them.
		{"a pass holder's page", "GET", "/shop/cart", true, "", " why=cookie lp= st=200 bx=0 og= rq=doc ai="},
		{"a pass holder ChatGPT sent", "GET", "/shop/cart?utm_source=chatgpt.com", true, chatgpt, " why=cookie lp=/shop/cart st=200 bx=0 og= rq=doc ai=chatgpt"},
		{"a pass holder's refused page", "GET", "/open/gone.php", true, "", " why=cookie lp=/open/gone.php st=404 bx=0 og= rq=doc ai="},
	} {
		check(c)
	}
	if got := asked.Load(); got != 0 {
		t.Errorf("the daemon was asked %d times about requests nginx answers by itself", got)
	}
	// unmask answered: no reason, and no path, whoever sent them.
	check(visit{"the challenge, to a visitor ChatGPT sent", "GET", "/shop/cart", false, chatgpt, " why= lp= st=403 bx=0 og= rq=doc ai=chatgpt"})
	if got := asked.Load(); got != 1 {
		t.Errorf("the daemon was asked %d times for one challenge", got)
	}
	// With the daemon gone the visitor gets the page, and the line says so.
	daemon.Close()
	check(visit{"the page, with the daemon down", "GET", "/shop/cart", false, chatgpt, " why=down lp=/shop/cart st=200 bx=0 og= rq=doc ai=chatgpt"})
}

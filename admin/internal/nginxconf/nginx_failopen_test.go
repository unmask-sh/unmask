package nginxconf

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxFailsOpenOnlyForADaemonItCouldNotReach: a real nginx, the render,
// and a stand-in for the daemon that fails in each of the ways nginx answers
// 502 for -- asked for a protected page with no pass, by GET and by POST.
//
// Fail-open is for a daemon that is down: nginx could not connect, and the
// request is replayed to the site as if unmask were not installed.  nginx
// answers the same 502 for a daemon it reached whose answer it could not
// use, and every 502 was replayed: a request that made the daemon's
// response header longer than proxy_buffer_size -- a form posted with a
// 4 KB Referer did -- was sent on to the site with the daemon up and
// answering.
//
// What the rendered @unmask_daemon_down can tell apart depends on the nginx
// (DaemonDownTest), so the table below is read against the version under
// test: from 1.15.7 a daemon that was reached is never replayed; from
// 1.11.4 one that sent anything back is not; before that nginx has nothing
// to go by and the test pins what it does, which is what it always did.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxFailsOpenOnlyForADaemonItCouldNotReach(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	vOut, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, vOut)
	}
	composeOK, version, ok := parseNginxDryRun(string(vOut))
	if !ok {
		t.Fatalf("no version in %q", vOut)
	}
	was := nginxCode.Load()
	SetNginxVersion(version)
	t.Cleanup(func() { nginxCode.Store(was) })

	const (
		site      = "200 SITE"                                 // the page, served by the site: the request was replayed
		challenge = "403 CHALLENGE"                            // the daemon's answer, passed on
		unusable  = "502 unmask admin answer unusable"         // reached, and nothing to pass on: not replayed
		noAdmin   = "503 unmask admin temporarily unavailable" // down, and nothing to replay
	)
	modes := []string{"never"}
	if composeOK {
		modes = append(modes, "always")
	}
	for _, mode := range modes {
		mode := mode
		t.Run("rate_compose_mode="+mode, func(t *testing.T) {
			d := newScriptedDaemon(t)
			var s settings.Settings
			s.Nginx.RateComposeMode = mode
			tier := DaemonDownTest(s)
			t.Logf("nginx %s: @unmask_daemon_down goes by %q", version, tier)
			// by picks the expectation for this nginx: what the connect
			// test answers, what the byte count answers, and what an nginx
			// with neither does.
			by := func(connect, bytes, status string) string {
				switch tier {
				case DaemonDownByConnect:
					return connect
				case DaemonDownByBytes:
					return bytes
				}
				return status
			}
			ask := startNginxBeforeDaemon(t, bin, mod, mode, d.port)

			check := func(what, method, path, want string) {
				t.Helper()
				if got := ask(method, path); !strings.HasPrefix(got, want) {
					t.Errorf("%s: %s %s answered %q, want %q", what, method, path, got, want)
				}
			}
			// asked sends the request each case turns on, by GET and by
			// POST, to a daemon freshly put in the state under test.
			type answer struct{ get, post string }
			run := func(what string, arrange func(), want answer) {
				t.Helper()
				arrange()
				check(what, "GET", "/page?x=1", want.get)
				arrange()
				check(what, "POST", "/form?x=1", want.post)
			}

			// The daemon is up and answers: its challenge goes out.
			run("the daemon answers", func() { d.reset("answer", "answer") },
				answer{challenge, challenge})

			// Down, in the one sense fail-open is for: no connection.  The
			// page is served, the method, path and query as asked.
			run("nothing listens on the daemon's port", func() { d.reset("", "") },
				answer{site + " GET /page x=1", site + " POST /form x=1"})

			// Reached, and the answer's header is longer than the buffer
			// nginx reads it into.
			run("a response header nginx cannot hold", func() { d.reset("big", "big") },
				answer{by(unusable, unusable, site), by(unusable, unusable, site)})

			// Reached, and the connection closes part-way through the header.
			run("an answer cut short", func() { d.reset("partial", "partial") },
				answer{by(unusable, unusable, site), by(unusable, unusable, site)})

			// Reached, and the connection closes with nothing sent: a
			// handler that died, before the daemon answered 500 for one.
			run("a connection closed without an answer", func() { d.reset("close", "close") },
				answer{by(unusable, site, site), by(unusable, site, site)})

			// A connection nginx kept from an earlier request, closed by the
			// daemon as the next one arrives on it.  nginx sends a GET again
			// on a new connection, and the daemon -- still up -- answers; it
			// does not send a POST twice, and that attempt was one that
			// reached the daemon.
			run("a kept connection closes, the daemon is up", func() {
				d.reset("answer", "close")
				check("the request that leaves a connection behind", "GET", "/page", challenge)
			}, answer{challenge, by(unusable, site, site)})

			// The same with the daemon gone by then: the GET's second
			// attempt is refused, and that is a daemon that is down.
			run("a kept connection closes, the daemon is gone", func() {
				d.reset("answer", "close")
				check("the request that leaves a connection behind", "GET", "/page", challenge)
				d.stopListening()
			}, answer{site + " GET /page x=1", by(unusable, site, site)})

			// An address under /unmask/ has no original to replay: 503 for a
			// daemon that is down, as before, and 502 for one whose answer
			// was no use.
			d.reset("", "")
			check("the admin, nothing listening", "GET", "/unmask/healthz", noAdmin)
			d.reset("big", "big")
			check("the admin, a response header nginx cannot hold", "GET", "/unmask/healthz", by(unusable, unusable, noAdmin))
			d.reset("answer", "answer")
			check("the admin, the daemon answers", "GET", "/unmask/healthz", challenge)
		})
	}
}

// scriptedDaemon stands in for the admin daemon: a listener whose
// connections do as told with the requests nginx sends them.
//
//	answer   read the request, answer 403 "CHALLENGE", keep the connection
//	late     the same, two seconds after the request
//	handover answer 307 "HANDOVER", keep the connection
//	big      answer with a header block of 6000 bytes
//	partial  send the status line and half a header line, and close
//	close    read the request and close without sending anything
//
// first is what a connection does with its first request, later what it does
// with the ones nginx sends after it on the same connection.  Both "" is a
// daemon that is not there: nothing listens on the port.
type scriptedDaemon struct {
	t    *testing.T
	port int

	mu           sync.Mutex
	ln           net.Listener
	conns        map[net.Conn]bool
	first, later string
}

func newScriptedDaemon(t *testing.T) *scriptedDaemon {
	t.Helper()
	d := &scriptedDaemon{t: t, port: freePorts(t, 1)[0], conns: map[net.Conn]bool{}}
	t.Cleanup(func() { d.reset("", "") })
	return d
}

// reset drops every connection, and listens again with the given script (or
// not at all).
func (d *scriptedDaemon) reset(first, later string) {
	d.t.Helper()
	d.stopListening()
	d.mu.Lock()
	for c := range d.conns {
		_ = c.Close()
	}
	d.conns = map[net.Conn]bool{}
	d.first, d.later = first, later
	d.mu.Unlock()
	if first == "" {
		return
	}
	// The port was this listener's a moment ago; the kernel hands it back
	// at once, but not before the old socket is gone.
	var ln net.Listener
	var err error
	for i := 0; i < 100; i++ {
		if ln, err = net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(d.port)); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		d.t.Fatalf("the stand-in daemon cannot listen on %d: %v", d.port, err)
	}
	d.mu.Lock()
	d.ln = ln
	d.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			d.mu.Lock()
			if d.ln != ln { // reset since: this connection is nobody's
				d.mu.Unlock()
				_ = c.Close()
				continue
			}
			d.conns[c] = true
			first, later := d.first, d.later
			d.mu.Unlock()
			go d.serve(c, first, later)
		}
	}()
}

// stopListening closes the listener and leaves the connections as they are:
// a daemon that has gone away while nginx still holds a connection to it.
func (d *scriptedDaemon) stopListening() {
	d.mu.Lock()
	ln := d.ln
	d.ln = nil
	d.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
}

func (d *scriptedDaemon) serve(c net.Conn, first, later string) {
	defer c.Close()
	br := bufio.NewReader(c)
	for n := 0; ; n++ {
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
		if !readRequest(br) {
			return
		}
		do := first
		if n > 0 {
			do = later
		}
		switch do {
		case "late":
			time.Sleep(2 * time.Second)
			fallthrough
		case "answer":
			if _, err := io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nCHALLENGE\n"); err != nil {
				return
			}
		case "handover":
			if _, err := io.WriteString(c, "HTTP/1.1 307 Temporary Redirect\r\nContent-Type: text/plain\r\nLocation: /\r\nContent-Length: 9\r\n\r\nHANDOVER\n"); err != nil {
				return
			}
		case "big":
			_, _ = io.WriteString(c, "HTTP/1.1 303 See Other\r\nCache-Control: no-store\r\nLocation: /"+strings.Repeat("a", 6000)+"\r\nContent-Length: 0\r\n\r\n")
			return
		case "partial":
			_, _ = io.WriteString(c, "HTTP/1.1 403 Forbidden\r\nContent-Type: text/pl")
			return
		default: // "close"
			return
		}
	}
}

// readRequest reads one request off br, header and body; false when the
// connection ended first.
func readRequest(br *bufio.Reader) bool {
	length := 0
	for first := true; ; first = false {
		line, err := br.ReadString('\n')
		if err != nil {
			return false
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if first {
				return false
			}
			break
		}
		if name, value, ok := strings.Cut(line, ":"); ok && strings.EqualFold(name, "Content-Length") {
			length, _ = strconv.Atoi(strings.TrimSpace(value))
		}
	}
	if length > 0 {
		if _, err := io.CopyN(io.Discard, br, int64(length)); err != nil {
			return false
		}
	}
	return true
}

// nginxBeforeDaemon starts the nginx under test on the render, wired the way
// the install guide has it -- http.inc and upstream.conf in the http block,
// server.inc in the server, protect.inc in the one location, whose page the
// site itself serves -- with the daemon's upstream at daemonPort, and
// returns the port it listens on and its directory.  yaml is the rest of
// config.yml, from inside its nginx: section on; locations are more of the
// server's own, with DIR for the directory of the rendered files.
func nginxBeforeDaemon(t *testing.T, bin, mod, yaml, locations string, daemonPort int) (port int, dir string) {
	t.Helper()
	dir = t.TempDir()
	s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\nnginx_log:\n  enabled: false\n" +
		"community_bans:\n  subscribe_mode: \"off\"\nserver:\n  bind: 127.0.0.1\n  port: " + strconv.Itoa(daemonPort) + "\n" +
		"nginx:\n" + yaml)
	if err != nil {
		t.Fatalf("config.yml: %v", err)
	}
	port = freePorts(t, 1)[0]
	var b strings.Builder
	b.WriteString("load_module " + mod + ";\n")
	b.WriteString("daemon off;\nmaster_process off;\npid " + dir + "/nginx.pid;\nerror_log " + dir + "/error.log notice;\nevents { worker_connections 512; }\nhttp {\n")
	for _, p := range []string{"client_body", "proxy", "fastcgi", "uwsgi", "scgi"} {
		b.WriteString("    " + p + "_temp_path " + dir + "/tmp-" + p + ";\n")
	}
	b.WriteString("    access_log off;\n")
	b.WriteString("    include " + dir + "/http.inc;\n")
	b.WriteString("    include " + dir + "/upstream.conf;\n")
	b.WriteString("    server {\n")
	fmt.Fprintf(&b, "        listen 127.0.0.1:%d;\n        server_name test.local;\n", port)
	b.WriteString("        include " + dir + "/server.inc;\n")
	b.WriteString("        location / {\n            include " + dir + "/protect.inc;\n            try_files /__no_such_file__ @site;\n        }\n")
	b.WriteString("        location @site { return 200 \"SITE $request_method $uri $args\"; }\n")
	b.WriteString(strings.ReplaceAll(locations, "DIR", dir))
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
	return port, dir
}

// startNginxBeforeDaemon starts the nginx under test before the daemon at
// daemonPort (nginxBeforeDaemon).  The function it returns sends one request
// with no pass and gives back "<status> <body>".
func startNginxBeforeDaemon(t *testing.T, bin, mod, composeMode string, daemonPort int) func(method, path string) string {
	t.Helper()
	port, dir := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+composeMode+"\n", "", daemonPort)
	return func(method, path string) string {
		t.Helper()
		c, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
		body := ""
		if method != "GET" {
			body = "name=a&qty=1"
		}
		req := fmt.Sprintf("%s %s HTTP/1.1\r\nHost: test.local\r\nConnection: close\r\nContent-Length: %d\r\n\r\n%s", method, path, len(body), body)
		if _, err := io.WriteString(c, req); err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		raw, _ := io.ReadAll(c)
		head, rest, ok := strings.Cut(string(raw), "\r\n\r\n")
		if !ok || len(head) < len("HTTP/1.1 200") {
			log, _ := os.ReadFile(filepath.Join(dir, "error.log"))
			t.Fatalf("%s %s: nginx answered %q\n%s", method, path, raw, log)
		}
		// The body as it is, whatever framing nginx chose for it: every
		// answer here is short enough to read past a chunk size.
		if strings.Contains(strings.ToLower(head), "transfer-encoding: chunked") {
			if _, after, found := strings.Cut(rest, "\r\n"); found {
				rest = after
			}
		}
		return head[len("HTTP/1.1 "):len("HTTP/1.1 200")] + " " + strings.TrimSpace(strings.SplitN(rest, "\r\n", 2)[0])
	}
}

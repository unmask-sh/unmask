package moduletrial

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestParseBuild(t *testing.T) {
	b, err := parseBuild("nginx version: nginx/1.24.0 (Ubuntu)\nbuilt with OpenSSL 3.0.13 30 Jan 2024\nTLS SNI support enabled\n" +
		"configure arguments: --with-compat --with-http_v2_module --without-http_uwsgi_module\n")
	if err != nil || b.Version != (Version{1, 24, 0}) {
		t.Fatalf("%+v, %v", b, err)
	}
	if !b.with("http_v2_module") || b.with("http_realip_module") || !b.without("http_uwsgi_module") || b.without("http_v2_module") {
		t.Errorf("the options are not told apart: %+v", b)
	}
	for _, out := range []string{
		"",
		"nginx version: openresty/1.27.1.2\n",
		"Tengine version: Tengine/3.1.0\nnginx version: nginx/1.24.0\n",
		"nginx version: nginx/1.30.x\n",
	} {
		if b, err := parseBuild(out); err == nil {
			t.Errorf("%q is taken for nginx %s", out, b.Version)
		}
	}
}

// A trial goes by the first complaint in either log, less what every trial
// has in it.
func TestComplaint(t *testing.T) {
	tr := &trial{dir: t.TempDir()}
	tr.own = tr.dir
	const at = "2026/12/28 07:02:27 "
	quiet := at + "[notice] 12#12: start worker processes\n" +
		at + "[notice] 13#13: unmask: ban file \"" + tr.dir + "/ban.txt\" does not exist\n" +
		at + "[warn] 13#13: *3 a client request body is buffered to a temporary file\n" +
		at + "[crit] 13#13: *9 pread() \"" + tr.dir + "/ban.txt\" failed (21: Is a directory), client: 198.51.100.13\n"
	const terminal = `nginx: [alert] could not open error log file: open() "/var/log/nginx/error.log" failed (13: Permission denied)` + "\n"
	for _, c := range []struct{ name, output, log, want string }{
		{"nothing at all", "", "", ""},
		{"nothing to complain of", terminal, quiet, ""},
		{"an older nginx's clients that hung up", "", quiet +
			at + "[crit] 13#13: *27 SSL_do_handshake() failed (SSL: error:0A000126:SSL routines::unexpected eof while reading) while SSL handshaking, client: unix:, server: unix:/t/https\n" +
			at + "[crit] 13#13: *28 SSL_read() failed (SSL: error:0A000126:SSL routines::unexpected eof while reading error:80000020:system library::Broken pipe:tls_retry_write_records failure) while keepalive, client: unix:, server: unix:/t/https\n", ""},
		{"a module it refuses",
			terminal + `nginx: [emerg] module "/m/x.so" version 1030009 instead of 1030010 in ` + tr.dir + "/nginx.conf:1\n", "",
			`module "/m/x.so" version 1030009 instead of 1030010`},
		{"a worker that died", terminal, quiet + at + "[alert] 12#12: worker process 13 exited on signal 11\n" + at + "[error] 12#12: later\n",
			"worker process 13 exited on signal 11"},
		{"the module's own warning", "", quiet + at + "[warn] 13#13: unmask: bypass file is wrong\n", "unmask: bypass file is wrong"},
		{"a list it should have read", "", quiet + at + "[crit] 13#13: *9 pread() \"" + tr.dir + "/bypass-ip.txt\" failed (21: Is a directory)\n",
			`pread() "` + tr.dir + `/bypass-ip.txt" failed (21: Is a directory)`},
	} {
		for name, text := range map[string]string{"output": c.output, "error.log": c.log} {
			if err := os.WriteFile(filepath.Join(tr.dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if got := tr.complaint(); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The configuration names nothing that the nginx in question does not know.
func TestConfigIsForThisNginx(t *testing.T) {
	for _, c := range []struct {
		version  Version
		options  string
		has, not []string
	}{
		{Version{1, 30, 10}, " --with-http_v2_module", []string{"http2 on;", "TLSv1.3", "limit_req_dry_run", "uwsgi_temp_path"}, []string{"ssl http2"}},
		{Version{1, 24, 0}, " --with-http_v2_module", []string{"ssl http2;", "limit_req_dry_run"}, []string{"http2 on"}},
		{Version{1, 14, 1}, " --with-http_v2_module", []string{"ssl http2;", "TLSv1.3"}, []string{"limit_req"}},
		{Version{1, 10, 3}, "", []string{" ssl;"}, []string{"http2", "TLSv1.3", "limit_req"}},
		{Version{1, 30, 10}, " --without-http_limit_req_module --without-http_uwsgi_module", []string{" ssl;", "scgi_temp_path"}, []string{"http2", "limit_req", "uwsgi"}},
	} {
		tr := &trial{dir: "/run/x", build: Build{Version: c.version, options: c.options}}
		text := tr.config()
		for _, w := range c.has {
			if !strings.Contains(text, w) {
				t.Errorf("nginx %s%s: no %q in\n%s", c.version, c.options, w, text)
			}
		}
		for _, w := range c.not {
			if strings.Contains(text, w) {
				t.Errorf("nginx %s%s: %q in\n%s", c.version, c.options, w, text)
			}
		}
	}
}

// Root writes in the trial's directory while nginx runs.  What nginx itself
// writes is in the one inside that its user has, and nothing else is.
func TestConfigWritesInNginxsOwnDirectory(t *testing.T) {
	tr := &trial{dir: "/run/x", own: "/run/x/nginx", build: Build{Version: Version{1, 30, 10}, options: " --with-http_v2_module"}}
	written := map[string]bool{"pid": true, "error_log": true, "listen": true, "client_body_temp_path": true,
		"proxy_temp_path": true, "fastcgi_temp_path": true, "uwsgi_temp_path": true, "scgi_temp_path": true}
	seen := map[string]bool{}
	for _, l := range strings.Split(tr.config(), "\n") {
		f := strings.Fields(l)
		if !strings.Contains(l, tr.dir) {
			continue
		}
		seen[f[0]] = true
		if own := strings.Contains(l, tr.own+"/"); own != written[f[0]] {
			t.Errorf("in nginx's own directory: %v, want %v: %s", own, written[f[0]], l)
		}
	}
	for d := range written {
		if !seen[d] {
			t.Errorf("no %s in the configuration", d)
		}
	}
}

// What nginx's user can put in the place of the log is not read by root.
func TestLogLinesReadsNothingElse(t *testing.T) {
	dir := t.TempDir()
	log, link, pipe := filepath.Join(dir, "error.log"), filepath.Join(dir, "link"), filepath.Join(dir, "pipe")
	if err := os.WriteFile(log, []byte("one\ntwo\nhalf a li"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(log, link); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{log: "one,two", link: "", pipe: "", dir: "", filepath.Join(dir, "none"): ""} {
		if got := strings.Join((&trial{}).logLines(path), ","); got != want {
			t.Errorf("%s: %q, want %q", filepath.Base(path), got, want)
		}
	}
}

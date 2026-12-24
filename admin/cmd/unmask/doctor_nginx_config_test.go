package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// nginxAsDaemonUser puts an nginx on PATH that answers as the real one does a
// user who is not root: -V works; -t and -T complain of the log, print what
// is given as said, and end at emerg.
func nginxAsDaemonUser(t *testing.T, conf, emerg string, said ...string) {
	t.Helper()
	bin := t.TempDir()
	ahead := ""
	for _, line := range said {
		ahead += "echo '" + line + "' >&2\n"
	}
	script := `#!/bin/sh
if [ "$1" = -V ]; then
	echo 'nginx version: nginx/1.26.3' >&2
	echo 'built with OpenSSL 3.0.7 1 Nov 2022' >&2
	echo 'configure arguments: --prefix=/opt/nginx --conf-path=` + conf + ` --with-http_v3_module --with-http_ssl_module' >&2
	exit 0
fi
echo 'nginx: [alert] could not open error log file: open() "/var/log/nginx/error.log" failed (13: Permission denied)' >&2
` + ahead + `echo '2026/12/22 15:59:04 [emerg] 1#1: ` + emerg + `' >&2
echo 'nginx: configuration file ` + conf + ` test failed' >&2
exit 1
`
	if err := os.WriteFile(filepath.Join(bin, "nginx"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")
}

// nginx complains of its log first, whatever else is the matter: the [emerg]
// line says whether it stopped at a permission, which tells nothing about the
// configuration, or at a fault, which is an error of doctor's.  A permission
// refused after "syntax is ok" leaves the configuration read, and well.
func TestNginxTestIsJudgedByWhereItStopped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root is refused nothing")
	}
	const read = "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok"
	for _, c := range []struct{ name, said, emerg, level, want string }{
		{"a key only root reads", "", `cannot load certificate key "/etc/pki/tls/private/x.key": BIO_new_file() failed (SSL: error:8000000D:system library::Permission denied)`, "skip", "`nginx -t` as root"},
		{"the pid file", read, `open() "/run/nginx.pid" failed (13: Permission denied)`, "ok", "reads the whole configuration"},
		{"the pid file, in the daemon's unit", read, `open() "/run/nginx.pid" failed (30: Read-only file system)`, "ok", "reads the whole configuration"},
		{"the pid file's directory, before nginx's first start", read, `open() "/run/nginx/nginx.pid" failed (2: No such file or directory)`, "ok", "when it starts"},
		{"a log directory that is missing", read, `open() "/var/log/site/access.log" failed (2: No such file or directory)`, "err", "FAILS to load"},
		{"a fault of the site's", "", `unknown directive "limit_rq_zone" in /etc/nginx/conf.d/site.conf:12`, "err", "FAILS to load"},
		{"a fault in unmask's files", "", `duplicate location "/unmask/" in /var/lib/unmask/nginx/server.inc:7`, "err", "references unmask"},
		{"an address nginx cannot have", read, `bind() to 192.0.2.1:80 failed (99: Cannot assign requested address)`, "err", "FAILS to load"},
		// What modules say of a file that root alone reads, in full.
		{"ModSecurity's rules", "", `"modsecurity_rules_file" directive Failed to open the file: /etc/nginx/modsec/main.conf in /etc/nginx/nginx.conf:20`, "skip", "`nginx -t` as root"},
		{"ModSecurity's debug log", "", `"modsecurity_rules_file" directive Rules error. File: /etc/nginx/modsec/main.conf. Line: 9. Column: 34. Failed to start DebugLog: Failed to open file: /var/log/modsec_debug.log  in /etc/nginx/nginx.conf:20`, "skip", "`nginx -t` as root"},
		{"a GeoIP2 database", "", `MMDB_open("/etc/nginx/geo/x.mmdb") failed - Error opening the specified MaxMind DB file in /etc/nginx/nginx.conf:9`, "skip", "`nginx -t` as root"},
	} {
		t.Run(c.name, func(t *testing.T) {
			nginxAsDaemonUser(t, "/etc/nginx/nginx.conf", c.emerg, c.said)
			var got []string
			add := func(level string) func(t, m string) {
				return func(_, m string) { got = append(got, level+": "+m) }
			}
			checkNginxConfTest(nginxConfig{}, add("ok"), add("skip"), add("err"))
			if len(got) != 1 || !strings.HasPrefix(got[0], c.level+": ") || !strings.Contains(got[0], c.want) {
				t.Errorf("got %q, want one %s with %q", got, c.level, c.want)
			}
		})
	}
}

// nginx passes over an include directory it may not list and says "syntax is
// ok", or stops elsewhere for want of what is in there: neither is a word on
// the configuration.  Doctor called the first well, and the second a fault.
func TestNginxTestOfAPartIsNotJudged(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root lists every directory")
	}
	dir := t.TempDir()
	conf, closed := filepath.Join(dir, "nginx.conf"), filepath.Join(dir, "vhosts")
	if err := os.WriteFile(conf, []byte("events { }\nhttp {\n    include "+closed+"/*.conf;\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(closed, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(closed, 0o700) }) // for TempDir's own
	var s settings.Settings
	s.Nginx.ConfPath = conf
	for _, c := range []struct {
		name, emerg string
		said        []string
	}{
		{"read to its end", `open() "/run/nginx.pid" failed (13: Permission denied)`, []string{"nginx: the configuration file " + conf + " syntax is ok"}},
		{"a map in there", `unknown "unmask_rq_log" variable`, nil},
		{"a module in there", `unknown directive "brotli" in ` + conf + `:12`, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			nginxAsDaemonUser(t, conf, c.emerg, c.said...)
			read := readNginxConfig(s)
			if !slices.Equal(read.unread, []string{closed}) {
				t.Fatalf("unread: %q, want %s", read.unread, closed)
			}
			said := ""
			judged := func(_, m string) { t.Errorf("judged by a part: %s", m) }
			checkNginxConfTest(read, judged, func(_, m string) { said = m }, judged)
			if !strings.Contains(said, "`nginx -t` as root") || c.said == nil && !strings.Contains(said, c.emerg) {
				t.Errorf("it says %q", said)
			}
		})
	}
}

// What the checks know of the configuration does not depend on nginx -T,
// which answers root alone, and what the files hide from them is said.
func TestNginxConfigIsReadFileByFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads every file")
	}
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	for _, d := range []string{"conf.d", "vhosts"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for path, text := range map[string]string{
		conf:                                "http {\n    error_log logs/site.log warn;\n    include conf.d/*.conf;\n    include vhosts/*;\n    include none/*.conf;\n    include " + dir + "/gone.conf;\n}\n",
		filepath.Join(dir, "conf.d/a.conf"): "server {\n    listen 443 quic;\n    location ~ ^/api/(.+)$ { include unmask/protect.inc; proxy_pass http://b/$1; }\n}\n",
		filepath.Join(dir, "conf.d/b.conf"): "server { }\n",
		filepath.Join(dir, "vhosts/c"):      "server { }\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	nginxAsDaemonUser(t, conf, `cannot load certificate key "/x.key": Permission denied`)
	var s settings.Settings
	s.Nginx.ConfPath = conf

	read := readNginxConfig(s)
	if len(read.unread) != 0 {
		t.Errorf("every file that is there was read, and it says %q was not", read.unread)
	}
	got, addOK, addWarn, _ := newCaptures()
	checkNginxProtectScope(read, s, addOK, addWarn)
	checkHTTP3JA4(read, addWarn)
	if len(got.warn) != 2 || !strings.Contains(got.warn[0], "a.conf:3 `location ~ ^/api/(.+)$`") || !strings.Contains(got.warn[1], "HTTP/3 JA4 | ") {
		t.Errorf("the numbered capture and the QUIC socket: got %q", got.warn)
	}

	// A file and a directory of the operator's own.
	for _, p := range []string{"conf.d/b.conf", "vhosts"} {
		p = filepath.Join(dir, p)
		if err := os.Chmod(p, 0); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(p, 0o755) }) // for TempDir's own
	}
	read = readNginxConfig(s)
	if want := []string{filepath.Join(dir, "conf.d/b.conf"), filepath.Join(dir, "vhosts")}; !slices.Equal(read.unread, want) {
		t.Errorf("unread: got %q, want %q", read.unread, want)
	}
	var said []string
	read.tellUnread(func(_, m string) { said = append(said, m) })
	if len(said) != 1 || !strings.Contains(said[0], filepath.Join(dir, "vhosts")) || !strings.Contains(said[0], "sudo nginx -T") {
		t.Errorf("it says %q", said)
	}
}

// The error log doctor reads is the one nginx writes: a relative path is under
// nginx's prefix, and without a directive it is the one nginx was built with.
func TestNginxErrorLogPath(t *testing.T) {
	nginxAsDaemonUser(t, "/etc/nginx/nginx.conf", "")
	for _, c := range []struct{ conf, want string }{
		{"error_log /var/log/nginx/error.log notice;\nhttp { }\n", "/var/log/nginx/error.log"},
		{"# error_log /old.log;\nhttp {\n    error_log \"logs/site.log\" warn;\n}\n", "/opt/nginx/logs/site.log"},
		{"http { }\n", "/opt/nginx/logs/error.log"},
		{"error_log stderr info;\n", ""},
		{"error_log syslog:server=unix:/dev/log;\n", ""},
	} {
		if got := nginxErrorLogPath(nginxConfig{text: c.conf}); got != c.want {
			t.Errorf("%q: got %q, want %q", c.conf, got, c.want)
		}
	}
	t.Setenv("PATH", t.TempDir())
	if got := nginxErrorLogPath(nginxConfig{}); got != "" {
		t.Errorf("without an nginx: got %q", got)
	}
}

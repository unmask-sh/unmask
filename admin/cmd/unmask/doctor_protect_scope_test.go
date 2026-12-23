package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// siteDump is an `nginx -T` of a host whose site is written in
// conf.d/site.conf; files are further ones, a name and its text each.  GATE
// stands for the include of protect.inc.
func siteDump(site string, files ...string) string {
	files = append([]string{"/etc/nginx/nginx.conf", "http {\n    include conf.d/*.conf;\n}", "/etc/nginx/conf.d/site.conf", site}, files...)
	var d strings.Builder
	for i := 0; i < len(files); i += 2 {
		fmt.Fprintf(&d, "# configuration file %s:\n%s\n\n", files[i], files[i+1])
	}
	return strings.ReplaceAll(d.String(), "GATE", "include /var/lib/unmask/nginx/protect.inc")
}

// The locations a protect.inc written in another location does not cover:
// nginx runs its lines for the location they are written in and for no other,
// so one inside it or beside it answers unjudged.  At server level the lines
// run before a location is picked, and cover all of them.
func TestUncoveredLocations(t *testing.T) {
	cases := []struct {
		name string
		dump string
		want []string // whole findings, in order
	}{
		{"at server level, the first form the install page shows", siteDump(`server {
    include /var/lib/unmask/nginx/server.inc;
    GATE;
    location / { try_files $uri $uri/ /index.php?$args; }
    location ~ \.php$ { fastcgi_pass unix:/run/php-fpm/www.sock; }
    location /downloads/ { location ~ \.pdf$ { expires 1h; } }
}`), nil},
		{"at server level, through a snippet", siteDump(`server {
    include snippets/unmask.conf;
    location / { GATE; proxy_pass http://app; }
    location /api/ { proxy_pass http://api; }
}`, "/etc/nginx/snippets/unmask.conf", "GATE;"), nil},
		{"beside the location that has it", siteDump(`server {
    location / {
        GATE;
        try_files $uri $uri/ /index.php?$args;
    }
    location ~ \.php$ {
        include fastcgi_params;
        fastcgi_pass unix:/run/php-fpm/www.sock;
    }
}`, "/etc/nginx/fastcgi_params", "fastcgi_param SCRIPT_NAME $fastcgi_script_name;"),
			[]string{"/etc/nginx/conf.d/site.conf:6 `location ~ \\.php$` (fastcgi_pass)"}},
		{"inside the location that has it, at any depth", siteDump(`server {
    location / {
        GATE;
        location /shop/ {
            location ~ \.php$ { fastcgi_pass unix:/run/php-fpm/www.sock; }
            proxy_pass http://shop;
        }
    }
}`), []string{
			"/etc/nginx/conf.d/site.conf:4 `location /shop/` (proxy_pass)",
			"/etc/nginx/conf.d/site.conf:5 `location ~ \\.php$` (fastcgi_pass)"}},
		{"every directive that hands a request on, however the location is written", siteDump(`server {
    location /login { GATE; proxy_pass http://app; }
    location / { proxy_pass http://app; }
    location = /cart { uwsgi_pass 127.0.0.1:3031; }
    location ^~ /cgi/ { scgi_pass 127.0.0.1:4000; }
    location ~* ^/rpc\. { grpc_pass grpc://127.0.0.1:50051; }
    location /ws { if ($http_upgrade = websocket) { proxy_pass http://ws; } }
}`), []string{
			"/etc/nginx/conf.d/site.conf:3 `location /` (proxy_pass)",
			"/etc/nginx/conf.d/site.conf:4 `location = /cart` (uwsgi_pass)",
			"/etc/nginx/conf.d/site.conf:5 `location ^~ /cgi/` (scgi_pass)",
			"/etc/nginx/conf.d/site.conf:6 `location ~* ^/rpc\\.` (grpc_pass)",
			"/etc/nginx/conf.d/site.conf:7 `location /ws` (proxy_pass)"}},
		{"an API and the static files excluded, as the install page shows it", siteDump(`server {
    location /api/ { proxy_pass http://api; }
    location /static/ { root /var/www/example; expires 1d; }
    location / { GATE; proxy_pass http://app; }
}`), []string{"/etc/nginx/conf.d/site.conf:2 `location /api/` (proxy_pass)"}},
		{"each with the include of its own", siteDump(`server {
    location / {
        GATE;
        location ~ \.php$ { GATE; fastcgi_pass unix:/run/php-fpm/www.sock; }
    }
    location /app/ { include snippets/guard*.conf; proxy_pass http://app; }
}`, "/etc/nginx/snippets/guard-1.conf", "include /etc/nginx/snippets/unmask.conf;",
			"/etc/nginx/snippets/unmask.conf", "GATE;"), nil},
		{"commented lines do not count", siteDump(`server {
    location / { GATE; proxy_pass http://app; }
    # location /old/ { proxy_pass http://old; }
    location /new/ {
        # GATE;
        proxy_pass http://new;   # GATE;
    }
}`), []string{"/etc/nginx/conf.d/site.conf:4 `location /new/` (proxy_pass)"}},
		{"a server that includes it nowhere", siteDump(`server {
    location / { proxy_pass http://app; }
    # location /login { GATE; }
}`), nil},
		{"server by server", siteDump(`server {
    server_name covered.example.com;
    GATE;
    location / { proxy_pass http://a; }
}
server {
    server_name plain.example.com;
    location / { proxy_pass http://b; }
}
server {
    server_name part.example.com;
    location /login { GATE; proxy_pass http://c; }
    location / { proxy_pass http://c; }
}`), []string{"/etc/nginx/conf.d/site.conf:13 `location /` (proxy_pass)"}},
		{"a snippet of two servers is named once", siteDump(`server {
    include snippets/app.conf;
}
server {
    include snippets/app.conf;
}`, "/etc/nginx/snippets/app.conf", "location / { GATE; proxy_pass http://app; }\nlocation /api/ { proxy_pass http://app; }"),
			[]string{"/etc/nginx/snippets/app.conf:2 `location /api/` (proxy_pass)"}},
		{"no visitor comes there, or nginx answers alone", siteDump(`server {
    location / { GATE; proxy_pass http://app; }
    location = /auth { internal; proxy_pass http://auth; }
    location /private/ { internal; location ~ \.php$ { fastcgi_pass 127.0.0.1:9000; } }
    location /status/ { allow 127.0.0.1; deny all; proxy_pass http://app; location /status/x { proxy_pass http://app; } }
    location ~ /\.ht { deny all; }
    location /old/ { return 301 /new/; }
}`), nil},
		{"open again inside a closed one, or closed for some methods only", siteDump(`server {
    location / { GATE; proxy_pass http://app; }
    location /status/ { deny all; location /status/public { allow all; proxy_pass http://app; } }
    location /read/ { limit_except GET { deny all; } proxy_pass http://app; }
}`), []string{
			"/etc/nginx/conf.d/site.conf:3 `location /status/public` (proxy_pass)",
			"/etc/nginx/conf.d/site.conf:4 `location /read/` (proxy_pass)"}},
		{"a named location is judged where the request comes from", siteDump(`server {
    location / { GATE; try_files $uri @app; }
    location @app { proxy_pass http://app; }
}`), nil},
		{"a named location reached past it", siteDump(`server {
    location / { GATE; try_files $uri @app; }
    location /pages/ { try_files $uri @app; }
    location /media/ { error_page 404 = @app; }
    location @app { proxy_pass http://app; }
}`), []string{
			"/etc/nginx/conf.d/site.conf:3 `location /pages/` (try_files @app)",
			"/etc/nginx/conf.d/site.conf:4 `location /media/` (error_page @app)"}},
		{"a named location that has the include", siteDump(`server {
    location / { try_files $uri @app; }
    location @app { GATE; proxy_pass http://app; }
}`), nil},
		{"files: inside the location that has it, not beside it", siteDump(`server {
    location / {
        GATE;
        root /srv/www;
        location /reports/ { autoindex on; }
        location ~ \.pdf$ { expires 1h; }
        location ~* \.(?:css|js|jpe?g|png)$ { expires 30d; }
        location = /robots.txt { log_not_found off; }
        location /static/ { expires 30d; }
        location /old/ { return 301 /new/; }
        location /blog/ { try_files $uri $uri/ /index.php?$args; }
        location /api/ { proxy_pass http://api; }
    }
    location /files/ { root /srv; }
}`), []string{
			"/etc/nginx/conf.d/site.conf:12 `location /api/` (proxy_pass)",
			"/etc/nginx/conf.d/site.conf:5 `location /reports/` (files)",
			"/etc/nginx/conf.d/site.conf:6 `location ~ \\.pdf$` (files)"}},
		{"an address a bypass path lets through", siteDump(`server {
    location /login { GATE; proxy_pass http://app; }
    location ^~ /.well-known/acme-challenge/ { proxy_pass http://acme; }
    location = /healthz { proxy_pass http://app; }
    location /healthz { proxy_pass http://app; }
}`), []string{"/etc/nginx/conf.d/site.conf:5 `location /healthz` (proxy_pass)"}},
		{"what a file nobody could read adds is not guessed", siteDump(`server {
    location / { GATE; proxy_pass http://app; }
    location /a/ { include snippets/unreadable.conf; proxy_pass http://app; }
    location /b/ { include snippets/none-*.conf; proxy_pass http://app; }
}`), []string{"/etc/nginx/conf.d/site.conf:4 `location /b/` (proxy_pass)"}},
		{"a file that includes itself ends", siteDump(`server {
    location / { GATE; proxy_pass http://app; }
    include conf.d/*.conf;
}`), nil},
		{"no configuration", "", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := uncoveredLocations(c.dump, settings.Nginx{}); !slices.Equal(got, c.want) {
				t.Errorf("got\n  %s\nwant\n  %s", strings.Join(got, "\n  "), strings.Join(c.want, "\n  "))
			}
		})
	}
}

// A bypass path of the operator's own counts like the shipped ones, for the
// location it covers whole: `^/$` lets the front page through, not the site.
func TestUncoveredLocationsFollowTheBypassPaths(t *testing.T) {
	var n settings.Nginx
	n.BypassPaths.Paths = []settings.BypassPath{{Path: "^/webhook/"}, {Path: "^/$"}, {Path: "^/api/", Disabled: true}}
	got := uncoveredLocations(siteDump(`server {
    location /login { GATE; proxy_pass http://app; }
    location / { proxy_pass http://app; }
    location /webhook/ { proxy_pass http://app; }
    location /api/ { proxy_pass http://app; }
}`), n)
	want := []string{
		"/etc/nginx/conf.d/site.conf:3 `location /` (proxy_pass)",
		"/etc/nginx/conf.d/site.conf:5 `location /api/` (proxy_pass)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The files unmask writes bring locations of their own, one of them with
// protect.inc in it: they neither make a site a protected one nor are named.
func TestUncoveredLocationsLeaveUnmasksOwnAlone(t *testing.T) {
	for _, compose := range []string{"never", "always"} {
		t.Run(compose, func(t *testing.T) {
			dir := t.TempDir()
			conf := filepath.Join(dir, "nginx.conf")
			if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			var s settings.Settings
			s.Nginx.OutputDir, s.Nginx.ConfPath, s.Nginx.RateComposeMode = dir, conf, compose
			if err := nginxconf.Render(s, dir, "test"); err != nil {
				t.Fatal(err)
			}
			var files []string
			for _, name := range []string{"server.inc", "protect.inc"} {
				b, err := os.ReadFile(filepath.Join(dir, name))
				if err != nil {
					t.Fatal(err)
				}
				files = append(files, filepath.Join(dir, name), string(b))
			}
			site := func(login string) string {
				return siteDump(fmt.Sprintf("server {\n    include %s/server.inc;\n    location /login { %s proxy_pass http://app; }\n    location / { proxy_pass http://app; }\n}", dir, login), files...)
			}
			if got := uncoveredLocations(site(""), s.Nginx); len(got) != 0 {
				t.Errorf("server.inc alone: want nothing named, got %q", got)
			}
			got := uncoveredLocations(site("include "+dir+"/protect.inc;"), s.Nginx)
			if want := []string{"/etc/nginx/conf.d/site.conf:4 `location /` (proxy_pass)"}; !slices.Equal(got, want) {
				t.Errorf("one location protected: got %q, want %q", got, want)
			}
		})
	}
}

// doctor's line: information, with the place, what it means and both ways to
// change it -- and never the old advice, which moved a server-level include
// into `location / { }` and left every .php address outside it.
func TestDoctorNamesTheLocationsProtectIncDoesNotCover(t *testing.T) {
	run := func(dump string) *checks {
		got, addOK, addWarn, _ := newCaptures()
		checkNginxProtectScope(nginxConfig{text: dump}, settings.Settings{}, addOK, addWarn)
		return got
	}
	got := run(siteDump("server {\n    include /var/lib/unmask/nginx/server.inc;\n    GATE;\n" +
		"    location / { try_files $uri /index.php?$args; }\n    location ~ \\.php$ { fastcgi_pass unix:/run/php-fpm/www.sock; }\n}"))
	if len(got.ok)+len(got.warn) != 0 {
		t.Errorf("protect.inc at server level covers the site: want silence, got ok=%q warn=%q", got.ok, got.warn)
	}

	site := "server {\n    location /login { GATE; proxy_pass http://app; }\n"
	got = run(siteDump(site + "    location /api/ { proxy_pass http://app; }\n}"))
	if len(got.ok) != 1 || len(got.warn) != 0 {
		t.Fatalf("one location without it: want one [OK] line, got ok=%q warn=%q", got.ok, got.warn)
	}
	for _, want := range []string{
		"nginx protect.inc scope | 1 location answers without protect.inc",
		"/etc/nginx/conf.d/site.conf:3 `location /api/` (proxy_pass).",
		"at server level, right below server.inc and above the server's own rewrite and break lines", "add the include to it",
	} {
		if !strings.Contains(got.ok[0], want) {
			t.Errorf("the line lacks %q: %s", want, got.ok[0])
		}
	}

	var many strings.Builder
	for i := range 11 {
		fmt.Fprintf(&many, "    location /p%d/ { proxy_pass http://app; }\n", i)
	}
	got = run(siteDump(site + many.String() + "}"))
	if len(got.ok) != 1 || !strings.Contains(got.ok[0], "11 locations answer") ||
		!strings.Contains(got.ok[0], "`location /p7/` (proxy_pass); and 3 more.") || strings.Contains(got.ok[0], "/p8/") {
		t.Errorf("eleven of them: want eight named and a count for the rest, got %q", got.ok)
	}
}

// doctor drops to the daemon's user, for whom `nginx -T` fails: the check
// reads the files themselves then, an include on the line of its location
// among them, and so does the one for numbered captures.
func TestProtectScopeIsReadWithoutNginxT(t *testing.T) {
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	site := filepath.Join(dir, "site.conf")
	for path, text := range map[string]string{
		conf:                                "http {\n    include site.conf;\n}\n",
		filepath.Join(dir, "php_params"):    "fastcgi_param SCRIPT_NAME $fastcgi_script_name;\n",
		filepath.Join(dir, "php_protected"): "include unmask/protect.inc;\n",
		site: "server {\n    location ~ ^/a/(.+)$ {\n        include unmask/protect.inc;\n        proxy_pass http://b/$1;\n    }\n" +
			"    location ~ \\.php$ { include php_params; fastcgi_pass 127.0.0.1:9000; }\n" +
			"    location ~ \\.php5$ { include php_protected; fastcgi_pass 127.0.0.1:9000; }\n}\n",
	} {
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nginx"), []byte("#!/bin/sh\necho 'nginx: [emerg] cannot load certificate key: Permission denied' >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":/usr/bin:/bin")

	var s settings.Settings
	s.Nginx.ConfPath = conf
	got, addOK, addWarn, _ := newCaptures()
	checkNginxProtectScope(readNginxConfig(s), s, addOK, addWarn)
	if len(got.ok) != 1 || !strings.Contains(got.ok[0], "1 location answers") || !strings.Contains(got.ok[0], site+":6 `location ~ \\.php$` (fastcgi_pass)") {
		t.Errorf("the uncovered location: got %q", got.ok)
	}
	if len(got.warn) != 1 || !strings.Contains(got.warn[0], site+":2 `location ~ ^/a/(.+)$`") {
		t.Errorf("the numbered capture: got %q", got.warn)
	}
}

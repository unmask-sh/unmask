package main

import (
	"slices"
	"strings"
	"testing"
)

// The servers that lost the http block's access_log to the line in server.inc.
func TestLostAccessLogs(t *testing.T) {
	const (
		inc = "# configuration file /var/lib/unmask/nginx/server.inc:\naccess_log syslog:server=unix:/run/unmask/log.sock unmask_minimal if=$unmask_log_keep;\nlocation ^~ /unmask/ { proxy_pass http://unmask_admin; }\n" +
			"# configuration file /var/lib/unmask/nginx/http.inc:\naccess_log syslog:server=unix:/run/unmask/log.sock unmask_minimal if=$unmask_log_keep;\n"
		main   = "/var/log/nginx/access.log main"
		listed = "access_log /var/log/nginx/access.log main;"
	)
	dump := func(httpLines, site, more string) string {
		return "nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n# configuration file /etc/nginx/nginx.conf:\nevents { }\n" +
			"stream { access_log /var/log/nginx/stream.log basic; server { listen 53; } }\nhttp {\n    " + httpLines +
			"\n    include /var/lib/unmask/nginx/http.inc;\n    include conf.d/*.conf;\n}\n" + inc +
			"# configuration file /etc/nginx/conf.d/site.conf:\n" + site + more
	}
	const plain = "server {\n    listen 80;\n    server_name a.example www.a.example;\n    include /var/lib/unmask/nginx/server.inc;\n    location / { access_log off; }\n}\n"
	for _, c := range []struct {
		name, http, site, more string
		servers, lines         []string
	}{
		{"none of its own", "access_log " + main + ";", plain, "",
			[]string{"/etc/nginx/conf.d/site.conf:1 (server_name a.example www.a.example)"}, []string{listed}},
		{"by way of a snippet, two servers", "access_log " + main + `; access_log "/srv/my logs/a.log" main buffer=32k;`,
			"server { include snippets/unmask.conf; }\n" + plain, "# configuration file /etc/nginx/snippets/unmask.conf:\ninclude /var/lib/unmask/nginx/server.inc;\n",
			[]string{"/etc/nginx/conf.d/site.conf:1", "/etc/nginx/conf.d/site.conf:2 (server_name a.example www.a.example)"},
			[]string{listed, `access_log "/srv/my logs/a.log" main buffer=32k;`}},
		{"one of its own", "access_log " + main + ";", strings.Replace(plain, "listen 80;", "listen 80; access_log /var/log/nginx/a.log;", 1), "", nil, []string{listed}},
		{"one of its own in a snippet", "access_log " + main + ";", strings.Replace(plain, "listen 80;", "include snippets/log.conf;", 1),
			"# configuration file /etc/nginx/snippets/log.conf:\naccess_log /var/log/nginx/a.log;\n", nil, []string{listed}},
		{"one of its own in a location", "access_log " + main + ";",
			strings.Replace(plain, "access_log off;", "location /a/ { access_log /var/log/nginx/a.log; }", 1), "", nil, []string{listed}},
		{"turned off", "access_log off;", plain, "", nil, nil},
		{"none in the http block", "", plain, "", nil, nil},
		{"a server without unmask", "access_log " + main + ";", "server { listen 80; }\n", "", nil, []string{listed}},
		{"the gateway container's servers, and one beside them", "access_log " + main + ";", plain,
			"# configuration file /etc/nginx/conf.d/unmask-gateway.conf:\n" + plain + "include /etc/unmask/gateway-vhosts.inc;\n" +
				"# configuration file /etc/unmask/gateway-vhosts.inc:\n" + plain,
			[]string{"/etc/nginx/conf.d/site.conf:1 (server_name a.example www.a.example)"}, []string{listed}},
	} {
		servers, lines := lostAccessLogs(dump(c.http, c.site, c.more))
		if !slices.Equal(servers, c.servers) || !slices.Equal(lines, c.lines) {
			t.Errorf("%s: %q, %q, want %q, %q", c.name, servers, lines, c.servers, c.lines)
		}
	}

	var msg string
	warnAccessLogs(dump("access_log "+main+";", strings.Repeat(plain, 7), ""), func(title, m string) { msg = title + " -- " + m })
	for _, want := range []string{"nginx access log -- 7 servers write nothing", "; and 2 more.", "write `" + listed + "` into the server block"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the warning lacks %q: %s", want, msg)
		}
	}
	msg = ""
	if warnAccessLogs("", func(_, m string) { msg = m }); msg != "" {
		t.Errorf("a warning about an empty dump: %s", msg)
	}
}

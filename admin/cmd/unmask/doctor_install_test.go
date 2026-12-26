package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The packages end at nginx's http block, and a site is protected by two
// lines in its own server { }.  Without them nginx -t passes, the daemon
// answers, and doctor called the install sound.
func TestDoctorSaysWhenNoSiteHasUnmask(t *testing.T) {
	placer := filepath.Join(t.TempDir(), "place-module.sh")
	if err := os.WriteFile(placer, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	old := pluginPlacer
	t.Cleanup(func() { pluginPlacer = old })

	var s settings.Settings
	s.Nginx.OutputDir = "/srv/unmask"
	file := func(path, text string) string { return "# configuration file " + path + ":\n" + text + "\n" }
	root := file("/etc/nginx/nginx.conf", "http {\n    include conf.d/*.conf;\n}")
	httpInc := file("/etc/nginx/conf.d/00-unmask.conf", "log_format unmask_minimal '$msec';")
	serverInc := file("/srv/unmask/server.inc", "location ^~ /unmask/admin/ {\n    include /srv/unmask/protect.inc;\n    proxy_pass http://unmask;\n}") +
		file("/srv/unmask/protect.inc", "set $unmask_gated 1;")
	site := func(body string) string {
		return file("/etc/nginx/conf.d/site.conf", "server {\n    listen 80;\n"+body+"\n}")
	}
	const srv, gate = "    include /srv/unmask/server.inc;\n", "    include /srv/unmask/protect.inc;\n"

	for _, c := range []struct {
		name   string
		plugin bool
		conf   nginxConfig
		want   string // the level, and a part of what is said
	}{
		{"no line in any server", true, nginxConfig{text: root + httpInc + site("")}, "err|include /srv/unmask/server.inc;"},
		{"the panel took the include of conf.d out too", true, nginxConfig{text: root + site("")}, "err|does nothing on this host's sites"},
		{"http.inc alone tells that this nginx is meant", false, nginxConfig{text: root + httpInc + site("")}, "err|does nothing"},
		{"the daemon of an nginx elsewhere", false, nginxConfig{text: root + site("")}, ""},
		{"counted, not protected", true, nginxConfig{text: root + httpInc + site(srv) + serverInc}, "warn|nobody is challenged"},
		{"both lines", true, nginxConfig{text: root + httpInc + site(srv+gate) + serverInc}, ""},
		{"in one location", true, nginxConfig{text: root + httpInc + site(srv+"    location / {\n    "+gate+"    }") + serverInc}, ""},
		{"by way of the site's own file", true, nginxConfig{text: root + httpInc + site("    include snippets/bots.conf;") +
			file("/etc/nginx/snippets/bots.conf", srv+gate) + serverInc}, ""},
		{"a file that could not be read may have them", true, nginxConfig{text: root + httpInc, unread: []string{"/etc/nginx/conf.d/site.conf"}}, ""},
		{"no nginx here", true, nginxConfig{}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			pluginPlacer = placer
			if !c.plugin {
				pluginPlacer += ".gone"
			}
			got, _, addWarn, addErr := newCaptures()
			checkSitesWired(c.conf, s, addWarn, addErr)
			level, part, _ := strings.Cut(c.want, "|")
			lines := append(got.warn, got.err...)
			if c.want == "" {
				if len(lines) != 0 {
					t.Errorf("want silence, got %q", lines)
				}
				return
			}
			if len(lines) != 1 || !strings.Contains(lines[0], part) || (level == "err") != (len(got.err) == 1) {
				t.Errorf("want one %s with %q, got warn=%q err=%q", level, part, got.warn, got.err)
			}
		})
	}
}

// nginx runs a server's set, if and rewrite lines from the top, and one that
// ends them leaves protect.inc unread for what it matches: those requests
// were served unjudged, and doctor called the server covered.
func TestDoctorNamesTheLinesAheadOfProtect(t *testing.T) {
	const srv, gate = "include /v/server.inc;\n", "include /v/protect.inc;\n"
	for _, c := range []struct {
		name, server string
		want         []string // parts of the one warning; none = silent
	}{
		{"right below server.inc", srv + gate + "rewrite ^/old/(.*)$ /new/$1 last;\n", nil},
		{"a rewrite above it", srv + "rewrite ^/old/(.*)$ /new/$1 last;\n" + gate, []string{"site.conf:3 `rewrite ^/old/(.*)$ /new/$1 last`", "1 line of"}},
		{"an if that breaks", srv + "if ($request_uri ~ ^/shop) {\n set $a 1;\n break;\n}\n" + gate, []string{"site.conf:3 `if ($request_uri ~ ^/shop) { break }`"}},
		{"above server.inc too", "break;\n" + srv + gate, []string{"site.conf:2 `break` (above server.inc too: bans do not apply there either)"}},
		{"in a file of the site's own", srv + "include snippets/cms.conf;\n" + gate, []string{"/etc/nginx/snippets/cms.conf:2 `rewrite ^/(.*)$ /index.php?q=$1 break`"}},
		{"redirects and answers", srv + "rewrite ^/a /b permanent;\nrewrite ^/c /d;\nif ($scheme = http) { return 301 https://$host$request_uri; }\n" + gate, nil},
		{"in a location", srv + "location / {\n rewrite ^/a /b break;\n " + gate + "}\n", nil},
		{"a location above it", srv + "location /x { rewrite ^/a /b break; }\n" + gate, nil},
		{"unmask's own rewrites", srv + gate, nil},
		{"no protect.inc", srv + "break;\n", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			dump := "# configuration file /etc/nginx/nginx.conf:\nhttp {\n include conf.d/*.conf;\n}\n" +
				"# configuration file /etc/nginx/conf.d/site.conf:\nserver {\n" + c.server + "}\n" +
				"# configuration file /etc/nginx/snippets/cms.conf:\n# a CMS\nrewrite ^/(.*)$ /index.php?q=$1 break;\n" +
				"# configuration file /v/server.inc:\nif ($unmask_banned_effective = \"1\") {\n rewrite ^ /unmask/challenge/ last;\n}\n" +
				"# configuration file /v/protect.inc:\nset $unmask_gated 1;\n"
			var got []string
			warnLinesAhead(dump, func(_, m string) { got = append(got, m) })
			if (len(got) == 1) != (len(c.want) > 0) || len(got) > 1 {
				t.Fatalf("got %q", got)
			}
			for _, w := range c.want {
				if !strings.Contains(got[0], w) {
					t.Errorf("lacks %q: %s", w, got[0])
				}
			}
		})
	}
}

// "nginx is not running" is for a host whose nginx is meant to run.
func TestDoctorSaysThatNginxDoesNotRun(t *testing.T) {
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "nginx"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	was, wasPID := procRoot, nginxPIDFiles
	t.Cleanup(func() { procRoot, nginxPIDFiles = was, wasPID })
	nginxPIDFiles = nil
	for _, c := range []struct {
		name, path string
		procs      map[int]string
		want       int
	}{
		{"it does not run", bin, map[int]string{1: "/usr/lib/systemd/systemd\x00--system"}, 1},
		{"it runs", bin, map[int]string{1: "/sbin/init", 40: "nginx: master process /usr/sbin/nginx"}, 0},
		{"no nginx here", t.TempDir(), map[int]string{1: "/sbin/init"}, 0},
		{"processes are hidden from the daemon", bin, map[int]string{70: "/usr/sbin/unmask\x00serve"}, 0},
		{"the daemon's own container", bin, map[int]string{1: "/usr/local/bin/unmask\x00serve\x00-config\x00/etc/unmask/config.yml"}, 0},
		{"the gateway's container", bin, map[int]string{1: "/bin/sh\x00/usr/local/bin/gateway-entrypoint.sh"}, 1},
	} {
		t.Setenv("PATH", c.path)
		procRoot = t.TempDir()
		for pid, args := range c.procs {
			d := filepath.Join(procRoot, strconv.Itoa(pid))
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, "cmdline"), []byte(args), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		got, _, addWarn, _ := newCaptures()
		if checkNginxRuns(addWarn); len(got.warn) != c.want {
			t.Errorf("%s: %q", c.name, got.warn)
		}
	}
}

// A row that is switched off lets nobody in and keeps nobody out: with every
// one of them off, anyone reaches the sign-in page, and doctor counted the
// row and said [OK].
func TestDoctorCountsTheAllowlistRowsThatAreOn(t *testing.T) {
	for _, c := range []struct {
		rows []string
		off  []bool
		want string
	}{
		{nil, nil, "warn: empty = anyone"},
		{[]string{"192.0.2.0/24"}, nil, "ok: 1 entr(ies)"},
		{[]string{"192.0.2.0/24"}, []bool{true}, "warn: 1 entr(ies), all switched off = anyone"},
		{[]string{"192.0.2.0/24", "198.51.100.7"}, []bool{false, true}, "ok: 1 entr(ies), 1 more switched off"},
	} {
		var got []string
		add := func(level string) func(t, m string) {
			return func(_, m string) { got = append(got, level+": "+m) }
		}
		checkAllowlist("x", c.rows, c.off, "anyone", add("ok"), add("warn"))
		if len(got) != 1 || got[0] != c.want {
			t.Errorf("%v %v: %q, want %q", c.rows, c.off, got, c.want)
		}
	}
}

// Every lifetime the settings page takes is fine by doctor as well: an hour
// was "outside the sensible range".
func TestDoctorTakesTheLifetimesOfTheSettingsPage(t *testing.T) {
	for sec, want := range map[int]string{
		60:            "ok: 1 minute (= 60 seconds)",
		3600:          "ok: 1 hour (= 3600 seconds)",
		604800:        "ok: 7 days (= 604800 seconds)",
		90061:         "ok: 90061 seconds (= 90061 seconds)",
		365 * 86400:   "ok: 365 days (= 31536000 seconds)",
		59:            "warn: 59 seconds is outside",
		365*86400 + 1: "warn: 31536001 seconds is outside",
	} {
		var got string
		checkPassLifetime("x", sec, func(_, m string) { got = "ok: " + m }, func(_, m string) { got = "warn: " + m })
		if !strings.HasPrefix(got, want) {
			t.Errorf("%d: %q, want %q", sec, got, want)
		}
	}
}

// An install that was set up under an earlier default has it in its file: the
// line names today's.  Another provider does not go by the value at all.
func TestDoctorNamesTheDefaultScoreOverALowerOne(t *testing.T) {
	for _, c := range []struct {
		in     settings.Captcha
		ok     bool
		want   string
		remark bool
	}{
		{settings.Captcha{Provider: "builtin", BuiltinScoreThreshold: 0.5}, true, "0.50", true},
		{settings.Captcha{BuiltinScoreThreshold: 0.75}, true, "0.75", true},
		{settings.Captcha{Provider: "builtin", BuiltinScoreThreshold: 0.8}, true, "0.80", false},
		{settings.Captcha{Provider: "builtin"}, true, "0.80", false},
		{settings.Captcha{Provider: "turnstile", BuiltinScoreThreshold: 0.5}, true, "0.50", false},
		{settings.Captcha{Provider: "builtin", BuiltinScoreThreshold: 1.5}, false, "value 1.50", false},
		{settings.Captcha{Provider: "builtin", BuiltinScoreThreshold: -1}, false, "value -1.00", false},
	} {
		line, ok := scoreThresholdLine(c.in)
		if ok != c.ok || !strings.HasPrefix(line, c.want) || strings.Contains(line, "the default is 0.80") != c.remark {
			t.Errorf("%+v: %v %q", c.in, ok, line)
		}
	}
}

// A table that could not be read is not a missing one, and a schema of a
// newer version is not "up to date".
func TestDoctorTellsWhatIsTheMatterWithTheTables(t *testing.T) {
	d := openStatsTestDB(t)
	run := func(ctx context.Context) *checks {
		got, addOK, addWarn, addErr := newCaptures()
		checkTables(ctx, d, addOK, addWarn, addErr)
		return got
	}
	if got := run(context.Background()); len(got.ok) != 1 || len(got.warn)+len(got.err) != 0 {
		t.Errorf("a sound database: %+v", got)
	}
	over, cancel := context.WithCancel(context.Background())
	cancel()
	if got := run(over); len(got.warn) != 1 || len(got.ok)+len(got.err) != 0 || !strings.Contains(got.warn[0], "could not be read") {
		t.Errorf("no time left to read: %+v", got)
	}
	if _, err := d.Exec("ALTER TABLE unmask_ban RENAME TO other"); err != nil {
		t.Fatal(err)
	}
	if got := run(context.Background()); len(got.err) != 1 || len(got.ok)+len(got.warn) != 0 || !strings.Contains(got.err[0], "missing: unmask_ban; `unmask migrate`") {
		t.Errorf("one table gone: %+v", got)
	}
}

func TestDoctorNoticesTheSchemaOfANewerVersion(t *testing.T) {
	d := openStatsTestDB(t)
	schema := func() *checks {
		got, addOK, addWarn, addErr := newCaptures()
		checkSchema(settings.Settings{}, d, addOK, addWarn, addErr)
		return got
	}
	if got := schema(); len(got.ok) != 1 || !strings.Contains(got.ok[0], "up to date") {
		t.Fatalf("a schema of this version: %+v", got)
	}
	newest, newer, err := db.NewerMigration(d)
	if err != nil || newer || newest == 0 {
		t.Fatalf("newest=%d newer=%v %v", newest, newer, err)
	}
	if _, err := d.Exec("INSERT INTO schema_migrations (version, name) VALUES (?, 'of a later version')", newest+1); err != nil {
		t.Fatal(err)
	}
	if got := schema(); len(got.warn) != 1 || len(got.ok)+len(got.err) != 0 || !strings.Contains(got.warn[0], "to schema "+strconv.Itoa(newest+1)) {
		t.Errorf("a schema of a newer version: %+v", got)
	}
}

// Under the fail-safe there is no module, whatever the last line of the
// access log lacked: the line about the fail-safe says so, and one that asks
// for a newer module beside it sends the reader the wrong way.
func TestSigHashIsSilentUnderTheFailsafe(t *testing.T) {
	dir := t.TempDir()
	s := settings.Settings{}
	s.Nginx.OutputDir = dir
	s.Secret.SigHash = "sha256"
	asLoggedWithoutModule(t, dir)
	got, addOK, addWarn, _ := newCaptures()
	checkSigHashModule(s, addOK, addWarn)
	if len(got.warn) != 1 || !strings.Contains(got.warn[0], "or an nginx without the module") {
		t.Errorf("a line without a module: %+v", got)
	}
	if err := os.WriteFile(filepath.Join(dir, nginxconf.FailsafeMarker), []byte("no module for this nginx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	got, addOK, addWarn, _ = newCaptures()
	checkSigHashModule(s, addOK, addWarn)
	if len(got.ok)+len(got.warn) != 0 {
		t.Errorf("under the fail-safe: %+v", got)
	}
}

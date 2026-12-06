package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// forwardAuthDump is an `nginx -T` of a host whose site includes the packaged
// forward-auth files.
const forwardAuthDump = `# configuration file /etc/nginx/nginx.conf:
http {
    include /etc/nginx/conf.d/*.conf;
}

# configuration file /etc/nginx/conf.d/site.conf:
server {
    include /etc/unmask/forward-auth/server.inc;
    location / {
        include /etc/unmask/forward-auth/protect.inc;
    }
}

# configuration file /etc/unmask/forward-auth/protect.inc:
auth_request /_unmask/check;
auth_request_set $unmask_chmode $upstream_http_x_unmask_chmode;
`

// moduleDump is an `nginx -T` of a module install with the Web Bot Auth and
// Privacy Pass detours rendered, and a forward-auth line left in a comment.
const moduleDump = `# configuration file /etc/nginx/conf.d/site.conf:
server {
    include /var/lib/unmask/nginx/server.inc;
    #     auth_request /_unmask/check;
    location / { include /var/lib/unmask/nginx/protect.inc; }   # was: auth_request /_unmask/check;
}

# configuration file /var/lib/unmask/nginx/server.inc:
location = /_unmask/_signed_route {
    auth_request /_unmask/_signed_verify;
}
location = /_unmask/_pat_route {
    auth_request /_unmask/_pat_verify;
}
`

func forwardAuthWarnings(t *testing.T, dump string, s settings.Settings, apache bool) []string {
	t.Helper()
	withRealIPDump(t, dump)
	var got []string
	checkForwardAuthDeprecated(s, apache, func(title, msg string) { got = append(got, title+": "+msg) })
	return got
}

// An install that decides through forward-auth is told, by name of the file
// that wires it, that this is the last release with it and where to move.
func TestDoctorTellsAForwardAuthInstallItIsDeprecated(t *testing.T) {
	got := forwardAuthWarnings(t, forwardAuthDump, settings.Settings{}, false)
	if len(got) != 1 {
		t.Fatalf("forward-auth through nginx: want one warning, got %d: %q", len(got), got)
	}
	for _, want := range []string{
		"forward-auth: ",
		"/etc/unmask/forward-auth/protect.inc",
		"deprecated",
		forwardAuthLastRelease + " is the last release",
		"/var/lib/unmask/nginx/server.inc",
		"unmask-plugin-nginx",
		"https://unmask.sh/install/#gateway",
	} {
		if !strings.Contains(got[0], want) {
			t.Errorf("the warning does not say %q:\n%s", want, got[0])
		}
	}
	if strings.Contains(got[0], "Apache: LuaHookAccessChecker") {
		t.Errorf("no Apache forward-auth on this host, yet the warning says it is wired:\n%s", got[0])
	}

	// The rendered directory named is the install's own.
	got = forwardAuthWarnings(t, forwardAuthDump, settings.Settings{Nginx: settings.Nginx{OutputDir: "/srv/unmask/nginx"}}, false)
	if len(got) != 1 || !strings.Contains(got[0], "/srv/unmask/nginx/protect.inc") {
		t.Errorf("a custom output_dir: the warning should name its files, got %q", got)
	}

	// Apache alone, and both at once.
	got = forwardAuthWarnings(t, moduleDump, settings.Settings{}, true)
	if len(got) != 1 || !strings.Contains(got[0], "Apache: LuaHookAccessChecker") || strings.Contains(got[0], "nginx: auth_request") {
		t.Errorf("forward-auth through Apache alone: got %q", got)
	}
	got = forwardAuthWarnings(t, forwardAuthDump, settings.Settings{}, true)
	if len(got) != 1 || !strings.Contains(got[0], "nginx: auth_request") || !strings.Contains(got[0], "Apache: LuaHookAccessChecker") {
		t.Errorf("forward-auth through both: one warning that names both, got %q", got)
	}
}

// An install of the module hears nothing: its Web Bot Auth and Privacy Pass
// detours are auth_requests too, and a forward-auth line in a comment is not
// loaded.  Nor does a host whose configuration could not be read.
func TestDoctorSaysNothingOfForwardAuthToAModuleInstall(t *testing.T) {
	if got := forwardAuthWarnings(t, moduleDump, settings.Settings{}, false); len(got) != 0 {
		t.Errorf("a module install: want no warning, got %q", got)
	}
	if got := forwardAuthWarnings(t, "", settings.Settings{}, false); len(got) != 0 {
		t.Errorf("no configuration to read: want no warning, got %q", got)
	}
}

// The detection reads the files as they ship: the packaged protect.inc and
// the snippet's own example wire the line it looks for, and the module's
// template -- the detours included -- does not.
func TestForwardAuthFilesAgainstTheShippedFiles(t *testing.T) {
	read := func(parts ...string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(append([]string{"..", "..", ".."}, parts...)...))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	as := func(name, body string) string { return "# configuration file " + name + ":\n" + body }

	if got := forwardAuthFiles(as("/etc/unmask/forward-auth/protect.inc", read("rpm", "conf", "forward-auth", "protect.inc"))); len(got) != 1 {
		t.Errorf("the packaged protect.inc is not recognised as forward-auth: %q", got)
	}
	if got := forwardAuthFiles(as("/etc/unmask/forward-auth/server.inc", read("rpm", "conf", "forward-auth", "server.inc"))); len(got) != 1 {
		t.Errorf("the packaged server.inc is not recognised as forward-auth: %q", got)
	}
	// The snippet ships its auth_request lines as a commented example: the
	// operator's own location, with the comment marks taken off, is what
	// loads.
	snippet := read("snippets", "nginx-forward-auth.conf")
	if got := forwardAuthFiles(as("snippet", snippet)); len(got) != 0 {
		t.Errorf("the snippet as shipped has its auth_request in a comment, yet it matched: %q", got)
	}
	example := ""
	for _, ln := range strings.Split(snippet, "\n") {
		if t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "#")); strings.HasPrefix(t, "auth_request ") {
			example = t
			break
		}
	}
	if example == "" {
		t.Fatal("the snippet no longer shows an auth_request line: the detection has nothing to follow")
	}
	if got := forwardAuthFiles(as("/etc/nginx/conf.d/site.conf", "location / {\n    "+example+"\n}\n")); len(got) != 1 {
		t.Errorf("the snippet's example line %q is not recognised as forward-auth", example)
	}
	for _, tmpl := range []string{"server.inc.tmpl", "http.conf.tmpl", "protect.inc.tmpl"} {
		body := read("admin", "internal", "nginxconf", "templates", tmpl)
		if got := forwardAuthFiles(as(tmpl, body)); len(got) != 0 {
			t.Errorf("the module's %s is taken for forward-auth", tmpl)
		}
	}
	if !strings.Contains(read("admin", "internal", "nginxconf", "templates", "server.inc.tmpl"), "auth_request /_unmask/_signed_verify;") {
		t.Error("the module's detour no longer reads `auth_request /_unmask/_signed_verify;`: check that forwardAuthFiles still tells it from forward-auth")
	}
}

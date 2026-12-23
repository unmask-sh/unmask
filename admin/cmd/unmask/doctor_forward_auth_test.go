package main

import (
	"os"
	"path/filepath"
	"slices"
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
// Privacy Pass detours rendered, and forward-auth lines left in comments.
const moduleDump = `# configuration file /etc/nginx/conf.d/site.conf:
server {
    include /var/lib/unmask/nginx/server.inc;
    #     auth_request /_unmask/check;
    # include /etc/unmask/forward-auth/server.inc;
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

// noApache points the Apache probes at nothing: no configuration tree, no
// package, no snippet.
func noApache(t *testing.T) {
	t.Helper()
	withApache(t, nil, "", nil)
}

// withApache stands in for the host's Apache: the configuration trees to
// scan, the package manager that reports unmask-web-apache ("" for none),
// and the snippet paths to look for.
func withApache(t *testing.T, roots []string, pkg string, confs []string) {
	t.Helper()
	prevRoots, prevPkg, prevConfs := apacheConfRoots, apachePackageInstalled, apacheWebConfs
	apacheConfRoots = roots
	apachePackageInstalled = func() string { return pkg }
	apacheWebConfs = confs
	t.Cleanup(func() {
		apacheConfRoots, apachePackageInstalled, apacheWebConfs = prevRoots, prevPkg, prevConfs
	})
	withGone(t)
}

// withGone: the paths pathGone reports missing for the rest of the test --
// none but these, whatever this host holds.
func withGone(t *testing.T, paths ...string) {
	t.Helper()
	prev := pathGone
	pathGone = func(p string) bool { return slices.Contains(paths, p) }
	t.Cleanup(func() { pathGone = prev })
}

// apacheTree writes an httpd configuration tree holding one file.
func apacheTree(t *testing.T, name, body string) (root, file string) {
	t.Helper()
	root = t.TempDir()
	file = filepath.Join(root, "conf.d", name)
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, file
}

type doctorLines struct{ warn, err []string }

func forwardAuthFindings(t *testing.T, dump string, s settings.Settings) doctorLines {
	t.Helper()
	var got doctorLines
	checkForwardAuthRemoved(nginxConfig{text: dump}, s,
		func(title, msg string) { got.warn = append(got.warn, title+": "+msg) },
		func(title, msg string) { got.err = append(got.err, title+": "+msg) })
	return got
}

// A web server still wired for forward-auth is an error: every request it
// guards now passes.  The error names the file that does it and where to go.
func TestDoctorErrsOnAForwardAuthNginx(t *testing.T) {
	noApache(t)
	got := forwardAuthFindings(t, forwardAuthDump, settings.Settings{})
	if len(got.err) != 1 || len(got.warn) != 0 {
		t.Fatalf("forward-auth through nginx: want one error and no warning, got %+v", got)
	}
	for _, want := range []string{
		"forward-auth: ",
		"nginx: /etc/nginx/conf.d/site.conf, /etc/unmask/forward-auth/protect.inc",
		"removed in unmask " + forwardAuthRemovedIn,
		"answers pass to every one",
		"/var/lib/unmask/nginx/server.inc",
		"unmask-plugin-nginx",
		"https://unmask.sh/install/#gateway",
		"UPGRADING.md",
	} {
		if !strings.Contains(got.err[0], want) {
			t.Errorf("the error does not say %q:\n%s", want, got.err[0])
		}
	}
	if strings.Contains(got.err[0], "Apache") {
		t.Errorf("no Apache on this host, yet the error names it:\n%s", got.err[0])
	}

	// The rendered directory named is the install's own.
	got = forwardAuthFindings(t, forwardAuthDump, settings.Settings{Nginx: settings.Nginx{OutputDir: "/srv/unmask/nginx"}})
	if len(got.err) != 1 || !strings.Contains(got.err[0], "/srv/unmask/nginx/protect.inc") {
		t.Errorf("a custom output_dir: the error should name its files, got %+v", got)
	}
}

// The include alone is enough: with the packaged files gone the file it names
// is not in the dump, and the line in the site's own file is what is left.
func TestDoctorFindsTheForwardAuthIncludeAlone(t *testing.T) {
	noApache(t)
	for _, inc := range []string{
		"include /etc/unmask/forward-auth/protect.inc;",
		`include "/etc/unmask/forward-auth/server.inc";`,
		"include /usr/share/unmask/snippets/nginx-forward-auth.conf;",
	} {
		dump := "# configuration file /etc/nginx/conf.d/site.conf:\nserver {\n    " + inc + "\n}\n"
		got := forwardAuthFindings(t, dump, settings.Settings{})
		if len(got.err) != 1 || !strings.Contains(got.err[0], "nginx: /etc/nginx/conf.d/site.conf") {
			t.Errorf("%s: want the error naming site.conf, got %+v", inc, got)
		}
	}
	// Other files under the same directories are not forward-auth.
	for _, inc := range []string{
		"include /etc/unmask/nginx/server.inc;",
		"include /usr/share/unmask/snippets/something-else.conf;",
	} {
		dump := "# configuration file /etc/nginx/conf.d/site.conf:\nserver {\n    " + inc + "\n}\n"
		if got := forwardAuthFindings(t, dump, settings.Settings{}); len(got.err)+len(got.warn) != 0 {
			t.Errorf("%s: taken for forward-auth: %+v", inc, got)
		}
	}
}

// Apache's hook is the same error, named by the file that holds it; one line
// names both servers when both are wired.  A commented hook (the snippet's
// example) is not loaded and does not count.
func TestDoctorErrsOnAForwardAuthApache(t *testing.T) {
	root, file := apacheTree(t, "site.conf",
		"<VirtualHost *:443>\n    LuaHookAccessChecker /etc/httpd/unmask.lua handle_request\n</VirtualHost>\n")
	withApache(t, []string{root}, "", nil)
	got := forwardAuthFindings(t, moduleDump, settings.Settings{})
	if len(got.err) != 1 || len(got.warn) != 0 {
		t.Fatalf("forward-auth through Apache: want one error and no warning, got %+v", got)
	}
	for _, want := range []string{
		"Apache: LuaHookAccessChecker in " + file,
		"removed in unmask " + forwardAuthRemovedIn,
		"answers pass to every one",
		"gateway container in front of Apache (https://unmask.sh/install/#gateway)",
		"remove the LuaHookAccessChecker lines",
		"UPGRADING.md",
	} {
		if !strings.Contains(got.err[0], want) {
			t.Errorf("the error does not say %q:\n%s", want, got.err[0])
		}
	}
	// Apache cannot include the module's files: the nginx steps are not its.
	for _, not := range []string{"nginx: ", "in place of the forward-auth ones"} {
		if strings.Contains(got.err[0], not) {
			t.Errorf("forward-auth through Apache alone, yet the error says %q:\n%s", not, got.err[0])
		}
	}
	got = forwardAuthFindings(t, forwardAuthDump, settings.Settings{})
	if len(got.err) != 1 {
		t.Fatalf("forward-auth through both: want one error, got %+v", got)
	}
	for _, want := range []string{"nginx: ", "Apache: ", "in place of the forward-auth ones", "in front of Apache"} {
		if !strings.Contains(got.err[0], want) {
			t.Errorf("forward-auth through both: the error does not say %q:\n%s", want, got.err[0])
		}
	}

	commented, _ := apacheTree(t, "site.conf", "#   LuaHookAccessChecker /etc/httpd/unmask.lua handle_request\n")
	withApache(t, []string{commented}, "", nil)
	if got := forwardAuthFindings(t, moduleDump, settings.Settings{}); len(got.err)+len(got.warn) != 0 {
		t.Errorf("a commented hook taken for a wired one: %+v", got)
	}

	// Debian's layout: a site in sites-available is loaded only once
	// sites-enabled links to it.
	debian := t.TempDir()
	for _, dir := range []string{"sites-available", "sites-enabled"} {
		if err := os.MkdirAll(filepath.Join(debian, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(debian, "sites-available", "shop.conf"),
		[]byte("<VirtualHost *:443>\n    LuaHookAccessChecker /etc/apache2/unmask.lua handle_request\n</VirtualHost>\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	withApache(t, []string{debian}, "", nil)
	if got := forwardAuthFindings(t, moduleDump, settings.Settings{}); len(got.err)+len(got.warn) != 0 {
		t.Errorf("a site nothing enables taken for a wired one: %+v", got)
	}
	enabled := filepath.Join(debian, "sites-enabled", "shop.conf")
	if err := os.Symlink(filepath.Join("..", "sites-available", "shop.conf"), enabled); err != nil {
		t.Fatal(err)
	}
	got = forwardAuthFindings(t, moduleDump, settings.Settings{})
	if len(got.err) != 1 || !strings.Contains(got.err[0], "Apache: LuaHookAccessChecker in "+enabled+")") || strings.Contains(got.err[0], "sites-available") {
		t.Errorf("an enabled site: want the error naming its link alone, got %+v", got)
	}
}

// Where the upgrade took the packaged files away (0.1.63 on), the error says
// that nginx no longer loads the configuration, and names the include it
// lost; where they are still on disk (dpkg keeps them until a purge), it does
// not.  A pattern that matches nothing is no error to nginx, and is not named.
func TestDoctorSaysTheForwardAuthIncludeIsGone(t *testing.T) {
	noApache(t)
	withGone(t, "/etc/unmask/forward-auth/server.inc")
	got := forwardAuthFindings(t, forwardAuthDump, settings.Settings{})
	if len(got.err) != 1 {
		t.Fatalf("want one error, got %+v", got)
	}
	for _, want := range []string{
		"nginx no longer loads that configuration: it includes /etc/unmask/forward-auth/server.inc, which went with unmask " + forwardAuthFilesRemovedIn,
		"nginx -t fails",
		"in place of the forward-auth ones",
	} {
		if !strings.Contains(got.err[0], want) {
			t.Errorf("the error does not say %q:\n%s", want, got.err[0])
		}
	}
	if strings.Contains(got.err[0], "protect.inc, which went") || strings.Contains(got.err[0], "protect.inc, /etc") {
		t.Errorf("a file still on disk is named as gone:\n%s", got.err[0])
	}

	withGone(t)
	if got := forwardAuthFindings(t, forwardAuthDump, settings.Settings{}); len(got.err) != 1 || strings.Contains(got.err[0], "no longer loads") {
		t.Errorf("the files still on disk: want the error without the load failure, got %+v", got)
	}

	glob := "# configuration file /etc/nginx/conf.d/site.conf:\nserver {\n    include /etc/unmask/forward-auth/*.inc;\n}\n"
	withGone(t, "/etc/unmask/forward-auth/*.inc")
	if got := forwardAuthFindings(t, glob, settings.Settings{}); len(got.err) != 1 || strings.Contains(got.err[0], "no longer loads") {
		t.Errorf("a glob include: want the error without the load failure, got %+v", got)
	}
}

// The hook's Lua file was a link that unmask-web-apache installed, and went
// with the package: the error says the site's requests fail, and names the
// file.  A hook whose file is still there (a copy the operator made) hears
// only that it protects nothing.
func TestDoctorSaysTheApacheHookFileIsGone(t *testing.T) {
	root, _ := apacheTree(t, "site.conf",
		"<VirtualHost *:443>\n    LuaHookAccessChecker \"/etc/httpd/unmask.lua\" handle_request\n</VirtualHost>\n")
	withApache(t, []string{root}, "", nil)
	withGone(t, "/etc/httpd/unmask.lua")
	got := forwardAuthFindings(t, moduleDump, settings.Settings{})
	if len(got.err) != 1 {
		t.Fatalf("want one error, got %+v", got)
	}
	want := "Apache fails every request of a site whose hook names /etc/httpd/unmask.lua, which went with the unmask-web-apache package in unmask " + forwardAuthFilesRemovedIn
	if !strings.Contains(got.err[0], want) {
		t.Errorf("the error does not say %q:\n%s", want, got.err[0])
	}
	if strings.Contains(got.err[0], "nginx no longer loads") {
		t.Errorf("no nginx include is gone, yet the error says so:\n%s", got.err[0])
	}

	withGone(t)
	if got := forwardAuthFindings(t, moduleDump, settings.Settings{}); len(got.err) != 1 || strings.Contains(got.err[0], "Apache fails every request") {
		t.Errorf("the Lua file still there: want the error without the failure, got %+v", got)
	}
}

// What the Apache package left without the hook protects nothing: a warning
// that names it.  With the hook wired the error says it all.
func TestDoctorWarnsOfTheApachePackageLeftBehind(t *testing.T) {
	_, snippet := apacheTree(t, "unmask-web.conf", "# the snippet, hook commented out\n")
	withApache(t, nil, "rpm", []string{snippet, filepath.Join(t.TempDir(), "absent.conf")})
	got := forwardAuthFindings(t, moduleDump, settings.Settings{})
	if len(got.err) != 0 || len(got.warn) != 1 {
		t.Fatalf("want one warning and no error, got %+v", got)
	}
	for _, want := range []string{"the unmask-web-apache package (rpm), " + snippet + ".", "unmask " + forwardAuthRemovedIn + " removed", "protects anything now", "https://unmask.sh/install/#gateway"} {
		if !strings.Contains(got.warn[0], want) {
			t.Errorf("the warning does not say %q:\n%s", want, got.warn[0])
		}
	}
	if strings.Contains(got.warn[0], "absent.conf") {
		t.Errorf("the warning names a file that is not there:\n%s", got.warn[0])
	}

	root, _ := apacheTree(t, "site.conf", "LuaHookAccessChecker /etc/apache2/unmask.lua handle_request\n")
	withApache(t, []string{root}, "dpkg", []string{snippet})
	if got := forwardAuthFindings(t, moduleDump, settings.Settings{}); len(got.err) != 1 || len(got.warn) != 0 {
		t.Errorf("hook and package: want the error alone, got %+v", got)
	}
}

// An install of the module hears nothing: its Web Bot Auth and Privacy Pass
// detours are auth_requests too, and forward-auth lines in comments are not
// loaded.  Nor does a host whose configuration could not be read.
func TestDoctorSaysNothingOfForwardAuthToAModuleInstall(t *testing.T) {
	noApache(t)
	if got := forwardAuthFindings(t, moduleDump, settings.Settings{}); len(got.err)+len(got.warn) != 0 {
		t.Errorf("a module install: want nothing, got %+v", got)
	}
	if got := forwardAuthFindings(t, "", settings.Settings{}); len(got.err)+len(got.warn) != 0 {
		t.Errorf("no configuration to read: want nothing, got %+v", got)
	}
}

// The detection against what shipped: the packaged protect.inc and server.inc
// (0.1.62's, still on disk where dpkg kept them) and the snippet's own example
// wire the line it looks for, the snippet as shipped (its example commented
// out) and the module's templates -- the detours included -- do not.  The
// packaged files left the tree with 0.1.63; their lines are kept here.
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

	shipped := map[string]string{
		"protect.inc": "# /etc/unmask/forward-auth/protect.inc -- thin snippet that turns protection on.\n" +
			"auth_request /_unmask/check;\n" +
			"auth_request_set $unmask_chmode $upstream_http_x_unmask_chmode;\n",
		"server.inc": "location = /_unmask/check {\n    internal;\n    proxy_pass http://unmask_daemon/unmask/api/check;\n}\n" +
			"location @unmask_protected {\n    auth_request /_unmask/check;\n}\n" +
			"location ^~ /unmask/challenge/ {\n    auth_request off;\n    proxy_pass http://unmask_daemon;\n}\n",
	}
	for f, body := range shipped {
		if got := forwardAuthFiles(as("/etc/unmask/forward-auth/"+f, body)); len(got) != 1 {
			t.Errorf("the packaged %s is not recognised as forward-auth: %q", f, got)
		}
	}
	// The snippet shipped its auth_request lines as a commented example: the
	// operator's own location, with the comment marks taken off, is what
	// loads.
	snippet := "#   Then wire auth_request into the location(s) you want guarded:\n" +
		"#   location / {\n#     auth_request /_unmask/check;\n" +
		"#     auth_request_set $unmask_action $upstream_http_x_unmask_action;\n#   }\n"
	if got := forwardAuthFiles(as("snippet", snippet)); len(got) != 0 {
		t.Errorf("the snippet as shipped has its auth_request in a comment, yet it matched: %q", got)
	}
	if got := forwardAuthFiles(as("/etc/nginx/conf.d/site.conf", "location / {\n    auth_request /_unmask/check;\n}\n")); len(got) != 1 {
		t.Error("the snippet's example line is not recognised as forward-auth")
	}
	for _, tmpl := range []string{"server.inc.tmpl", "http.conf.tmpl", "protect.inc.tmpl"} {
		if got := forwardAuthFiles(as(tmpl, read("admin", "internal", "nginxconf", "templates", tmpl))); len(got) != 0 {
			t.Errorf("the module's %s is taken for forward-auth", tmpl)
		}
	}
	if !strings.Contains(read("admin", "internal", "nginxconf", "templates", "server.inc.tmpl"), "auth_request /_unmask/_signed_verify;") {
		t.Error("the module's detour no longer reads `auth_request /_unmask/_signed_verify;`: check that forwardAuthFiles still tells it from forward-auth")
	}
}

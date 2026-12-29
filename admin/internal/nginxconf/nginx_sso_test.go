package nginxconf

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxServesTheChallengeOnASiteWithSingleSignOn: auth_request at server
// level, as the sign-on proxies' own examples have it, holds for /unmask/ as
// well, and its subrequest runs through server.inc and a protect.inc at server
// level with the variables of the request it is for.  A visitor without a pass
// got nginx's bare 403, whatever the sign-on said, and no challenge to solve.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxServesTheChallengeOnASiteWithSingleSignOn(t *testing.T) {
	if os.Getenv("UNMASK_TEST_NGINX") == "" {
		t.Skip("UNMASK_TEST_NGINX is not set")
	}
	was := withAuthRequest
	withAuthRequest = func() bool { return true }
	t.Cleanup(func() { withAuthRequest = was })
	const sso = "        auth_request /sso;\n        location = /sso { internal; return 204; }\n"
	// The sign-on, or an address the visitor does not have: written at server
	// level, the address list is all that is left in unmask's own locations
	// (below); doctor has the operator write it in the site's.
	const either = " satisfy any; allow 192.0.2.0/24; deny all; auth_request /sso;"
	for name, lines := range map[string]string{
		"protect.inc at server level": sso + "        include DIR/protect.inc;\n        location / { try_files /none @site; }\n",
		"protect.inc in the location": sso + "        location / { include DIR/protect.inc; try_files /none @site; }\n",
		"the sign-on or an address, in the location": "        location = /sso { internal; return 204; }\n        include DIR/protect.inc;\n" +
			"        location / {" + either + " try_files /none @site; }\n",
	} {
		ask := startSite(t, "", "", lines+"        location @site { return 200 SITE; }\n")
		if status, body := ask(siteVisitor, "/page"); status != "403" || body != "DAEMON" {
			t.Errorf("%s, no pass: %s %.80q, want the daemon's challenge", name, status, body)
		}
		if status, body := ask(siteVisitor, "/page", sitePass(t)); status != "200" || body != "SITE" {
			t.Errorf("%s, with a pass: %s %.80q, want the site", name, status, body)
		}
	}
	ask := startSite(t, "", "", "       "+either+"\n        location = /sso { internal; return 204; }\n        include DIR/protect.inc;\n        location / { try_files /none @site; }\n        location @site { return 200 SITE; }\n")
	if status, body := ask(siteVisitor, "/page"); status != "403" || strings.Contains(body, "DAEMON") {
		t.Errorf("the sign-on or an address, at server level: %s %.80q; the challenge is served, and doctor (warnSignOnOrAddress) says it is not", status, body)
	}
}

// asBuilt renders for the nginx at bin until the test is over: with
// auth_request in it, or without.
func asBuilt(t *testing.T, bin string) {
	t.Helper()
	out, err := exec.Command(bin, "-V").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -V: %v\n%s", bin, err, out)
	}
	was, has := withAuthRequest, strings.Contains(string(out), "--with-http_auth_request_module")
	withAuthRequest = func() bool { return has }
	t.Cleanup(func() { withAuthRequest = was })
}

// TestNginxAnswersAheadOfTheSignOn: two more locations of unmask's own are
// ahead of the site's sign-on.  A banned client is told so, whatever the
// sign-on says of it; and an upload over the size unmask's location takes meets
// the challenge.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxAnswersAheadOfTheSignOn(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	was := withAuthRequest
	withAuthRequest = func() bool { return true }
	t.Cleanup(func() { withAuthRequest = was })
	sso := func(says string) string {
		return "        auth_request /sso;\n        location = /sso { internal; return " + says + "; }\n"
	}

	const banned = "127.0.0.2"
	banFile := filepath.Join(t.TempDir(), "banned.txt")
	if err := os.WriteFile(banFile, []byte(banned+"||manual|deny\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	ask := startSite(t, "nginx:\n  honeypot:\n    ban_file_path: "+banFile+"\n", "",
		sso("401")+"        include DIR/protect.inc;\n        location / { try_files /none @site; }\n        location @site { return 200 SITE; }\n")
	if status, body := ask(banned, "/page"); status != "403" || body != "DAEMON" {
		t.Errorf("a banned client: %s %.80q, want the ban's page", status, body)
	}
	if status, _ := ask(siteVisitor, "/page", sitePass(t)); status != "401" {
		t.Errorf("a visitor with a pass who is not signed in: %s, want the sign-on's 401", status)
	}

	for _, mode := range flows {
		d := newAskedDaemon(t)
		port, _ := nginxBeforeDaemon(t, bin, mod, "  rate_compose_mode: "+mode+"\n", sso("204")+uploadLocations, d.port())
		answer := sendUpload(t, port, "/photos/up?x=1", 5<<20, "", false)
		if asked := d.take(); !strings.HasPrefix(answer, "403 CHALLENGE") || asked != "POST /unmask/challenge/ for /photos/up?x=1, 0 bytes" {
			t.Errorf("rate_compose_mode=%s, an upload of 5 MB: answered %.60q, the daemon asked %q", mode, answer, asked)
		}
	}
}

// An nginx built without auth_request refuses a file that names it; and the
// admin stays behind the site's sign-on in one that has it.
func TestAuthRequestIsNamedForAnNginxThatHasIt(t *testing.T) {
	var s settings.Settings
	s.Nginx.OutputDir = t.TempDir()
	d, err := buildRenderData(s, s.Nginx.OutputDir, "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, has := range []bool{true, false} {
		d.AuthRequest = has
		srv, err := renderToString("templates/server.inc.tmpl", d)
		if err != nil {
			t.Fatal(err)
		}
		srv = withoutComments(srv)
		for location, off := range map[string]bool{
			"location ^~ /unmask/admin/ {": false,
			"location ^~ /unmask/_ban {":   has,
			"location ^~ /unmask/ {":       has,
			"location @unmask_big_body {":  has,
		} {
			_, body, ok := strings.Cut(srv, location)
			body, _, _ = strings.Cut(body, "\n}")
			if !ok || strings.Contains(body, "auth_request off;") != off {
				t.Errorf("auth_request in nginx: %v; %s is out from behind the site's sign-on: %v, want %v (there: %v)", has, location, !off, off, ok)
			}
		}
		if !has && strings.Contains(srv, "auth_request") {
			t.Error("a file for an nginx without auth_request names it")
		}
	}
}

package nginxconf

import (
	"os"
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
	for name, lines := range map[string]string{
		"protect.inc at server level": sso + "        include DIR/protect.inc;\n        location / { try_files /none @site; }\n",
		"protect.inc in the location": sso + "        location / { include DIR/protect.inc; try_files /none @site; }\n",
	} {
		ask := startSite(t, "", "", lines+"        location @site { return 200 SITE; }\n")
		if status, body := ask(siteVisitor, "/page"); status != "403" || body != "DAEMON" {
			t.Errorf("%s, no pass: %s %.80q, want the daemon's challenge", name, status, body)
		}
		if status, body := ask(siteVisitor, "/page", sitePass(t)); status != "200" || body != "SITE" {
			t.Errorf("%s, with a pass: %s %.80q, want the site", name, status, body)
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
		if n := strings.Count(srv, "auth_request"); (n == 1) != has || n > 1 {
			t.Errorf("auth_request in nginx: %v, and %d lines name it", has, n)
		}
		admin := srv[strings.Index(srv, "location ^~ /unmask/admin/ {"):]
		if strings.Contains(admin[:strings.Index(admin, "\n}")], "auth_request") {
			t.Error("the admin is taken out from behind the site's sign-on")
		}
	}
}

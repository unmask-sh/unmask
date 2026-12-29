package nginxconf

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// asNginx renders for an nginx of the version ver ("" for one nobody could
// ask) until the test is over.
func asNginx(t *testing.T, ver string) {
	t.Helper()
	was, dry := nginxCode.Load(), DryRunSupported()
	t.Cleanup(func() { nginxCode.Store(was); SetDryRunSupported(dry) })
	nginxCode.Store(0)
	SetNginxVersion(ver)
	SetDryRunSupported(nginxCode.Load() >= composeMinNginxCode)
}

// Web Bot Auth and Privacy Pass take the flow in which nginx has settled where
// a request goes before the gate acts, and maps that are read again within one
// request.  nginx has the one since 1.17.6 and the other since 1.11.7: an older
// one refused the whole configuration with either feature turned on, or had a
// way past its own rules.
func TestCredentialsTakeTheComposeFlow(t *testing.T) {
	for _, c := range []struct{ nginx, mode, off string }{
		{"1.10.3", "", CredentialsOldNginx},
		{"1.11.7", "auto", CredentialsOldNginx},
		{"1.14.1", "never", CredentialsOldNginx},
		{"1.17.5", "", CredentialsOldNginx},
		{"1.17.6", "", ""},
		{"1.30.9", "auto", ""},
		{"1.30.9", "always", ""},
		{"1.30.9", "never", CredentialsComposeNever},
		{"", "", CredentialsNginxUnknown},
		{"", "never", CredentialsComposeNever},
		{"", "always", ""},
	} {
		asNginx(t, c.nginx)
		var off string
		httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
			withCredentials(s)
			s.Nginx.RateComposeMode = c.mode
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
			off = CredentialsOff(*s)
		})
		if off != c.off {
			t.Errorf("nginx %q, rate_compose_mode %q: off for %q, want %q", c.nginx, c.mode, off, c.off)
		}
		all := withoutComments(httpInc + serverInc + protectInc)
		for _, word := range []string{"volatile;", "$unmask_credential", "@unmask_vouched_signed", "@unmask_vouched_token", "$final_challenge_eff"} {
			if in := strings.Contains(all, word); in != (c.off == "") {
				t.Errorf("nginx %q, rate_compose_mode %q: %s in the configuration: %v", c.nginx, c.mode, word, in)
			}
		}
	}
}

func TestNginxReadsWhatItGetsOfTheCredentials(t *testing.T) {
	bin := os.Getenv("UNMASK_TEST_NGINX")
	if bin == "" {
		t.Skip("UNMASK_TEST_NGINX is not set")
	}
	out, _ := exec.Command(bin, "-v").CombinedOutput()
	_, ver, _ := strings.Cut(strings.TrimSpace(string(out)), "nginx/")
	asNginx(t, ver)
	asBuilt(t, bin)
	ask := startSite(t, "nginx:\n  advanced_enabled: true\n  web_bot_auth: {enabled: true}\n  privacy_pass: {enabled: true}\n", "",
		"        location / { return 200 PAGE; }\n")
	if status, body := ask(siteVisitor, "/", "Signature-Input: sig1=()"); status != "200" || body != "PAGE" {
		t.Errorf("nginx %s: a request with a signature got %s %q", ver, status, body)
	}
}

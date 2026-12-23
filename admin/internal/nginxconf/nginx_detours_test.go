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
	was := nginxCode.Load()
	t.Cleanup(func() { nginxCode.Store(was) })
	nginxCode.Store(0)
	SetNginxVersion(ver)
}

// Web Bot Auth and Privacy Pass need maps that are read anew in a subrequest,
// which nginx knows since 1.11.7.  An older one, and the supported range
// starts at 1.10.3, refused the whole configuration with either turned on.
func TestOldNginxGetsNoDetourItCannotRead(t *testing.T) {
	for ver, reads := range map[string]bool{"1.10.3": false, "1.11.6": false, "1.11.7": true, "1.30.7": true, "": true} {
		asNginx(t, ver)
		httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
			s.Nginx.AdvancedEnabled = true
			s.Nginx.WebBotAuth.Enabled = true
			s.Nginx.PrivacyPass.Enabled = true
		})
		all := withoutComments(httpInc + serverInc + protectInc)
		for _, word := range []string{"volatile;", "$unmask_signed_gate", "$unmask_pat_gate", "$final_challenge_eff"} {
			if strings.Contains(all, word) != reads {
				t.Errorf("nginx %q: %s in the configuration: %v, want %v", ver, word, !reads, reads)
			}
		}
	}
}

func TestNginxReadsWhatItGetsOfTheDetours(t *testing.T) {
	bin := os.Getenv("UNMASK_TEST_NGINX")
	if bin == "" {
		t.Skip("UNMASK_TEST_NGINX is not set")
	}
	out, _ := exec.Command(bin, "-v").CombinedOutput()
	_, ver, _ := strings.Cut(strings.TrimSpace(string(out)), "nginx/")
	asNginx(t, ver)
	ask := startSite(t, "nginx:\n  advanced_enabled: true\n  web_bot_auth: {enabled: true}\n  privacy_pass: {enabled: true}\n", "",
		"        location / { return 200 PAGE; }\n")
	if status, body := ask(siteVisitor, "/", "Signature-Input: sig1=()"); status != "200" || body != "PAGE" {
		t.Errorf("nginx %s: a request with a signature got %s %q", ver, status, body)
	}
}

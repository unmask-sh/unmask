package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxPassesTheOperatorsOwnRowThroughABundledGroup: an in-house tool with
// a library's name in its own ("partner-sync/1.2 python-requests/2.31.0") is
// passed by the row written for it, though the shipped groups stop the
// library.  The operator's stop rows come before their pass rows.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set.
func TestNginxPassesTheOperatorsOwnRowThroughABundledGroup(t *testing.T) {
	for _, action := range []string{"pow_then_captcha", "deny"} {
		ask := startSite(t, "nginx:\n  search_bots:\n    extra: [partner-sync, \"contains:old-tool\"]\n    extra_disabled: [false, false]\n"+
			"  challenge_targets:\n    default_action: "+action+"\n    extra: [\"partner-sync/0\\\\.\"]\n", "",
			"        location / { include DIR/protect.inc; try_files /none @site; }\n        location @site { return 200 SITE; }\n")
		for ua, want := range map[string]string{
			"partner-sync/1.2 python-requests/2.31.0": "SITE",
			"old-tool Go-http-client/1.1":             "SITE",
			"python-requests/2.31.0":                  "DAEMON",
			"partner-sync/0.9 python-requests/2.31.0": "DAEMON",
			"partner-sync/0.9":                        "DAEMON",
		} {
			if status, body := ask(siteVisitor, "/", "User-Agent: "+ua); body != want {
				t.Errorf("stop list on %s, %q: %s %q, want %s", action, ua, status, body, want)
			}
		}
	}
}

// Without a pass row of the operator's own nothing about the lists changes in
// the rendered file.
func TestTheListsAreRenderedAsBeforeWithoutAPassRow(t *testing.T) {
	plain := renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.SearchBots.Extra, s.Nginx.SearchBots.ExtraDisabled = []string{"partner-sync"}, []bool{true}
	})
	if strings.Contains(plain, "$unmask_ua_own_pass") || !strings.Contains(plain, "map $http_user_agent $is_challenge_target {") {
		t.Error("a pass row that is switched off changes the lists")
	}
}

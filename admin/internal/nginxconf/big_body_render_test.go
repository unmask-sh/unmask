package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// An upload over the 4 MB of unmask's own location that meets the challenge
// is asked about without its body, instead of ending as nginx's 413: in
// every render that has the location, and only for a request a gate sent
// there.  What nginx makes of it is TestNginxChallengesAnUploadOfAnySize's
// to say, against a real nginx.
func TestAnUploadOverTheDaemonsLimitIsAskedAboutWithoutItsBody(t *testing.T) {
	signed := func(s *settings.Settings) {
		s.Nginx.AdvancedEnabled = true
		s.Nginx.WebBotAuth.Enabled = true
		s.Nginx.PrivacyPass.Enabled = true
	}
	for _, c := range []struct {
		name, mode string
		degraded   bool
		mutate     func(*settings.Settings)
	}{
		{name: "classic", mode: "never"},
		{name: "compose", mode: "always"},
		{name: "classic, signed agents", mode: "never", mutate: signed},
		{name: "compose, signed agents", mode: "always", mutate: signed},
		{name: "classic, without the module", mode: "never", degraded: true},
		{name: "compose, without the module", mode: "always", degraded: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			_, files := renderFiles(t, c.degraded, func(s *settings.Settings) {
				withLogAndBans(s)
				s.Nginx.RateComposeMode = c.mode
				if c.mutate != nil {
					c.mutate(s)
				}
			})
			server := withoutComments(files["server.inc"])
			const hook = "error_page 413 = @unmask_big_body;"
			if !strings.Contains(locationBlock(t, server, "location ^~ /unmask/ {"), hook) || strings.Count(server, hook) != 1 {
				t.Errorf("%q must be on the challenge's own location, and on no other", hook)
			}
			block := locationBlock(t, server, "location @unmask_big_body {")
			for _, want := range []string{
				"proxy_pass         http://unmask_daemon;",
				"proxy_pass_request_body off;",
				`proxy_set_header   Content-Length "";`,
				"proxy_intercept_errors off;",
			} {
				if !strings.Contains(block, want) {
					t.Errorf("@unmask_big_body lacks %q:\n%s", want, block)
				}
			}
			// The body is gone: what cannot be answered is not replayed.
			if strings.Contains(block, "@unmask_daemon_down") {
				t.Error("@unmask_big_body must not fail open: the site would be sent the form without its body")
			}
			// Only for a request with an original outside: read where this
			// flow keeps it, and a 413 for one that has none.
			refuse := "    if ($unmask_orig_path = \"\") {\n        return 413;\n    }\n"
			if !strings.Contains(block, refuse) {
				t.Errorf("@unmask_big_body must refuse a request no gate sent there:\n%s", block)
			}
			at := strings.Index(block, "        set $unmask_orig_path $unmask_orig_arg_path;\n")
			if compose := c.mode == "always"; compose != (at >= 0) {
				t.Errorf("@unmask_big_body reads the original of the compose flow: %v, want %v", at >= 0, compose)
			}
			if at > strings.Index(block, refuse) {
				t.Error("@unmask_big_body refuses before it has read the original")
			}
			// Where a gate at server level sent it, no location has held an
			// HTTP/3 body to a size, and nginx would take all of it.
			if h3 := strings.Contains(block, "if ($server_protocol = \"HTTP/3.0\") {\n        return 413;"); h3 == (c.mode == "always") {
				t.Errorf("@unmask_big_body keeps the 413 for HTTP/3: %v", h3)
			}
			// The detours leave the size to the location the request goes
			// on to, and the errors after them to that location too.
			for _, loc := range []string{"location ^~ /_unmask/_signed_route/ {", "location ^~ /_unmask/_pat_route/ {", "location = /_unmask/_signed_verify {", "location = /_unmask/_pat_verify {"} {
				if c.mutate == nil {
					if strings.Contains(server, loc) {
						t.Errorf("%s without a signed agent to verify", loc)
					}
					continue
				}
				block := locationBlock(t, server, loc)
				if !strings.Contains(block, "    client_max_body_size 0;\n") {
					t.Errorf("%s holds the request to the server block's body limit", loc)
				}
				if strings.Contains(loc, "_route/") && !strings.Contains(block, "    recursive_error_pages on;\n") {
					t.Errorf("%s uses up the request's one error_page", loc)
				}
			}
		})
	}
}

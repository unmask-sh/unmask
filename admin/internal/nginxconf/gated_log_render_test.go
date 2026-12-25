package nginxconf

import (
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestGatedLogRender: the access log's fc= and bp= come from $unmask_gated,
// so a location without protect.inc -- which serves its content whatever the
// judgement says -- is not counted as challenged.  The flag has to be set by
// every gate: protect.inc, ahead of each rewrite in it (a `rewrite ... last`
// ends the phase, so a flag set after one would never be set for the requests
// it sends to the challenge), and server.inc's ban and deny rewrites, which
// answer before any location.  Both rate modes, since compose drops the
// classic rewrite.
func TestGatedLogRender(t *testing.T) {
	for _, mode := range []string{"never", "always"} {
		httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
			s.Nginx.RateComposeMode = mode
			withDatabases(t, s)
			s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true}}
		})
		for _, want := range []string{
			"map $remote_addr $unmask_gated {\n    default \"\";\n}",
			"map \"$unmask_gated:$unmask_answered\" $unmask_fc_log {\n    default 0;\n    \"1::1\"  1;\n    \"1::\"   $final_challenge;\n}",
			"map \"$unmask_gated:$unmask_answered\" $unmask_bp_log {\n    default 1;\n    \"1::1\"  $unmask_bypassed;\n    \"1::\"   $unmask_bypassed;\n}",
			" fc=$unmask_fc_log ",
			" bp=$unmask_bp_log ",
		} {
			if !strings.Contains(httpInc, want) {
				t.Errorf("%s: http.inc lacks %q", mode, want)
			}
		}
		if strings.Contains(httpInc, "fc=$final_challenge") || strings.Contains(httpInc, "bp=$unmask_bypassed") {
			t.Errorf("%s: the log still carries the judgement itself", mode)
		}

		set := strings.Index(protectInc, `set $unmask_gated "1:${unmask_failopen}";`)
		if set < 0 {
			t.Fatalf("%s: protect.inc does not set $unmask_gated", mode)
		}
		if i := strings.Index(protectInc, "\nrewrite "); i >= 0 && i < set {
			t.Errorf("%s: a rewrite in protect.inc comes before $unmask_gated is set", mode)
		}
		if i := strings.Index(protectInc, "    rewrite "); i >= 0 && i < set {
			t.Errorf("%s: a rewrite in protect.inc comes before $unmask_gated is set", mode)
		}

		for _, to := range []string{`/unmask/_ban\$uri`, `/unmask/challenge/`, `/unmask/_deny\$uri`} {
			re := regexp.MustCompile(`set \$unmask_gated "1:";\n    rewrite \^ ` + to + ` last;`)
			if !re.MatchString(serverInc) {
				t.Errorf("%s: server.inc's rewrite to %s does not set $unmask_gated first", mode, to)
			}
		}
	}
}

// TestGatedLogRenderVetoPass: with a veto-pass feature on, a verified signed
// agent or token holder is let through by protect.inc, so fc= logs the
// decision protect.inc enforces ($final_challenge_eff), not the judgement
// before the veto.
func TestGatedLogRenderVetoPass(t *testing.T) {
	httpInc, _, _ := renderIncs(t, func(s *settings.Settings) {
		s.Nginx.AdvancedEnabled = true // master gate: WebBotAuthActive() needs both
		s.Nginx.WebBotAuth.Enabled = true
	})
	if !strings.Contains(httpInc, "    \"1::1\"  1;\n    \"1::\"   $final_challenge_eff;\n") {
		t.Error("with Web Bot Auth on, fc= does not log the decision protect.inc enforces")
	}
}

// TestEveryStopPageIsLoggedAsAStop: unmask stops a request by sending it to a
// page of its own, and the access log tells a stopped request by that page's
// address ($unmask_answered), since the judgement does not show it for a
// client with a valid pass.  The pages are read out of the rendered rewrites,
// so one added later has to have its row; unmask's other addresses are no
// stop, and the site's own have no say in it.
func TestEveryStopPageIsLoggedAsAStop(t *testing.T) {
	for _, mode := range []string{"never", "always"} {
		httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
			s.Nginx.RateComposeMode = mode
			withDatabases(t, s)
			s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true}}
		})
		source, rows := renderedMap(t, httpInc, "$unmask_answered")
		if source != "$uri" {
			t.Fatalf("%s: $unmask_answered reads %s, not the final $uri", mode, source)
		}
		// answered matches uri the way nginx matches a map: a row that is the
		// text itself, else the regexes in order, else the default.  Go's
		// regexp has no lookahead, so the one that keeps the admin UI out of
		// the last row is taken out here, and no admin address is asked about.
		answered := func(uri string) string {
			t.Helper()
			fallback := ""
			for _, r := range rows {
				if r.pattern == "default" {
					fallback = r.value
				}
				if r.pattern == `"`+uri+`"` {
					return r.value
				}
			}
			for _, r := range rows {
				pattern, isRegex := strings.CutPrefix(strings.Trim(r.pattern, `"`), "~")
				if !isRegex {
					continue
				}
				re, err := regexp.Compile(strings.Replace(pattern, "(?!admin(?:/|$))", "", 1))
				if err != nil {
					t.Fatalf("%s: $unmask_answered: %v", mode, err)
				}
				if re.MatchString(uri) {
					return r.value
				}
			}
			return fallback
		}
		stops := map[string]bool{}
		for _, m := range regexp.MustCompile(`\n\s*rewrite \^ (/unmask/[^ ;?]*)`).FindAllStringSubmatch(serverInc+protectInc, -1) {
			stops[strings.Replace(m[1], "$uri", "/shop/a.html", 1)] = true
		}
		for _, page := range []string{"/unmask/_ban/shop/a.html", "/unmask/_deny/shop/a.html", "/unmask/_rl/shop/a.html", "/unmask/challenge/"} {
			if !stops[page] {
				t.Errorf("%s: no rewrite sends a request to %s; the render is not the one this test was written for", mode, page)
			}
		}
		for page := range stops {
			if got := answered(page); got != "1" {
				t.Errorf("%s: a request sent to %s is stopped, and $unmask_answered says %s", mode, page, got)
			}
		}
		for uri, want := range map[string]string{
			"/unmask/static/challenge.js": "0", "/unmask/api/verify": "0", "/unmask/healthz": "0", "/unmask/challenge": "0",
			"/": `""`, "/shop/a.html": `""`, "/shop/unmask/_ban/a": `""`, "/unmask": `""`,
		} {
			if got := answered(uri); got != want {
				t.Errorf("%s: $unmask_answered says %s of %s, want %s", mode, got, uri, want)
			}
		}
	}
}

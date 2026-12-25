package nginxconf

import (
	"os"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A row of the JA4 tab has a reading: a regular expression, which nginx holds
// against the fingerprint from its first character on, the text anywhere in
// it, or the text and nothing else.  nginx held the second against the start
// as well: "contains _8daaf6152771_", the cipher list of a browser, matched
// no fingerprint there is, and the row did nothing.

const ja4Rows = `nginx:
  trusted_lb_extra: [{id: local, cidrs: ["127.0.0.0/8"], header: "$http_x_client_ja4"}]
  ja4_verdicts:
    disabled_presets: [chrome_fake, rotating_proxy, tls12, h1_lax]
    extra:
      - {id: 100, pattern: "contains:_8daaf6152771_", verdict: middle, action: bot}
      - {id: 101, pattern: "contains:3d5424432f57", verdict: tail, action: bot}
      - {id: 102, pattern: "contains:t12d", verdict: head, action: bot}
      - {id: 103, pattern: "_fd39b124ee10_", verdict: regex_middle, action: bot}
      - {id: 104, pattern: "t13d44[0-9]+h1_", verdict: regex_head, action: bot}
      - {id: 105, pattern: "exact:t13d0000h2_000000000000_000000000000", verdict: whole, action: bot}
      - {id: 106, pattern: "contains:e8f1e7e78f70", verdict: watched, action: suspect}
    extra_action: [deny, captcha_only, pow_only, captcha_only, captcha_only, deny, ""]
`

// TestNginxReadsAJA4RowInItsReading asks a real nginx for the verdict, the
// CAPTCHA grade and the denial of a fingerprint.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxReadsAJA4RowInItsReading(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	read := startNginx(t, bin, mod, ja4Rows, "$ja4_verdict:$ja4_action:$unmask_ja4_captcha:$unmask_ja4_deny")
	for _, c := range []struct{ ja4, want, why string }{
		{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "middle:bot:0:1", "the text in the middle, denied"},
		{"t13d1715h2_5b57614c22b0_3d5424432f57", "tail:bot:1:0", "the text at the end, a CAPTCHA"},
		{"t12d210700_76e208dd3e22_2dae41c691ec", "head:bot:0:0", "the text at the start, a proof of work"},
		{"t13d311000_e8f1e7e78f70_d41ae481755e", "watched:suspect:0:0", "the text in the middle, a name for the log"},
		// An expression keeps its start: the one for the middle does not
		// match there, and the next row, which names the start, does.
		{"t13d4412h1_fd39b124ee10_b0da82dd1658", "regex_head:bot:1:0", "an expression at the start"},
		{"t13d1812h1_fd39b124ee10_b0da82dd1658", "ok:ok:0:0", "an expression that matches in the middle only"},
		{"t13d0000h2_000000000000_000000000000", "whole:bot:0:1", "the text and nothing else"},
		{"t13d0000h2_000000000000_0000000000000", "ok:ok:0:0", "the text and one character more"},
		{"T13D1516H2_8DAAF6152771_D8A2DA3F94CD", "ok:ok:0:0", "the text in capitals, which no fingerprint has"},
		{"", "ok:ok:0:0", "no fingerprint"},
	} {
		headers := map[string]string{}
		if c.ja4 != "" {
			headers["X-Client-JA4"] = c.ja4
		}
		if got := read(false, headers); got != c.want {
			t.Errorf("%s (%s): %q, want %q", c.ja4, c.why, got, c.want)
		}
	}
	// And the answer a visitor gets of it.
	ask := startSite(t, "global: {known_browser_action: pass, unknown_ua_action: pass, header_integrity: false, stale_browser_challenge: false}\n"+ja4Rows,
		"", "        location / { include DIR/protect.inc; try_files /__none__ @site; }\n        location @site { return 200 SITE; }\n")
	if status, _ := ask(siteVisitor, "/", "X-Client-JA4: t13d1516h2_8daaf6152771_d8a2da3f94cd"); status != "403" {
		t.Errorf("a fingerprint the row denies got %s", status)
	}
	if status, body := ask(siteVisitor, "/", "X-Client-JA4: t13d1812h1_fd39b124ee10_b0da82dd1658"); status != "200" || body != "SITE" {
		t.Errorf("a fingerprint no row matches got %s %q", status, body)
	}
}

// TestShippedFingerprintsMatchAsBefore: the rows unmask ships are expressions,
// and nginx is given each of them as it always was, letter for letter.  So are
// an operator's expressions and the rows that name a whole fingerprint.
func TestShippedFingerprintsMatchAsBefore(t *testing.T) {
	inc := renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.JA4Verdicts.PresetAction = map[string]string{"rotating_proxy": settings.RateChallengeDeny}
		s.Nginx.JA4Verdicts.Extra = []settings.JA4VerdictExtraRule{
			{ID: 100, Pattern: "^t13d1516h2_[0-9a-f]+_d8a2da3f94cd$", Verdict: "own_anchored", Action: JA4ActionBot},
			{ID: 101, Pattern: "t13d(15|17)[0-9]+h2_", Verdict: "own_plain", Action: JA4ActionSuspect},
			{ID: 102, Pattern: "exact:t13d0000h2_000000000000_000000000000", Verdict: "own_whole", Action: JA4ActionBot},
		}
	})
	rowsOf := func(variable string) []mapRow {
		t.Helper()
		_, rows := renderedMap(t, inc, variable)
		return rows
	}
	var verdicts, actions, captcha, deny []mapRow
	add := func(key, verdict, action string, denied bool) {
		key = `"~^` + key + `"`
		verdicts = append(verdicts, mapRow{key, `"` + verdict + `"`})
		actions = append(actions, mapRow{key, `"` + action + `"`})
		if action == JA4ActionBot && denied {
			deny = append(deny, mapRow{key, "1"})
		} else if action == JA4ActionBot {
			captcha = append(captcha, mapRow{key, "1"})
		}
	}
	n := 0
	for _, g := range JA4VerdictGroups {
		for _, r := range g.Rules {
			n++
			if settings.IsLiteralPattern(r.Pattern) {
				t.Errorf("preset %s: %q carries a marker; this test reads the presets as expressions", g.ID, r.Pattern)
			}
			add(r.Pattern, r.Verdict, r.Action, g.ID == "rotating_proxy")
		}
	}
	if n < 10 {
		t.Fatalf("only %d shipped rows were read", n)
	}
	add("^t13d1516h2_[0-9a-f]+_d8a2da3f94cd$", "own_anchored", JA4ActionBot, false)
	add("t13d(15|17)[0-9]+h2_", "own_plain", JA4ActionSuspect, false)
	add("^t13d0000h2_000000000000_000000000000$", "own_whole", JA4ActionBot, false)
	for variable, want := range map[string][]mapRow{
		"$ja4_verdict":        append([]mapRow{{"default", `"ok"`}}, verdicts...),
		"$ja4_action":         append([]mapRow{{"default", `"ok"`}}, actions...),
		"$unmask_ja4_captcha": append([]mapRow{{"default", "0"}}, captcha...),
		"$unmask_ja4_deny":    append([]mapRow{{"default", "0"}}, deny...),
	} {
		got := rowsOf(variable)
		if len(got) != len(want) {
			t.Errorf("%s has %d rows, want %d: %v", variable, len(got), len(want), got)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%s, row %d: %v, want %v", variable, i, got[i], want[i])
			}
		}
	}
	for _, row := range []string{"contains:", "exact:"} {
		if strings.Contains(inc, row) {
			t.Errorf("a marker is in the rendered file: %s", row)
		}
	}
}

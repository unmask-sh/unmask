package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The verdict of a fingerprint is nginx's to decide, and the daemon says it
// again: on the lines of the log, in the lists of the hunt page and in the
// playground.  It read the rows of the JA4 tab in a way of its own -- the text
// anywhere for every reading, capitals or not, and rows nginx is not given --
// so the playground stopped a browser that nginx let through.  nginx's answers
// to the same fingerprints are TestNginxReadsAJA4RowInItsReading's.
func TestTheDaemonReadsAJA4RowAsNginx(t *testing.T) {
	const presetsOff = "nginx:\n  ja4_verdicts:\n    disabled_presets: [chrome_fake, rotating_proxy, tls12, h1_lax]\n"
	for _, tab := range []struct {
		name, rows string
		asked      []struct{ ja4, verdict, action, why string }
	}{{
		"the readings", `    extra:
      - {id: 100, pattern: "contains:_8daaf6152771_", verdict: middle, action: bot}
      - {id: 101, pattern: "contains:3d5424432f57", verdict: tail, action: bot}
      - {id: 102, pattern: "contains:t12d", verdict: head, action: bot}
      - {id: 103, pattern: "_fd39b124ee10_", verdict: regex_middle, action: bot}
      - {id: 104, pattern: "t13d44[0-9]+h1_", verdict: regex_head, action: bot}
      - {id: 105, pattern: "exact:t13d0000h2_000000000000_000000000000", verdict: whole, action: bot}
      - {id: 106, pattern: "contains:e8f1e7e78f70", verdict: watched, action: suspect}
      - {id: 107, pattern: "T13D99", verdict: capitals, action: bot}
      - {id: 108, pattern: "contains:c81a5ae1cd33", verdict: misspelt, action: block}
`, []struct{ ja4, verdict, action, why string }{
			{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "middle", "bot", "the text in the middle"},
			{"t13d1715h2_5b57614c22b0_3d5424432f57", "tail", "bot", "the text at the end"},
			{"t12d210700_76e208dd3e22_2dae41c691ec", "head", "bot", "the text at the start"},
			{"t13d311000_e8f1e7e78f70_d41ae481755e", "watched", "suspect", "the text in the middle, a name for the log"},
			{"t13d4412h1_fd39b124ee10_b0da82dd1658", "regex_head", "bot", "an expression at the start"},
			{"t13d1812h1_fd39b124ee10_b0da82dd1658", "", "ok", "an expression that matches in the middle only"},
			{"t13d0000h2_000000000000_000000000000", "whole", "bot", "the text and nothing else"},
			{"t13d0000h2_000000000000_0000000000000", "", "ok", "the text and one character more"},
			{"t13d9912h2_000000000001_000000000001", "", "ok", "a row in capitals"},
			{"T13D1516H2_8DAAF6152771_D8A2DA3F94CD", "", "ok", "a fingerprint in capitals"},
			{"t13d1113h1_c81a5ae1cd33_000000000001", "misspelt", "ok", "a row whose action nginx does not know"},
			{"t13d1113h1_000000000001_000000000001", "", "ok", "no row"},
		},
	}, {
		// They name nothing, and stand in no other row's way.
		"rows nginx is not given", `    extra:
      - {id: 90, pattern: "contains:_8daaf6152771_", verdict: switched_off, action: bot}
      - {id: 91, pattern: "contains:_8daaf6152771_", verdict: "name$", action: bot}
      - {id: 92, pattern: 'contains:t12d\', verdict: backslash, action: bot}
      - {id: 93, pattern: "contains:", verdict: everything, action: bot}
      - {id: 94, pattern: "contains:_8daaf6152771_", verdict: middle, action: bot}
    extra_disabled: [true]
`, []struct{ ja4, verdict, action, why string }{
			{"t13d1516h2_8daaf6152771_d8a2da3f94cd", "middle", "bot", "a row behind them"},
			{`t12d\210700`, "", "ok", "a pattern that would end the map's quotes"},
			{"t13d1113h1_000000000001_000000000001", "", "ok", "no row"},
		},
	}} {
		t.Run(tab.name, func(t *testing.T) {
			h := newTestHandler(t)
			s, err := settings.LoadFromYAML(presetsOff + tab.rows)
			if err != nil {
				t.Fatal(err)
			}
			h.SetSettings(s)
			for _, c := range tab.asked {
				if verdict, action, _ := lookupJA4Verdict(c.ja4, h.cfg().Nginx); verdict != c.verdict || action != c.action {
					t.Errorf("%s (%s): %q %q, want %q %q", c.ja4, c.why, verdict, action, c.verdict, c.action)
				}
				if got := h.resolvedVerdictName(c.ja4); got != c.verdict {
					t.Errorf("%s (%s): the log says %q, want %q", c.ja4, c.why, got, c.verdict)
				}
				if got := playgroundVerdict(t, h, c.ja4); got.Verdict != c.verdict || got.Action != c.action {
					t.Errorf("%s (%s): the playground says %q %q, want %q %q", c.ja4, c.why, got.Verdict, got.Action, c.verdict, c.action)
				}
			}
		})
	}
}

// TestARowSetToDenyRefusesBehindAnother: the first row that matches names a
// fingerprint, and any row set to deny refuses it -- so nginx reads them.  The
// playground, which asked the first row alone, said a visitor passed whom nginx
// refused.
func TestARowSetToDenyRefusesBehindAnother(t *testing.T) {
	h := newTestHandler(t)
	s, err := settings.LoadFromYAML(`nginx:
  ja4_verdicts:
    extra:
      - {id: 100, pattern: "t13d1516h2_", verdict: a_browser, action: ok}
      - {id: 101, pattern: "contains:_b0da82dd1658", verdict: a_tool, action: bot}
      - {id: 102, pattern: "contains:_d8a2da3f94cd", verdict: watched, action: suspect}
    extra_action: ["", deny, deny]
`)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"
	for _, c := range []struct{ ja4, named, refusedBy, why string }{
		{"t13d1516h2_8daaf6152771_b0da82dd1658", "a_browser", "a_tool", "a row set to deny behind the one that names it"},
		{"t13d1715h2_8daaf6152771_b0da82dd1658", "a_tool", "a_tool", "the row set to deny alone"},
		{"t13d1113h1_000000000001_b0da82dd1658", "h1_lax", "a_tool", "the same row behind one of the presets"},
		{"t13d1516h2_8daaf6152771_cb7bf5808d99", "a_browser", "", "the first row alone"},
		{"t13d1715h2_8daaf6152771_d8a2da3f94cd", "watched", "", "a row that only watches, with a deny left in its picker"},
	} {
		match := playgroundVerdict(t, h, c.ja4)
		if match.Verdict != c.named {
			t.Errorf("%s (%s): named %q, want %q", c.ja4, c.why, match.Verdict, c.named)
		}
		_, text := playgroundAnswer(h.cfg(), "en", ua, c.ja4, &match, false, false, "")
		refusal := i18n.Tf("en", "playground.sum.ja4_deny", c.refusedBy)
		if (text == refusal) != (c.refusedBy != "") {
			t.Errorf("%s (%s): the playground says %q", c.ja4, c.why, text)
		}
	}
}

// playgroundVerdict is the row the playground finds for a fingerprint, or one
// that has only nginx's action for no row.
func playgroundVerdict(t *testing.T, h *Handler, ja4 string) playgroundJA4Match {
	t.Helper()
	body, err := json.Marshal(map[string]string{"ja4": ja4, "ua": "Mozilla/5.0"})
	if err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	h.AdminPlaygroundEval(rr, httptest.NewRequest(http.MethodPost, "/unmask/admin/api/playground/eval", strings.NewReader(string(body))))
	var eval struct {
		JA4Match *playgroundJA4Match `json:"ja4_match"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &eval); err != nil {
		t.Fatalf("playground: %v\n%s", err, rr.Body.String())
	}
	if eval.JA4Match == nil {
		return playgroundJA4Match{Action: "ok"}
	}
	return *eval.JA4Match
}

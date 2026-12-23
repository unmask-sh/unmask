package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestPlaygroundReadsTheTabs: the UA filter and JA4 tabs send the operator to
// the playground to try a rule, and it read neither's rows: a User-Agent on
// the stop list was "human", a crawler of a stopped group passed on its name,
// an address inside a bypassed range was not bypassed, and the pass was good
// for three days whatever the settings said.
func TestPlaygroundReadsTheTabs(t *testing.T) {
	h := newTestHandler(t)
	s, err := settings.LoadFromYAML(`nginx:
  bypass_ips: [198.51.100.0/24]
  search_bots: {extra: ['contains:MyMonitor'], upstream_group_mode: {seo: black}}
  challenge_targets: {extra: ['contains:BadTool', 'contains:WorseTool'], extra_action: ['', deny]}
  ja4_verdicts: {default_action: captcha_only, extra: [{pattern: t13d9999h2_, verdict: mine, action: bot}, {pattern: t13d8888h2_, verdict: watched, action: suspect}]}
challenge: {default: {pow_cookie_valid_seconds: 432000, captcha_cookie_valid_seconds: 28800}}
`)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	const chrome = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	for _, c := range []struct{ what, ua, ip, ja4, mark, says string }{
		{"a row of the tab's own pass list", "MyMonitor/1.0", "", "", "ok", "自分で足した行"},
		{"a row of the tab's own stop list", "BadTool/2.0", "", "", "block", "自分で足した行) に当たるので"},
		{"one whose action is deny", "WorseTool/2.0", "", "", "block", "403"},
		{"a crawler of a stopped group", "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "", "", "block", "(seo)"},
		{"a crawler that passes on its name", "Mozilla/5.0 (compatible; UptimeRobot/2.0)", "", "", "ok", "名乗りで通ります"},
		{"the same with a bot's fingerprint", "Mozilla/5.0 (compatible; UptimeRobot/2.0)", "", "t13d9999h2_0", "ok", "名乗りで通ります"},
		{"an address inside a bypassed range", chrome, "198.51.100.7", "t13d9999h2_0", "ok", "素通し IP"},
		{"a browser", chrome, "203.0.113.9", "", "human", "(PoW) を出し、通れば 5 日間"},
		{"a browser with a bot's fingerprint", chrome, "", "t13d9999h2_0", "block", "CAPTCHA です。通れば 8 時間"},
		{"a browser with a suspect one", chrome, "", "t13d8888h2_0", "warn", "ログに残すだけ"},
		{"no name at all", "", "", "", "warn", "ブラウザ以外"},
	} {
		b, _ := json.Marshal(map[string]string{"ua": c.ua, "ip": c.ip, "ja4": c.ja4})
		rr := httptest.NewRecorder()
		h.AdminPlaygroundEval(rr, jaRequest(http.MethodPost, "/unmask/admin/api/playground/eval", strings.NewReader(string(b))))
		var out struct{ Mark, Summary string }
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %d %s", c.what, rr.Code, rr.Body.String())
		}
		if out.Mark != c.mark || !strings.Contains(out.Summary, c.says) {
			t.Errorf("%s: %s %q, want %s and %q", c.what, out.Mark, out.Summary, c.mark, c.says)
		}
	}
}

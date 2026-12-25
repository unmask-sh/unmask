package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	pinBrowserBaselines(t)
	h := newTestHandler(t)
	s, err := settings.LoadFromYAML(`nginx:
  bypass_ips: [198.51.100.0/24]
  search_bots: {extra: ['contains:MyMonitor'], upstream_group_mode: {seo: black}}
  challenge_targets: {extra: ['contains:BadTool', 'contains:WorseTool', 'contains:HeldTool'], extra_action: ['', deny, captcha_only]}
  ja4_verdicts: {default_action: captcha_only, extra: [{pattern: t13d9999h2_, verdict: mine, action: bot}, {pattern: t13d8888h2_, verdict: watched, action: suspect}, {pattern: 't13d7777h2_ ', verdict: spaced, action: bot}]}
challenge: {default: {pow_cookie_valid_seconds: 432000, captcha_cookie_valid_seconds: 28800}}
global: {stale_browser_challenge: true, stale_browser_action: captcha_only}
`)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	var chrome, old = chromeUA(strconv.Itoa(testCurChrome)), chromeUA("120")
	const onChrome = "t13d1516h2_8daaf6152771_02713d6af862"
	const safari = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.1 Safari/605.1.15"
	for _, c := range []struct{ what, ua, ip, ja4, mark, says string }{
		{"a row of the tab's own pass list", "MyMonitor/1.0", "", "", "ok", "自分で足した行"},
		{"a row of the tab's own stop list", "BadTool/2.0", "", "", "block", "自分で足した行) に当たるので"},
		{"one whose action is deny", "WorseTool/2.0", "", "", "block", "403"},
		{"a row of the stop list with a bot's fingerprint", "BadTool/2.0", "", "t13d9999h2_0", "block", "自分で足した行) に当たるので、確認画面 (CAPTCHA)"},
		{"a crawler of a stopped group", "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "", "", "block", "(seo)"},
		{"a crawler that passes on its name", "Mozilla/5.0 (compatible; StatusCake)", "", "", "ok", "名乗りで通ります"},
		{"the same with a bot's fingerprint", "Mozilla/5.0 (compatible; StatusCake)", "", "t13d9999h2_0", "ok", "名乗りで通ります"},
		{"an address inside a bypassed range", chrome, "198.51.100.7", "t13d9999h2_0", "ok", "素通し IP"},
		{"a browser", chrome, "203.0.113.9", "", "human", "(PoW) を出し、通れば 5 日間"},
		{"a browser with a bot's fingerprint", chrome, "", "t13d9999h2_0", "block", "CAPTCHA です。通れば 8 時間"},
		{"a browser with a suspect one", chrome, "", "t13d8888h2_0", "warn", "ログに残すだけ"},
		{"one that a row written by hand with a space after it would name", chrome, "", "t13d7777h2_0", "human", "(PoW) を出し"},
		{"no name at all", "", "", "", "warn", "ブラウザ以外"},
		{"a browser far behind its release", old, "", "", "block", "かなり古い版のブラウザ"},
		{"...on the stop list", old + " BadTool/2.0", "", "", "block", "自分で足した行) に当たるので、確認画面 (CAPTCHA)"},
		{"...whose row denies", old + " WorseTool/2.0", "", "", "block", "403"},
		{"...from a bypassed address", old, "198.51.100.7", "", "ok", "素通し IP"},
		{"Safari's name over Chrome's fingerprint", safari, "", onChrome, "block", "食い違う"},
		{"Chrome's name over its own", chrome, "", onChrome, "human", "(PoW) を出し"},
		{"with a proof of work for old browsers", old, "", "", "block", "確認画面は PoW です。通れば 5 日間"},
		{"...on a stop list whose rows ask for a CAPTCHA", old + " BadTool/2.0", "", "", "block", "確認画面 (PoW → CAPTCHA)"},
		{"...with a bot's fingerprint, which asks for one too", old, "", "t13d9999h2_0", "block", "確認画面は PoW → CAPTCHA です。通れば 8 時間"},
		{"with old browsers refused", old, "", "", "block", "403"},
		{"...on the stop list", old + " BadTool/2.0", "", onChrome, "block", "かなり古い版のブラウザ"},
		{"with a proof of work for bots' fingerprints", chrome, "", "t13d9999h2_0", "block", "PoW です。通れば 5 日間"},
		{"...on a row that asks for a CAPTCHA", "HeldTool/2.0", "", "t13d9999h2_0", "block", "確認画面 (PoW → CAPTCHA)"},
		{"with a deny the bots' fingerprints inherit", chrome, "", "t13d9999h2_0", "block", "レート制限の既定 (deny) に従います"},
		{"...on the stop list", "HeldTool/2.0", "", "t13d9999h2_0", "block", "レート制限の既定 (deny) に従います"},
		{"...on the pass list", "MyMonitor/1.0", "", "t13d9999h2_0", "ok", "自分で足した行"},
		{"...without such a fingerprint", chrome, "", "", "human", "PoW"},
		{"with the operating mode set to deny", chrome, "", "", "block", "動作モードの動作が deny なので 403"},
		{"...with a bot's fingerprint", chrome, "", "t13d9999h2_0", "block", "動作モードの動作が deny なので 403"},
		{"...far behind its release", old, "", "", "block", "動作モードの動作が deny なので 403"},
		{"...on the stop list, whose row decides", "BadTool/2.0", "", "", "block", "自分で足した行) に当たるので"},
		{"...on the pass list", "MyMonitor/1.0", "", "", "ok", "自分で足した行"},
		{"...from a bypassed address", chrome, "198.51.100.7", "", "ok", "素通し IP"},
		{"with the review of the upgrade to come", chrome, "", "", "human", "(PoW) を出し、通れば 5 日間"},
		{"...no browser", "acme-monitor/1.0", "", "", "warn", "(PoW)"},
		{"...far behind its release", old, "", "", "block", "確認画面は PoW です。通れば 5 日間"},
		{"...with a bot's fingerprint", chrome, "", "t13d9999h2_0", "block", "PoW です。通れば 5 日間"},
		{"...on the stop list, whose deny waits for nothing", "WorseTool/2.0", "", "", "block", "403"},
	} {
		if c.what == "with the review of the upgrade to come" {
			now := *h.cfg()
			now.Global.StaleBrowserAction, now.RateLimit.Default.ChallengeMode, now.Nginx.JA4Verdicts.DefaultAction = settings.RateChallengeDeny, settings.RateChallengeDeny, ""
			now.Nginx.UpgradeReviewPolicy, now.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
			h.SetSettings(now)
		}
		if c.what == "with the operating mode set to deny" {
			now := *h.cfg()
			now.Global.KnownBrowserAction, now.Global.UnknownUAAction = settings.RateChallengeDeny, settings.RateChallengeDeny
			now.Nginx.JA4Verdicts.DefaultAction, now.RateLimit.Default.ChallengeMode = settings.RateChallengePoWOnly, ""
			h.SetSettings(now)
		}
		if c.what == "with a deny the bots' fingerprints inherit" {
			now := *h.cfg()
			now.Nginx.JA4Verdicts.DefaultAction, now.RateLimit.Default.ChallengeMode = "", settings.RateChallengeDeny
			h.SetSettings(now)
		}
		if c.what == "with a proof of work for bots' fingerprints" {
			now := *h.cfg()
			now.Nginx.JA4Verdicts.DefaultAction = settings.RateChallengePoWOnly
			h.SetSettings(now)
		}
		if action := map[string]string{"with a proof of work for old browsers": settings.RateChallengePoWOnly, "with old browsers refused": settings.RateChallengeDeny}[c.what]; action != "" {
			now := *h.cfg()
			now.Global.StaleBrowserAction = action
			h.SetSettings(now)
		}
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

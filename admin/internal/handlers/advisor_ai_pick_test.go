package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A stored AI pick the challenge already stops -- no passes, short of the
// cost floor -- is not shown however it got into the store (a run before the
// cost rule); a pick that passes, or a contained one past the floor, still
// is.  Operator (2026-09-10): "AI ピックで 0 通過があがってくる".
func TestAdvisorStoredContainedPickIsHidden(t *testing.T) {
	// The UA lines below name a Chrome release; fixed baselines keep how old
	// it reads -- and so the mark and its note -- from moving with the binary.
	pinBrowserBaselines(t)
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	cur.Nginx.StatsExcludeIPs = []string{"198.51.100.27"}
	h.settingsPtr.Store(&cur)
	key := advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.Resolve(jaRequest(http.MethodGet, "/", nil))))
	pick := func(ip string, passes, serves, requests int) advisor.Candidate {
		return advisor.Candidate{Type: "ip", Target: ip, Scope: "ip_only", Nominated: true, Contained: passes == 0,
			Passes: passes, Serves: serves, Requests: requests, UA: "Mozilla/5.0",
			Signals: []advisor.Signal{{ID: "ai_pick", Detail: "proposed by the model from the wider ranking"}}}
	}
	// Two chains on one row.  The JavaScript ran 38 times of 40 served.
	// pow_only shown 30: 28 passed, 2 not.  pow_then_captcha shown 8: the
	// proof-of-work was solved 33 times in all (28 pow_only passes + 5 in the
	// chain), so 5 cleared the chain's first gate and 3 stopped there; of
	// the 5 CAPTCHAs, 2 completed and 3 not.
	// Served by two rules and, twice, by none.
	withKinds := func(c advisor.Candidate) advisor.Candidate {
		c.Loads, c.ShownPow, c.ShownBoth = 38, 30, 8
		c.PassPow, c.PassBoth, c.PowPassed, c.CaptchaShown = c.Passes-2, 2, c.Passes+3, 5
		c.Reasons = []advisor.ReasonCount{{Reason: "asn", Serves: 30}, {Reason: "rate_limit", Serves: 8}, {Reason: "", Serves: 2}}
		// Seven user agents, the two most frequent listed.
		c.TopUAs = []advisor.UACount{{UA: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", Requests: 60}, {UA: "curl/8.5.0", Requests: 12}}
		c.DistinctUAs = 7
		return c
	}
	// One chain: pow_only shown 9 of 20 served, 7 passed.
	onlyPow := func(c advisor.Candidate) advisor.Candidate {
		c.Loads, c.ShownPow, c.PassPow = 9, 9, c.Passes
		return c
	}
	// pow_then_captcha alone, shown 3: every proof-of-work solved, one of
	// the three CAPTCHAs completed.
	chainOnly := func(c advisor.Candidate) advisor.Candidate {
		c.Loads, c.ShownBoth, c.PassBoth, c.PowPassed, c.CaptchaShown = 3, 3, 1, 3, 3
		c.Reasons = []advisor.ReasonCount{{Reason: "", Serves: 4}} // the ordinary path alone
		return c
	}
	advisor.StoreLast(h.DB, key, advisor.Stored{At: time.Now(), Model: "m",
		Reviews: map[string]advisor.Review{
			"198.51.100.20": {Target: "198.51.100.20", Priority: "high", Reasoning: "passing farm"},
			"198.51.100.21": {Target: "198.51.100.21", Priority: "medium", Reasoning: "contained, nominated before the rule"},
			"198.51.100.22": {Target: "198.51.100.22", Priority: "medium", Reasoning: "contained, but a flood"},
		},
		Nominated: []advisor.Candidate{
			withKinds(pick("198.51.100.20", 30, 40, 80)),
			pick("198.51.100.21", 0, 500, 700),
			pick("198.51.100.22", 0, advisor.ContainedVolumeServes, advisor.ContainedVolumeServes+50),
			// A pick stored before the pool carried pass kinds: passes, no
			// breakdown.  The row must not render an empty "()" after them.
			pick("198.51.100.24", 5, 9, 12),
			// Every pass by the proof-of-work alone: the kind reads inline,
			// a breakdown line would only restate the count.
			onlyPow(pick("198.51.100.25", 7, 20, 30)),
			chainOnly(pick("198.51.100.26", 1, 4, 6)),
			// The operator's own monitoring, put on its list after the run.
			pick("198.51.100.27", 30, 40, 80),
			// A fingerprint pick: its kind reads before the value.
			{Type: "ja4", Target: "t13d_pick", Scope: "ja4_only", Nominated: true, Passes: 2, Serves: 30, Requests: 40, DistinctIPs: 4, UA: "Mozilla/5.0",
				Signals: []advisor.Signal{{ID: "ai_pick", Detail: "proposed by the model from the wider ranking"}}},
		}})
	// The pick's own recent requests: its sample paths come from them (the
	// pool carries none).
	seedEvents(t, h, "198.51.100.20", "Mozilla/5.0", "serve", `{"orig_path":"/wp-login.php"}`, 2)
	// A pick stored before the counts, with requests in the window: the
	// page reads its user agents and reasons the way an engine row's are.
	seedEvents(t, h, "198.51.100.24", "Mozilla/5.0", "serve", `{"force_reason":"geo"}`, 3)
	req := jaRequest(http.MethodGet, "/unmask/admin/advisor/?window=24", nil)
	rr := httptest.NewRecorder()
	h.AdminAdvisorIndex(rr, req)
	body := rr.Body.String()
	// The pick's paths, with hits, as a URL cellpop like the hunt log's.
	if !strings.Contains(body, `<span class="pline"><span class="clamp-v cellpop url" data-full-value="/wp-login.php" data-hits="×2">/wp-login.php</span><span class="ua-n">×2</span></span>`) {
		t.Error("a stored pick shows its most requested paths, with hits, read from its own events")
	}
	if !strings.Contains(body, `data-ip="198.51.100.20"`) {
		t.Error("a pick that passes must be shown")
	}
	if strings.Contains(body, `data-ip="198.51.100.27"`) {
		t.Error("an address nginx lets through is proposed for a ban, from a run before it was on the list")
	}
	// The cell reads the challenge by chain, each as shown → passed · not
	// completed on its own ↳ line, the two gates of pow_then_captcha each,
	// and JS says how many were served and left without running it
	// (operator's design, 2026-09-13).  The chain names are the settings'.
	if !strings.Contains(body, `<span class="tf-stage">JS 38 · 未実行 2</span><span class="tf-stage">pow_only 30 提示</span><span class="tf-kinds tf-more">通過 28 · 不突破 2</span><span class="tf-stage">pow_then_captcha 8 提示</span><span class="tf-kinds tf-more">PoW 通過 5 · 不突破 3</span><span class="tf-kinds tf-more">CAPTCHA 通過 2 · 不突破 3</span></div>`) {
		t.Error("a two-chain row reads JS, then each chain shown with its outcome, the chain's two gates each")
	}
	// The main line is only "served → passed": the chain lines name the
	// kinds, one or several, so a label that came and went with their number
	// only raised the question (operator, 2026-09-13: "紛らわしいから常に付けない").
	if strings.Contains(body, `class="tf-kinds">(`) || strings.Contains(body, `tf-more">pow_only 28`) {
		t.Error("the main line carries no pass-kind label or breakdown; the chain lines have them")
	}
	if !strings.Contains(body, `<strong>7</strong> 通過</div>`) {
		t.Error("the main line ends at the pass count")
	}
	// The serves split by the rule that escalated the client, the ordinary
	// path last; a client no rule escalated has no such line (operator,
	// 2026-09-13: "昇格理由とその数も").
	if !strings.Contains(body, `<strong>30</strong> 通過<span class="tf-kinds tf-more">昇格 asn 30 · rate_limit 8 · 通常 2</span></div>`) {
		t.Error("the main line splits the serves by escalation reason")
	}
	if !strings.Contains(body, `<strong>1</strong> 通過</div>`) || strings.Contains(body, `昇格 通常`) {
		t.Error("a client on the ordinary path alone carries no escalation line")
	}
	// The user agents: the most frequent ones with their counts, each with
	// its full string for the popover, then how many more (operator,
	// 2026-09-13: "UA 一個だけ ... TOP5 を出す").
	// Each user agent is a cellpop like the hunt log's UA cell: the summary
	// in the cell, the full string as data-full-value for the popover -- and,
	// for a browser far behind its current release, the sentence behind the
	// old-version mark the cell wears (the curl line has neither).
	if !strings.Contains(body, `<span class="uline"><span class="cellpop" data-full-value="Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36" data-hits="×60" data-note="現行の安定版より 180 版古い`) ||
		!strings.Contains(body, `<span class="ua-old"><span class="ua-old-n">Chrome 120</span><span class="ua-lag">`+"\u2212"+`180</span></span>`) ||
		!strings.Contains(body, `<span class="ua-n">×60</span></span><span class="uline"><span class="cellpop" data-full-value="curl/8.5.0" data-hits="×12">`) ||
		!strings.Contains(body, `<span class="ua-n">×12</span></span><span class="uline muted ua-n">他 5 種</span>`) {
		t.Error("the UA cell lists the most frequent user agents with counts and how many more, one line each")
	}
	// A pick stored before the counts gets them on the page from its own
	// requests: one user agent, and still its count.
	if !strings.Contains(body, `<span class="cellpop" data-full-value="Mozilla/5.0" data-hits="×3">`) || !strings.Contains(body, `<span class="ua-n">×3</span></span>`) ||
		!strings.Contains(body, `<strong>5</strong> 通過<span class="tf-kinds tf-more">昇格 geo 3</span></div>`) {
		t.Error("a stored pick with requests in the window shows its user agent with its count and its escalation reasons")
	}
	// One without requests in the window keeps its one user agent, without
	// a count, and never a remainder of zero.
	if !strings.Contains(body, `<span class="uline"><span class="cellpop" data-full-value="Mozilla/5.0">`) || strings.Contains(body, `他 0 種`) {
		t.Error("a row without user-agent counts shows its one user agent and no remainder")
	}
	// A pick is marked as a row (class ai-pick), and each signal is one
	// line: the badge with its reading beside it.
	if !strings.Contains(body, `<tr class="ai-pick">`) || !strings.Contains(body, `<span class="sigline"><span class="sig ai">ai_pick</span><span class="sig-detail">モデルが上位ランキングから提案</span></span>`) {
		t.Error("a pick row is marked and its ai_pick signal reads on one line")
	}
	// The target's kind reads before its value: IP or JA4 (operator,
	// 2026-09-13: "対象が JA4 なのか IP なのかもっと明確に").
	if !strings.Contains(body, `<span class="ttype ttype-ip">IP</span><span class="ipclick" data-ip="198.51.100.20">`) || !strings.Contains(body, `<span class="ttype ttype-ja4">JA4</span>t13d_pick<a class="loglink"`) {
		t.Error("each row names its kind (IP / JA4) in front of the target")
	}
	// The user agents sit under the origin in the target cell; there is no
	// UA column (operator, 2026-09-13: "UA を ASN の下に改行入れた後に表示").
	if strings.Contains(body, `<td class="ua">`) || strings.Contains(body, `<th>UA</th>`) || !strings.Contains(body, `<div class="ua-list">`) {
		t.Error("the user agents belong under the origin in the target cell, not in a column")
	}
	// The page carries the shared cell popover, not one of its own.
	if !strings.Contains(body, `id="cell-popover"`) || strings.Contains(body, `ua-popover`) || strings.Contains(body, `uaclick`) {
		t.Error("the advisor page uses the shared cell popover (cellpop) for user agents, paths and origin")
	}
	if !strings.Contains(body, `<span class="tf-stage">JS 9 · 未実行 11</span><span class="tf-stage">pow_only 9 提示</span><span class="tf-kinds tf-more">通過 7 · 不突破 2</span></div>`) {
		t.Error("a pow_only row has the one chain line and nothing for the chains it never ran")
	}
	if !strings.Contains(body, `<strong>1</strong> 通過</div>`) ||
		!strings.Contains(body, `<span class="tf-stage">JS 3 · 未実行 1</span><span class="tf-stage">pow_then_captcha 3 提示</span><span class="tf-kinds tf-more">PoW 通過 3 · 不突破 0</span><span class="tf-kinds tf-more">CAPTCHA 通過 1 · 不突破 2</span></div>`) {
		t.Error("a pow_then_captcha row reads its two gates: every proof-of-work solved, one CAPTCHA of three completed")
	}
	if strings.Contains(body, `captcha_only 0 提示`) || strings.Contains(body, `pow_then_captcha 0 提示`) || strings.Contains(body, `pow_only 0 提示`) {
		t.Error("a chain that was neither shown nor passed has no line")
	}
	// A pick stored before the chains were counted: JS and the not-run count
	// only (9 served, none ran), no chain line, no empty "()".
	if !strings.Contains(body, `<span class="tf-stage">JS 0 · 未実行 9</span></div>`) {
		t.Error("a pick without chain counts reads JS 0 · not run 9 and nothing else")
	}
	if strings.Contains(body, `data-ip="198.51.100.21"`) || strings.Contains(body, "nominated before the rule") {
		t.Error("a stored pick the challenge already stops must not be shown")
	}
	if !strings.Contains(body, `data-ip="198.51.100.22"`) {
		t.Error("a contained pick past the cost floor is still shown: its volume is the case")
	}
	// Pass kinds: shown when known, and never an empty "()" when they are not
	// (reported by an operator, 2026-09-12: "2 passes ()" read as broken).
	if strings.Contains(body, `class="tf-kinds">()`) || strings.Contains(body, `tf-more"></span>`) {
		t.Error("a pick with passes but no pass-kind breakdown must not render an empty ()")
	}
}

// A client the challenge nearly holds -- a token few completions, under one
// percent of the pages it was served -- says so on the page and sits under
// every row that really gets through, above the ones that never passed.
// Operator (2026-09-14): "通過率が1%未満かつ100以下の場合はもっとスコア下げた
// 方がいいかも 通過0は特に下げる".
func TestAdvisorNearlyContainedRowSaysSo(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	key := advisor.ResultKey(cur.AIAdvisor, 24*60, string(i18n.Resolve(jaRequest(http.MethodGet, "/", nil))))
	row := func(ip string, passes, serves, requests int) advisor.Candidate {
		return advisor.Candidate{Type: "ip", Target: ip, Scope: "ip_only", Nominated: true, Contained: passes == 0,
			Passes: passes, Serves: serves, Requests: requests, UA: "curl/8",
			Signals: []advisor.Signal{{ID: "ai_pick", Detail: "proposed by the model from the wider ranking"}}}
	}
	advisor.StoreLast(h.DB, key, advisor.Stored{At: time.Now(), Model: "m",
		Reviews: map[string]advisor.Review{
			"198.51.100.30": {Target: "198.51.100.30", Priority: "medium", Reasoning: "nine completions in eighteen thousand"},
			"198.51.100.31": {Target: "198.51.100.31", Priority: "medium", Reasoning: "never completed one"},
			"198.51.100.32": {Target: "198.51.100.32", Priority: "high", Reasoning: "gets through"},
		},
		Nominated: []advisor.Candidate{
			row("198.51.100.31", 0, 18316, 20551),
			row("198.51.100.30", 9, 18316, 20551),
			row("198.51.100.32", 4000, 18316, 20551),
		}})
	req := jaRequest(http.MethodGet, "/unmask/admin/advisor/?window=24", nil)
	rr := httptest.NewRecorder()
	h.AdminAdvisorIndex(rr, req)
	body := rr.Body.String()
	if !strings.Contains(body, `<span class="state nearly">challenge がほぼ排除`) {
		t.Error("a row the challenge nearly holds carries its own state, not the passing one")
	}
	if !strings.Contains(body, `<span class="state contained">`) || !strings.Contains(body, `<span class="state passing">`) {
		t.Error("the other two states still render")
	}
	nearly, contained, passing := strings.Index(body, `data-ip="198.51.100.30"`), strings.Index(body, `data-ip="198.51.100.31"`), strings.Index(body, `data-ip="198.51.100.32"`)
	if nearly < 0 || contained < 0 || passing < 0 {
		t.Fatalf("all three rows must be shown: passing=%d nearly=%d contained=%d", passing, nearly, contained)
	}
	if !(passing < nearly && nearly < contained) {
		t.Errorf("order: passing=%d nearly=%d contained=%d, want passing first, then nearly, then contained", passing, nearly, contained)
	}
}

// A click that finds nothing to re-send has to say so.  The page script reads
// the wording off the bar, so the bar must carry it; without it the click
// refreshes a bar that looks exactly as it did and reads as a dead button
// (operator, 2026-09-18: "更新対象が一つも無いとボタン押しても何も反応無い").
func TestAdvisorBarCarriesTheUpToDateWording(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.AIAdvisor = settings.AIAdvisorConfig{Enabled: true, Provider: "anthropic", APIKey: "k", Endpoint: "http://127.0.0.1:9"}
	h.settingsPtr.Store(&cur)
	req := jaRequest(http.MethodGet, "/unmask/admin/advisor/?window=24", nil)
	rr := httptest.NewRecorder()
	h.AdminAdvisorIndex(rr, req)
	body := rr.Body.String()
	if !strings.Contains(body, `data-uptodate-text="すべて最新です`) {
		t.Error("the bar must carry the up-to-date wording for the script")
	}
	// The script must use it on the no-change answer and nowhere else.
	if !strings.Contains(body, "d.nochange ? 'uptodate' : null") || !strings.Contains(body, "function showUpToDate()") {
		t.Error("the click's no-change branch must show the notice")
	}
	// And the click must show something at once: deciding what to send runs
	// the candidate queries, and a grey button is not an answer.
	if !strings.Contains(body, `data-checking-text="送る候補を確認中`) {
		t.Error("the bar must carry the checking wording")
	}
	if !strings.Contains(body, "function showPending()") || !strings.Contains(body, "showPending();\n      fetch(f.action") {
		t.Error("the submit handler must show the spinner before the request")
	}
}

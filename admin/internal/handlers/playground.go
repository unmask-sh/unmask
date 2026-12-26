// JA4 playground (= a page that answers "what verdict do we get for this JA4 / UA?").
//
// The real judgement runs in nginx's map directives, but here we re-run the
// same rules on the Go side and surface the result.  From the user's view:
//   - check whether a JA4 verdict pattern you wrote actually matches
//   - test whether a search-bot UA is really "bypassed" or "challenged"
//   - easy to demo "this is how unmask makes its judgement" in a blog / demo
package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// AdminPlayground: GET {base}/admin/playground/  — render the UI.
func (h *Handler) AdminPlayground(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Lang":     i18n.Resolve(r),
		"TZ":       resolveTZ(r),
		"BasePath": h.cfg().Server.BasePath,
		"Version":  h.Version,
	}
	h.addMeToData(r, data)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "playground.html", data); err != nil {
		log.Printf("playground render: %v", err)
	}
}

// playgroundJA4Match: the JA4-hit portion of the eval API response.
type playgroundJA4Match struct {
	Pattern string `json:"pattern"`
	Verdict string `json:"verdict"`
	Action  string `json:"action"`
	Source  string `json:"source"` // "preset:<group_id>" or "extra"
}

// AdminPlaygroundEval: POST {base}/admin/api/playground/eval — evaluate one record via JSON.
//
// Input:  { ja4, ua, ip }
// Output: { ja4_match: {pattern, verdict, action, source}, classify: "human"|...,
//
//	bypass_ip: bool, summary: "..." }
func (h *Handler) AdminPlaygroundEval(w http.ResponseWriter, r *http.Request) {
	var in struct {
		JA4 string `json:"ja4"`
		UA  string `json:"ua"`
		IP  string `json:"ip"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&in); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": 0, "error": "invalid_json"})
		return
	}
	in.JA4 = strings.TrimSpace(in.JA4)
	in.UA = strings.TrimSpace(in.UA)
	in.IP = strings.TrimSpace(in.IP)

	snap := h.cfg()
	cur := snap.Nginx

	// 1. Match against the JA4 verdicts (= preset → extra, first match wins).
	var match *playgroundJA4Match
	if row, source := ja4Row(in.JA4, cur); source != "" {
		match = &playgroundJA4Match{Pattern: row.Pattern, Verdict: row.Verdict, Action: row.Action, Source: source}
	}

	// 2. Classify the UA (= rescue search / AI bots / challenge user_dev).
	verdictForClassify := ""
	if match != nil {
		verdictForClassify = match.Action // "bot" / "suspect" / "ok"
	}
	cat := classify.IsBot(in.UA, verdictForClassify).String()

	// 2b. Range-backed crawler UAs the standing policy verifies by address
	// (uarange.go) are not rescued by the UA string alone; the playground
	// can't run the geo CIDR check on the IP field (see the bypass-IP note
	// below), so surface the conditional instead of promising a pass a spoof
	// would not get.
	rangeVerified := false
	if cat == "search_ai" {
		if pats := nginxconf.SortedRangeVerifiedUA(cur); len(pats) > 0 {
			if re := compileCachedRe("(?i)(?:" + strings.Join(pats, ")|(?:") + ")"); re != nil && re.MatchString(in.UA) {
				rangeVerified = true
			}
		}
	}

	// 2c. A name held to its vendor's addresses (uagate.go) passes on the
	// name only from them.  Those lists are loaded here, so the IP field
	// answers it: "in" from one of the addresses, "out" from any other, or
	// with no address given.  A name at normal checks can be held as well
	// (bypass_lists.go); from anywhere else it is judged like any other.
	gate := ""
	if nginxconf.RangeGateHolds(cur, in.UA) {
		if in.IP != "" && !nginxconf.RangeGateOffAddress(cur, in.UA, in.IP) {
			gate = "in"
		} else if cat == "search_ai" {
			gate = "out"
		}
	}

	// 3. The bypass IPs as nginx has them: the operator's rows, ranges
	// included, and the enabled presets' published ranges -- which do not
	// pass a crawler the UA filter stops.
	bypassIP := in.IP != "" && h.challengeBypass(snap).Match(in.IP) && !nginxconf.StoppedInBypass(cur, in.UA, in.IP)

	// 4. summary: the final behavior to surface to the user.
	mark, text := playgroundAnswer(snap, i18n.Resolve(r), in.UA, in.JA4, match, bypassIP, rangeVerified, gate)

	out := map[string]any{
		"ok":             1,
		"ja4_match":      match,
		"classify":       cat,
		"bypass_ip":      bypassIP,
		"range_verified": rangeVerified,
		"name_gate":      gate,
		"mark":           mark,
		"summary":        "[" + strings.ToUpper(mark) + "] " + text,
	}
	writeJSON(w, http.StatusOK, out)
}

// matchedRegex: whether a row of the User-Agent lists matches s: anywhere in it
// and without regard to case, as nginx's "~*" rows do.  nginx gets such a row
// without the spaces around it (trimPattern in nginxconf).  For Go's regex,
// strip a "~*" prefix, compile the pure pattern case-insensitive, and match.
// On a bad pattern, return false (= log only).
func matchedRegex(pat, s string) bool {
	pat = strings.Trim(pat, " \t\r")
	if pat == "" { // nginx is given no such row; as an expression it matches everything
		return false
	}
	// A literal pattern means itself; resolve it to the expression that says
	// so.  Single point on the Go side for the User-Agent lists -- lookupUAListed
	// and the playground arrive here -- so the admin and the rendered nginx map
	// cannot disagree about what a pattern means.
	pat = settings.PatternRegex(pat)
	pat = strings.TrimPrefix(pat, "~*")
	pat = strings.TrimPrefix(pat, "~")
	// compileCachedRe memoizes by pattern string: lookupUAListed calls this on
	// ~40-100 preset patterns per /api/check, which used to recompile every time
	// (CPU-DoS).  Cached compile = a cheap lookup.
	re := compileCachedRe("(?i)" + pat)
	if re == nil {
		return false
	}
	return re.MatchString(s)
}

// matchedJA4: whether a row of the JA4 tab matches the fingerprint s, by the
// expression nginx's maps have for it (settings.JA4PatternRegex) and, as there,
// with regard to case.  Whether nginx is given the row at all is ja4Row's to
// say.
func matchedJA4(pat, s string) bool {
	re := compileCachedRe(settings.JA4PatternRegex(pat))
	return re != nil && re.MatchString(s)
}

// playgroundAnswer is what a first visit gets -- no pass cookie, a page that
// no path, country, network or custom rule names, and a visitor who is of no
// herd from a cloud -- and its mark: ok,
// cond, warn, block or human.  In nginx's order: the bypass IPs, an outright
// denial, the stop list, a crawler known by its name, the global posture.  An
// old browser, and a name that its TLS fingerprint contradicts, get the page of
// a tier of their own in place of the stop list's or the posture's, and a bot's
// fingerprint its verdict's in place of the stop list's (serveChain).  A deny of
// the posture or of the old browsers' tier is the gate's (gateRefusal): the
// posture's comes first, and only for a request the stop list does not name.
// The lists are read through the functions the challenge serve asks, so the tab
// that links here and this page cannot say two things.
func playgroundAnswer(s *settings.Settings, lang i18n.Lang, ua, ja4 string, match *playgroundJA4Match, bypassIP, rangeVerified bool, gate string) (mark, text string) {
	if bypassIP {
		return "ok", i18n.T(lang, "playground.sum.bypass_ip")
	}
	chainName := func(chain string) string { return i18n.T(lang, "settings.cr.act_"+chain) }
	life := func(chain string) string {
		secs := s.Challenge.Default.PowCookieValidSecondsResolved()
		if nginxconf.ChainEndsInCaptcha(chain) {
			secs = s.Challenge.Default.CaptchaCookieValidSecondsResolved()
		}
		if secs%86400 == 0 {
			return i18n.Tf(lang, "playground.days", secs/86400)
		}
		return i18n.Tf(lang, "playground.hours", (secs+3599)/3600)
	}

	listed, category, chain := lookupUAListed(ua, s.Nginx)
	stopped := category == "challenge"
	if listed == "extra" {
		listed = i18n.T(lang, "playground.own_row")
	}
	if stopped && !settings.IsValidRateChallengeMode(chain) {
		chain = s.UABlacklistChain()
	}
	// What a deny of the gate's three, or one a fingerprint inherits, does: the
	// proof of work while it waits for the upgrade review.
	acts := func(chain string) string {
		if chain == settings.RateChallengeDeny && nginxconf.DenyWaits(s.Nginx) {
			return settings.RateChallengePoWOnly
		}
		return chain
	}
	ja4Bot := match != nil && match.Action == nginxconf.JA4ActionBot
	ja4Chain, ja4Own := "", ""
	if ja4Bot {
		ja4Chain, ja4Own = acts(nginxconf.EffectiveJA4BotChain(match.Verdict, *s)), nginxconf.ResolveJA4VerdictAction(match.Verdict, s.Nginx)
	}
	// A deny the fingerprint inherits stands in for the challenge, where there
	// would be one; one of its own refuses before anything else is asked.
	ja4Refuses := func() (string, string) {
		return "block", i18n.Tf(lang, "playground.sum.ja4_deny_inherited", match.Verdict)
	}
	tier, tierChain := "", ""
	if staleBrowserUA(ua, s.Global) {
		tier, tierChain = "stale", acts(s.Global.StaleBrowserResolvedAction())
	}
	if tierChain != settings.RateChallengeDeny && nginxconf.UATLSMismatch(*s, ua, ja4) != "" {
		tier, tierChain = "ua_tls", s.Global.UATLSResolvedAction()
	}
	// A row or a fingerprint that asks for a CAPTCHA's pass has a tier's proof
	// of work go on to one.
	ends := nginxconf.ChainEndsInCaptcha
	if tierChain == settings.RateChallengePoWOnly && (stopped && ends(chain) || ends(ja4Chain)) {
		tierChain = settings.RateChallengePoWThenCaptcha
	}
	refusing, refused := ja4DenyRow(ja4, s.Nginx)
	switch {
	case refused != "" && !(stopped && chain == settings.RateChallengeDeny):
		// The row that names the fingerprint may be another, in front of it.
		return "block", i18n.Tf(lang, "playground.sum.ja4_deny", refusing.Verdict)
	case stopped && chain == settings.RateChallengeDeny:
		return "block", i18n.Tf(lang, "playground.sum.ua_deny", listed)
	case ja4Own == settings.RateChallengeDeny:
		return "block", i18n.Tf(lang, "playground.sum.ja4_deny", match.Verdict)
	case stopped && tierChain == settings.RateChallengeDeny:
		return "block", i18n.T(lang, "playground.sum.stale_deny")
	case stopped && ja4Chain == settings.RateChallengeDeny:
		return ja4Refuses()
	case stopped:
		switch {
		case tier != "":
			chain = tierChain
		case ja4Bot && ends(chain) && !ends(ja4Chain):
			chain = settings.RateChallengePoWThenCaptcha
		case ja4Bot:
			chain = ja4Chain
		}
		return "block", i18n.Tf(lang, "playground.sum.ua_stopped", listed, chainName(chain))
	case category == "search_ai":
		return "ok", i18n.T(lang, "playground.sum.own_pass")
	case gate == "in":
		return "ok", i18n.T(lang, "playground.sum.crawler_in")
	case classify.IsSearchAI(ua):
		switch {
		case rangeVerified:
			return "cond", i18n.T(lang, "playground.sum.crawler_range")
		case gate == "out":
			return "cond", i18n.T(lang, "playground.sum.crawler_out")
		}
		return "ok", i18n.T(lang, "playground.sum.crawler")
	}

	// Nothing names the request: the global posture's two buckets.
	posture, kind := s.Global.UnknownUAAction, "unknown"
	mark = "warn"
	if classify.IsKnownBrowser(ua) {
		posture, kind, mark = s.Global.KnownBrowserAction, "browser", "human"
	}
	posture = acts(posture)
	switch {
	case tier == "" || posture == settings.RateChallengeDeny:
	case tierChain == settings.RateChallengeDeny:
		return "block", i18n.T(lang, "playground.sum.stale_deny")
	case ja4Chain == settings.RateChallengeDeny:
		return ja4Refuses()
	default:
		return "block", i18n.Tf(lang, "playground.sum."+tier, chainName(tierChain), life(tierChain))
	}
	switch posture {
	case "pass":
		return "ok", i18n.T(lang, "playground.sum.posture_pass_"+kind)
	case settings.RateChallengeDeny:
		// Refused at the gate, before a fingerprint's verdict picks a page.
		return "block", i18n.T(lang, "playground.sum.posture_deny")
	case "":
		posture = settings.RateChallengePoWOnly // what an unset posture is rendered as
	}
	if ja4Chain == settings.RateChallengeDeny {
		return ja4Refuses()
	}
	if ja4Bot {
		return "block", i18n.Tf(lang, "playground.sum.ja4_bot", match.Verdict, chainName(ja4Chain), life(ja4Chain))
	}
	if !settings.IsValidRateChallengeMode(posture) {
		// The rate limit's default, and no deny of its own: that one refuses
		// what goes over a limit (serveChain).
		if posture = s.RateLimit.Default.ResolvedChallengeMode(); posture == settings.RateChallengeDeny {
			posture = settings.RateChallengePoWOnly
		}
	}
	text = i18n.Tf(lang, "playground.sum."+kind, chainName(posture), life(posture))
	if match != nil && match.Action == nginxconf.JA4ActionSuspect {
		return "warn", i18n.Tf(lang, "playground.sum.ja4_suspect", match.Verdict) + " " + text
	}
	return mark, text
}

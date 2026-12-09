// The forward-auth decision helpers.  Forward-auth was removed in 0.1.62
// (credential_check.go answers its endpoint now); what is left here goes
// with it.

package handlers

import (
	"context"
	"net/http"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/ratelimit"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// pickStrongest returns the highest-severity decision and a list of
// suppressed reasons from the runners-up (= for "geo:JP:pow_only suppressed
// by ja4:captcha_only" transparency).  Empty input -> implicit pass.
func pickStrongest(decisions []axisDecision) (axisDecision, []string) {
	winner := axisDecision{sev: sevPass}
	for _, d := range decisions {
		if d.sev > winner.sev {
			winner = d
		}
	}
	if winner.sev == sevPass {
		return winner, nil
	}
	suppressed := make([]string, 0, len(decisions))
	for _, d := range decisions {
		if d.sev == sevPass || d.reason == winner.reason {
			continue
		}
		suppressed = append(suppressed, d.reason)
	}
	return winner, suppressed
}

// --- axis decide helpers (= one per scoring axis) ---
//
// Each returns (decision, true) when it has an opinion, or (zero, false)
// when silent.  The AuthCheck pipeline collects them into a slice and
// pickStrongest picks the harshest severity.  Side-effects (= honeypot's
// BAN add) run inside the helper so they fire regardless of who wins.

// forgedCrawlerDecision maps the operator's ForgedAction to a decision, reusing
// the shared severity/chMode mapping so a forged crawler challenges (or denies)
// exactly like the gating axes.
func forgedCrawlerDecision(cfg settings.CrawlerVerifyConfig, crawler string) axisDecision {
	reason := "crawler:forged:" + crawler
	act := cfg.ResolvedForgedAction()
	if act == settings.GeoActionDeny {
		return axisDecision{sev: sevDeny, reason: reason}
	}
	s := severityFromAction(act)
	return axisDecision{sev: s, reason: reason, chMode: chModeFromSeverity(s)}
}

// applyNetRate turns a network-axis (asn/geo) action decision into its
// rate-limited form.  rate<=0
// -> the action applies to every request (return d unchanged).  rate>0 -> the
// matched AS number is throttled to `rate` req/min (one shared counter); the
// action fires only on the overage, and stays silent under the cap.  A nil
// limiter can't count, so it fails open (silent).
func applyNetRate(d axisDecision, netKey string, rate int, rl *ratelimit.Limiter) (axisDecision, bool) {
	if rate <= 0 {
		return d, true
	}
	if rl == nil {
		return axisDecision{}, false
	}
	if !rl.Hit("netrate|"+netKey, ratelimit.Spec{RequestsPerMin: rate, WindowSec: 60}).Hit {
		return axisDecision{}, false // under the cap -> pass
	}
	d.reason = netKey + ":rate>" + strconv.Itoa(rate) + strings.TrimPrefix(d.reason, netKey)
	return d, true
}

// asnDecideFor is the immediate action decision (rate ignored), retained for the
// unit test and any caller that only needs the per-request verdict.
func asnDecideFor(asn uint, org string, cfg settings.AsnConfig) (axisDecision, bool) {
	d, _, _, ok := asnResolve(asn, org, cfg)
	return d, ok
}

// honeypotDecide returns a decision when the URI matches a honeypot path.
// Side effect: adds an entry to the persistent BAN list (= regardless of
// whether honeypot wins the max — the trap counts even if a stronger axis
// is the visible verdict).  scheme is the visitor's (X-Original-Scheme), for
// the URL in the ban's reason.
func honeypotDecide(ctx context.Context, uri string, matchers pathMatchers, cfg settings.Settings,
	banMgr *ban.Manager, ip, host, scheme string, bannable bool) (axisDecision, bool) {
	presetAct, rule, ok := matchHoneypot(uri, matchers.honeypot)
	if !ok {
		return axisDecision{}, false
	}
	// bannable: whether this trip may ban its client at all
	// (nginxlog.TripBannable, from the request's Sec-Fetch-Site, Sec-Fetch-Dest,
	// Referer and Origin, and its scheme).  A trip a page caused -- a
	// subresource, a navigation from elsewhere, a WebSocket it opened -- one
	// the browser says its user started -- a link opened from a mail or chat
	// app -- and any over plain HTTP, where a browser says nothing of either,
	// is answered as the trap says but bans nobody, or an <img> on a third
	// party's page, or a link sent to anybody, could ban whoever saw it.
	if banMgr != nil && bannable {
		// Persist the RAW per-preset/per-URL override ("" = inherit) as the ban's
		// action column so every subsequent request -- native (ban-file read) and
		// forward-auth (banDecide rowAction) alike -- enforces the operator's
		// per-preset choice, not just this first trip.
		banMgr.AddWithSourceAction(ctx, ip, "", "honeypot",
			"auth_request: "+honeypotReason(HoneypotTrip{Scheme: scheme, Host: host, URI: uri, Rule: rule}), "", presetAct)
	}
	// Immediate decision: per-preset override -> Honeypot.DefaultAction -> the
	// same rate-limit chain default the other axes inherit.  A per-preset
	// captcha_only lets the operator make a high-risk trap demand the harder
	// (bot-filtering) challenge while everything else stays on the global default.
	act := strings.TrimSpace(presetAct)
	if act == "" {
		act = strings.TrimSpace(cfg.Nginx.Honeypot.DefaultAction)
	}
	if act == settings.RateChallengeDeny {
		return axisDecision{sev: sevDeny, reason: "honeypot:deny"}, true
	}
	if !settings.IsValidRateChallengeMode(act) {
		act = settings.RateChallengePoWThenCaptcha
	}
	s := severityFromAction(act)
	return axisDecision{sev: s, reason: "honeypot:" + act, chMode: chModeFromSeverity(s)}, true
}

// matchHoneypot returns the action override and the name of the FIRST honeypot
// rule uri hits.  action=="" = inherit Honeypot.DefaultAction; ok=false = no
// honeypot rule hit.
func matchHoneypot(uri string, list []honeypotRule) (action, name string, ok bool) {
	for _, h := range list {
		if h.re.MatchString(uri) {
			return h.action, h.name, true
		}
	}
	return "", "", false
}

// banDecideFromSource: pure decision given a ban source string.  Each
// source (= "honeypot" / "manual" / "community_bans") picks its action from
// settings via BansConfig.ResolveAction (= honeypot defers to
// Honeypot.DefaultAction; the others read Bans.ManualDefaultAction /
// Bans.CommunityBansDefaultAction).  Unknown sources hard-deny so a future
// source never silently falls through.
func banDecideFromSource(rowAction, src string, cfg settings.Settings) (axisDecision, bool) {
	// A per-row action override (e.g. a manual ban explicitly set to "deny" in
	// the UI) wins over the source's default -- the same precedence native bakes
	// into the ban file via Manager.EffectiveAction.  Empty -> the source default.
	act := strings.TrimSpace(rowAction)
	if act == "" {
		act = cfg.Nginx.Bans.ResolveAction(src, cfg.Nginx.Honeypot.DefaultAction)
	}
	if act == settings.RateChallengeDeny {
		return axisDecision{sev: sevDeny, reason: "ban:" + src + ":deny"}, true
	}
	if !settings.IsValidRateChallengeMode(act) {
		// Mirror honeypotDecide -- inherit the rate-limit chain default.
		act = settings.RateChallengePoWThenCaptcha
	}
	s := severityFromAction(act)
	return axisDecision{sev: s, reason: "ban:" + src + ":" + act, chMode: chModeFromSeverity(s)}, true
}

// protectedDecide fires when the URI matches a protected-paths regex.  Mode ==
// action: the matched path's own mode (pow / captcha / pow_then_captcha, with a
// preset-level override honored) picks the chain directly — no rate-limit
// linkage.  A captcha-ending mode also drives the grade requirement in the
// pass-cookie veto above (requestNeedsCaptchaGrade), so this axis only has to
// state the chain to serve; it never denies.
//
// The rules match the path decoded (protectedMatchPath), as nginx's map
// matches $uri and as protectedModeForOrig resolves the mode: matched on the
// URI as sent, a page asked for as "/%61dmin/" missed the "/admin/" rule here
// while the grade gate, reading the decoded path, still demanded its CAPTCHA.
func protectedDecide(uri string, matchers pathMatchers, cfg settings.Settings, site string) (axisDecision, bool) {
	if !matchPath(protectedMatchPath(uri), matchers.protected) {
		return axisDecision{}, false
	}
	chMode := nginxconf.ChModeForProtectedMode(protectedModeForOrig(cfg.Nginx, site, uri))
	return axisDecision{sev: severityFromAction(chMode), reason: "protected-path", chMode: chMode}, true
}

// ja4Decide returns a challenge decision when the JA4 verdict says "bot".
// Severity is captcha_only (= JA4 bot is a strong signal so the chain
// skips PoW and goes straight to CAPTCHA, matching the legacy semantics).
func ja4Decide(ja4Action, ja4Verdict string, cfg settings.Settings) (axisDecision, bool) {
	if ja4Action != "bot" {
		return axisDecision{}, false
	}
	// The operator's configured chain (tab default -> preset -> row) plus the
	// inherit fallback (= the operating default chain), through the ONE
	// effective-chain resolver (EffectiveJA4BotChain) the serve, the render,
	// and the pass-cookie grade gate share.  This axis used to hardcode
	// captcha_only and never read settings at all, so every JA4 action picked
	// in the UI applied on native and did nothing behind a load balancer.
	act := nginxconf.EffectiveJA4BotChain(ja4Verdict, cfg)
	if act == settings.RateChallengeDeny {
		// deny is terminal: no chain to serve.  The rescues (search bot, bypass
		// IP / path) sit above this in the decision switch, so a JA4 deny cannot
		// take out a crawler the operator meant to let through.
		return axisDecision{sev: sevDeny, reason: "ja4:" + ja4Verdict + ":deny"}, true
	}
	s := severityFromAction(act)
	return axisDecision{
		sev:    s,
		reason: "ja4:" + ja4Verdict,
		chMode: chModeFromSeverity(s),
	}, true
}

// uaDecide runs the UA classification chain.  search_ai UAs contribute a
// pass (= sevPass) so other axes can still escalate; explicit challenge-
// target hits contribute a captcha challenge; otherwise the Global axis
// (Known/Unknown action) sets severity.
//
// rangeVerifiedUA (nil = feature inert) suppresses the search_ai pass for
// crawler UAs whose rescue rides their vendor's IP-range presets: by the
// time uaDecide runs, the bypass-IP veto has already passed the genuine
// article, so a surviving match here is a spoof and takes the Global axis
// like any unknown client.
func uaDecide(ua, ja4Action string, cfg settings.Settings, rangeVerifiedUA *regexp.Regexp) (axisDecision, bool) {
	switch classify.IsBot(ua, ja4Action).String() {
	case "search_ai":
		if rangeVerifiedUA == nil || !rangeVerifiedUA.MatchString(ua) {
			return axisDecision{sev: sevPass, reason: "ua:search_ai"}, true
		}
	}
	if listed, category, rowAct := lookupUAListed(ua, cfg.Nginx); listed != "" && category == "challenge" {
		// The black-list chain, through the one resolver the native serve
		// path, the CAPTCHA-grade calculation and the admin UI all read.
		// This used to fall back to a hardcoded captcha_only when the picker
		// was unset -- predating the picker -- so an unset install challenged
		// the same UA harder here than on the module, and harder than every
		// screen in the admin said it would.
		act := cfg.UABlacklistChain()
		// A row that pinned its own chain wins over the list default, the
		// same way a preset's PresetAction override does on the native side.
		if settings.IsValidRateChallengeMode(rowAct) {
			act = rowAct
		}
		s := severityFromAction(act)
		return axisDecision{
			sev:    s,
			reason: "ua:target:" + listed,
			chMode: chModeFromSeverity(s),
		}, true
	}
	// The Operating-mode pick, with the stale-browser escalation (mirrors
	// ServeChallenge on the native path): a UA far behind current Chrome
	// stable is a headless-scraper tell; serve it the operator's stale action
	// (default captcha_only) even when the Global pick would pass or only
	// PoW.  The stale action REPLACES the pick — it is the operator's explicit
	// choice for these UAs, so captcha_only wins even over a pow_then_captcha
	// pick (skip the pointless PoW).  A deny pick is left intact (never soften
	// a hard block).  uaDecide runs after Phase A's veto-passes, so a
	// bypass-IP monitoring probe / search bot / valid _bv never reaches here.
	// Resolved by posturePick, which the pass-cookie veto's posture term
	// reads too, so the grade it demands is the grade this chain mints.
	pick, stale := posturePick(ua, cfg.Global)
	staleReason := ""
	if stale {
		staleReason = "ua:stale_browser:" + pick
	}
	if pick == "pass" {
		label := "ua:unknown"
		if classify.IsKnownBrowser(ua) {
			label = "human"
		}
		return axisDecision{sev: sevPass, reason: label}, true
	}
	tag := "ua:unknown"
	if classify.IsKnownBrowser(ua) {
		tag = "ua:browser"
	}
	s := severityFromAction(pick)
	reason := tag + ":" + pick
	if staleReason != "" {
		reason = staleReason
	}
	return axisDecision{sev: s, reason: reason, chMode: chModeFromSeverity(s)}, true
}

// isSearchBotUA reports whether the UA is a rescued search / AI crawler that
// must pass regardless of the gating axes (= the project's #1 rule: never block
// Googlebot / GPTBot / ClaudeBot / Bingbot / ...).  Native mode's is_search_bot
// map exempts such a request ABOVE geo / protected / ja4 / honeypot; forward-auth
// must do the same as a veto-pass, not the weak sevPass vote in uaDecide that
// loses the max-severity to any deny/challenge axis (= the ranking-accident
// bug).  Covers both the crawler-user-agents.json match (classify.IsBot ->
// search_ai) AND a preset/operator UA-list entry categorized search_ai (which
// uaDecide's max-severity branch only checked for "challenge", ignoring these).
func isSearchBotUA(ua, ja4Action string, n settings.Nginx, rangeVerifiedUA *regexp.Regexp) bool {
	if classify.IsBot(ua, ja4Action).String() == "search_ai" {
		// Range-verified crawler UAs are exempt from the UA-string rescue:
		// the vendor's enabled IP-range presets carry it (the genuine crawler
		// already passed via the bypass-IP veto, which runs right after this
		// check).  An operator Extra row can still rescue the UA below.
		if rangeVerifiedUA == nil || !rangeVerifiedUA.MatchString(ua) {
			return true
		}
	}
	if listed, category, _ := lookupUAListed(ua, n); listed != "" && category == "search_ai" {
		return true
	}
	return false
}

// --- helpers ---

// headerOrFallback returns the named header when the proxy SET it -- including
// when it set it empty -- and otherwise the first non-empty fallback.
//
// Header.Get cannot tell "absent" from "present but empty", and the difference
// matters for the X-Original-* protocol: a proxy speaking it has already told
// us what the visitor sent, so an empty value is an answer, not a gap.  Only a
// caller that never set the header at all should fall through.
func headerOrFallback(r *http.Request, name string, fallbacks ...string) string {
	if _, ok := r.Header[textproto.CanonicalMIMEHeaderKey(name)]; ok {
		return strings.TrimSpace(r.Header.Get(name))
	}
	return firstNonEmpty(fallbacks...)
}

// resolveForwardedJA4 extracts the client JA4 from the X-Client-JA4 request
// header, gated on the connection peer being inside
// trustedProxyPeers().  Any other case returns "" (= no JA4; the ja4
// axis stays silent).
//
// X-Client-JA4 is the only name.  X-Original-JA4 was read as a second one
// when the first was empty, and no configuration we ship ever set or cleared
// it: the package's forward-auth server.inc gates X-Client-JA4 on a trusted
// load balancer ("" for anyone else) and forwarded the client's own
// X-Original-JA4 beside it, from the loopback peer this function trusts.  A
// client there chose the fingerprint the decision judged it by -- and the
// decision lets a notification-preview fetcher through on its User-Agent
// and Apple's TLS fingerprint together (notifPreviewRescue), which is a
// guard only while the fingerprint is not the client's to write.
//
// Why peer-based: the upstream proxy (nginx native plugin / nginx
// auth_request / Apache mod_lua / an LB / CDN) is what
// opens the TCP connection to /api/check, so r.RemoteAddr is that proxy's
// address.  The visitor sits behind it and must never be used for this
// trust decision.  Spoof defense is two-layer: this peer check, plus the
// proxy snippet overwriting any client-supplied X-Client-JA4 before it
// forwards the request.
func resolveForwardedJA4(r *http.Request, cfg settings.Settings) string {
	ja4 := r.Header.Get("X-Client-JA4")
	if ja4 == "" {
		return ""
	}
	// First gate: the header must reach us THROUGH a trusted proxy.  In nginx
	// forward-auth the value is also edge-gated (forward-auth-lbtrust.conf sets
	// X-Client-JA4 to the real client JA4 only for a trusted-LB source, else ""),
	// so a direct visitor's spoof is already "" by here; this peer check stops a
	// client that reaches the admin port directly.  The peer is the proxy
	// (loopback for the local nginx/apache, or a trusted-LB CIDR when an LB
	// talks to the admin directly).
	if !peerIsTrustedProxy(r.RemoteAddr, trustedProxyPeers(cfg)) {
		return ""
	}
	// Second gate (Apache forward-auth): Apache can't gate the value in the web
	// server (no geo / map), so apache-unmask.lua reports the real connecting
	// peer in X-Unmask-Conn-Peer (= mod_rewrite %{CONN_REMOTE_ADDR}, which
	// mod_remoteip does NOT rewrite).  Honor the JA4 only when that peer is a
	// configured trusted LB -- so a client reaching Apache directly (conn-peer =
	// the client itself) has its forged JA4 dropped here.  nginx edge-gates
	// instead and strips this header, so the check is a no-op there.  An empty
	// trusted-LB list makes IsTrustedLBIP false, so a stray conn-peer can never
	// smuggle a JA4 in.
	if connPeer := strings.TrimSpace(r.Header.Get("X-Unmask-Conn-Peer")); connPeer != "" {
		if trusted, _ := nginxconf.IsTrustedLBIP(connPeer, cfg.Nginx); !trusted {
			return ""
		}
	}
	// Shape-validate before the value reaches matchJA4 / the event record.
	return safeJA4(ja4)
}

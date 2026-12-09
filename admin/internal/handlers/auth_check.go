// Core of forward-auth mode.
//
// DEPRECATED (2026-12-06).  0.1.61 is the last release that carries
// forward-auth: the decision path here is removed after it, with the packaged
// configuration and the Apache integration.  Until then it keeps its behavior
// (its e2e scenarios stay green) and takes no new work -- no new axes, no
// features, and no fix the removal makes moot.  It had been frozen since
// 2026-10-01: the nginx module, on the host or in the gateway container, is
// how unmask is deployed, and everything new is wired there -- the nginxconf
// templates, the module, ServeChallenge.
//
// Staying: the veto-pass verification in this handler (Web Bot Auth,
// Privacy Pass).  The nginx module detours a request that carries such a
// credential, and is about to be challenged, to this endpoint for the check
// (server.inc.tmpl: /_unmask/_signed_route, /_unmask/_pat_route).
//
// Flow:
//
//	client -> HTTP server (= nginx / Apache / etc.)
//	                    | subrequest (= auth_request / forward_auth / ext_authz)
//	                    v
//	       /unmask/api/check  <- this endpoint
//	                    |
//	                    +-> 200 OK         : let through (= forward normally)
//	                        401 Unauthorized: challenge needed (= server redirects to /unmask/challenge/)
//	                        403 Forbidden   : block (= persistent BAN / honeypot trip)
//
// Inputs from the HTTP server come as headers:
//
//	X-Original-URI    original request path + query
//	X-Original-IP     client IP (= equivalent to nginx/Apache's $remote_addr)
//	X-Original-UA     User-Agent
//	X-Original-Host   Host header
//	X-Original-Scheme (= optional) the visitor's scheme, http / https; a honeypot ban's reason writes the URL with it
//	X-Unmask-Site     (= optional) multi-site identifier
//	Cookie            client cookies including _bv / _br (= passed by the server)
//
// Response headers:
//
//	X-Unmask-Action   pass | challenge | block
//	X-Unmask-Reason   human-readable reason (e.g. "ban:honeypot", "ua:user_dev")
package handlers

import (
	"context"
	"log"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/crawlerverify"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/privacypass"
	"github.com/unmask-sh/unmask/admin/internal/ratelimit"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/webbotauth"
)

// wbaVerifyRequest reconstructs the CLIENT's request for signature
// verification.  /_unmask/check is reached via a subrequest / forward-auth
// hop, so the inbound r describes the hop, not what the bot signed: r.Host is
// the admin upstream ("unmask" / "unmask:9477") and r.URL is /_unmask/check.
// A bot signs derived components of ITS request — "@authority" = the target
// site's host, "@path" = the fetched path — so verifying against the raw r
// can never match (= every signature would fail with "signature mismatch").
// Rebuild those components from the X-Original-* headers the proxy snippet
// forwards (same trust level as the rest of this handler, which already
// drives its decisions off X-Original-URI / -Host / -IP).  The signature
// headers themselves travel in r.Header and are used as-is.
func wbaVerifyRequest(r *http.Request) *http.Request {
	vr := r.Clone(r.Context())
	if h := r.Header.Get("X-Original-Host"); h != "" {
		vr.Host = h
	}
	if u := r.Header.Get("X-Original-URI"); u != "" {
		if parsed, err := url.ParseRequestURI(u); err == nil {
			vr.URL = parsed
		}
	}
	if m := r.Header.Get("X-Original-Method"); m != "" {
		vr.Method = m
	}
	// Absolute-URL pieces for "@target-uri" / "@scheme".  The public side of
	// every supported deployment terminates TLS (the challenge flow assumes
	// it), so https is the right default when the proxy didn't say.
	vr.URL.Host = vr.Host
	if proto := r.Header.Get("X-Original-Proto"); proto != "" {
		vr.URL.Scheme = proto
	} else {
		vr.URL.Scheme = "https"
	}
	return vr
}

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

// AuthCheck: GET / POST /unmask/api/check (= auth_request endpoint).
//
// nginx's auth_request is GET and Apache's ProxyPass + auth is GET; other
// forward-auth proxies may use POST.  Accept all.
func (h *Handler) AuthCheck(w http.ResponseWriter, r *http.Request) {
	// Fail CLOSED on a panic.  net/http recovers a handler panic but drops the
	// connection with no response, and the shipped forward-auth snippets map a
	// 5xx subrequest to @unmask_fail_open (return 200) -- so an unrecovered
	// panic here is a CHALLENGE BYPASS, not just an error.  Recover and answer
	// 401 (challenge) so a bug/hostile-input panic cannot pass a request.
	defer func() {
		if rec := recover(); rec != nil {
			log.Printf("PANIC recovered in AuthCheck (failing closed to challenge): %v\n%s", rec, debug.Stack())
			w.Header().Set("X-Unmask-Action", "challenge")
			w.Header().Set("X-Unmask-Reason", "internal_error")
			w.WriteHeader(http.StatusUnauthorized)
		}
	}()
	// 1. extract inputs.  Prefer X-Original-* headers (= when via subrequest).
	ip := firstNonEmpty(
		r.Header.Get("X-Original-IP"),
		r.Header.Get("X-Real-IP"),
		clientIP(r),
	)
	// The proxy's X-Original-UA is authoritative even when it is EMPTY: an
	// empty value means the visitor sent no User-Agent, which is a signal in
	// its own right and one of the strongest bot tells there is.  Falling
	// through to this request's own User-Agent would replace that fact with
	// the fetcher's identity -- under Apache/mod_lua the subrequest is made by
	// luasocket, so every UA-less visitor was recorded as "LuaSocket 3.0.0"
	// and classified as that instead of as UA-less.  (nginx's auth_request
	// inherits the client's headers, so there the substitution was invisible.)
	ua := headerOrFallback(r, "X-Original-UA",
		r.Header.Get("X-Original-User-Agent"),
		r.Header.Get("User-Agent"),
	)
	uri := firstNonEmpty(
		r.Header.Get("X-Original-URI"),
		r.URL.RequestURI(),
	)
	host := firstNonEmpty(
		r.Header.Get("X-Original-Host"),
		r.Header.Get("X-Forwarded-Host"),
		r.Host,
	)
	// Header-integrity inputs.  Via the forward-auth subrequest the snippet
	// forwards the original client's values on X-Original-*; on a direct hit
	// (native machinery / a bare curl) fall back to the live request.  A direct
	// request that terminated TLS on this daemon has r.TLS set; behind an LB the
	// snippet's X-Original-Scheme carries the edge scheme.
	secChUA := firstNonEmpty(r.Header.Get("X-Original-Sec-CH-UA"), r.Header.Get("Sec-CH-UA"))
	scheme := firstNonEmpty(r.Header.Get("X-Original-Scheme"), func() string {
		if r.TLS != nil {
			return "https"
		}
		return ""
	}())
	// h2/h3: the snippet forwards nginx's $http2/$http3 (non-empty on those
	// protocols); a direct request exposes it via r.ProtoMajor / Proto.
	modernHTTP := r.Header.Get("X-Original-HTTP2") != "" || r.Header.Get("X-Original-HTTP3") != "" ||
		r.ProtoMajor >= 2
	// Keep the published snapshot POINTER too: it identifies the settings
	// generation and is the bypassMatchers cache key (a value copy's address
	// changes per call and can never hit).
	snap := h.cfg()
	cfg := *snap
	site := siteFromRequest(r, cfg)
	// The old _br cookie (= the previous transient PoW marker) is gone.
	// In the current design, the PoW-passed cookie is the 4-seg _bv
	// ("day.sig.target.flags").  It surfaces in reason as "bv-pow".

	// JA4 fingerprint. An upstream proxy may forward the real client's JA4
	// via X-Client-JA4. Trust is keyed on the connection PEER (= the proxy
	// that called /api/check), never on the resolved visitor IP — the
	// visitor sits behind the proxy and would never match.  The peer must
	// match either loopback (= nginx → admin local hop) or one of the
	// trusted LBs configured for native mode (= nginx.trusted_lb_presets /
	// trusted_lb_extra), so the operator configures the trust list in one
	// place.
	ja4 := resolveForwardedJA4(r, cfg)

	matchers := h.bypassMatchers(snap, site)
	// A bypass path: an operator's row passes every method unless it is set
	// to GET / HEAD / OPTIONS only; a preset for files that are only ever
	// fetched passes those three, as native renders it.  The method rides
	// X-Original-Method (the shipped snippets send it); a snippet from before
	// that sends none, and the restricted paths then pass every method, as
	// the presets did.
	origMethod := strings.TrimSpace(r.Header.Get("X-Original-Method"))
	bypassPath := matchPath(uri, matchers.bypass) ||
		((origMethod == "" || nginxconf.IsSafeMethod(origMethod)) && matchPath(uri, matchers.bypassSafe))
	ja4Verdict, ja4Action := matchJA4(ja4, cfg.Nginx)

	// Fail-open defaults: the decision pipeline below reassigns these on every
	// path, but keeping the explicit "pass" leaves the verdict safe if a future
	// axis is ever added without setting them.
	action := "pass"        //nolint:ineffassign // intentional fail-open default
	reason := "ok"          //nolint:ineffassign // intentional fail-open default
	status := http.StatusOK //nolint:ineffassign // intentional fail-open default

	// Web Bot Auth (RFC 9421) is an explicit veto-pass axis: a valid signed
	// request joins the search-bot rescue path instead of running through
	// the score axes.  Verify up-front so the result is available to the
	// switch below + can be logged in the event payload regardless of which
	// axis ended up winning (= operator visibility).
	var wbaResult webbotauth.Result
	if cfg.Nginx.WebBotAuthActive() && h.WebBotAuth != nil && r.Header.Get("Signature-Input") != "" {
		wbaResult = h.WebBotAuth.Verify(r.Context(), wbaVerifyRequest(r))
		if !wbaResult.OK && wbaResult.Reason != "" {
			// A failed verification downgrades silently into the normal axis
			// pipeline, which is the right traffic behavior but hides WHY a
			// signature was rejected — and a misconfigured directory / clock /
			// allowlist looks exactly like a hostile forgery from the outside.
			// Only requests that DID carry a Signature-Input reach here, so
			// this stays quiet for normal traffic.
			log.Printf("unmask: web-bot-auth: signature rejected: %s", LogSafe(wbaResult.Reason))
		}
	}

	// Privacy Pass / PAT (RFC 9577/9578): a second veto-pass axis.  A valid,
	// origin-bound token from a trusted issuer joins the pass path, so an
	// attested real client (e.g. an Apple device presenting a Private Access
	// Token) skips the challenge.  Only requests carrying an
	// "Authorization: PrivateToken" header are touched; everything else is
	// unaffected.  Verified up-front like wbaResult so the switch can use it.
	var patResult privacypass.Result
	if cfg.Nginx.PrivacyPassActive() && h.PrivacyPass != nil {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "PrivateToken") {
			// Bind to requestHost(r): the canonical host source the _bv cookie and
			// the challenge emission also use, so the recomputed challenge digest
			// matches the one the client's token was minted against.
			patResult = h.PrivacyPass.VerifyForOrigin(authz, requestHost(r))
			if !patResult.OK && patResult.Reason != "" {
				// Only requests that DID carry a PrivateToken reach here, so this
				// stays quiet for normal traffic; surfaces a misconfigured issuer
				// key / stale challenge instead of silently downgrading.
				log.Printf("unmask: privacy-pass: token rejected: %s", patResult.Reason)
			}
		}
	}

	// 2. Decision pipeline.
	//
	// Phase A: veto-pass axes.  bypass_ips / bypass_paths / _bv cookie pass
	// are explicit allowlists — they short-circuit before any score axis
	// fires so an operator-trusted client is never re-challenged.
	//
	// Phase B: score axes.  geo / honeypot / ban / protected / ja4 / UA each
	// produces a decision; the strongest severity wins (= "defense in
	// depth": if both geo says pow_only and ja4 says captcha_only, the
	// visitor gets captcha_only).  Side-effects (= honeypot's BAN add) fire
	// inside each axis regardless of whether it wins the max.
	bvCookie, bvCookieKind := pickValidBV(r, cfg, ip, site)
	bvOK := bvCookie != ""
	// honeypotChMode: chain to surface to the challenge JS when the
	// honeypot case takes the challenge branch.  Set by honeypotDecide
	// for the response-header block below.
	honeypotChMode := ""

	// Decision order mirrors native mode's BAN if-block + $final_challenge map:
	//   ban  >  signed_agent / bv / search_bot / bypass_ip / bypass_path  >
	//   geo / protected / ja4 / honeypot / ua
	//
	// (1) BAN is terminal and FIRST.  In native mode the BAN if-block precedes
	// the $final_challenge map, so a banned entity cannot escape via a bv-cookie,
	// a bypass IP/path, or a signed-agent header.  The old forward-auth pipeline
	// put ban in the max-severity group AFTER those veto-passes, letting a banned
	// bot slip through on a bypass path or a still-valid _bv (up to 3 days).
	// rDNS crawler authentication.  It runs ONLY for a crawler-claim NOT already
	// covered by a bypass IP range: for a vendor that publishes ranges (Googlebot,
	// Bingbot) an in-range visitor is authoritatively verified by the range, so
	// rDNS would be a redundant DNS lookup.  rDNS earns its keep off-range -- a
	// range-less crawler (YandexBot/Baiduspider), a range that has drifted, or a
	// forgery claiming a range vendor from outside its range.  The request path
	// only READS the cache (no DNS, no latency); a miss schedules a background
	// check and falls through.  Verified/Forged sit at the top of the veto switch,
	// above the blind UA rescue a forgery must not reach.
	var cvResult crawlerverify.Result
	cvActionable := false
	if claimed := crawlerverify.ClaimedCrawler(ua); h.CrawlerVerify != nil && cfg.Nginx.CrawlerVerify.Enabled &&
		claimed != "" && cfg.Nginx.CrawlerVerify.CrawlerActive(claimed) && !matchers.ipBypass.Match(ip) {
		if res, ok := h.CrawlerVerify.Cached(ip, ua); !ok {
			h.CrawlerVerify.VerifyAsync(ip, ua)
		} else if res.Status == crawlerverify.Verified || res.Status == crawlerverify.Forged {
			cvResult, cvActionable = res, true
		}
	}

	if d, ok := banDecide(r.Context(), h.BanMgr, ip, cfg); ok {
		if d.sev == sevDeny {
			action, reason, status = "block", d.reason, http.StatusForbidden
		} else {
			action, reason, status = "challenge", d.reason, http.StatusUnauthorized
		}
		honeypotChMode = d.chMode
	} else {
		switch {
		// (2a) rDNS crawler verdict — authoritative for a claimed crawler.
		case cvActionable && cvResult.Status == crawlerverify.Verified:
			// A genuine crawler, confirmed against the vendor's rDNS regardless of
			// whether its IP is in a bypass range preset (ranges drift).
			action, reason, status = "pass", "crawler:verified:"+cvResult.Crawler, http.StatusOK
		case cvActionable && cvResult.Status == crawlerverify.Forged:
			// UA claims a crawler but rDNS disproves it: the fake-Googlebot class.
			d := forgedCrawlerDecision(cfg.Nginx.CrawlerVerify, cvResult.Crawler)
			if d.sev == sevDeny {
				action, reason, status = "block", d.reason, http.StatusForbidden
			} else {
				action, reason, status = "challenge", d.reason, http.StatusUnauthorized
			}
			honeypotChMode = d.chMode
		// Hard deny.  Placed with the ban, above everything else, because it is
		// the same kind of statement: the operator said this client is not
		// served, and there is nothing for it to prove otherwise.
		//
		// It has to sit ABOVE the pass cookie (case bvOK below) -- where it used
		// to be, under it, "deny" meant "deny unless you cleared a challenge at
		// some point in the last week", so anything able to clear one met the
		// rule exactly once.  Observed: a crawler already removed from the
		// rescue list solved the proof-of-work across its whole address pool
		// and then took as much as it wanted for a day.
		//
		// It also has to sit above the Web Bot Auth and Privacy Pass vetoes,
		// because native does: server.inc dispatches $unmask_deny_now before
		// either gate, so with this case below them a signed agent whose UA is
		// denied would be blocked in native mode and passed in forward-auth.
		// (Above them is also the cheaper order -- verifying a signature we are
		// about to discard costs a subrequest to the daemon.)
		//
		// The rescues are re-checked here rather than left to the cases below,
		// because those come after the cookie: a search bot or a bypassed
		// address must still pass.  Same set native folds into $unmask_deny_now.
		case hardDenyUA(ua, cfg.Nginx) &&
			!isSearchBotUA(ua, ja4Action, cfg.Nginx, matchers.rangeVerifiedUA) &&
			!matchers.ipBypass.Match(ip) && !bypassPath:
			action, reason, status = "block", "ua:deny", http.StatusForbidden
		// (2) Veto-passes, in native order.  Each is a hard pass that wins over
		// the gating axes below.
		case wbaResult.OK && cfg.Nginx.WebBotAuth.IsOperatorAllowed(wbaResult.Operator):
			// Signed agent verified — same trust level as the IP allowlist.
			// Reason carries the operator host so dashboards can break it down.
			action, reason, status = "pass", "signed_agent:"+wbaResult.Operator, http.StatusOK
		case patResult.OK:
			// Attested real client (Privacy Pass / PAT): an origin-bound token
			// from a trusted issuer.  Reason carries the issuer for dashboards.
			action, reason, status = "pass", "privacy_pass:"+patResult.Issuer, http.StatusOK
		case bvOK && !(!gradeSatisfies(bvCookieKind) &&
			(requestNeedsCaptchaGrade(ua, uri, site, cfg) ||
				ja4NeedsCaptchaGrade(ja4Verdict, ja4Action, cfg) ||
				h.axisNeedsCaptchaGradeFor(ip, uri, matchers, cfg) ||
				escalationNeedsCaptchaGrade(ua, secChUA, scheme, modernHTTP, cfg) ||
				postureNeedsCaptchaGrade(ua, cfg))):
			// Named after the entry that verified (see pickValidBV): a PoW
			// solve, a CAPTCHA solve, or a credential re-bound onto this
			// address after a solve elsewhere.  A PoW cookie does NOT pass here
			// when the UA's chain, the protected path it hit, its JA4 verdict
			// row, its network's geo/ASN rule, the stale-browser / header-
			// integrity tier that names it, or the posture its bucket falls
			// under ends in a CAPTCHA — it falls through to the gating axes,
			// which re-issue the right challenge.
			// Grade first: a CAPTCHA-grade cookie satisfies every source, so
			// the common repeat-visitor case skips both the UA scan and the
			// mmdb lookup.
			action, reason, status = "pass", "bv-"+bvCookieKind, http.StatusOK
		case isSearchBotUA(ua, ja4Action, cfg.Nginx, matchers.rangeVerifiedUA):
			// Search / AI crawler rescue.  Must win over geo / protected / ja4 /
			// honeypot exactly like native's is_search_bot exemption, else
			// crawlers without an IP-range preset (ClaudeBot / YandexBot /
			// Bytespider) get wrongly blocked = the ranking accident this
			// project exists to prevent.  Range-verified vendors (Googlebot,
			// bingbot, GPTBot, ...) are excluded from the UA rescue here and
			// pass via the bypass-IP veto below instead (see uarange.go).
			action, reason, status = "pass", "ua:search_ai", http.StatusOK
		case notifPreviewRescue(ua, ja4, matchers):
			// Guarded notification-preview rescue: the UA must be backed by
			// Apple's TLS stack (JA4_b cipher hash), mirroring native's
			// "$unmask_notif_preview_ua$unmask_apple_tls" composite.  These
			// fetchers run on subscribers' own devices (residential IPs, no
			// vendor ranges), so a UA-only rescue would be one copied header
			// line away from every scraper; a JA4 that is absent (no TLS /
			// LB that hides the client hello) or non-Apple falls through to
			// the ordinary challenge flow.
			action, reason, status = "pass", "ua:search_ai", http.StatusOK
		case matchers.ipBypass.Match(ip):
			action, reason, status = "pass", "bypass:ip", http.StatusOK
		case bypassPath:
			action, reason, status = "pass", "bypass:path", http.StatusOK
		default:
			// (3) Gating axes: collect, take max severity (ban already handled).
			decisions := make([]axisDecision, 0, 7)
			// Community feed first: on a severity tie its reason is the most
			// specific one an operator can act on ("this client is on the
			// shared list"), so it should be the story the event tells rather
			// than a generic geo / UA label.
			if d, ok := communityBansDecide(h.communityBansMatcher(), ip, ja4, cfg); ok {
				decisions = append(decisions, d)
			}
			// Per-axis exempt paths (RSS/Atom feeds etc.): each skips ONLY its
			// own axis; honeypot / protected / ja4 / ua below still run.  (A
			// full pass is bypass:path, in the veto switch before this case.)
			if !matchPath(uri, matchers.geoExempt) {
				if d, ok := h.geoDecide(ip, cfg); ok {
					decisions = append(decisions, d)
				}
			}
			if !matchPath(uri, matchers.asnExempt) {
				if d, ok := h.asnDecide(ip, cfg); ok {
					decisions = append(decisions, d)
				}
			}
			if d, ok := honeypotDecide(r.Context(), uri, matchers, cfg, h.BanMgr, ip, host, scheme,
				nginxlog.TripBannable(r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Sec-Fetch-Dest"), refererHost(r.Header.Get("Referer")),
					r.Header.Get("Origin") != "", strings.EqualFold(scheme, "http"))); ok {
				decisions = append(decisions, d)
			}
			if d, ok := protectedDecide(uri, matchers, cfg, site); ok {
				decisions = append(decisions, d)
			}
			if d, ok := ja4Decide(ja4Action, ja4Verdict, cfg); ok {
				decisions = append(decisions, d)
			}
			// Header integrity is listed BEFORE the UA axis.  pickStrongest
			// keeps the first decision at the winning severity, and the two
			// default to the same action (captcha_only) -- so with both firing
			// the later one used to be reported as the reason.  The UA axis is
			// where the stale-browser tier lives, which meant a stale Chromium
			// missing its client hints was attributed to "stale" here while
			// the native path attributed the same request to "header": one
			// visitor, two different stories depending on deploy mode.  Header
			// integrity is the sharper signal of the two (a browser's own
			// headers contradict its UA), so it wins the tie in both modes.
			// A genuinely stronger UA action still wins on severity.
			if d, ok := headerDecide(ua, secChUA, scheme, modernHTTP, cfg.Global); ok {
				decisions = append(decisions, d)
			}
			if d, ok := uaDecide(ua, ja4Action, cfg, matchers.rangeVerifiedUA); ok {
				decisions = append(decisions, d)
			}
			winner, suppressed := pickStrongest(decisions)
			switch winner.sev {
			case sevPass:
				// No axis voted to challenge — let through.  Reason picks the
				// most-informative passive label (= UA classify if it ran).
				action, reason, status = "pass", "ok", http.StatusOK
				for _, d := range decisions {
					if d.reason != "" && d.sev == sevPass {
						reason = d.reason
						break
					}
				}
			case sevDeny:
				action, reason, status = "block", winner.reason, http.StatusForbidden
			default:
				action, reason, status = "challenge", winner.reason, http.StatusUnauthorized
			}
			// honeypot's chMode flows through the X-Unmask-Chmode response header
			// so the challenge HTML knows which chain to run.
			if winner.chMode != "" {
				honeypotChMode = winner.chMode
			}
			// Attach suppressed-reason trail for transparency (audit / hunt).
			if len(suppressed) > 0 {
				reason = reason + " (suppressed: " + strings.Join(suppressed, ", ") + ")"
			}
		}
	}

	// 2.5. rate-limit.  Don't count requests already decided by bypass /
	// cookie pass / honeypot / ban (= respect existing fast path /
	// final block).  Otherwise count, and on threshold exceedance,
	// promote to challenge + emit the zone / challenge_mode in response
	// headers so nginx can transfer them into the error_page query.
	// Every zone that applies to this request counts in parallel -- custom
	// zones in config order plus the default -- exactly as native mode stacks
	// one limit_req per zone.  (This used to be first-match-only, which
	// diverged from native whenever two zones overlapped: an all-paths JA4
	// zone would have silently replaced the per-IP default here while native
	// enforced both.)
	// A zone's patterns are held against the URI as sent and against the
	// path the web server decodes it to (routedURI): the page is served by
	// the second, so a path with one character written as an escape was
	// counted by no zone that names it.
	rlZones := cfg.RateLimit.ResolveZonesAll(uri, site, routedURI(uri))
	// zone / chMode: the row a trip is attributed to.  Until something trips
	// they describe the first (= most specific) row, so payloads and headers
	// keep their pre-multi-zone meaning.
	zone := rlZones[len(rlZones)-1].RateLimitValues
	if len(rlZones) > 1 {
		zone = rlZones[0].RateLimitValues
	}
	chMode := zone.ResolvedChallengeMode()
	rlHit := false
	rlCount := 0
	rlAllowance := 0
	// Trusted sources are exempt from every zone kind.  The _bv exemption is
	// per-zone below: a valid _bv (already passed a challenge) skips
	// CHALLENGE-mode zones -- re-challenging someone who just proved human is
	// pointless -- but a "deny" zone is a HARD CAP and counts _bv holders,
	// who must not buy a pass past it by flooding.
	shouldCount := h.RateLimiter != nil &&
		reason != "bypass:ip" &&
		reason != "bypass:path" &&
		reason != "ua:search_ai" && // never rate-limit rescued crawlers (= ranking accidents on large crawls; mirrors native's empty $rate_limit_key for is_search_bot)
		!strings.HasPrefix(reason, "crawler:verified") && // rDNS-verified crawlers are as trusted as a bypass IP

		!strings.HasPrefix(reason, "signed_agent:") && // verified Web Bot Auth agents aren't rate-limited
		!strings.HasPrefix(reason, "privacy_pass:") && // attested PAT clients aren't rate-limited
		action != "block"
	if shouldCount {
		bvPass := strings.HasPrefix(reason, "bv-")
		denyTripped := false
		for _, z := range rlZones {
			zMode := z.ResolvedChallengeMode()
			if bvPass && zMode != settings.RateChallengeDeny {
				continue
			}
			// Counter key: the zone's resolved key kind -- mirrors the
			// per-zone $rate_limit_key* variant native renders, so a request
			// is counted the same way regardless of deploy mode.
			var keyBase string
			switch z.Key {
			case settings.RateLimitKeyJA4:
				keyBase = ja4
			case settings.RateLimitKeyIPAndJA4:
				keyBase = ip + "|" + ja4
			default:
				keyBase = ip
			}
			res := h.RateLimiter.Hit(keyBase+"|"+z.Name, ratelimit.Spec{
				RequestsPerMin: z.RequestsPerMin,
				Burst:          z.Burst,
				WindowSec:      z.ResolvedWindowSec(),
			})
			if !res.Hit {
				continue
			}
			// First trip wins the attribution (zones are ordered most-specific
			// first), except that a deny trip always takes over: a hard cap
			// must not be reported -- or enforced -- as a recoverable
			// challenge just because a challenge zone tripped first.
			if !rlHit || (zMode == settings.RateChallengeDeny && !denyTripped) {
				zone = z.RateLimitValues
				chMode = zMode
				rlCount = res.Count
				rlAllowance = res.Allowance
			}
			rlHit = true
			denyTripped = denyTripped || zMode == settings.RateChallengeDeny
		}
		if rlHit {
			// challenge mode = "deny" -> skip the challenge and 403 immediately.
			// Use case for API / known-bot paths where "human check unnecessary."
			if chMode == settings.RateChallengeDeny {
				action = "block"
				status = http.StatusForbidden
			} else if action == "pass" {
				// What was pass / human is promoted to challenge.
				action = "challenge"
				status = http.StatusUnauthorized
			}
			// Already challenge / block -> keep that status and append rl info to reason.
			if reason != "" && !strings.HasPrefix(reason, "ratelimit") {
				reason = "ratelimit:" + zone.Name + " (was:" + reason + ")"
			} else {
				reason = "ratelimit:" + zone.Name
			}
		}
	}

	// 2.7. monitor mode (= ObserveOnly).  Suppress every challenge /
	// block and return pass, but keep recording events + dashboard
	// stats unchanged.  Used as the preview during the observation
	// phase right after install, to see "how many challenges would
	// fire if I went strict."  The original action is saved in
	// payload.would_be_action.
	observeOnly := cfg.Challenge.Resolve(site).IsObserveOnly() && (action == "challenge" || action == "block")
	wouldBeAction := action
	wouldBeReason := reason

	// 3. Record the event (= flow into dashboard / bot-hunt tab).
	// Insert with phase=check for every action.  In forward-auth mode
	// "every request must be visible" is an operational requirement,
	// so leave a check event even for challenge.  In native mode
	// AuthCheck itself is not called so there's no duplicate
	// (= ServeChallenge inserts a serve event under a different phase,
	// coexisting cleanly).
	if pkt := events.PackIP(ip); pkt != nil {
		payload := map[string]any{
			"action": action,
			"reason": reason,
			"uri":    truncateAt(uri, 200),
			"host":   truncateAt(host, 100),
		}
		if observeOnly {
			payload["observe_only"] = 1
			payload["would_be_action"] = wouldBeAction
			payload["would_be_reason"] = wouldBeReason
		}
		if rlHit {
			payload["rl"] = 1
			payload["rl_zone"] = zone.Name
			payload["rl_count"] = rlCount
			payload["rl_allowance"] = rlAllowance
			payload["rl_chmode"] = chMode
		}
		if lbWarn := detectLBHeaderWarning(r, cfg); lbWarn != "" {
			payload["lb_warning"] = lbWarn
		}
		// referer of the original request (forward-auth sees it per-request, so a
		// PASS carries where the human came from -- the native wire's pass never
		// reaches the daemon).  Display-only; often empty.
		if refr := refererForEvent(r); refr != "" {
			payload["referer"] = refr
		}
		// local_port: only when an LB made the client-facing port an inference
		// (see localPortNote).  Absent on every unproxied install.
		if lp := localPortNote(r, portFromRequest(r)); lp > 0 {
			payload["local_port"] = lp
		}
		events.InsertAsync(h.DB, &events.Event{
			Site:         site,
			Host:         h.HostID,
			IPPacked:     pkt,
			UserAgent:    ua,
			JA4:          ja4,
			JA4Verdict:   ja4Verdict,
			JA4VerdictID: h.VerdictNameToID(ja4Verdict),
			Phase:        "check",
			Payload:      payload,
		})
	}

	// Bump the cookie-pass-rate chart (= unmask_cookie_minute, kind/cnt normalized) by 1.
	// kind values:
	//   "captcha"          : reason="bv-captcha" (= 3-seg _bv HMAC OK, solved)
	//   "rebind"           : reason="bv-rebind"  (= 3-seg _bv HMAC OK, roamed)
	//   "pow"              : reason="bv-pow"     (= 4-seg _bv SHA-256 OK)
	//   "challenge_served" : action=challenge or block
	//   ""                 : no signals tripped, total only +1
	if h.NginxLog != nil {
		// bvKind is the RAW _bv kind ("captcha"/"pow"/""), before the
		// challenge_served alias -- the HLL pass bucket counts only a genuine
		// cookie, so it must not see the alias.
		bvKind := ""
		if action == "pass" && strings.HasPrefix(reason, "bv-") {
			bvKind = bvCookieKind
		}
		kind := bvKind
		if kind == "" && (action == "challenge" || action == "block") {
			kind = "challenge_served"
		}
		fc := action == "challenge" || action == "block"
		h.NginxLog.Bump(site, kind)
		// In forward-auth mode no access-log line is emitted, so feed the same
		// aggregates onLine() fills in native mode -- otherwise the crawler
		// funnel, unique-IP (DailyUniqueIPs) and per-country (DailyPassByCountry)
		// charts are blank in forward-auth.
		h.NginxLog.BumpCrawler(site, ua, ip, action != "pass")
		// The same classification onLine performs natively, in the same order:
		// pass cookie, then challenged, then listed crawler, then bypassed.
		// Exactly one may fire, because all four are shares of the one total the
		// composition card divides up -- counting a cookie holder twice steals
		// from the human remainder, which on an install serving its own assets
		// from bypassed paths is a large share of the total.
		//
		// The crawler arm was absent here, and only this wire can lose it:
		// native reads the classification off the log line, forward-auth has to
		// state it.  Every rescued crawler therefore fell out of the benign
		// share into the residue, which is how it was found -- the residue
		// tracked the crawler table request for request (227 of 1,094 in an
		// hour) while crawler_pass stayed at zero all day.
		switch {
		case bvKind != "" || fc:
			// counted by Bump above as pow / captcha / challenge_served.
		case classify.LookupTag(ua) != "":
			h.NginxLog.BumpCrawlerPass(site)
		case reason == "bypass:ip" || reason == "bypass:path":
			h.NginxLog.BumpBypass(site)
		}
		h.NginxLog.BumpTrafficHLL(site, ip, fc, bvKind, ua)
		h.NginxLog.BumpCountry(site, ip, kind)
		// Per-IP cookie-reuse ranking.  Pass the raw bvKind (not the
		// challenge_served alias) so only a genuinely reused cookie is counted;
		// bumpCookieIP no-ops unless bvKind is "captcha" or "pow".
		h.NginxLog.BumpCookieIP(site, ip, ja4, ua, bvKind)
	}

	// 2.8. monitor mode override (= switch right before responding, after
	// stats / nginxlog bump are recorded with the original action).
	// That way the dashboard keeps showing "the challenge count we'd
	// get if we went strict," while nginx receives pass.
	if observeOnly {
		action = "pass"
		status = http.StatusOK
		reason = "observe_only (was:" + wouldBeReason + ")"
		rlHit = false
	}

	// 4. Response headers + status.
	w.Header().Set("X-Unmask-Action", action)
	w.Header().Set("X-Unmask-Reason", reason)
	// When promoted to challenge via rate-limit, nginx pulls them into
	// variables via `auth_request_set $unmask_zone` +
	// `auth_request_set $unmask_chmode` and forwards them in the
	// error_page 401 redirect query (= ?rl=<zone>&chm=<mode>) for the
	// challenge handler to read.
	if rlHit {
		w.Header().Set("X-Unmask-Zone", zone.Name)
		w.Header().Set("X-Unmask-Chmode", chMode)
	} else if honeypotChMode != "" && action == "challenge" {
		// honeypot took the challenge branch — propagate the chosen
		// chain to /unmask/challenge/ via the same header flow that
		// rate-limit uses (= auth_request_set + ?chm= query).
		w.Header().Set("X-Unmask-Chmode", honeypotChMode)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(action + "\n"))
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

// geoDecide consults settings.Nginx.Geo for the visitor's country.  Country
// resolution (= mmdb lookup) and the per-country policy decision are split
// so the latter can be table-tested.
func (h *Handler) geoDecide(ip string, cfg settings.Settings) (axisDecision, bool) {
	if h.IPGeo == nil || !h.IPGeo.Loaded() {
		return axisDecision{}, false
	}
	country := strings.ToUpper(strings.TrimSpace(h.IPGeo.LookupInfo(ip).Country))
	d, rate, ok := geoDecideForCountry(country, cfg.Nginx.Geo)
	if !ok {
		return axisDecision{}, false
	}
	// rate>0 throttles the country to N req/min (one shared counter per
	// country); the action fires only on the overage -- the by-country twin
	// of the ASN rate path.
	return applyNetRate(d, "geo:"+country, rate, h.RateLimiter)
}

// asnDecide consults settings.Nginx.Asn for the visitor's autonomous system.
// The by-network sibling of geoDecide: same lookup source (the ASN mmdb via
// IPGeo), same decision machinery.  Matches on the exact AS number and the
// organization name (so a "Microsoft" org rule / the Microsoft catalog
// provider covers all of Azure's ASNs).  Inert when no ASN db is loaded.
func (h *Handler) asnDecide(ip string, cfg settings.Settings) (axisDecision, bool) {
	if h.IPGeo == nil || !h.IPGeo.ASNLoaded() {
		return axisDecision{}, false
	}
	info := h.IPGeo.LookupInfo(ip)
	d, netKey, rate, ok := asnResolve(info.ASN, info.ASNOrg, cfg.Nginx.Asn)
	if !ok {
		return axisDecision{}, false
	}
	return applyNetRate(d, netKey, rate, h.RateLimiter)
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

// refererHost: the host a Referer names, "" for none or for one that does
// not parse.  Only its presence matters to the honeypot ban (TripBannable).
func refererHost(ref string) string {
	if ref == "" {
		return ""
	}
	u, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	return u.Host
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

// banDecide consults the persistent BAN list.  Resolution (= mgr lookup) is
// split from the per-source policy so the policy half is table-testable.
func banDecide(ctx context.Context, mgr *ban.Manager, ip string, cfg settings.Settings) (axisDecision, bool) {
	if mgr == nil {
		return axisDecision{}, false
	}
	rowAction, src, banned := mgr.IsBannedActionSource(ctx, ip, "")
	if !banned {
		return axisDecision{}, false
	}
	return banDecideFromSource(rowAction, src, cfg)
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

// escalationNeedsCaptchaGrade reports whether the stale-browser or the
// header-integrity tier puts this request on a chain that ends in a CAPTCHA:
// the tier fires for it, and the tier's action (the screen the serve would
// show) ends in one.  The forward-auth twin of the native tiers reading
// $bv_captcha_valid (http.conf.tmpl): both tiers run after the pass-cookie
// veto, so a proof-of-work cookie -- which the tier's own page hands out
// before its CAPTCHA, and which a client that reads the page mints for
// itself -- used to carry a stale or header-less client past the CAPTCHA
// the tier escalates to.  The UA-TLS tier has no forward-auth twin (the
// path is frozen) and is not mirrored here.
func escalationNeedsCaptchaGrade(ua, secChUA, scheme string, modernHTTP bool, cfg settings.Settings) bool {
	g := cfg.Global
	if g.StaleBrowserEnabled() && chainEndsInCaptcha(g.StaleBrowserResolvedAction()) &&
		classify.IsStaleBrowser(ua, g.CurrentChromeMajorResolved(), g.CurrentFirefoxMajorResolved(),
			g.FirefoxESRMajors(), g.StaleBrowserLagN(), g.FirefoxStaleLagN()) {
		return true
	}
	if _, ok := headerDecide(ua, secChUA, scheme, modernHTTP, g); ok && chainEndsInCaptcha(g.HeaderIntegrityResolvedAction()) {
		return true
	}
	return false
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

// detectLBHeaderWarning flags an LB-forwarded header that the admin's trust
// config rejects, so the value was silently dropped.  Cases:
//   - X-Client-JA4 from a peer outside trustedProxyPeers (loopback +
//     trusted-LB CIDRs) = a misconfigured proxy chain or a direct visitor
//     trying to spoof the header.  (The value-trust itself is gated in nginx by
//     forward-auth-lbtrust.conf, so there is no admin-side JA4 toggle.)
//   - X-Unmask-Site sent but TrustForwardedSite is OFF, or from an untrusted
//     peer (= operator wired the proxy to forward the site but never opted in,
//     or a spoof attempt).
//
// Returns the reason string (suitable for payload.lb_warning) or "" when no
// warning applies.  Cheap: a couple of header reads + a CIDR scan.
func detectLBHeaderWarning(r *http.Request, cfg settings.Settings) string {
	hasJA4 := r.Header.Get("X-Client-JA4") != ""
	hasSite := r.Header.Get("X-Unmask-Site") != ""
	if !hasJA4 && !hasSite {
		return ""
	}
	var peerOK bool
	if hasJA4 || hasSite {
		peerOK = peerIsTrustedProxy(r.RemoteAddr, trustedProxyPeers(cfg))
	}
	var reasons []string
	if hasJA4 && !peerOK {
		reasons = append(reasons, "X-Client-JA4 from untrusted peer")
	}
	if hasSite {
		if !cfg.Nginx.TrustForwardedSite {
			reasons = append(reasons, "X-Unmask-Site sent but trust_forwarded_site is OFF")
		} else if !peerOK {
			reasons = append(reasons, "X-Unmask-Site from untrusted peer")
		}
	}
	return strings.Join(reasons, "; ")
}

// notifPreviewRescue mirrors native's guarded notification-preview composite:
// UA matches the group AND the JA4 carries Apple's cipher-suite hash.  ja4 ==
// "" (plain HTTP, or a TLS-terminating hop that hides the client hello) never
// rescues -- the visitor just takes the normal challenge flow.
func notifPreviewRescue(ua, ja4 string, m pathMatchers) bool {
	return m.notifPreviewUA != nil && ja4 != "" &&
		strings.Contains(ja4, classify.AppleCFNetworkJA4B) &&
		m.notifPreviewUA.MatchString(ua)
}

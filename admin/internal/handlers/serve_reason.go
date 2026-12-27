package handlers

import (
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// serveReason is why a request is challenged, for the challenge page and for
// the JSON answer alike, and what the page picks its chain by.  axis is the
// event's force_reason:
//
//	"none"           : nothing named itself (the site's default posture)
//	"ja4_bot"        : JA4 verdict action=bot
//	"honeypot"       : honeypot hit (trap matched)
//	"banned"         : persistent BAN list hit
//	"protected"      : a protected path
//	"community_bans" : a community feed hit
//	"rate_limit"     : rate-limit redirect (/_rl/...)
//	"reuse_limit"    : the pass-cookie reuse cap's redirect (/_rl/..., a valid
//	                   pass over its budget; always a CAPTCHA)
//	"ua_tls"         : the User-Agent contradicts the TLS fingerprint (the
//	                   UA-TLS consistency tier; X-UA-TLS-Mismatch names the
//	                   contradiction, family or version)
//	"header"         : the header-integrity axis
//	"stale"          : the stale-browser axis
//	"asn", "geo"     : a network or country rule, or the tab's default action
//	"ua_target"      : the UA matched the black list (ua-filter tab)
//
// The page adds "test" for the operator's test routes, and what is recorded
// may name a custom rule instead (recordedReason), or a herd from a cloud
// (forHerd).
type serveReason struct {
	axis     string
	ppMode   string // protected: the path's mode
	feedKind string // a community feed hit: what matched
	netMode  string // asn, geo: the rule's chain
}

// namedReason names what nginx says of the request, or what the daemon finds
// in the lists nginx decided by.  The later one named wins: a trap over a
// verdict, a ban over a trap, the rate route over them all.
func (h *Handler) namedReason(r *http.Request, action, ja4, site string) serveReason {
	why := serveReason{axis: "none"}
	if action == "bot" {
		why.axis = "ja4_bot"
	}
	if r.Header.Get("X-Honeypot-Hit") == "1" {
		why.axis = "honeypot"
	}
	if r.Header.Get("X-Banned") == "1" {
		why.axis = "banned"
	}
	switch m := strings.TrimSpace(r.Header.Get("X-Protected-Mode")); m {
	case nginxconf.ProtectedModePoW, nginxconf.ProtectedModeCaptcha, nginxconf.ProtectedModePoWThenCaptcha:
		why.axis = "protected"
		why.ppMode = m
	}
	// No X-Protected-Mode header (nginx's $protected_mode map did not name
	// this request): resolve the protected rule (and its per-path mode) from
	// the URI the visitor originally tried, so the screen agrees with the
	// rule nginx applies to that page.  Gated on "none" so a
	// honeypot / ban / JA4 escalation keeps its own screen.
	if why.ppMode == "" && why.axis == "none" {
		orig := visitorOrigURI(r, h.basePath())
		if orig == "" {
			orig = protectedOrigURI(r, h.basePath())
		}
		if m := protectedModeForOrig(h.cfg().Nginx, site, orig); m != "" {
			why.axis = "protected"
			why.ppMode = m
		}
	}
	// Community feed hit.  Native nginx decides only THAT this request is
	// challenged (its map lookup has no way to say why); the daemon holds the
	// same map files in memory, so the reason and the chain are resolved here
	// from the same bytes nginx matched on.  Before this, a feed hit reached
	// the visitor as force_reason="none" on an unremarkable default chain: the
	// operator could not tell a shared-list hit from ordinary traffic, and on
	// an install whose default chain is pow_only the visitor solved a PoW that
	// the CAPTCHA-grade requirement then refused, re-challenging forever.
	//
	// Listed after protected so a feed hit is the story when both apply: it is
	// the rarer and more actionable signal.  A deny action never arrives here
	// (nginx blocks the request outright), so this only ever picks
	// a challenge chain.
	if h.CommunityBans != nil && h.cfg().CommunityBans.ApplyActive() {
		if kind, ok := h.CommunityBans.Matcher().Hit(clientIP(r), ja4); ok {
			why.feedKind = kind
			why.axis = "community_bans"
		}
	}
	if _, ok := rateRouteURI(r); ok {
		why.axis = "rate_limit"
	}
	if reuseCapped(r) {
		// The pass-cookie reuse cap (ServeChallengeOrJSON): the visitor holds
		// a valid pass and is over its reuse budget.
		why.axis = "reuse_limit"
	}
	return why
}

// axisReason names the axis of a request namedReason has nothing for, and the
// chain of a network rule: the UA / network axes (header-integrity,
// stale-browser, ASN / country), so it lands in the CAPTCHA-force breakdown
// instead of folding into "none".  Among these, ua_tls wins over header wins
// over stale wins over the network axis (most-specific first: a contradiction
// over an absence over an age), and a rule wins over a tab's default action.
func (h *Handler) axisReason(r *http.Request, site string, uaListed bool) (axis, netMode string) {
	cfg := h.cfg()
	switch {
	case uaTLSFiresForServe(r, *cfg):
		return "ua_tls", ""
	case headerAxisFiresForServe(r, cfg.Global):
		return "header", ""
	case staleBrowserFiresForServe(r, cfg.Global):
		return "stale", ""
	}
	// Looked up on the address nginx's geo maps matched the rule on
	// (clientIP), not the connection's peer: that is nginx itself, which on
	// another host is not the visitor.  On the peer, nginx's network decided
	// the chain while the gate asked the visitor's for a CAPTCHA-grade pass,
	// and a visitor who solved the proof of work was refused and served it
	// again, for good.
	net := h.netChallengeReasonFor(clientIP(r), protectedOrigURI(r, h.basePath()), site, cfg)
	if net.axis != "" && !net.byDefault {
		return net.axis, net.chMode
	}
	// The operator's own UA rule: nginx fires this challenge off
	// $is_challenge_target and forwards no header, so without it the rule
	// shows up as "none".
	if uaListed {
		return "ua_target", ""
	}
	// The default action of the ASN tab or the country tab, last, and not over
	// a custom rule, which "none" leaves to recordedReason: it is for whoever
	// no rule names.  A request none of it matched stays "none": the Global
	// axis challenging by default is the site's posture, not a rule hit.
	if net.axis != "" && customRuleChain(r) == "" {
		return net.axis, net.chMode
	}
	return "none", ""
}

// customRuleChain is the chain of the custom rule nginx decided the request
// by, as it names it on the internal rewrite to the challenge, or "".  A deny
// never arrives here: the conf answers 403 before.
func customRuleChain(r *http.Request) string {
	a := strings.TrimSpace(r.Header.Get("X-Unmask-Rule-Action"))
	if a == settings.RateChallengeDeny || !settings.IsValidRateChallengeMode(a) {
		return ""
	}
	return a
}

// recordedReason is the reason a refused request is RECORDED under: the
// event's force_reason, the one the page beacons back and the JSON answer
// gives.  It differs from axis in one case, a custom rule.  The conf decided
// the request by one of the operator's rules and names its chain on the
// internal rewrite (X-Unmask-Rule-Action) but forwards no axis, so the serve
// resolved "none" and the dashboard filed the rule's work under the site's
// default posture.  The page's chain keys on the axis and keeps seeing "none"
// (the rule's chain replaces whatever it picks), so only the record names the
// rule.  A reason an axis already gave wins, as a stronger one does
// everywhere above.
func recordedReason(r *http.Request, axis string) string {
	if axis == "none" && customRuleChain(r) != "" {
		return "custom_rule"
	}
	return axis
}

// refusalPhase is what the JSON answer is recorded as: a challenge served, or
// a page's own part refused (events.PhasePartRefused).  It is a part unless
//
//   - the request came off the rate path (rl): the rate-limit cards count
//     those;
//   - the reason names the client itself as unwanted -- a ban, a trap, the
//     shared list, a bot's fingerprint: the cards by reason count those; or
//   - nothing in it says that a page asked for it: a script that posts to an
//     API is a client that was challenged and never passed.
//
// The access log makes the same split of the same requests: $unmask_part_log
// in http.conf.tmpl, which has to follow a change here.
func refusalPhase(r *http.Request, rl int, reason string) events.Phase {
	if rl == 1 || !asksForPagePart(r) {
		return events.PhaseServe
	}
	switch reason {
	case "ja4_bot", "honeypot", "banned", "community_bans":
		return events.PhaseServe
	}
	return events.PhasePartRefused
}

// asksForPagePart: is r, which is no navigation (isHTMLNavigation), a request
// a browser makes for a part of a page?  Sec-Fetch-Dest says what the part is
// for, and no script in a page can set it.  A WebSocket handshake is told by
// its key, as Chromium sends no Sec-Fetch-* with one.  Sec-Fetch-Mode without
// the destination is what browsers sent before they had the other header --
// but "cors" on its own is no sign of one: the fetch of Node.js sends it with
// every request, and that is a script that never passed.
func asksForPagePart(r *http.Request) bool {
	if r.Header.Get("Sec-WebSocket-Key") != "" || r.Header.Get("Sec-Fetch-Dest") != "" {
		return true
	}
	mode := r.Header.Get("Sec-Fetch-Mode")
	return mode == "no-cors" || mode == "websocket"
}

// rateRouteURI: the page a request that nginx sent off the rate path asked
// for ("/unmask/_rl/foo" -> "/foo", with the query nginx split off it), and
// whether it came that way.
func rateRouteURI(r *http.Request) (uri string, ok bool) {
	i := strings.Index(r.URL.Path, "/_rl/")
	if i < 0 {
		return "", false
	}
	uri = r.URL.Path[i+len("/_rl"):]
	if r.URL.RawQuery != "" {
		uri += "?" + r.URL.RawQuery
	}
	return uri, true
}

// entryURI is the URI the honeypot and protected entries of a refused request
// are matched on (forceEntry): the one the visitor asked for.
func (h *Handler) entryURI(r *http.Request) string {
	uri := visitorOrigURI(r, h.basePath())
	if uri == "" {
		uri = protectedOrigURI(r, h.basePath())
	}
	if uri == "" {
		uri, _ = rateRouteURI(r)
	}
	return uri
}

// recordedOrigPath is the asked address as the events keep it, for the hunt
// log's URL column: decoded once and cut to 200 bytes.
//
//  1. visitorOrigPath: X-Original-URI, or the _orig arg a link of the
//     challenge page carries
//  2. the rate route's own path
//  3. X-Original-URI for the native BAN-challenge path: server.inc rewrites a
//     banned IP from its probed URI to /unmask/challenge/ WITHOUT an _orig arg
//     (by design — it must not save an original a daemon-down replay could use
//     to bypass the ban).  $request_uri is untouched by that internal rewrite,
//     so the probed URL survives in this header.  Only honor it when it is a
//     real off-/unmask path: a DIRECT challenge request carries
//     /unmask/challenge/... here (the reason this fallback was once dropped),
//     which the guard rejects.  Display-only; the ban still enforces
//     per-request while the daemon is up.
//
// "" where all are empty (shown as `-` in hunt).
func (h *Handler) recordedOrigPath(r *http.Request) string {
	if p := truncateAt(visitorOrigPath(r, h.basePath()), 200); p != "" {
		return p
	}
	if uri, ok := rateRouteURI(r); ok {
		return truncateAt(uri, 200)
	}
	return banProbedOrigPath(r, h.basePath())
}

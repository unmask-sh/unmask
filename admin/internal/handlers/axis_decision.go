// The axis vocabulary the challenge serve and the CAPTCHA-grade gate share:
// how strong a vote is, and the side-effect-free resolvers that name the
// rule and chain a country, an ASN, the header-integrity tier or the
// community feed puts a visitor on.

package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// axisSeverity: how restrictive an axis vote is.  Higher = stronger.  The
// values map directly to the rate-challenge modes plus an explicit "pass"
// floor.
type axisSeverity int

const (
	sevPass           axisSeverity = 0
	sevPoWOnly        axisSeverity = 1
	sevCaptchaOnly    axisSeverity = 2
	sevPoWThenCaptcha axisSeverity = 3
	sevDeny           axisSeverity = 4
)

// axisDecision: one axis' vote.  Empty (= sevPass with no reason) means the
// axis chose not to contribute.  reason is a short label for analytics /
// audit; chMode is the chain-mode string for challenge votes (= empty for
// pass / deny).
type axisDecision struct {
	sev    axisSeverity
	reason string
	chMode string
}

// severityFromAction maps an action / chMode string into the severity scale.
// Empty / "pass" / "skip" all map to sevPass (= floor).
func severityFromAction(s string) axisSeverity {
	switch s {
	case "", "pass", settings.GeoActionSkip:
		return sevPass
	case settings.RateChallengePoWOnly:
		return sevPoWOnly
	case settings.RateChallengeCaptchaOnly:
		return sevCaptchaOnly
	case settings.RateChallengePoWThenCaptcha:
		return sevPoWThenCaptcha
	case settings.RateChallengeDeny:
		return sevDeny
	}
	return sevPass
}

// chModeFromSeverity returns the canonical chMode string for a severity
// (= used to surface chMode to the challenge HTML when an axis wins).
// sevPass and sevDeny intentionally return "" (= no chain needed).
func chModeFromSeverity(s axisSeverity) string {
	switch s {
	case sevPoWOnly:
		return settings.RateChallengePoWOnly
	case sevCaptchaOnly:
		return settings.RateChallengeCaptchaOnly
	case sevPoWThenCaptcha:
		return settings.RateChallengePoWThenCaptcha
	}
	return ""
}

// netDefaultEntry is the entry behind "geo" and "asn" where the tab's default
// action decided: no rule names the network, or no database places the
// address.  One word for all of them -- the statistics keep a bucket per
// entry, and networks without a rule there are by the ten thousand.
const netDefaultEntry = "(default)"

// geoDecideForCountry: pure decision given a resolved country string, "" for
// an address the database does not place.
//   - resolved action "skip" or empty -> silent (= geo intentionally
//     declines to act for this country; lets other axes decide)
//   - "deny" -> sevDeny
//   - challenge-mode action -> matching severity, chMode set
//
// A REGISTERED country with a blank action inherits DefaultRuleAction (a
// registered row exists to act); only an unmatched country falls to
// DefaultAction, and so does no country at all: nginx's map lists the ranges
// of the countries a rule names and gives every other address the default.
// rate is the matched rule's effective RatePerMin (0 for an unmatched country
// -- the default action is never throttled).
func geoDecideForCountry(country string, geo settings.GeoConfig) (d axisDecision, rate int, ok bool) {
	act := geo.ResolvedDefaultAction()
	if country == "" {
		country = netDefaultEntry
	} else if rule := geo.LookupRule(country); rule != nil {
		act = geo.RuleAction(rule.Action)
		rate = geo.EffectiveRatePerMin(rule.Action, rule.RatePerMin)
	}
	switch act {
	case "", settings.GeoActionSkip:
		return axisDecision{}, 0, false
	case settings.GeoActionDeny:
		return axisDecision{sev: sevDeny, reason: "geo:" + country + ":deny"}, rate, true
	default:
		s := severityFromAction(act)
		return axisDecision{sev: s, reason: "geo:" + country + ":" + act, chMode: chModeFromSeverity(s)}, rate, true
	}
}

// netRateOverageAction resolves the action a native rate-limit OVERAGE should
// serve for a client, re-deriving its ASN / country from the address (native
// only carries "you hit a rate zone", not which rule).  It answers the ASN/geo
// per-rule action when a rate-mode rule counted the request (netRateRule,
// reuse_cap.go), else "".  Exact-AS / org rules win over the country rule when
// both match (ASN is the more specific network signal), matching the
// max-specificity intent -- but note the caller only reaches here on an
// overage, so either rule firing is enough.
func (h *Handler) netRateOverageAction(r *http.Request) string {
	action, _ := h.netRateRule(r)
	return action
}

// rateZonesOf is the rate zones a request over a limit falls in, or nil for a
// request that did not come off the rate path.  nginx sends it to
// /unmask/_rl<path>, by the path it routes the request by (the module's
// redirect and the classic rewrite both name the mount by $uri): with its
// query, one of the two forms the conf holds a zone's patterns against.
// X-Original-URI, the request line's URI as the client sent it, is the other.
//
// The site is the host asked for and, where that is an alias of another, the
// one nginx counted the request for (X-Unmask-Rate-Site): a zone of either is
// one it falls in.
func (h *Handler) rateZonesOf(r *http.Request, site string) []settings.ResolvedRateZone {
	i := strings.Index(r.URL.Path, "/_rl/")
	if i < 0 {
		return nil
	}
	routed := r.URL.Path[i+len("/_rl"):]
	if q := r.URL.RawQuery; q != "" {
		routed += "?" + q
	}
	sent := strings.TrimSpace(r.Header.Get("X-Original-URI"))
	if !strings.HasPrefix(sent, "/") {
		sent = ""
	}
	zones := h.cfg().RateLimit.ResolveZonesAll(routed, site, sent)
	if of := settings.RequestSite(r.Header.Get("X-Unmask-Rate-Site")); of != "" && of != site {
		zones = append(zones, h.cfg().RateLimit.ResolveZonesAll(routed, of, sent)...)
	}
	return zones
}

// rateOverageChain is the chain a client over a rate limit is served.  nginx
// counts a request in every zone it falls in and does not say which of the
// limits it was over, so the answer goes by where the request went: the mode
// of the zones made for its path or its site, and of the ones that count
// everywhere -- the default card's rows -- where there are none.  A country
// or ASN rule that throttles this client (netAct) stands in for the latter,
// and beside the former.  Of several modes the strongest is served: anything
// less would be the answer to a client that was over the stricter one's
// limit.
//
// "" when there is nothing to go by.  A zone that denies does not get here
// (ServeChallengeOrJSON).
func rateOverageChain(zones []settings.ResolvedRateZone, netAct string) string {
	var own, everywhere string
	for _, z := range zones {
		if z.Everywhere {
			everywhere = strongerAction(everywhere, z.ResolvedChallengeMode())
		} else {
			own = strongerAction(own, z.ResolvedChallengeMode())
		}
	}
	if act := strongerAction(own, netAct); act != "" {
		return act
	}
	return everywhere
}

// strongerAction is the more restrictive of two actions, b where they are
// level.
func strongerAction(a, b string) string {
	if severityFromAction(a) > severityFromAction(b) {
		return a
	}
	return b
}

// asnResolve is the pure ASN resolution: the matched rule/provider, or for a
// network none names the tab's default action -> an action decision, plus the
// network key and the rule's RatePerMin.  netKey is "asn:AS<n>" (or
// "asn:<org>" when the AS number is unknown), and "asn:(default)" for the
// default: nginx's map lists the networks the rules name and gives every other
// address the default, one no database places among them.
//   - action skip|empty -> silent
//   - deny -> sevDeny ; challenge-mode action -> matching severity + chMode
func asnResolve(asn uint, org string, cfg settings.AsnConfig) (d axisDecision, netKey string, rate int, ok bool) {
	act, r, matched := cfg.ResolveRule(asn, org)
	netKey = "asn:"
	switch {
	case !matched:
		act, netKey = cfg.ResolvedDefaultAction(), netKey+netDefaultEntry
	case asn != 0:
		netKey += "AS" + strconv.FormatUint(uint64(asn), 10)
	default:
		netKey += org
	}
	switch act {
	case "", settings.GeoActionSkip:
		return axisDecision{}, "", 0, false
	case settings.GeoActionDeny:
		return axisDecision{sev: sevDeny, reason: netKey + ":deny"}, netKey, r, true
	default:
		s := severityFromAction(act)
		return axisDecision{sev: s, reason: netKey + ":" + act, chMode: chModeFromSeverity(s)}, netKey, r, true
	}
}

// headerDecide fires the header-integrity axis: a UA advertising a
// Chromium-family browser, over HTTPS on h2/h3, that carries no Sec-CH-UA is a
// spoof tell (a real Chromium sends client hints in that context).  All four
// preconditions must hold -- anything failing one is silent, which is the
// structural FP fence: the axis never fires on the populations that
// legitimately lack the header (HTTP, HTTP/1.1, Firefox/Safari, TLS-intercept
// proxies over http).  Severity is clamped to the operator's action, which is
// itself clamped to pow/captcha (never deny) by HeaderIntegrityResolvedAction.
func headerDecide(ua, secChUA, scheme string, modernHTTP bool, g settings.GlobalConfig) (axisDecision, bool) {
	if !g.HeaderIntegrity {
		return axisDecision{}, false
	}
	major := classify.ChromeMajor(ua)
	if major == 0 { // not Chromium-family -> no opinion
		return axisDecision{}, false
	}
	if major < classify.SecCHUAMinChromeMajor {
		// Chromium only started sending Sec-CH-UA in 89; on anything older its
		// absence is the norm, not a contradiction.  Without this fence the axis
		// challenged every genuine old browser (an aging Android WebView, a
		// pinned kiosk build) for a header it never had.  A valid _bv cookie is a
		// Phase A veto-pass, so clearing the challenge did buy the usual cookie
		// lifetime -- this was not a permanent lockout.  What made it worse than
		// an ordinary false positive is that the tell is a permanent property of
		// the browser: the same visitor was asked again every time the cookie
		// lapsed, for as long as they kept that device, and the behavioural
		// CAPTCHA is hardest to clear on exactly the old touch handsets this
		// caught.  Observed in the wild as challenge -> challenge -> abandon.
		return axisDecision{}, false
	}
	if scheme != "https" || !modernHTTP {
		return axisDecision{}, false // no secure/modern context -> CH legitimately absent
	}
	if strings.TrimSpace(secChUA) != "" {
		return axisDecision{}, false // the header is present -> consistent
	}
	act := g.HeaderIntegrityResolvedAction()
	s := severityFromAction(act)
	return axisDecision{sev: s, reason: "header:no_sch_ua", chMode: chModeFromSeverity(s)}, true
}

// headerDecideForServe runs the header-integrity axis against a challenge-serve
// request, from the headers the request carries.  Shared by ServeChallenge's
// force_reason attribution and its chMode resolution so the two never drift.
func headerDecideForServe(r *http.Request, g settings.GlobalConfig) (axisDecision, bool) {
	ua := firstNonEmpty(r.Header.Get("X-Original-UA"), r.Header.Get("User-Agent"))
	secChUA := r.Header.Get("Sec-CH-UA")
	// Prefer the forwarded scheme: behind a TLS-terminating LB the direct
	// r.TLS / r.ProtoMajor describe the LB->daemon hop (plain http/1.1), not the
	// visitor.  X-Forwarded-Proto (the LB) carries the visitor's real scheme.
	xfProto := r.Header.Get("X-Forwarded-Proto")
	scheme := xfProto
	if scheme == "" && r.TLS != nil {
		scheme = "https"
	}
	// A forwarded request (X-Forwarded-Proto present) came through an LB that
	// masks the client's HTTP version, so treat it as a modern context -- a
	// real Chromium over https still sends Sec-CH-UA regardless of h1/h2.  A
	// direct hit uses the real negotiated protocol.
	modern := xfProto != "" || r.ProtoMajor >= 2
	return headerDecide(ua, secChUA, scheme, modern, g)
}

// headerAxisFiresForServe reports whether the header-integrity axis escalated
// this challenge serve.  It trusts the nginx-computed X-Header-Mismatch signal
// (the map is LB-aware and unspoofable -- proxy_set_header overwrites any
// client-supplied value), and otherwise re-derives via headerDecideForServe.
// Off when the axis is disabled.
func headerAxisFiresForServe(r *http.Request, g settings.GlobalConfig) bool {
	if !g.HeaderIntegrity {
		return false
	}
	if r.Header.Get("X-Header-Mismatch") == "1" {
		return true
	}
	_, ok := headerDecideForServe(r, g)
	return ok
}

// staleBrowserFiresForServe reports whether the stale-browser tier would escalate
// this challenge-serve request: the axis is on and the UA is pinned to an
// outdated Chrome / Firefox major, as nginx's stale-browser map decides it, so
// the force_reason="stale" attribution never drifts from the actual decision.
func staleBrowserFiresForServe(r *http.Request, g settings.GlobalConfig) bool {
	return staleBrowserUA(firstNonEmpty(r.Header.Get("X-Original-UA"), r.Header.Get("User-Agent")), g)
}

func staleBrowserUA(ua string, g settings.GlobalConfig) bool {
	return g.StaleBrowserEnabled() && classify.IsStaleBrowser(ua, g.CurrentChromeMajorResolved(), g.CurrentFirefoxMajorResolved(),
		g.FirefoxESRMajors(), g.StaleBrowserLagN(), g.FirefoxStaleLagN())
}

// netHit is what the ASN filter or the country filter has for an address: the
// axis ("asn" / "geo"), the chain, and the entry behind it.  byDefault: the
// tab's default action, for an address no rule of the tab's names.
type netHit struct {
	axis, chMode, entry string
	byDefault           bool
}

// netChallengeReason attributes a network-axis challenge serve to "asn" or
// "geo": to a *direct* (non-rate) challenge rule for the client's network or
// country, the ASN rule before the country's, or where there is none to a
// tab's default action, of two the stronger.  Without the defaults a network
// under one was served the posture's page and counted as "none", as if no
// setting had challenged it.
//
// A rate-gated rule (rate>0) serves through the rate-limit path
// (force_reason="rate_limit"), so those matches are left for that bucket.  A
// deny is not named either: nginx refuses those ahead of the challenge, so one
// in the settings is not in its configuration yet, and something else sent the
// client here.  Side-effect-free: it uses the pure resolvers.
//
// It returns the matched rule's chain as well as the label, from the same
// lookup.  Attribution and chain used to be answered separately -- this named
// the axis and nothing applied its action, so a rule set to captcha_only was
// attributed correctly and then served whatever the default chain was.  One
// lookup cannot drift between the two, and it costs one mmdb read rather than
// two.
//
// asnExempt / geoExempt: the request's path is on that axis's exempt list, so
// the axis did not decide it (the conf leaves it out there, $asn_challenge_eff
// / $geo_challenge_eff) and a rule it would match is not named -- see
// netChallengeReasonFor.
func (h *Handler) netChallengeReason(ip string, cfg settings.Settings, asnExempt, geoExempt bool) netHit {
	if h.IPGeo == nil || ip == "" {
		return netHit{}
	}
	var hit netHit
	info := h.IPGeo.LookupInfo(ip)
	byASN, byCountry := h.netFiltersOn()
	if byASN && !asnExempt {
		if d, netKey, rate, ok := asnResolve(info.ASN, info.ASNOrg, cfg.Nginx.Asn); ok && d.chMode != "" && rate == 0 {
			// The entry: the rule's AS number, or an org rule's substring.
			entry := strings.TrimPrefix(netKey, "asn:")
			hit = netHit{axis: "asn", chMode: d.chMode, entry: entry, byDefault: entry == netDefaultEntry}
		}
	}
	if (hit.axis == "" || hit.byDefault) && byCountry && !geoExempt {
		cc := ruleCountry(info)
		if d, rate, ok := geoDecideForCountry(cc, cfg.Nginx.Geo); ok && d.chMode != "" && rate == 0 {
			byDefault := cfg.Nginx.Geo.LookupRule(cc) == nil
			if !byDefault || strongerAction(hit.chMode, d.chMode) == d.chMode {
				return netHit{axis: "geo", chMode: d.chMode, entry: firstNonEmpty(cc, netDefaultEntry), byDefault: byDefault}
			}
		}
	}
	return hit
}

// netFiltersOn: which of the ASN filter and the country filter can have
// decided a request -- the daemon has the database open, and nginx's
// configuration was not written without the filter.  It is without one whose
// database is gone, which the daemon may still have open, or holds something
// else, which opens like any other: there the filter acts on nobody, and the
// default action would be named for everyone.
func (h *Handler) netFiltersOn() (byASN, byCountry bool) {
	if h.IPGeo == nil {
		return false, false
	}
	var left nginxconf.Resting
	if p := h.axesLeftOut.Load(); p != nil {
		left = *p
	}
	return h.IPGeo.ASNLoaded() && left.ASN == nil, h.IPGeo.Loaded() && left.Country == nil
}

// ruleCountry is the country a country rule finds an address in, "" for none:
// one no database places, and a local one, whose code (ipgeo.Local) is the
// daemon's own.
func ruleCountry(info ipgeo.Info) string {
	if cc := strings.ToUpper(strings.TrimSpace(info.Country)); cc != ipgeo.Local {
		return cc
	}
	return ""
}

// netChallengeReasonFor is netChallengeReason for the URI a challenge is
// served for.  A rule whose axis the operator exempted that path from did not
// decide the request -- the conf leaves the axis out there and the posture
// decides instead -- so the serve must not name it, nor serve its chain.  It
// did, before the posture demanded a grade: harmless while any pass satisfied
// the posture, a loop once the rule's chain (pow_only, say) mints a pass the
// posture refuses and the visitor is handed that rule's screen again.  An
// empty URI (a direct hit on the challenge route) is exempt from nothing.
//
// uri is as the client sent it, the exempt paths are held against the path in
// it (arrivedPath): on the URI itself, a row for /rss.xml did not know
// /rss.xml?page=2, which nginx had kept out of the filter.
func (h *Handler) netChallengeReasonFor(ip, uri, site string, snap *settings.Settings) netHit {
	path, exempt := arrivedPath(uri), h.exemptPathsFor(snap, site)
	return h.netChallengeReason(ip, *snap, matchPath(path, exempt.asn), matchPath(path, exempt.geo))
}

// communityBansMatcher returns the enforceable shared feed, or nil when this
// install has no client wired (= tests, or submit/subscribe never configured).
// A nil *Matcher never hits, so callers need no guard of their own.
func (h *Handler) communityBansMatcher() *communitybans.Matcher {
	if h == nil || h.CommunityBans == nil {
		return nil
	}
	return h.CommunityBans.Matcher()
}

// communityBansDecide: the unmask.sh shared feed as an axis.  nginx enforces
// the feed through map lookups against community-bans-{ipja4,ja4,ip}.map; the
// daemon loads those same files into memory (communitybans.Matcher), so the
// labels it gives a request answer from the same bytes.
func communityBansDecide(m *communitybans.Matcher, ip, ja4 string, cfg settings.Settings) (axisDecision, bool) {
	if !cfg.CommunityBans.ApplyActive() {
		return axisDecision{}, false
	}
	kind, ok := m.Hit(ip, ja4)
	if !ok {
		return axisDecision{}, false
	}
	act := cfg.CommunityBans.ResolvedAction()
	reason := "community_bans:" + kind
	if act == settings.RateChallengeDeny {
		return axisDecision{sev: sevDeny, reason: reason}, true
	}
	s := severityFromAction(act)
	return axisDecision{sev: s, reason: reason, chMode: chModeFromSeverity(s)}, true
}

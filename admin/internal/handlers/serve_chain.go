package handlers

import (
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// serveChainInputs: what ServeChallenge has worked out about a serve by the
// time it picks the chain -- the axis the request was sent here by, and what
// that axis's rule said.
type serveChainInputs struct {
	forceReason string // the axis the serve is attributed to: "none", "protected", "asn", "geo", "honeypot", "reuse_limit", "rate_limit", "ja4_bot", ...
	forceQuery  string // ?_force= on a test route: "pow", "captcha", "pow_then_captcha"; "" elsewhere
	ppMode      string // the protected path's mode, for forceReason "protected"
	netChMode   string // the matched network rule's chain, for "asn" / "geo"
	verdict     string // the JA4 verdict's name, for "ja4_bot"
	uaListed    bool   // the User-Agent matched a challenge target
	uaRowAction string // that row's own chain, when it pinned one
	cbHitKind   string // the community list the client is on; "" when on none
	banAction   string // the page the ban on the client asks for (banPageAction); "" without one
}

// serveChain picks the chain a challenge serve shows -- pow_only, captcha_only
// or pow_then_captcha -- or deny, for which there is no page: the caller
// refuses the request (serveRefused).
//
// It is ServeChallenge's own code, moved out whole so that the order in which
// the tiers override one another can be read, and tested, without the page
// assembly around it.  What the gate refuses (gateRefusal) is a deny whatever
// else holds.  Then the order, each step replacing what came before unless it
// says otherwise:
//
//  1. the rate-limit default (the fallback every path starts from), or the
//     proof of work where that is a deny: none named this request;
//  2. the attributed axis's own chain -- the operating mode's pick for a
//     plain serve, the protected path's mode, the network / honeypot / JA4
//     rule's action, the zones of a request over a rate limit, the UA black
//     list's default, row, group or preset;
//  3. a community-list hit's action.  A deny ends here, but for a page of
//     unmask's own and a site in monitor mode, where nothing refuses: they
//     get the proof of work;
//  4. the stale-browser, header-integrity and UA-TLS tiers, none of which
//     softens a deny;
//  5. a custom rule's action (never softening a deny, never a deny itself);
//  6. the action of a ban on the client, in place of all of that but a deny;
//  7. the backstop: a request the gate, or a tier of 4, will ask a
//     CAPTCHA-grade pass of gets a chain that ends in a CAPTCHA;
//  8. ?_force= on a test route, which wins over all of it.
//
// It reads the request and the settings and writes nothing.
func (h *Handler) serveChain(r *http.Request, in serveChainInputs) string {
	forceReason, forceQuery := in.forceReason, in.forceQuery
	ppMode, netChMode, verdict := in.ppMode, in.netChMode, in.verdict
	uaListed, uaRowAction, cbHitKind := in.uaListed, in.uaRowAction, in.cbHitKind

	if forceQuery == "" && h.gateRefusal(r, in) != "" {
		return settings.RateChallengeDeny
	}
	// From here on a deny of the three the gate acts on is none: nginx has let
	// the request come for a page, and an answer it has not asked for would
	// not be the one it gives the next request.
	page := func(chain string) string {
		if chain == settings.RateChallengeDeny {
			return settings.RateChallengePoWOnly
		}
		return chain
	}

	chMode := page(h.cfg().RateLimit.Default.ResolvedChallengeMode())
	if in.banAction != "" {
		// Not the fallback for a banned client: one set to deny is no rule
		// this request matched, and would outrank the ban's own page below.
		chMode = in.banAction
	}
	if forceReason == "none" {
		// "no-match" path: split the chain by whether the UA looks like
		// a real browser.
		if pick := postureOf(r.Header.Get("User-Agent"), h.cfg().Global); pick != "pass" && settings.IsValidRateChallengeMode(pick) {
			chMode = page(pick)
		}
	}
	if forceReason == "protected" {
		// Mode == action: the per-path mode maps 1:1 to the served chain
		//   pow -> PoW only; captcha -> straight CAPTCHA; pow_then_captcha -> chain.
		// No default-action / rate-limit-linkage override on top (removed in the
		// redesign) -- the mode the operator picked is exactly what gets served.
		chMode = nginxconf.ChModeForProtectedMode(ppMode)
	} else if forceReason == "asn" || forceReason == "geo" {
		// The matched rule's own action, the way honeypot and ja4_bot already
		// serve theirs.  Without this branch the network axis was attributed
		// and then handed the default chain: a rule saying captcha_only was
		// served as pow_then_captcha, because the grade backstop below saw a
		// chain that did not end in a CAPTCHA and escalated it -- which keeps
		// the proof-of-work leg on purpose, and the proof-of-work leg is
		// precisely what an operator picking captcha_only is declining to
		// offer a network whose clients run JavaScript.
		if settings.IsValidRateChallengeMode(netChMode) {
			chMode = netChMode
		}
	} else if forceReason == "honeypot" {
		// The trap's own action (its row, or its preset group), then the tab
		// default, from the resolver the ban path reads too.  This branch
		// used to read only the tab default, so a trap row pinned to
		// captcha_only or deny was ignored on native: the per-row picker was
		// decorative.
		chMode = page(h.trapChain(r))
	} else if forceReason == "reuse_limit" {
		// Only a CAPTCHA: a PoW would hand the client one more pass to reuse.
		chMode = settings.RateChallengeCaptchaOnly
	} else if forceReason == "rate_limit" {
		// nginx says "over a limit", not which: the zones are worked out from
		// the path again, and an ASN / country rule that throttles from the
		// client's network.  Until 0.1.64 the zones were asked for a deny
		// alone, so a zone that picked a CAPTCHA for its paths was answered
		// with the default row's proof of work.  The client is the one nginx
		// counted (clientIP), not the connection's peer, which behind a remote
		// nginx is that nginx.
		if act := rateOverageChain(h.rateZonesOf(r, siteFromRequest(r)), h.netRateOverageAction(r)); settings.IsValidRateChallengeMode(act) {
			chMode = act
		}
	} else if forceReason == "ja4_bot" {
		// EffectiveJA4BotChain, not the raw resolver: the same effective
		// chain the render's grade gate demands.
		// Serving anything else for an unconfigured axis could mint the very
		// cookie the gate refuses -- a challenge loop.
		chMode = nginxconf.EffectiveJA4BotChain(verdict, *h.cfg())
		if n := h.cfg().Nginx; nginxconf.DenyWaits(n) && nginxconf.ResolveJA4VerdictAction(verdict, n) == "" {
			chMode = page(chMode) // the rate limit's deny, which acted on no fingerprint
		}
	} else if forceReason != "rate_limit" {
		// ChallengeTargets.DefaultAction is the black-list chain (ua-filter
		// tab: "chain used when a black-list UA match triggers a challenge"),
		// not a global default.  Native nginx sends every escalation here as
		// forceReason="none" with no target-vs-plain distinction, so gate the
		// override on the UA actually matching a challenge target (preset /
		// extra / upstream black group).  Ungated it overrode the
		// Operating-mode pick for every plain challenge: with
		// default_action=pow_then_captcha a current-stable Chrome that failed
		// the transparent PoW was walked into the CAPTCHA leg the operator
		// only meant for black-listed UAs.
		if ua := r.Header.Get("User-Agent"); uaListed {
			chMode = h.cfg().UABlacklistChain()
			// The matched row's own chain, when it pinned one.  Same
			// precedence as the per-preset override below: the more
			// specific rule wins over the list-wide default.
			if settings.IsValidRateChallengeMode(uaRowAction) {
				chMode = uaRowAction
			}
			// Per-group override: scan the UA against the upstream-rescue
			// crawlers resolved to "black" (group-wide or on their own) whose
			// group carries an action override.
			sb := h.cfg().Nginx.SearchBots
			if grpAct := classify.ResolveActionForUA(ua,
				sb.UpstreamGroupMode, sb.UpstreamPatternMode,
				sb.UpstreamGroupAction); grpAct != "" && settings.IsValidRateChallengeMode(grpAct) {
				chMode = grpAct
			}
			// Per-preset override (= ChallengeTargetGroups).  Same
			// inheritance rule: an override on a preset wins over the
			// black-list default.  Skipped presets (= DisabledPresets)
			// take no action, mirroring the nginx render.
			specs := make([]classify.PresetGroupSpec, 0, len(nginxconf.ChallengeTargetGroups))
			for _, g := range nginxconf.ChallengeTargetGroups {
				specs = append(specs, classify.PresetGroupSpec{ID: g.ID, Patterns: g.Patterns})
			}
			disabledTgt := map[string]bool{}
			for _, id := range h.cfg().Nginx.ChallengeTargets.DisabledPresets {
				disabledTgt[id] = true
			}
			// A preset held for upgrade review is inert: it must not steer the
			// challenge chain mode either, matching the render (render.go).
			// Without this a held target's
			// per-preset action would still upgrade pow -> captcha/deny for a
			// visitor challenged by another axis.
			for _, g := range nginxconf.ChallengeTargetGroups {
				if nginxconf.EnforcementHeld(h.cfg().Nginx, g.AddedIn) {
					disabledTgt[g.ID] = true
				}
			}
			if preAct := classify.ResolvePresetActionForUA(ua, specs,
				h.cfg().Nginx.ChallengeTargets.PresetAction,
				disabledTgt); preAct != "" && settings.IsValidRateChallengeMode(preAct) {
				chMode = preAct
			}
		}
	}
	// Community-feed chain: the operator's action for a shared-list hit, from
	// the same resolver render.go bakes into the nginx conf.  Placed after the per-axis chain so it replaces whatever the
	// base picked -- the action was chosen for exactly this population.
	if cbHitKind != "" {
		chMode = h.cfg().CommunityBans.ResolvedAction()
	}
	if h.ownPage(r) || h.watched(r) {
		chMode = page(chMode)
	}
	// Stale-browser escalation.  A UA whose Chromium-family major is far behind
	// current stable is a headless-scraper tell (the 2026-07-15 incident);
	// serve it the operator's stale screen (default captcha_only) so a
	// PoW-solving headless engine hits the CAPTCHA it cannot cheaply clear.  The
	// stale action REPLACES the base chMode — the operator picked it precisely
	// for these UAs, so "captcha_only" must win even over a base pow_then_captcha
	// (skipping the pointless PoW leg is the intent).  The one thing it must not
	// do is soften a hard deny, so a deny base is left intact.  (A deny of its
	// own is acted on at the gate, gateRefusal, which has let this request by.)
	// Safe against exemptions: a bypass-IP / search-bot request never reaches
	// ServeChallenge (native protect.inc only redirects a $final_challenge=1
	// request here), so monitoring probes are untouched.
	if g := h.cfg().Global; chMode != settings.RateChallengeDeny && staleBrowserUA(r.Header.Get("User-Agent"), g) {
		act := g.StaleBrowserResolvedAction()
		if nginxconf.DenyWaits(h.cfg().Nginx) {
			act = page(act)
		}
		if act != settings.RateChallengeDeny {
			chMode = act
		}
	}
	// Header-integrity escalation: the nginx tier only signals "1" with no
	// chMode, so resolve the axis's clamped action here for a request that
	// mismatches (a direct hit re-checks cheaply).  Same never-soften-a-deny
	// guard as the stale tier.
	if g := h.cfg().Global; chMode != settings.RateChallengeDeny && headerAxisFiresForServe(r, g) {
		chMode = g.HeaderIntegrityResolvedAction()
	}
	// UA-TLS consistency (native): the nginx tier named a contradiction between
	// the User-Agent and the TLS fingerprint; the screen is the tier's own
	// (default CAPTCHA), never softening a deny, and it wins over the header
	// tier's as the attribution does.
	if cfg := h.cfg(); chMode != settings.RateChallengeDeny && uaTLSFiresForServe(r, *cfg) {
		chMode = cfg.Global.UATLSResolvedAction()
	}
	// A custom rule's own chain (native): the conf decided the request by
	// one of the operator's rules and names its action on the internal
	// rewrite to the challenge (X-Unmask-Rule-Action).  The rule was written
	// for exactly this request, so it replaces the chain the tiers above
	// chose; a hard deny is never softened (the conf answers 403 before a
	// deny ever reaches here anyway).
	if a := strings.TrimSpace(r.Header.Get("X-Unmask-Rule-Action")); a != "" && chMode != settings.RateChallengeDeny && settings.IsValidRateChallengeMode(a) && a != settings.RateChallengeDeny {
		chMode = a
	}
	// A ban.  nginx judges it before any other rule and sends the client here
	// for it alone, so the page is the one the ban's action names, whatever
	// else the request matched -- a protected path, a listed User-Agent.  It
	// was the page of those, or the rate limit's, and the action picked on the
	// bans page changed nothing.  A rule that denies still does.
	if in.banAction != "" && chMode != settings.RateChallengeDeny {
		chMode = in.banAction
	}
	// Never serve a chain that cannot mint what the gate will demand.
	//
	// The requirement (a CAPTCHA-grade pass) and the screen (this chain) are
	// computed from the same settings but along different paths, and any input
	// one of them cannot see is a chance for them to disagree.  When they do,
	// the visitor is not merely inconvenienced: they solve the screen they were
	// given, present the credential it minted, are refused for holding the
	// wrong grade, and are handed the same screen again -- forever, with no way
	// out from the client side.  That is what a forward-auth node did to its
	// own operator's admin login, because the serve could not see the URI the
	// check had just matched a protected rule against.
	//
	// The resolver above is fixed, so this is the backstop: whatever route
	// picked the chain, if a CAPTCHA-grade pass is required then the chain has
	// to end in a CAPTCHA.  Escalating keeps the PoW leg, so it is never weaker
	// than what was picked, and it costs a request nothing when they agree.
	// Behind the module, the gate's own word counts as well
	// (gateNeedsCaptchaGrade): its country and network maps hand a default
	// to addresses the daemon's lookups place under no rule.
	//
	// So does the CAPTCHA of a tier that judges the browser (tierNeedsCaptcha),
	// which that word does not cover.  A custom rule's proof of work took the
	// place of the tier's screen, and nginx went on asking for the tier's
	// CAPTCHA: whoever the rule was meant to spare one had no way in.
	if chMode != settings.RateChallengeDeny && !chainEndsInCaptcha(chMode) {
		if h.gateNeedsCaptchaGrade(r) || tierNeedsCaptcha(r, *h.cfg()) || requestNeedsCaptchaGrade(r.Header.Get("User-Agent"),
			protectedOrigURI(r, h.basePath()), siteFromRequest(r), h.snapshotSettings()) {
			chMode = settings.RateChallengePoWThenCaptcha
		}
	}
	return forcedChain(forceQuery, chMode)
}

// forcedChain is the chain a test route's ?_force= asks for, else chMode.
func forcedChain(forceQuery, chMode string) string {
	switch forceQuery {
	case "pow":
		return settings.RateChallengePoWOnly
	case "captcha":
		return settings.RateChallengeCaptchaOnly
	case "pow_then_captcha":
		return settings.RateChallengePoWThenCaptcha
	}
	return chMode
}

// banPageAction is the chain the ban on this request's client asks for: its
// own action, or its source's default.  "" when nginx sent no ban, when the
// daemon knows of none (it ran out, or was lifted, since nginx read the
// file), and for a deny, which nginx answers without asking for this page.
//
// And "" for unmask's own pages, which a ban does not cover (http.inc,
// $unmask_banned_effective): there the client is here for a rule of its own,
// the protected path of the admin, and gets in with the pass that one asks
// for.  Shown the ban's page, an operator who had banned their own address
// solved a proof of work the gate then refused, over and over.
func (h *Handler) banPageAction(r *http.Request, ja4 string) string {
	if h.BanMgr == nil || r.Header.Get("X-Banned") != "1" || strings.HasPrefix(r.Header.Get("X-Original-URI"), "/unmask/") {
		return ""
	}
	action, source, ok := h.BanMgr.IsBannedActionSource(r.Context(), clientIP(r), ja4)
	if !ok {
		return ""
	}
	switch action = h.BanMgr.EffectiveAction(action, source); {
	case action == settings.RateChallengeDeny || !settings.IsValidRateChallengeMode(action):
		return ""
	case !chainEndsInCaptcha(action):
		// The proof of work alone needs nobody: solved, the page opens the
		// address, the ban sends the browser back here, and it solves again,
		// for as long as the tab is open.  Behind it, the CAPTCHA waits for a
		// person.
		return settings.RateChallengePoWThenCaptcha
	}
	return action
}

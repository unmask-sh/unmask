package handlers

import (
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// uaRequiresCaptchaGrade reports whether the operator's rules put this UA on a
// chain that ends in a CAPTCHA -- captcha_only, or pow_then_captcha, whose
// proof-of-work leg issues no cookie at all and hands off to the CAPTCHA.
//
// Why the question is worth asking of a client that already holds a pass:
// clearing a chain that ends in a CAPTCHA mints a CAPTCHA-grade cookie, so an
// ordinary visitor on such a rule is unaffected by anything gated on this.
// What is affected is a client holding a proof-of-work cookie it obtained
// some other way -- and "some other way" is a real, measured thing: a crawler
// read the challenge page, solved the 16-bit proof-of-work in its own code
// (never running our JavaScript, which is why the load counter stayed at 1 for
// a week), minted the cookie itself and then served itself as much as it
// liked through a rule that said CAPTCHA.
//
// The rule's own action wins over the list default, exactly as the render side
// resolves it.  An unlisted UA requires nothing: the operator has said nothing
// about it, and the Operating-mode buckets decide its posture.
func uaRequiresCaptchaGrade(ua string, cfg settings.Settings) bool {
	if ua == "" {
		return false
	}
	listed, category, action := lookupUAListed(ua, cfg.Nginx)
	if listed == "" || category != "challenge" {
		return false
	}
	act := strings.TrimSpace(action)
	if act == "" {
		// A listed row with no action of its own inherits the black-list
		// chain, through the resolver the render and the serve path decide with.
		act = cfg.UABlacklistChain()
	}
	return act == settings.RateChallengeCaptchaOnly || act == settings.RateChallengePoWThenCaptcha
}

// chainEndsInCaptcha reports whether a served chain finishes with a CAPTCHA --
// i.e. whether clearing it mints a CAPTCHA-grade pass.  The counterpart to
// gradeSatisfies: one says what a chain produces, the other what a gate
// accepts, and ServeChallenge refuses to hand out a chain whose product the
// gate would reject.  Thin alias of the shared resolver-side helper so the
// render and the daemon agree on what "ends in a CAPTCHA" means.
func chainEndsInCaptcha(chMode string) bool {
	return nginxconf.ChainEndsInCaptcha(chMode)
}

// requestNeedsCaptchaGrade reports whether THIS request must be backed by a
// CAPTCHA-grade cookie to pass, folding the two independent sources of a CAPTCHA
// requirement:
//
//   - the UA sits on a challenge-target chain that ends in a CAPTCHA
//     (uaRequiresCaptchaGrade), and/or
//   - the URI hits a protected path whose mode ends in a CAPTCHA
//     (captcha / pow_then_captcha).
//
// This is the daemon-side twin of native's $unmask_needs_captcha_grade map:
// ServeChallenge reads it so the chain it hands out ends in the CAPTCHA the
// gate will ask for.
func requestNeedsCaptchaGrade(ua, uri, site string, cfg settings.Settings) bool {
	if uaRequiresCaptchaGrade(ua, cfg) {
		return true
	}
	return nginxconf.ModeEndsInCaptcha(protectedModeForOrig(cfg.Nginx, site, uri))
}

// gateNeedsCaptchaGrade reports what nginx's own gate decided: server.inc
// forwards http.inc's $unmask_gate_captcha -- $unmask_needs_captcha_grade, and
// the tiers that judge the browser (tierNeedsCaptcha) -- as
// X-Unmask-Needs-Captcha on every request it proxies here, the challenge's
// included.
//
// The daemon's own answer (requestNeedsCaptchaGrade, postureNeedsCaptchaGrade,
// netChallengeReason) is worked out again from the settings and the databases
// as they are now, and it cannot see everything the conf decided on: nginx's
// country and network maps hold the ranges of the last render, and a database
// downloaded since can place an address elsewhere.  Where the gate asks for a
// CAPTCHA and the page serves a proof of work, the gate refuses the pass it
// mints and the visitor is sent back to the same page with no way out.
//
// Callers only ever raise a requirement on it: a client that sends its own on
// a direct hit can only make its own screen harder (server.inc overwrites it
// on everything nginx proxies).
//
// Of a page that a refused call named, the refusal says it (callNeedsCaptcha).
func (h *Handler) gateNeedsCaptchaGrade(r *http.Request) bool {
	return strings.TrimSpace(r.Header.Get("X-Unmask-Needs-Captcha")) == "1" || h.callNeedsCaptcha(r)
}

// needArg, in the challenge_url of a refused call, says that nothing but a
// CAPTCHA lets the call in: _need=captcha.
//
// What asks for it there can be the call's address -- a trap, a path of a
// custom rule -- and the page has an address of its own, which has the call's
// in its query, escaped and cut short.  No rule matched it, and the page ran
// what the site runs anywhere.  Where that is a proof of work alone, the
// visitor solved it, the page called again, and was refused again, for good.
const needArg = "_need"

// callNeedsCaptcha reports whether this page is the one such a call named.
// Only at the challenge's own address: on a page's, the query is the page's.
func (h *Handler) callNeedsCaptcha(r *http.Request) bool {
	return unmaskEndpoint(strings.TrimSpace(r.Header.Get("X-Original-URI")), h.basePath()) &&
		r.URL.Query().Get(needArg) == "captcha"
}

// tierNeedsCaptcha reports whether one of the tiers that judge the browser
// itself fires for a request nginx challenged -- a stale one, the header
// check, the UA-TLS check -- with a screen that ends in a CAPTCHA.  nginx takes
// nothing for it but one solved at this address ($bv_captcha_valid), and says so
// in the header gateNeedsCaptchaGrade reads.  An nginx that has run since before
// the tiers were in that header does not: an update brings the daemon, and the
// configuration waits for whoever reloads nginx.  So the daemon's own reading
// stands beside it.
//
// Of the header check, what nginx says and not the daemon's own reading
// (headerAxisFiresForServe): this decides whether the visitor is asked at all.
func tierNeedsCaptcha(r *http.Request, cfg settings.Settings) bool {
	g := cfg.Global
	return staleBrowserFiresForServe(r, g) && chainEndsInCaptcha(g.StaleBrowserResolvedAction()) ||
		g.HeaderIntegrity && r.Header.Get("X-Header-Mismatch") == "1" && chainEndsInCaptcha(g.HeaderIntegrityResolvedAction()) ||
		uaTLSFiresForServe(r, cfg) && chainEndsInCaptcha(g.UATLSResolvedAction())
}

// posturePick resolves the chain the Operating-mode posture serves a UA the
// black list does not name: its bucket's action (known browser / unknown UA;
// an unset bucket is pow_only), replaced by the stale-browser tier's action
// when that tier fires -- the tier's screen is the operator's choice for
// these UAs, and ServeChallenge serves it in place of the pick.
func posturePick(ua string, g settings.GlobalConfig) string {
	var pick string
	if classify.IsKnownBrowser(ua) {
		pick = g.KnownBrowserAction
	} else {
		pick = g.UnknownUAAction
	}
	if pick == "" {
		pick = settings.RateChallengePoWOnly
	}
	if g.StaleBrowserEnabled() && pick != settings.RateChallengeDeny &&
		classify.IsStaleBrowser(ua, g.CurrentChromeMajorResolved(), g.CurrentFirefoxMajorResolved(),
			g.FirefoxESRMajors(), g.StaleBrowserLagN(), g.FirefoxStaleLagN()) {
		return g.StaleBrowserResolvedAction()
	}
	return pick
}

// postureNeedsCaptchaGrade reports whether the global posture puts this UA on
// a chain that ends in a CAPTCHA -- the by-posture source of the grade
// requirement: the daemon-side twin of native's $unmask_global_captcha, which
// the rebind gate reads before it carries a proof-of-work lineage onto a new
// address.  It was the one captcha-ending chain with no grade signal: on
// a site whose posture is pow_then_captcha a proof-of-work cookie counted as
// a pass, so a client that read the page and minted the cookie itself was
// never asked for the CAPTCHA the posture ends in.
//
// The posture is the decision of last resort, so this answers for the UA
// axis only when nothing else on it speaks: a UA on the black list takes its
// row's chain (uaRequiresCaptchaGrade), a stale UA the tier's (posturePick).
func postureNeedsCaptchaGrade(ua string, cfg settings.Settings) bool {
	if listed, category, _ := lookupUAListed(ua, cfg.Nginx); listed != "" && category == "challenge" {
		return false
	}
	return chainEndsInCaptcha(posturePick(ua, cfg.Global))
}

// postureDecides reports whether the posture is what has this request
// challenged, of one that no trap, ban, verdict, protected path or shared list
// claimed (the rebind runs for no other).  A custom rule, a country or network
// row and a tier that judges the browser each bring a chain of their own, and
// nginx does not ask the posture's CAPTCHA where one of them decided
// ($is_net_challenge and the tiers' fields in $unmask_global_captcha).
func (h *Handler) postureDecides(r *http.Request, site string) bool {
	axis, _ := h.axisReason(r, site, false)
	return recordedReason(r, axis) == "none"
}

// gradeSatisfies reports whether a credential of grade `have` meets a CAPTCHA
// requirement.
//
// Only a genuine CAPTCHA solve does.  A re-bound credential is deliberately
// excluded even though it descends from one: the re-bind is what carries a
// solve onto addresses that never solved anything, and letting it satisfy the
// requirement would leave the exact hole this closes -- one CAPTCHA, then a
// fleet.  The lineage's own grade is checked separately on that path, so a
// roaming person who really did clear a CAPTCHA is still re-bound silently.
func gradeSatisfies(have string) bool {
	return have == "captcha"
}

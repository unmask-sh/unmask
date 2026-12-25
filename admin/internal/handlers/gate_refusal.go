package handlers

import (
	"net/http"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The settings whose "deny" is acted on at the gate -- a trap, the Operating
// mode, the stale-browser tier -- by the name nginx refuses a request under
// (http.conf.tmpl, "Refusals at the gate") and sends in X-Unmask-Refusal.
const (
	refusalTrap    = "honeypot"
	refusalPosture = "posture"
	refusalStale   = "stale"
)

// saidRefusal is what nginx says of the request in X-Unmask-Refusal: the name
// of what its gate refused it by, or "" for none.  told is false for a
// configuration that does not say: none of the three denies in it, or it was
// written before nginx acted on them.
func saidRefusal(r *http.Request) (name string, told bool) {
	switch said := strings.TrimSpace(r.Header.Get("X-Unmask-Refusal")); said {
	case "":
		return "", false
	case refusalTrap, refusalPosture, refusalStale:
		return said, true
	}
	return "", true // "no"
}

// ownPage: the request is for one of unmask's own pages, the admin UI among
// them.  Nothing refuses those: the UI is where a setting that refuses its
// operator is taken back.
func (h *Handler) ownPage(r *http.Request) bool {
	return strings.HasPrefix(strings.TrimSpace(r.Header.Get("X-Original-URI")), h.basePath()+"/")
}

// watched: the site is in monitor mode, which refuses nobody.  nginx sends no
// request of its to the daemon then, but goes on challenging until it is
// reloaded, and an operator who tries a "deny" out in monitor mode has not
// asked for it to act in between.
func (h *Handler) watched(r *http.Request) bool {
	return h.cfg().Challenge.Resolve(siteFromRequest(r)).IsObserveOnly()
}

// gateRefusal names what refuses a request that nginx sent to the challenge,
// or "".
//
// nginx refuses at its gate, ahead of the pass, and what it says stands: "no"
// for a request that came here all the same.  One whose configuration does
// not say has not been reloaded since the setting became a deny, or since the
// update that made it one, and goes on challenging.  Then the answer is worked
// out here, as the maps have it: the page such a request came for used to run
// the proof of work, and whoever solved that was let in.
//
// Not for a banned client, a request over a rate limit or a page of unmask's
// own: those are here for something else than the gate's judgement.  Nor for a
// site in monitor mode, nor while a deny waits for the upgrade review.
func (h *Handler) gateRefusal(r *http.Request, in serveChainInputs) string {
	if name, told := saidRefusal(r); told {
		return name
	}
	if _, onRate := rateRouteURI(r); onRate || r.Header.Get("X-Banned") == "1" || h.ownPage(r) || h.watched(r) {
		return ""
	}
	cfg := h.cfg()
	if nginxconf.DenyWaits(cfg.Nginx) {
		return ""
	}
	if (in.forceReason == "honeypot" || r.Header.Get("X-Honeypot-Hit") == "1") && in.ppMode == "" &&
		h.trapChain(r) == settings.RateChallengeDeny {
		return refusalTrap
	}
	if namedRescueClaim(r) {
		return "" // a crawler's name is exempt from the other two
	}
	ua := r.Header.Get("User-Agent")
	if postureOf(ua, cfg.Global) == settings.RateChallengeDeny && !h.ruleNames(r, in) {
		return refusalPosture
	}
	if cfg.Global.StaleBrowserResolvedAction() == settings.RateChallengeDeny && staleBrowserUA(ua, cfg.Global) {
		return refusalStale
	}
	return ""
}

// trapChain is the chain of the trap r has tripped: its row's or its preset
// group's, or the honeypot tab's default.
//
// The trapped URI is the one the visitor asked for, as the client sent it
// (visitorOrigURI), which is what nginx's trap map matched -- an escaped trap
// URL included -- else the URI the native ban rewrite preserved.
func (h *Handler) trapChain(r *http.Request) string {
	uri := strings.TrimSpace(visitorOrigURI(r, h.basePath()))
	if uri == "" {
		uri = banProbedOrigPath(r, h.basePath())
	}
	act, _ := nginxconf.ResolveHoneypotAction(uri, siteFromRequest(r), *h.cfg())
	return nginxconf.EffectiveHoneypotChain(act, *h.cfg())
}

// postureOf is the Operating mode's action for ua: its bucket's, known browser
// or unknown User-Agent.  Empty (= fresh install, never touched the Operating
// mode tab) means "strict", the default protection posture.
func postureOf(ua string, g settings.GlobalConfig) string {
	pick := g.UnknownUAAction
	if classify.IsKnownBrowser(ua) {
		pick = g.KnownBrowserAction
	}
	if pick == "" {
		pick = settings.RateChallengePoWOnly
	}
	return pick
}

// ruleNames: one of the operator's rules names the request -- a protected
// path, a row of the User-Agent list, a custom rule, a network or country
// rule -- and decides it in the Operating mode's place.
func (h *Handler) ruleNames(r *http.Request, in serveChainInputs) bool {
	if in.ppMode != "" || in.uaListed || in.netChMode != "" || strings.TrimSpace(r.Header.Get("X-Unmask-Rule-Action")) != "" {
		return true
	}
	// Asked again: a request that another tier named (axisReason) was never
	// looked up in the network rules.
	reason, _, _ := h.netChallengeReasonFor(clientIP(r), protectedOrigURI(r, h.basePath()), siteFromRequest(r), h.cfg())
	return reason != ""
}

// refusalReason is a refusal as the deny event and the page name it: the
// reason, and the entry behind it -- the trap's rule, the Operating mode's
// bucket, the browser and its version.
func (h *Handler) refusalReason(r *http.Request, refusal string) (reason, rule string) {
	ua := r.Header.Get("User-Agent")
	switch refusal {
	case refusalTrap:
		m, _ := nginxconf.ResolveHoneypotRule(h.entryURI(r), siteFromRequest(r), *h.cfg())
		return "honeypot_deny", m.Rule
	case refusalPosture:
		if classify.IsKnownBrowser(ua) {
			return "posture_deny", "known_browser"
		}
		return "posture_deny", "unknown_ua"
	case refusalStale:
		return "stale_deny", staleBrowserEntry(ua)
	}
	return "axis_deny", ""
}

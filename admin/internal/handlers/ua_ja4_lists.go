// Lookups in the operator's UA and JA4 lists: which entry a UA or a
// fingerprint hits, the chain it pinned, and whether any of them denies.

package handlers

import (
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// matchJA4: JA4 hash -> (verdict, action).  Enabled presets ->
// enabled extras in order, first match wins.  No match -> "" / "ok".
//
// Reproduce the same logic as the nginx JA4 verdict map on the Go
// side.  Used when X-Client-JA4 arrives via a GCP LB rather than via
// the nginx module.
func matchJA4(ja4 string, n settings.Nginx) (verdict, action string) {
	v, a, _ := lookupJA4Verdict(ja4, n)
	return v, a
}

// resolvedVerdictName derives the JA4 verdict NAME from the client JA4 the
// request carries (X-Client-JA4 = nginx's $effective_ja4).  The verdict name is
// a display-only label that unmask owns -- nginx only needs the bot/not action
// decision -- so every recorded event takes the name the daemon resolves here
// rather than trusting the X-JA4-Verdict header.  "" when no rule matched (the
// events table renders that as "ok").  matchJA4 reproduces the nginx
// $ja4_verdict map exactly, so native and forward-auth store identical names.
func (h *Handler) resolvedVerdictName(ja4 string) string {
	v, _ := matchJA4(ja4, h.cfg().Nginx)
	return v
}

// lookupJA4Verdict: extended matchJA4 that also returns the hit
// source (= "preset:<id>" or "extra").  The bot-hunt tab's "already
// registered" display needs the source info.
func lookupJA4Verdict(ja4 string, n settings.Nginx) (verdict, action, source string) {
	if ja4 == "" {
		return "", "ok", ""
	}
	disabled := map[string]bool{}
	for _, id := range n.JA4Verdicts.DisabledPresets {
		disabled[strings.TrimSpace(id)] = true
	}
	for _, g := range nginxconf.JA4VerdictGroups {
		if disabled[g.ID] || nginxconf.EnforcementHeld(n, g.AddedIn) {
			continue
		}
		for _, rule := range g.Rules {
			if matchedRegex(rule.Pattern, ja4) {
				return rule.Verdict, rule.Action, "preset:" + g.ID
			}
		}
	}
	for i, p := range n.JA4Verdicts.Extra {
		if i < len(n.JA4Verdicts.ExtraDisabled) && n.JA4Verdicts.ExtraDisabled[i] {
			continue
		}
		if matchedRegex(p.Pattern, ja4) {
			return p.Verdict, p.Action, "extra"
		}
	}
	return "", "ok", ""
}

// lookupUAListed: if the UA hits any of search_bots /
// challenge_targets presets / extras, return the listed name, category, and
// the chain that entry pinned for itself (empty = inherit the list default).
// Unregistered -> "" / "" / "".
//
// category:
//
//	"search_ai"  : matched SearchBots (= normally rescued)
//	"challenge"  : matched ChallengeTargets (= normally blocked)
//	""           : matched neither (= normal human handling -> show the button)
func lookupUAListed(ua string, n settings.Nginx) (listed, category, action string) {
	if ua == "" {
		return "", "", ""
	}
	// SearchBots rescue list.  The built-in Googlebot / GPTBot / ... presets
	// were removed (the crawler-user-agents.json upstream path in
	// classify.IsBot already covers them, and isSearchBotUA checks that
	// first); only the operator's own extra patterns remain here.
	for i, p := range n.SearchBots.Extra {
		if i < len(n.SearchBots.ExtraDisabled) && n.SearchBots.ExtraDisabled[i] {
			continue
		}
		if matchedRegex(p, ua) {
			return "extra", "search_ai", ""
		}
	}
	// ChallengeTargets: the block list (= curl / Python-Requests / Headless etc.)
	disabledCT := map[string]bool{}
	for _, id := range n.ChallengeTargets.DisabledPresets {
		disabledCT[strings.TrimSpace(id)] = true
	}
	for _, g := range nginxconf.ChallengeTargetGroups {
		if disabledCT[g.ID] || nginxconf.EnforcementHeld(n, g.AddedIn) {
			continue
		}
		for _, p := range g.Patterns {
			if matchedRegex(p, ua) {
				// The preset's own chain, when the operator pinned one.  Dropping
				// it here (as this used to) left forward-auth resolving only
				// DefaultAction while the native render honoured
				// ChallengeTargets.PresetAction -- so a preset pinned to a
				// captcha chain was enforced on one wire and not the other, and
				// the CAPTCHA-grade gate (which reads this action) let a
				// proof-of-work cookie through in forward-auth.
				return g.ID, "challenge", strings.TrimSpace(n.ChallengeTargets.PresetAction[g.ID])
			}
		}
	}
	for i, p := range n.ChallengeTargets.Extra {
		if i < len(n.ChallengeTargets.ExtraDisabled) && n.ChallengeTargets.ExtraDisabled[i] {
			continue
		}
		if matchedRegex(p, ua) {
			// The row's own chain, when it pinned one.  Both callers apply it
			// over ChallengeTargets.DefaultAction, the same way a preset's
			// PresetAction override does.
			act := ""
			if i < len(n.ChallengeTargets.ExtraAction) {
				act = strings.TrimSpace(n.ChallengeTargets.ExtraAction[i])
			}
			return "extra", "challenge", act
		}
	}
	// Upstream rescue crawlers (= crawler-user-agents.json categories)
	// resolved to black -- a whole group, or a crawler set on its own --
	// contribute additional challenge-target UAs.  The nginx render side
	// already pushes these into the $is_challenge_target map; this branch
	// keeps the admin's auth_request decision symmetric (otherwise curl /
	// python-requests / Headless variants would 401 in native mode but 200 in
	// forward-auth mode).
	sb := n.SearchBots
	for cat, entries := range classify.UpstreamRescueList() {
		// This runs on every request; with no crawler set on its own, a group
		// that is not stopped has nothing to contribute.
		if len(sb.UpstreamPatternMode) == 0 && classify.ResolveGroupMode(cat, sb.UpstreamGroupMode) != classify.GroupModeBlack {
			continue
		}
		for _, e := range entries {
			if classify.ResolvePatternMode(cat, e.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) != classify.GroupModeBlack {
				continue
			}
			if matchedRegex(e.Pattern, ua) {
				// Same for a rescue group the operator flipped to black and
				// pinned a chain on: the native render applies
				// SearchBots.UpstreamGroupAction, so forward-auth must too.
				return cat, "challenge", strings.TrimSpace(n.SearchBots.UpstreamGroupAction[cat])
			}
		}
	}
	return "", "", ""
}

// anyUADenyConfigured: does ANY UA-list source name "deny"?  String compares
// only -- no regex, no UA involved -- so hardDenyUA can bail before the scan.
func anyUADenyConfigured(n settings.Nginx) bool {
	ct := n.ChallengeTargets
	if strings.TrimSpace(ct.DefaultAction) == settings.RateChallengeDeny {
		return true
	}
	for _, a := range ct.ExtraAction {
		if strings.TrimSpace(a) == settings.RateChallengeDeny {
			return true
		}
	}
	for _, a := range ct.PresetAction {
		if strings.TrimSpace(a) == settings.RateChallengeDeny {
			return true
		}
	}
	for _, a := range n.SearchBots.UpstreamGroupAction {
		if strings.TrimSpace(a) == settings.RateChallengeDeny {
			return true
		}
	}
	return false
}

// hardDenyUA reports whether the UA black list resolves ua to "deny".
//
// ANY matching source saying deny is decisive -- the list default, the
// operator's own row, an upstream group, a preset.  That is not the
// last-writer-wins rule the ordinary chain uses further down ServeChallenge,
// and deliberately so: that rule picks among challenge chains, where "which
// screen" is a preference, while this one answers "is this client served at
// all", where the strongest statement has to win.  It is the same
// max-severity rule the security axes already compose by, and it is what lets
// the nginx render (hardDenyUAPatterns) emit a flat pattern list that cannot
// disagree with this function.
func hardDenyUA(ua string, n settings.Nginx) bool {
	// No early-out on an empty UA, unlike lookupUAListed.  nginx matches
	// $http_user_agent against the pattern list whatever it holds, and one of
	// the shipped presets is "^.{0,5}$" -- an absent UA matches it.  Skipping
	// the empty case here would have denied a headerless client in native mode
	// and passed the same client in forward-auth, which is the divergence
	// TestHardDenyRenderMatchesTheDaemon exists to catch (it caught this).
	ct := n.ChallengeTargets
	// Cheap precheck first.  This is called from the decision switch, so it runs
	// for nearly every forward-auth request, and the scan below walks every
	// preset pattern -- the same work the UA axis already does further down.  An
	// install that denies nothing by UA (most of them, and every fleet node
	// today) can answer from a handful of string compares instead.  Mirrors the
	// render side, which emits no deny plumbing at all in that case.
	if !anyUADenyConfigured(n) {
		return false
	}
	def := strings.TrimSpace(ct.DefaultAction)
	denies := func(act string) bool {
		if act = strings.TrimSpace(act); act == "" {
			act = def
		}
		return act == settings.RateChallengeDeny
	}
	disabled := map[string]bool{}
	for _, id := range ct.DisabledPresets {
		disabled[strings.TrimSpace(id)] = true
	}
	for _, g := range nginxconf.ChallengeTargetGroups {
		if disabled[g.ID] || nginxconf.EnforcementHeld(n, g.AddedIn) || !denies(ct.PresetAction[g.ID]) {
			continue // held pending upgrade review -- match native uaPatternsWhereAction
		}
		for _, p := range g.Patterns {
			if matchedRegex(p, ua) {
				return true
			}
		}
	}
	for i, p := range ct.Extra {
		if i < len(ct.ExtraDisabled) && ct.ExtraDisabled[i] {
			continue
		}
		act := ""
		if i < len(ct.ExtraAction) {
			act = ct.ExtraAction[i]
		}
		if denies(act) && matchedRegex(p, ua) {
			return true
		}
	}
	sb := n.SearchBots
	for cat, entries := range classify.UpstreamRescueList() {
		if !denies(sb.UpstreamGroupAction[cat]) {
			continue
		}
		for _, e := range entries {
			if classify.ResolvePatternMode(cat, e.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) == classify.GroupModeBlack && matchedRegex(e.Pattern, ua) {
				return true
			}
		}
	}
	return false
}

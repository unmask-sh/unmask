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
// $ja4_verdict map exactly, so the name is the one nginx decided on.
func (h *Handler) resolvedVerdictName(ja4 string) string {
	v, _ := matchJA4(ja4, h.cfg().Nginx)
	return v
}

// lookupJA4Verdict: extended matchJA4 that also returns the hit
// source (= "preset:<id>" or "extra").  The bot-hunt tab's "already
// registered" display needs the source info.
func lookupJA4Verdict(ja4 string, n settings.Nginx) (verdict, action, source string) {
	row, source := ja4Row(ja4, n)
	if source == "" {
		return "", nginxconf.JA4ActionOK, ""
	}
	return row.Verdict, row.Action, source
}

// ja4Row is the row of the JA4 tab that names a fingerprint in nginx's maps,
// and the list it is on; the source is "" when none does.  The rows are the
// ones the render writes, in its order: the presets in force, then the
// operator's own that nginx is given, an action it does not know read as ok.
func ja4Row(ja4 string, n settings.Nginx) (row nginxconf.JA4VerdictRule, source string) {
	return firstJA4Row(ja4, n, func(nginxconf.JA4VerdictRule) bool { return true })
}

// ja4DenyRow is the row that refuses a fingerprint, if one does.  It need not
// be the one that names it (ja4Row): nginx holds a fingerprint against every
// row that is set to deny, whatever a row in front of it says.
func ja4DenyRow(ja4 string, n settings.Nginx) (row nginxconf.JA4VerdictRule, source string) {
	return firstJA4Row(ja4, n, func(r nginxconf.JA4VerdictRule) bool {
		return r.Action == nginxconf.JA4ActionBot && nginxconf.ResolveJA4VerdictAction(r.Verdict, n) == settings.RateChallengeDeny
	})
}

// firstJA4Row is the first of the rows wanted names that matches a fingerprint.
func firstJA4Row(ja4 string, n settings.Nginx, wanted func(nginxconf.JA4VerdictRule) bool) (row nginxconf.JA4VerdictRule, source string) {
	if ja4 == "" {
		return row, ""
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
			if wanted(rule) && matchedJA4(rule.Pattern, ja4) {
				return rule, "preset:" + g.ID
			}
		}
	}
	for i, p := range n.JA4Verdicts.Extra {
		if !n.JA4Verdicts.Applied(i) {
			continue
		}
		own := nginxconf.JA4VerdictRule{ID: p.ID, Pattern: p.Pattern, Verdict: p.Verdict, Action: p.Action}
		if !nginxconf.IsValidJA4Action(own.Action) {
			own.Action = nginxconf.JA4ActionOK
		}
		if wanted(own) && matchedJA4(p.Pattern, ja4) {
			return own, "extra"
		}
	}
	return row, ""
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
	if ownPassUA(ua, n) {
		return "extra", "search_ai", ""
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
				// The preset's own chain, when the operator pinned one: the
				// native render honours ChallengeTargets.PresetAction, and the
				// CAPTCHA-grade gate reads this action.  Dropping it here (as
				// this used to) let a proof-of-work cookie through a preset
				// pinned to a captcha chain.
				return g.ID, "challenge", strings.TrimSpace(n.ChallengeTargets.PresetAction[g.ID])
			}
		}
	}
	for i, p := range n.ChallengeTargets.Extra {
		if i < len(n.ChallengeTargets.ExtraDisabled) && n.ChallengeTargets.ExtraDisabled[i] {
			continue
		}
		if matchedRegex(p, ua) {
			// The row's own chain, when it pinned one.  Callers apply it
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
	// keeps the daemon's answers (the serve's chain, the CAPTCHA-grade gate)
	// in step with it.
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
				// SearchBots.UpstreamGroupAction, so this must too.
				return cat, "challenge", strings.TrimSpace(n.SearchBots.UpstreamGroupAction[cat])
			}
		}
	}
	return "", "", ""
}

// ownPassUA: a UA one of the operator's own pass rows names, and none of their
// own stop rows -- nginx's $unmask_ua_own_pass.  The bundled groups do not stop
// it: a row written for this name says more than a group that knows a library
// in it (python-requests).
func ownPassUA(ua string, n settings.Nginx) bool {
	return matchesEnabled(n.SearchBots.Extra, n.SearchBots.ExtraDisabled, ua) &&
		!matchesEnabled(n.ChallengeTargets.Extra, n.ChallengeTargets.ExtraDisabled, ua)
}

// matchesEnabled: ua matches one of rows that is not switched off (off[i]).
func matchesEnabled(rows []string, off []bool, ua string) bool {
	for i, p := range rows {
		if (i >= len(off) || !off[i]) && matchedRegex(p, ua) {
			return true
		}
	}
	return false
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
	// the empty case here would disagree with nginx about a headerless
	// client, which is the divergence TestHardDenyRenderMatchesTheDaemon
	// exists to catch (it caught this).
	ct := n.ChallengeTargets
	// Cheap precheck first: the scan below walks every preset pattern, and an
	// install that denies nothing by UA (most of them) can answer from a
	// handful of string compares instead.  Mirrors the render side, which
	// emits no deny plumbing at all in that case.
	if !anyUADenyConfigured(n) || ownPassUA(ua, n) {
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

// Honeypot per-preset / per-URL action resolution.  The honeypot callback
// (cmd/unmask/main.go) calls it per hp=1 access-log line, where nginx has
// already decided the URI is a honeypot and we only need the matched rule's
// action to stamp onto the ban; the challenge serve reads the same answer for
// the trap's screen.
package nginxconf

import (
	"regexp"
	"strings"
	"sync"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// hpReCache memoizes compiled honeypot patterns by their string.  The native
// callback fires once per honeypot trip (= bot traffic, can flood), so compiling
// every preset pattern on each call would be a CPU sink; the cache is bounded by
// the count of distinct preset + custom patterns (finite, not request-driven).
var hpReCache sync.Map // pattern string -> *regexp.Regexp (nil = compile failed)

func hpCompile(pattern string) *regexp.Regexp {
	if v, ok := hpReCache.Load(pattern); ok {
		re, _ := v.(*regexp.Regexp)
		return re
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		hpReCache.Store(pattern, (*regexp.Regexp)(nil))
		return nil
	}
	hpReCache.Store(pattern, re)
	return re
}

// HoneypotMatch is the honeypot rule a URI tripped: its per-preset / per-URL
// action override, RAW ("" = inherit Honeypot.DefaultAction), and its name for
// the ban's reason -- a preset group's name (HoneypotGroup.Name) or a custom
// row's (HoneypotURLName).
type HoneypotMatch struct {
	Action string
	Rule   string
}

// ResolveHoneypotRule returns the honeypot rule that decides for uri: of the
// rules it matches, the one whose chain asks the most, and the first of equals.
// It mirrors render.go's active-set logic (OptIn / DisabledPresets /
// EnabledPresets) so the resolved rule agrees with what nginx actually rendered
// as a honeypot.  Preset patterns are global; custom URLs honor their per-row
// Site (site="" considers only global URLs).
//
// The strongest, as with protected paths and rate-limit zones: the client
// writes the URL.  With the first match deciding, a row of the operator's own
// that denies did nothing under a preset that challenges, and a query some
// weaker rule matches as well took the denying rule's place.
//
// The action is RAW (un-resolved): "" means "no override" so the caller
// inherits Honeypot.DefaultAction (and, persisted as a ban's action column,
// stays dynamic via EffectiveAction); a concrete chain mode pins the per-preset
// choice.  matched reports whether any honeypot rule hit.
func ResolveHoneypotRule(uri, site string, s settings.Settings) (m HoneypotMatch, matched bool) {
	if strings.TrimSpace(uri) == "" {
		return HoneypotMatch{}, false
	}
	n, inherited, most := &s.Nginx, s.HoneypotDefaultChain(), 0
	hit := func(action, rule string) {
		action = strings.TrimSpace(action)
		asks := honeypotChainStrength(inherited)
		if own := honeypotChainStrength(action); own > 0 {
			asks = own
		}
		if !matched || asks > most {
			m, matched, most = HoneypotMatch{Action: action, Rule: rule}, true, asks
		}
	}
	for _, g := range honeypotGroupsOn(*n) {
		for _, p := range g.Patterns {
			if re := hpCompile("(?i)" + p); re != nil && re.MatchString(uri) {
				hit(n.Honeypot.PresetAction[g.ID], g.Name())
				break
			}
		}
	}
	for _, u := range n.Honeypot.URLs {
		if u.Disabled {
			continue
		}
		if u.Site != "" && u.Site != site {
			continue
		}
		p := strings.TrimSpace(u.Path)
		if p == "" {
			continue
		}
		// A custom URL may carry the pattern-mode marker (contains: / exact:);
		// resolve it the way the rendered map does (rx) so both wires agree.
		if re := hpCompile("(?i)" + settings.PatternRegex(p)); re != nil && re.MatchString(uri) {
			hit(u.Action, HoneypotURLName(u))
		}
	}
	return m, matched
}

// honeypotChainStrength orders the chains by what they ask of a client; 0 is
// no chain.
func honeypotChainStrength(chain string) int {
	switch chain {
	case settings.RateChallengeDeny:
		return 4
	case settings.RateChallengePoWThenCaptcha:
		return 3
	case settings.RateChallengeCaptchaOnly:
		return 2
	case settings.RateChallengePoWOnly:
		return 1
	}
	return 0
}

// honeypotGroupsOn is the preset groups in force: on (an opt-in one by name,
// the others unless switched off), and not held by the upgrade review.
func honeypotGroupsOn(n settings.Nginx) (on []HoneypotGroup) {
	disabledHP := toSet(n.Honeypot.DisabledPresets)
	enabledHP := toSet(n.Honeypot.EnabledPresets)
	for _, g := range HoneypotPresetGroups {
		if g.OptIn && !enabledHP[g.ID] || !g.OptIn && disabledHP[g.ID] || HoneypotGroupHeld(n, g) {
			continue
		}
		on = append(on, g)
	}
	return on
}

// HoneypotOn reports whether any trap is set: a preset group in force, or a
// row of the operator's own.
func HoneypotOn(n settings.Nginx) bool {
	for _, u := range n.Honeypot.URLs {
		if !u.Disabled && strings.TrimSpace(u.Path) != "" {
			return true
		}
	}
	return len(honeypotGroupsOn(n)) > 0
}

// ResolveHoneypotAction is the action half of ResolveHoneypotRule, for the
// callers that only stamp the override onto a ban.
func ResolveHoneypotAction(uri, site string, s settings.Settings) (action string, matched bool) {
	m, ok := ResolveHoneypotRule(uri, site, s)
	return m.Action, ok
}

// EffectiveHoneypotChain is the chain a trap runs: raw, the action its rule
// names (HoneypotMatch.Action), when that is one, and otherwise what the
// honeypot tab has for its rules (Settings.HoneypotDefaultChain).  The render
// asks it which traps deny, and the challenge page which screen to show.
func EffectiveHoneypotChain(raw string, s settings.Settings) string {
	if act := strings.TrimSpace(raw); settings.IsValidRateChallengeMode(act) {
		return act
	}
	return s.HoneypotDefaultChain()
}

// HoneypotURLName is what a ban's reason calls a custom honeypot row: its
// title, or, for a row without one, the pattern as the operator typed it.
func HoneypotURLName(u settings.HoneypotURL) string {
	if t := strings.TrimSpace(u.Title); t != "" {
		return t
	}
	return strings.TrimSpace(settings.PatternText(u.Path))
}

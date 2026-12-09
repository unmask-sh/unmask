// The per-site path and UA matchers compiled from the settings, cached per
// published settings generation.

package handlers

import (
	"regexp"
	"strings"
	"sync"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

type pathMatchers struct {
	bypass []*regexp.Regexp
	// bypassSafe: the patterns that pass GET / HEAD / OPTIONS only -- the
	// SafeMethodsOnly presets' and the operator's rows set to them.
	bypassSafe []*regexp.Regexp
	geoExempt  []*regexp.Regexp // country-axis-only exemption (RSS/Atom feeds etc.); asn/ja4/honeypot/ua still run
	asnExempt  []*regexp.Regexp // ASN-axis-only exemption; geo/ja4/honeypot/ua still run
	honeypot   []honeypotRule
	protected  []*regexp.Regexp
	ipBypass   *nginxconf.IPBypassMatcher
	// rangeVerifiedUA: alternation over the crawler UA patterns whose rescue
	// rides the enabled IP-range presets instead of the UA string (see
	// nginxconf/uarange.go).  A UA matching this is NOT rescued as search_ai;
	// the genuine crawler passes via ipBypass (its vendor ranges are folded
	// into that matcher), a spoof falls through to the gating axes.  nil when
	// no pattern is inverted.
	rangeVerifiedUA *regexp.Regexp
	// notifPreviewUA: alternation over the notification-preview group's
	// enabled patterns (classify.NotificationPreviewTag).  Rescue is guarded:
	// a match passes only together with Apple's TLS fingerprint -- see
	// notifPreviewRescue.  nil when the group is not white or every pattern
	// is disabled.
	notifPreviewUA *regexp.Regexp
}

// honeypotRule pairs a compiled honeypot pattern with its per-preset
// (PresetAction[groupID]) / per-URL (HoneypotURL.Action) action override; ""
// means "inherit Honeypot.DefaultAction".  Carrying the action on the matcher
// lets honeypotDecide both return the per-preset immediate decision AND persist
// the override on the ban (so subsequent requests honor it) without re-resolving
// which rule matched.
type honeypotRule struct {
	re     *regexp.Regexp
	action string
	name   string // what the ban's reason calls the rule: HoneypotGroup.Name / HoneypotURLName
}

// The bypass matcher cache: one compile per (settings generation, site),
// kept for the generation.  The generation is the pointer the handler
// PUBLISHES (settingsPtr via h.cfg()) — settings updates swap that pointer,
// so a save drops every site's compile at once.  Sites are kept side by
// side: with one slot, as it was, two sites whose /api/check calls
// interleaved evicted each other on every request, and each miss parsed the
// embedded crawler ranges and compiled the preset patterns again under the
// lock.  (The original key was the address of a per-call value copy, which
// never matched — every /api/check rebuilt ~100 matchers.)
//
// The Host header names the site, so the set of keys is not the
// operator's to bound: past matchersCacheSites entries the map is dropped
// and starts over, which costs a stranger one compile per request -- what
// every request cost before -- and never more memory than the cap.
var (
	matchersMu     sync.Mutex
	matchersSnap   *settings.Settings
	matchersBySite map[string]pathMatchers
)

const matchersCacheSites = 256

// reCache memoizes compiled patterns by their STRING, which always compiles to
// the same regex -- so it is staleness-free (unlike the settings-pointer cache
// above, whose key `&n` is a fresh local-copy address that never matches, so it
// recompiled ~100 preset regexes on EVERY /api/check under matchersMu = an
// unauthenticated CPU sink).  Bounded by the count of distinct preset+operator
// patterns (finite, not request-controllable), so it can't grow unboundedly.
var reCache sync.Map // pattern string -> *regexp.Regexp (nil = compile failed)

func compileCachedRe(pattern string) *regexp.Regexp {
	if v, ok := reCache.Load(pattern); ok {
		re, _ := v.(*regexp.Regexp)
		return re // may be nil = a previously-cached compile failure
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		reCache.Store(pattern, (*regexp.Regexp)(nil))
		return nil
	}
	reCache.Store(pattern, re)
	return re
}

// bypassMatchers: build the per-site regex list from settings.  Uses
// BypassPathsConfig.ResolvePaths(site) / ProtectedPathsConfig.ResolvePaths /
// HoneypotConfig.ResolveURLs so a row's Site filter is honored once, here,
// and the downstream matchers stay site-agnostic.
//
// snap must be the PUBLISHED snapshot pointer (h.cfg()), not the address of
// a local copy — the cache above keys on it.
func (h *Handler) bypassMatchers(snap *settings.Settings, site string) pathMatchers {
	matchersMu.Lock()
	defer matchersMu.Unlock()
	if matchersSnap != snap || len(matchersBySite) >= matchersCacheSites {
		matchersSnap = snap
		matchersBySite = map[string]pathMatchers{}
	}
	if pm, ok := matchersBySite[site]; ok {
		return pm
	}
	n := snap.Nginx
	pm := pathMatchers{}

	// bypass IPs (CHALLENGE side): preset ranges (Googlebot etc.) + enabled
	// bypass_ips rows + stats_exclude, CIDR-aware -- exactly the set the native
	// geo $is_bypass_ip block bakes in, so forward-auth never challenges a trusted
	// crawler / monitoring probe the native path would exempt.  This is the
	// challenge matcher, NOT the ban guard (banDecide above uses BanMgr, whose
	// whitelist is the narrower NewIPBypassMatcher set without stats_exclude).
	pm.ipBypass = nginxconf.NewChallengeBypassMatcher(n)

	// Range-backed crawler UA patterns the standing policy verifies by
	// address (uarange.go): one alternation regex.  compileCachedRe memoizes
	// by the joined string, so the hot path pays a map lookup, not a compile.
	if pats := nginxconf.SortedRangeVerifiedUA(n); len(pats) > 0 {
		pm.rangeVerifiedUA = compileCachedRe("(?i)(?:" + strings.Join(pats, ")|(?:") + ")")
	}

	// Guarded notification-preview UA matcher (rescue = UA + Apple TLS, see
	// notifPreviewRescue).  Built from the group's patterns that resolve to
	// white -- the group's mode, or the crawler's own where it was set one by
	// one -- so it behaves exactly like the native render
	// (collectUpstreamPatternsByMode).
	{
		sb := n.SearchBots
		var pats []string
		for _, e := range classify.UpstreamRescueList()[classify.NotificationPreviewTag] {
			if e.Pattern != "" && classify.ResolvePatternMode(classify.NotificationPreviewTag, e.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) == classify.GroupModeWhite {
				pats = append(pats, e.Pattern)
			}
		}
		if len(pats) > 0 {
			pm.notifPreviewUA = compileCachedRe("(?i)(?:" + strings.Join(pats, ")|(?:") + ")")
		}
	}

	// bypass paths: enabled presets + per-site rows from ResolvePaths.
	//
	// Pattern convention: BypassPathRule.Pattern is a **path-anchored** PCRE
	// regex evaluated against the URI directly (e.g., `^/api/`).  We compile
	// it as-is with a case-insensitive flag; no anchor manipulation, matching
	// what the nginx renderer feeds into `map $request_uri ...`.
	//
	// Preset resolution: per-preset DefaultOn + operator deviations via the
	// shared EffectiveBypassPathPresets — so admin's in-memory check agrees with
	// the nginx config it produced.
	enabledBP := nginxconf.EffectiveBypassPathPresets(n.BypassPaths.EnabledPresets, n.BypassPaths.DisabledPresets)
	for _, g := range nginxconf.BypassPathPresetGroups {
		if !enabledBP[g.ID] {
			continue
		}
		for _, r := range g.Rules {
			if r.Site != "" && r.Site != site {
				continue
			}
			// Case-SENSITIVE, matching the native render's "~" map (the
			// block lists below use "~*" on both wires -- see the pass-list
			// note on compileExemptRows).
			if re := compileCachedRe(r.Pattern); re != nil {
				if g.SafeMethodsOnly {
					pm.bypassSafe = append(pm.bypassSafe, re)
				} else {
					pm.bypass = append(pm.bypass, re)
				}
			}
		}
	}
	for _, row := range n.BypassPaths.ResolvePaths(site) {
		if row.Disabled {
			continue
		}
		if re := compileCachedRe(settings.PatternRegex(row.Path)); re != nil {
			// A row set to GET / HEAD / OPTIONS only joins the presets'
			// list: read as passing every method, the restriction the
			// operator set would not hold on this wire.
			if row.SafeMethodsOnly {
				pm.bypassSafe = append(pm.bypassSafe, re)
			} else {
				pm.bypass = append(pm.bypass, re)
			}
		}
	}

	// Per-axis exempt paths (no presets).  Same compile convention as bypass
	// paths; each list is matched in the decision's default case to skip ONLY
	// its own axis (geoDecide or asnDecide).
	// Pass lists (bypass / geo-exempt / asn-exempt) compile case-SENSITIVE,
	// the same as the native render's "~" maps -- forward-auth used to fold in
	// "(?i)" and quietly passed /STATIC/ where native challenged it, and for a
	// list whose entries SKIP enforcement the narrower reading is the safe
	// one.  Block lists (protected paths / honeypot) stay case-insensitive on
	// both wires, where wider is the safe direction.  An operator who wants
	// either one relaxed writes "(?i)" into the pattern: both PCRE (nginx) and
	// RE2 (Go) honour it.
	compileExemptRows := func(rows []settings.BypassPath) (out []*regexp.Regexp) {
		for _, row := range rows {
			if row.Disabled {
				continue
			}
			if re := compileCachedRe(settings.PatternRegex(row.Path)); re != nil {
				out = append(out, re)
			}
		}
		return out
	}
	pm.geoExempt = compileExemptRows(n.Geo.ResolveExemptPaths(site))
	pm.asnExempt = compileExemptRows(n.Asn.ResolveExemptPaths(site))

	// honeypot: enabled presets + per-site URLs.  Each rule carries its
	// per-preset (PresetAction[g.ID]) / per-row (u.Action) action override so
	// honeypotDecide can apply + persist it ("" = inherit DefaultAction).  The
	// active-set logic (OptIn / Disabled / Enabled) mirrors render.go +
	// nginxconf.ResolveHoneypotAction so all three modes agree on which presets
	// are live -- previously this scan honored only DisabledPresets, silently
	// activating OptIn presets (e.g. sql-injection) the operator never enabled.
	disabledHP := toSet(n.Honeypot.DisabledPresets)
	enabledHP := toSet(n.Honeypot.EnabledPresets)
	for _, g := range nginxconf.HoneypotPresetGroups {
		if g.OptIn {
			if !enabledHP[g.ID] {
				continue
			}
		} else if disabledHP[g.ID] {
			continue
		}
		if nginxconf.HoneypotGroupHeld(n, g) {
			continue // held pending upgrade review -- match native render
		}
		act := strings.TrimSpace(n.Honeypot.PresetAction[g.ID])
		for _, p := range g.Patterns {
			if re := compileCachedRe("(?i)" + p); re != nil {
				pm.honeypot = append(pm.honeypot, honeypotRule{re: re, action: act, name: g.Name()})
			}
		}
	}
	for _, u := range n.Honeypot.ResolveURLs(site) {
		if u.Disabled {
			continue
		}
		if re := compileCachedRe("(?i)" + settings.PatternRegex(u.Path)); re != nil {
			pm.honeypot = append(pm.honeypot, honeypotRule{re: re, action: strings.TrimSpace(u.Action), name: nginxconf.HoneypotURLName(u)})
		}
	}

	// protected paths: presets + per-site rows.
	enabledPP := toSet(n.ProtectedPaths.EnabledPresets)
	for _, g := range nginxconf.ProtectedPathPresetGroups {
		if !enabledPP[g.ID] {
			continue
		}
		for _, r := range g.Rules {
			if re := compileCachedRe("(?i)" + r.Pattern); re != nil {
				pm.protected = append(pm.protected, re)
			}
		}
	}
	for _, row := range n.ProtectedPaths.ResolvePaths(site) {
		if row.Disabled {
			continue
		}
		if re := compileCachedRe("(?i)" + settings.PatternRegex(row.Path)); re != nil {
			pm.protected = append(pm.protected, re)
		}
	}

	matchersBySite[site] = pm
	return pm
}

// matchPath reports whether the URI hits any of the compiled bypass regex.
// site filtering happened once in bypassMatchers, so this is a flat scan.
func matchPath(uri string, list []*regexp.Regexp) bool {
	for _, re := range list {
		if re.MatchString(uri) {
			return true
		}
	}
	return false
}

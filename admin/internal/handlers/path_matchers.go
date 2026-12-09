// The per-site exempt-path and bypass-address matchers compiled from the
// settings, cached per published settings generation.

package handlers

import (
	"regexp"
	"sync"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

type pathMatchers struct {
	geoExempt []*regexp.Regexp // country-axis-only exemption (RSS/Atom feeds etc.); the other axes still run
	asnExempt []*regexp.Regexp // ASN-axis-only exemption; the other axes still run
	ipBypass  *nginxconf.IPBypassMatcher
}

// The matcher cache: one compile per (settings generation, site), kept for
// the generation.  The generation is the pointer the handler PUBLISHES
// (settingsPtr via h.cfg()) — settings updates swap that pointer, so a save
// drops every site's compile at once.  Sites are kept side by side, so two
// sites served in turn do not evict each other on every request.
//
// The Host header names the site, so the set of keys is not the
// operator's to bound: past matchersCacheSites entries the map is dropped
// and starts over, which costs a stranger one compile per request and
// never more memory than the cap.
var (
	matchersMu     sync.Mutex
	matchersSnap   *settings.Settings
	matchersBySite map[string]pathMatchers
)

const matchersCacheSites = 256

// reCache memoizes compiled patterns by their STRING, which always compiles to
// the same regex -- so it is staleness-free, and a settings save does not
// recompile what did not change.  Bounded by the count of distinct
// preset+operator patterns (finite, not request-controllable), so it can't
// grow unboundedly.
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

// bypassMatchers: build the per-site matchers from settings.  The exempt
// lists come from ResolveExemptPaths(site), so a row's Site filter is
// honored once, here, and the downstream matchers stay site-agnostic.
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
	// geo $is_bypass_ip block bakes in.  This is the challenge matcher, NOT
	// the ban guard (BanMgr's whitelist is the narrower NewIPBypassMatcher
	// set without stats_exclude).
	pm.ipBypass = nginxconf.NewChallengeBypassMatcher(n)

	// Per-axis exempt paths (no presets); each list is matched to skip ONLY
	// its own axis.  They compile case-SENSITIVE, the same as the native
	// render's "~" maps: for a list whose entries SKIP enforcement the
	// narrower reading is the safe one.  An operator who wants it relaxed
	// writes "(?i)" into the pattern: both PCRE (nginx) and RE2 (Go) honour
	// it.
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

	matchersBySite[site] = pm
	return pm
}

// matchPath reports whether the URI hits any of the compiled patterns.
// site filtering happened once in bypassMatchers, so this is a flat scan.
func matchPath(uri string, list []*regexp.Regexp) bool {
	for _, re := range list {
		if re.MatchString(uri) {
			return true
		}
	}
	return false
}

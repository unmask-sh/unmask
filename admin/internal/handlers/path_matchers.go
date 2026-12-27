// The per-site exempt-path and bypass-address matchers compiled from the
// settings, cached per published settings generation.

package handlers

import (
	"regexp"
	"sync"
	"sync/atomic"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// exemptPaths: the paths one site keeps out of an axis, compiled.
type exemptPaths struct {
	geo []*regexp.Regexp // country-axis-only exemption (RSS/Atom feeds etc.); the other axes still run
	asn []*regexp.Regexp // ASN-axis-only exemption; the other axes still run
}

// exemptBySite: every site's, for one PUBLISHED settings snapshot (settingsPtr
// via h.cfg()) -- a settings save swaps that pointer.  It has an entry for
// each site a row names and the one of all the others under "": the Host
// header names the site, so what a stranger can ask for is not what is kept.
type exemptBySite struct {
	snap *settings.Settings
	of   map[string]exemptPaths
}

var exemptNow atomic.Pointer[exemptBySite]

// The addresses the challenge is not asked of, for one snapshot and one load
// of the crawler ranges (nginxconf.IPRangeGeneration).  Some thousand ranges
// parsed: it was part of what is kept per site, so a request that came with a
// new Host had them parsed again while the others waited, and a pull of the
// ranges was not seen until the next save.
var (
	bypassIPMu   sync.Mutex
	bypassIPSnap *settings.Settings
	bypassIPGen  uint64
	bypassIPNow  *nginxconf.IPBypassMatcher
)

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

// challengeBypass: the preset ranges (Googlebot etc.), the enabled bypass_ips
// rows and stats_exclude, CIDR-aware -- exactly the set the native geo
// $is_bypass_ip block bakes in.  This is the challenge matcher, NOT the ban
// guard (BanMgr's whitelist is the narrower NewIPBypassMatcher set without
// stats_exclude).
//
// snap must be the PUBLISHED snapshot pointer (h.cfg()), not the address of
// a local copy -- the caches above key on it.
func (h *Handler) challengeBypass(snap *settings.Settings) *nginxconf.IPBypassMatcher {
	gen := nginxconf.IPRangeGeneration()
	bypassIPMu.Lock()
	defer bypassIPMu.Unlock()
	if bypassIPNow == nil || bypassIPSnap != snap || bypassIPGen != gen {
		bypassIPNow = nginxconf.NewChallengeBypassMatcher(snap.Nginx)
		bypassIPSnap, bypassIPGen = snap, gen
	}
	return bypassIPNow
}

// exemptPathsFor: the per-axis exempt paths (no presets) of one site; each
// list is matched to skip ONLY its own axis.  They come from
// ResolveExemptPaths(site), so a row's Site filter is honored once, here, and
// the downstream matchers stay site-agnostic.
//
// They compile case-SENSITIVE, the same as the native render's "~" maps: for
// a list whose entries SKIP enforcement the narrower reading is the safe one.
// An operator who wants it relaxed writes "(?i)" into the pattern: both PCRE
// (nginx) and RE2 (Go) honour it.
//
// snap must be the PUBLISHED snapshot pointer, as for challengeBypass.
func (h *Handler) exemptPathsFor(snap *settings.Settings, site string) exemptPaths {
	now := exemptNow.Load()
	if now == nil || now.snap != snap {
		geo, asn := snap.Nginx.Geo, snap.Nginx.Asn
		now = &exemptBySite{snap: snap, of: map[string]exemptPaths{}}
		add := func(site string) {
			if _, have := now.of[site]; !have {
				now.of[site] = exemptPaths{geo: compileExemptRows(geo.ResolveExemptPaths(site)), asn: compileExemptRows(asn.ResolveExemptPaths(site))}
			}
		}
		add("")
		for _, rows := range [][]settings.BypassPath{geo.ExemptPaths, asn.ExemptPaths} {
			for _, row := range rows {
				add(row.Site)
			}
		}
		exemptNow.Store(now)
	}
	if own, ok := now.of[site]; ok {
		return own
	}
	return now.of[""]
}

func compileExemptRows(rows []settings.BypassPath) (out []*regexp.Regexp) {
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

// matchPath reports whether the path (arrivedPath: nginx's maps know no
// query) hits any of the compiled patterns.
// site filtering happened once in exemptPathsFor, so this is a flat scan.
func matchPath(path string, list []*regexp.Regexp) bool {
	for _, re := range list {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

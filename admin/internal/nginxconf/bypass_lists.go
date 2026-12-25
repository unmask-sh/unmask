// bypass_lists.go: which of the vendors' published address lists pass, and
// what becomes of a list when the operator stops a crawler that comes from it.
//
// A list that is on passes its addresses whatever a request from them calls
// itself: that is how the vendor's own crawler is told from one that borrowed
// its name (uarange.go).  It also put the addresses ahead of the UA filter --
// a crawler set to Stop was stopped where its name was borrowed, and let in
// where it was the real one.  So a stopped crawler takes its addresses out of
// the pass:
//
//   - A list that only stopped crawlers use rests.  Its addresses pass nobody,
//     whether the operator turned the list on or the UA filter did
//     (autobypass.go).
//   - A list that other crawlers use as well rests too: Anthropic publishes one
//     for all of its own, and what may pass from those addresses is then a
//     question of the name.  Each crawler of it that is not stopped is held to
//     the vendor's addresses by its name, as the names in uagate.go are.
//   - A list that a search engine's crawler uses stays on, as it was: how
//     Googlebot passes does not change because another of Google's crawlers is
//     stopped.  The stopped name alone is taken out of the pass, by http.inc
//     (stoppedCrawlers, $unmask_not_stopped).
//
// A crawler that a pass row of the operator's own names is not stopped: such a
// row takes a name off the stop lists (http.inc's $unmask_ua_own_pass).  And
// only the UA filter's own switches count here.  A stop row the operator wrote
// can be as wide as "bot"; read as a crawler's Stop it would take every search
// engine's addresses out of the pass.
//
// With no crawler stopped nothing here changes a list, or a line of what is
// rendered.  Nor does it, on an install that reviews what an upgrade tightens,
// until the release that began it has been reviewed (stopAtHomeAddedIn): "Stop"
// with the list on was how to let in the genuine crawler alone.
package nginxconf

import (
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// searchEngineCategory: the crawler list's category for search engines.
const searchEngineCategory = "search-engine"

// stopAtHomeAddedIn: the release from which "Stop" reaches a crawler at its
// vendor's addresses.
const stopAtHomeAddedIn = "v0.1.64"

// robotsTokens: names of the crawler list that no request carries.  They are
// words for robots.txt -- whether what Googlebot and Applebot fetched may train
// a model -- and each vendor says so on its page about its crawlers.  The list
// has them among the AI trainers, so stopping that group stops them too; there
// is no crawler of theirs to stop, and the list they share is Googlebot's.
var robotsTokens = map[string]bool{
	`Google-Extended`:   true,
	`Applebot-Extended`: true,
}

// ListStops: a published list the configuration turns on, and the crawlers of
// it that are stopped.
type ListStops struct {
	ID      string
	Stopped []string // by their patterns, sorted
	// Rests: the list passes nobody.  Otherwise it is a search engine's list
	// as well, stays on, and passes everybody but the stopped.
	Rests bool
	// Spared: while it rests, the daemon's own bans keep off its addresses.  A
	// crawler that is not stopped comes from it as well, or a search engine's
	// is stopped, by a slip perhaps, and a ban would outlast that.
	Spared bool
	Held   []string // where it rests, the crawlers that pass by name and address
	Auto   bool     // turned on by the UA filter, not by the operator
}

// bypassLists is the reading of one configuration.
type bypassLists struct {
	on      []string            // the lists whose addresses pass: EffectiveBypassIPPresets
	auto    map[string][]string // the ones among them the UA filter turned on, each with the crawlers behind it
	stops   []ListStops         // the lists, on and resting, that stopped crawlers come from
	held    []UARangeGate       // the gates of the crawlers a resting list still passes, by pattern
	stopped map[string]bool     // the stopped crawlers that have a published list
}

// listCrawlers: the crawlers behind each published list, by their patterns,
// sorted.  A list no name is known for (Chrome's prefetch proxy) has none.
var listCrawlers = sync.OnceValue(func() map[string][]string {
	out := map[string][]string{}
	for pat, ids := range UARangePresets {
		for _, id := range ids {
			out[id] = append(out[id], pat)
		}
	}
	for _, g := range UARangeGates {
		for _, id := range g.Groups {
			out[id] = append(out[id], g.Pattern)
		}
	}
	for _, pats := range out {
		sort.Strings(pats)
	}
	return out
})

// stoppedCrawlers: the crawlers with a published list that the UA filter
// stops, on their own or with their group.
func stoppedCrawlers(n settings.Nginx) map[string]bool {
	sb := n.SearchBots
	if len(sb.UpstreamGroupMode) == 0 && len(sb.UpstreamPatternMode) == 0 {
		return nil // as shipped: no group of a crawler with a list is stopped
	}
	if EnforcementHeld(n, stopAtHomeAddedIn) {
		return nil // as before that release (StopsAwaitingReview)
	}
	cats := patternCategories()
	var out map[string]bool
	var passes func(string) bool
	for _, pats := range listCrawlers() {
		for _, pat := range pats {
			cat, known := cats[pat]
			if !known || out[pat] || robotsTokens[pat] ||
				classify.ResolvePatternMode(cat, pat, sb.UpstreamGroupMode, sb.UpstreamPatternMode) != classify.GroupModeBlack {
				continue
			}
			if passes == nil {
				passes = ownPassRows(n)
			}
			if passes(classify.CrawlerNameFromPattern(pat)) {
				continue
			}
			if out == nil {
				out = map[string]bool{}
			}
			out[pat] = true
		}
	}
	return out
}

// ownPassRows returns the question http.inc's $unmask_ua_own_pass answers: a
// pass row of the operator's own matches the name, and no stop row of theirs.
// A row Go's regexp cannot read is left out.
func ownPassRows(n settings.Nginx) func(name string) bool {
	compile := func(rows []string, off []bool) []*regexp.Regexp {
		var out []*regexp.Regexp
		for _, p := range enabledPatterns(rows, off) {
			if re, err := regexp.Compile(`(?i)(?:` + settings.PatternRegex(classify.MatchExpr(p)) + `)`); err == nil {
				out = append(out, re)
			}
		}
		return out
	}
	pass := compile(n.SearchBots.Extra, n.SearchBots.ExtraDisabled)
	if len(pass) == 0 {
		return func(string) bool { return false }
	}
	stop := compile(n.ChallengeTargets.Extra, n.ChallengeTargets.ExtraDisabled)
	matches := func(res []*regexp.Regexp, name string) bool {
		return slices.ContainsFunc(res, func(re *regexp.Regexp) bool { return re.MatchString(name) })
	}
	return func(name string) bool { return matches(pass, name) && !matches(stop, name) }
}

// bypassListsOf reads the configuration.
func bypassListsOf(n settings.Nginx) bypassLists {
	l := bypassLists{stopped: stoppedCrawlers(n)}
	if n.BypassIPAutoFromUAEnabled() && addressDataDated() {
		l.auto = autoBypassIntent(n, l.stopped)
	}
	// The operator's own in the order they are saved, then the derived ones,
	// sorted: renders stay byte-stable across runs.
	configured := n.BypassIPEnabledPresets
	if len(l.auto) > 0 {
		derived := make([]string, 0, len(l.auto))
		for id := range l.auto {
			derived = append(derived, id)
		}
		sort.Strings(derived)
		configured = append(slices.Clone(configured), derived...)
	}
	l.on = configured
	if len(l.stopped) == 0 {
		return l
	}

	cats := patternCategories()
	seen, rests := map[string]bool{}, map[string]bool{}
	l.on = nil
	for _, id := range configured {
		st := ListStops{ID: id}
		searchEngine := false
		for _, pat := range listCrawlers()[id] {
			engine := cats[pat] == searchEngineCategory
			switch {
			case l.stopped[pat]:
				st.Stopped = append(st.Stopped, pat)
				st.Spared = st.Spared || engine
			case !robotsTokens[pat]:
				st.Spared = true
				searchEngine = searchEngine || engine
			}
		}
		st.Rests = len(st.Stopped) > 0 && !searchEngine
		if !st.Rests {
			l.on = append(l.on, id)
		}
		if len(st.Stopped) > 0 && !seen[id] {
			seen[id], rests[id] = true, st.Rests
			_, st.Auto = l.auto[id]
			l.stops = append(l.stops, st)
		}
	}
	l.held = heldByRestingLists(n, configured, rests, l.stopped)
	for i, st := range l.stops {
		if !st.Rests {
			continue
		}
		delete(l.auto, st.ID)
		for _, g := range l.held {
			if slices.Contains(g.Groups, st.ID) {
				l.stops[i].Held = append(l.stops[i].Held, g.Pattern)
			}
		}
	}
	return l
}

// heldByRestingLists: the gates of the crawlers that are not stopped and whose
// list rests, by pattern.  A crawler the UA filter passes is held to all of its
// vendor's lists, as the policy held it while they were on; without the policy,
// or with one of the lists off, it passes by its name, as it did.  One set to
// normal checks passed from the lists that are on -- that setting is about the
// name -- and is held to those.
func heldByRestingLists(n settings.Nginx, configured []string, rests, stopped map[string]bool) []UARangeGate {
	on := map[string]bool{}
	for _, id := range configured {
		if g := bypassIPGroupByID(id); g != nil && g.PrefixCount() > 0 {
			on[id] = true
		}
	}
	sb, cats := n.SearchBots, patternCategories()
	var out []UARangeGate
	for pat, ids := range UARangePresets {
		if stopped[pat] || !slices.ContainsFunc(ids, func(id string) bool { return rests[id] }) {
			continue
		}
		g := UARangeGate{Pattern: pat}
		switch classify.ResolvePatternMode(cats[pat], pat, sb.UpstreamGroupMode, sb.UpstreamPatternMode) {
		case classify.GroupModeWhite:
			if !sb.RangeVerificationRequired() || slices.ContainsFunc(ids, func(id string) bool { return !on[id] }) {
				continue
			}
			g.Groups = ids
		case classify.GroupModeNone:
			g.Unlisted = true
			for _, id := range ids {
				if on[id] {
					g.Groups = append(g.Groups, id)
				}
			}
			if len(g.Groups) == 0 {
				continue
			}
		default: // stopped by the filter, passed by the operator's own row
			continue
		}
		g.Token = strings.ReplaceAll(g.Groups[0], "-", "_")
		g.Vendor, _, _ = strings.Cut(bypassIPGroupByID(g.Groups[0]).Label, " (")
		out = append(out, g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out
}

// EffectiveBypassIPPresets is the preset list whose addresses pass, the one
// every consumer of the address list enforces: the operator's explicit list
// plus the ones derived from the UA filter (autobypass.go), without those that
// rest for a stopped crawler.  It is also the list a name is held to
// (RangePresetsActive).
func EffectiveBypassIPPresets(n settings.Nginx) []string { return bypassListsOf(n).on }

// BypassListStops: the published lists the configuration turns on that a
// crawler the UA filter stops comes from, in the order of the configuration.
func BypassListStops(n settings.Nginx) []ListStops { return bypassListsOf(n).stops }

// RestingBypassLists: the ids of the ones that rest.
func RestingBypassLists(n settings.Nginx) []string {
	out := []string{}
	for _, st := range BypassListStops(n) {
		if st.Rests {
			out = append(out, st.ID)
		}
	}
	return out
}

// searchIndexers: the crawlers a search engine fills its results by, of those
// that publish their addresses.  The category for search engines has their
// tools as well, and services that search one site.
var searchIndexers = []string{"Googlebot", "bingbot", "DuckDuckBot", "Applebot"}

// StoppedNames: the stopped crawlers of stops by their names, each once, the
// ones that fill a search engine's results first, and how many those are.
func StoppedNames(stops []ListStops) (names []string, searchEngines int) {
	stopped := map[string]bool{}
	for _, st := range stops {
		for _, pat := range st.Stopped {
			stopped[classify.CrawlerNameFromPattern(pat)] = true
		}
	}
	for _, name := range searchIndexers {
		if stopped[name] {
			delete(stopped, name)
			names = append(names, name)
		}
	}
	searchEngines = len(names)
	return append(names, slices.Sorted(maps.Keys(stopped))...), searchEngines
}

// NameSome lists the names; of more than five the first four, and how many
// more there are.  A whole group stopped is two dozen of Google's.
func NameSome(names []string) string {
	some, more := FirstNames(names)
	if more == 0 {
		return some
	}
	return fmt.Sprintf("%s and %d more", some, more)
}

// FirstNames is NameSome for a text in another language.
func FirstNames(names []string) (some string, more int) {
	const most = 4
	if len(names) > most+1 {
		names, more = names[:most], len(names)-most
	}
	return strings.Join(names, ", "), more
}

// StopsAwaitingReview: the crawlers, by name, that are stopped and still pass
// from their vendor's addresses, because the release from which "Stop" reaches
// them there has not been reviewed.
func StopsAwaitingReview(n settings.Nginx) []string {
	if !EnforcementHeld(n, stopAtHomeAddedIn) {
		return nil
	}
	n.UpgradeReviewPolicy = settings.UpgradeReviewApply
	names, _ := StoppedNames(BypassListStops(n))
	return names
}

// PassingFromHome: the crawlers of UARangePresets, by their patterns, that pass
// from the addresses their vendor publishes -- the lists are on and the crawler
// is not stopped, or a list rests and the crawler is held to it.  A request
// that wears such a name and was challenged came from somewhere else.
func PassingFromHome(n settings.Nginx) map[string]bool {
	l := bypassListsOf(n)
	on := make(map[string]bool, len(l.on))
	for _, id := range l.on {
		on[id] = true
	}
	out := map[string]bool{}
	for pat := range UARangePresets {
		if !l.stopped[pat] && presetsLoaded(on, pat) {
			out[pat] = true
		}
	}
	for _, g := range l.held {
		out[g.Pattern] = true
	}
	return out
}

// listsOf: the published lists of the crawler pattern names.
func listsOf(pattern string) []string {
	if g := RangeGateFor(pattern); g != nil {
		return g.Groups
	}
	return UARangePresets[pattern]
}

// listCrawlerRE: every crawler with a published list, compiled the way nginx's
// "~*" maps read it.
var listCrawlerRE = sync.OnceValue(func() map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(uaRangeRE)+len(uaGateRE))
	for pat, re := range uaRangeRE {
		out[pat] = re
	}
	for pat, re := range uaGateRE {
		out[pat] = re
	}
	return out
})

// publishedIndex: the prefix index of the lists ids name together.
func publishedIndex(ids []string) *prefixIndex {
	ids = slices.Clone(ids)
	sort.Strings(ids)
	return crawlerRangeIndex(crawlerRangeSet{ids: ids, key: strings.Join(ids, ",")})
}

// StoppedCrawlerRender: what http.inc takes out of the pass by name -- a
// stopped crawler from addresses its vendor publishes that a list passes all
// the same, since a search engine's crawler uses it too, or another vendor's
// list has the same address.
type StoppedCrawlerRender struct {
	Patterns []string     // the stopped crawlers, sorted
	Nets     []StoppedNet // a geo block's lines
}

// StoppedNet: one prefix, with the block's value for it: 1 where only a
// published list passes it, 0 where the operator's own rows do.
type StoppedNet struct {
	Net   string
	Value int
}

// stoppedCrawlerRender works the block out; nil when there is nothing to take
// out.  own are the operator's rows (passingRows).
//
// A geo block answers with the narrowest prefix that holds the address.  So a
// published prefix inside one of the own rows is left out, and an own row
// inside a published prefix stands in the block with a 0.
func stoppedCrawlerRender(l bypassLists, own []string) *StoppedCrawlerRender {
	if len(l.stopped) == 0 || len(l.on) == 0 {
		return nil
	}
	passing := parsePrefixes(FlattenBypassPresets(l.on))
	onList := make(map[string]bool, len(l.on))
	for _, id := range l.on {
		onList[id] = true
	}
	out := StoppedCrawlerRender{}
	nets := map[netip.Prefix]bool{}
	for pat := range l.stopped {
		// Every list of the crawler's that is on is all its own; of the others,
		// the prefixes a list that is on has as well.
		var rest []string
		found := false
		for _, id := range listsOf(pat) {
			if !onList[id] {
				rest = append(rest, id)
				continue
			}
			for _, p := range parsePrefixes(FlattenBypassPresets([]string{id})) {
				nets[p], found = true, true
			}
		}
		for _, p := range overlapping(parsePrefixes(FlattenBypassPresets(rest)), passing) {
			nets[p], found = true, true
		}
		if found {
			out.Patterns = append(out.Patterns, pat)
		}
	}
	if len(out.Patterns) == 0 {
		return nil
	}
	sort.Strings(out.Patterns)
	lines := map[netip.Prefix]int{}
	rows := parsePrefixes(own)
	for p := range nets {
		covered := false
		for _, r := range rows {
			if !p.Overlaps(r) {
				continue
			}
			if r.Bits() <= p.Bits() {
				covered = true
				break
			}
			if _, ok := lines[r]; !ok {
				lines[r] = 0
			}
		}
		if !covered {
			lines[p] = 1
		}
	}
	sorted := make([]netip.Prefix, 0, len(lines))
	taken := false
	for p, v := range lines {
		sorted = append(sorted, p)
		taken = taken || v == 1
	}
	if !taken {
		return nil // every address of theirs is in a row of the operator's
	}
	slices.SortFunc(sorted, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	for _, p := range sorted {
		out.Nets = append(out.Nets, StoppedNet{Net: p.String(), Value: lines[p]})
	}
	return &out
}

// StoppedInBypass reports whether http.inc takes a request out of the pass by
// its name ($unmask_not_stopped): ua names one of the stopped crawlers, and
// none of the operator's pass rows, and what passes ip is a published list and
// no row of theirs.
func StoppedInBypass(n settings.Nginx, ua, ip string) bool {
	r := stoppedCrawlerRender(bypassListsOf(n), passingRows(n))
	if r == nil || !slices.ContainsFunc(r.Patterns, func(pat string) bool { return listCrawlerRE()[pat].MatchString(ua) }) || ownPassRows(n)(ua) {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false
	}
	bits, value := -1, 0
	for _, l := range r.Nets {
		if p, err := netip.ParsePrefix(l.Net); err == nil && p.Bits() > bits && p.Contains(addr.Unmap()) {
			bits, value = p.Bits(), l.Value
		}
	}
	return value == 1
}

// passingRows: the operator's own rows that pass whatever comes from them, the
// bypass addresses and the statistics exclusions.
func passingRows(n settings.Nginx) []string {
	return append(ownBypassRows(n), sanitizeIPs(statsExcludeList(n))...)
}

// parsePrefixes reads prefixes as the lists and the settings write them: a
// range, or an address for itself.  What does not parse is left out, and what
// spells one network twice is there once.
func parsePrefixes(texts []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(texts))
	seen := make(map[netip.Prefix]bool, len(texts))
	for _, s := range texts {
		s = strings.TrimSpace(s)
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				continue
			}
			a = a.Unmap().WithZone("")
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if p = unmapPrefix(p); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// overlapping: the prefixes of ps that share an address with one of qs.  Of two
// prefixes that do, one holds the other's first address.
func overlapping(ps, qs []netip.Prefix) []netip.Prefix {
	hit := map[netip.Prefix]bool{}
	byBits := func(list []netip.Prefix) map[int]map[netip.Prefix]bool {
		out := map[int]map[netip.Prefix]bool{}
		for _, p := range list {
			if out[p.Bits()] == nil {
				out[p.Bits()] = map[netip.Prefix]bool{}
			}
			out[p.Bits()][p] = true
		}
		return out
	}
	pBits, qBits := byBits(ps), byBits(qs)
	for _, p := range ps {
		for bits, set := range qBits {
			if bits > p.Bits() {
				continue
			}
			if q, err := p.Addr().Prefix(bits); err == nil && set[q] {
				hit[p] = true
				break
			}
		}
	}
	for _, q := range qs {
		for bits, set := range pBits {
			if bits > q.Bits() {
				continue
			}
			if p, err := q.Addr().Prefix(bits); err == nil && set[p] {
				hit[p] = true
			}
		}
	}
	out := make([]netip.Prefix, 0, len(hit))
	for _, p := range ps {
		if hit[p] {
			out = append(out, p)
		}
	}
	return out
}

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// crawlerRangesStaleAfter: how old the crawler range data may be before
// doctor says so.  Nothing else happens at that age: the data stays in use
// (nginxconf/autobypass.go), and this warning is what tells the operator
// that a vendor's newer addresses are missing from it.
const crawlerRangesStaleAfter = 30 * 24 * time.Hour

// rangesStaleMeans: what old range data costs, the same in every warning
// below.
const rangesStaleMeans = "a crawler arriving from an address its vendor added since then is checked like any other client"

// checkCrawlerRanges: crawler IP-range freshness.  Range-verified crawler
// UAs (uarange.go) are rescued by their vendor's published IP ranges instead
// of the UA string, so range data that stops refreshing eventually
// challenges genuine crawlers arriving from newly added vendor IPs.  A name
// held to its vendor's addresses (uagate.go) relies on its list the same way,
// and that list is in no preset the operator enabled, so it is counted here.
//
// Two dates say whether it refreshes.  The files in dir are written by every
// pull that takes a document, so their dates say that the pull runs.  The
// document's own generatedAt, which the pull records beside them, says that
// what the pull is handed is current -- and the first does not imply the
// second: a hub, a mirror or something on the way that keeps answering with
// the same document passes the pull every day (an equal date is no
// rollback) and the files are a day old for as long as that lasts.
//
// dir is the directory the pulls write to, the one nginxconf.SetOverrideDir
// was given; now is the moment the ages are measured from.
func checkCrawlerRanges(s settings.Settings, dir string, now time.Time, addOK, addWarn func(t, m string)) {
	inverted := nginxconf.RangeVerifiedUA(s.Nginx)
	gates := nginxconf.RangeGatesConfigured(s.Nginx)
	relying := len(inverted) + len(gates)
	if relying == 0 {
		return
	}
	const staleAfter = crawlerRangesStaleAfter
	days := func(t time.Time) int { return int(now.Sub(t).Hours() / 24) }
	hub := strings.TrimSpace(s.Nginx.SyncHubURL)
	if hub == "" {
		hub = nginxconf.SyncDefaultHubURL
	}
	need := map[string]bool{}
	for pat := range inverted {
		for _, id := range nginxconf.UARangePresets[pat] {
			need[id] = true
		}
	}
	for _, g := range gates {
		for _, id := range g.Groups {
			need[id] = true
		}
	}
	var missing []string
	var oldestID string
	var oldest time.Time
	for i := range nginxconf.BypassIPGroups {
		g := &nginxconf.BypassIPGroups[i]
		if !need[g.ID] {
			continue
		}
		fi, err := os.Stat(filepath.Join(dir, filepath.Base(g.File)))
		if err != nil {
			missing = append(missing, g.ID)
			continue
		}
		if oldest.IsZero() || fi.ModTime().Before(oldest) {
			oldest, oldestID = fi.ModTime(), g.ID
		}
	}
	sort.Strings(missing)
	switch {
	case s.Nginx.SyncDisabled:
		// Switched off on purpose, so nothing is failing and "check the
		// sync" is not the advice: judge the data in use, which a newer
		// release's snapshot refreshes (the loader takes the newer copy).
		if at := nginxconf.SnapshotDataAt(); !at.IsZero() && now.Sub(at) <= staleAfter {
			addOK("crawler IP ranges", fmt.Sprintf(
				"scheduled pulls are off (sync_disabled); the range data in use was assembled %d days ago",
				days(at)))
		} else {
			addWarn("crawler IP ranges", fmt.Sprintf(
				"scheduled pulls are off (sync_disabled) and the range data in use is more than %d days old — %d crawler UA pattern(s) rely on it, and %s. Import a copy with `unmask update-iprange -file`, upgrade to a newer release, or switch the pulls back on (About tab).",
				int(staleAfter.Hours()/24), relying, rangesStaleMeans))
		}
	case len(missing) > 0:
		addWarn("crawler IP ranges", fmt.Sprintf(
			"%d crawler UA pattern(s) rely on vendor IP ranges, but these presets have never been synced (serving the compiled-in snapshot): %s. The daemon fetches them once the setup is done (an hour after its start where nobody does one); past that, check its log for 'iprange sync' errors. A stale snapshot can eventually challenge genuine crawlers from new vendor IPs.",
			relying, strings.Join(missing, ", ")))
	case now.Sub(oldest) > staleAfter:
		addWarn("crawler IP ranges", fmt.Sprintf(
			"synced range files are stale (oldest: %s, %d days) — %d crawler UA pattern(s) rely on them, and %s. Check the daemon's iprange sync against %s.",
			oldestID, days(oldest), relying, rangesStaleMeans, hub))
	default:
		// The files were written lately.  What they were written from may
		// still be old (see above).  The data in use is the synced copy or
		// the release's built-in one, whichever is the newer, so both have
		// to be past the limit for there to be something to say.
		docAt, dataAt := nginxconf.SyncedDocumentAt(), nginxconf.SnapshotDataAt()
		if !docAt.IsZero() && now.Sub(docAt) > staleAfter && now.Sub(dataAt) > staleAfter {
			addWarn("crawler IP ranges", fmt.Sprintf(
				"the range files were written %d day(s) ago, but from a document generated %d days ago — the pull keeps being handed an old copy, %d crawler UA pattern(s) rely on it, and %s. Check what answers at %s (a mirror or a cache in between), or import a current copy with `unmask update-iprange -file`.",
				days(oldest), days(docAt), relying, rangesStaleMeans, hub))
			return
		}
		addOK("crawler IP ranges", fmt.Sprintf(
			"%d preset(s) back %d range-verified crawler UA pattern(s); oldest sync %dd ago",
			len(need), relying, days(oldest)))
	}
}

// rangeGateNames: the gated names as doctor prints them, "<pattern>
// (<vendor>)".
func rangeGateNames(gates []nginxconf.UARangeGate) []string {
	out := make([]string, 0, len(gates))
	for _, g := range gates {
		out = append(out, g.Pattern+" ("+g.Vendor+")")
	}
	return out
}

// unrescuedCrawlers: the crawlers the UA filter has at normal checks and that
// pass from none of their vendor's addresses either, by their patterns, sorted.
func unrescuedCrawlers(n settings.Nginx) []string {
	home := nginxconf.PassingFromHome(n)
	var out []string
	for cat, entries := range classify.UpstreamRescueList() {
		for _, e := range entries {
			if _, published := nginxconf.UARangePresets[e.Pattern]; published && !home[e.Pattern] &&
				classify.ResolvePatternMode(cat, e.Pattern, n.SearchBots.UpstreamGroupMode, n.SearchBots.UpstreamPatternMode) == classify.GroupModeNone {
				out = append(out, e.Pattern)
			}
		}
	}
	sort.Strings(out)
	return out
}

// checkStoppedCrawlers: the crawlers with a published list that the UA filter
// stops.  A search engine among them is a warning: its genuine crawler is
// stopped with it, which up to v0.1.63 a list that is on prevented.
func checkStoppedCrawlers(s settings.Settings, addOK, addWarn func(t, m string)) {
	stops := nginxconf.BypassListStops(s.Nginx)
	if len(stops) == 0 {
		return
	}
	addOK("stopped crawlers", describeListStops(stops))
	if names, engines := nginxconf.StoppedNames(stops); engines > 0 {
		addWarn("stopped search engines", fmt.Sprintf(
			"%s: \"Stop\" on the UA filter tab stops the genuine crawler too, and the pages a search engine cannot read drop out of its results -- unless that is meant, set it to Pass or to Normal checks there",
			nginxconf.NameSome(names[:engines])))
	}
}

// describeListStops says what became of the published lists of the crawlers
// the UA filter stops: which rest, and who still passes from their addresses,
// and which stay on for a search engine and refuse the stopped alone.
func describeListStops(stops []nginxconf.ListStops) string {
	names := func(pats []string) string {
		out := make([]string, 0, len(pats))
		for _, p := range pats {
			out = append(out, classify.CrawlerNameFromPattern(p))
		}
		return nginxconf.NameSome(out)
	}
	said := make([]string, 0, len(stops))
	for _, st := range stops {
		switch {
		case !st.Rests:
			said = append(said, fmt.Sprintf("%s stays on for its search engine and does not let %s through", st.ID, names(st.Stopped)))
		case len(st.Held) > 0:
			said = append(said, fmt.Sprintf("%s rests for %s, and %s pass from its addresses by name", st.ID, names(st.Stopped), names(st.Held)))
		default:
			said = append(said, fmt.Sprintf("%s rests for %s", st.ID, names(st.Stopped)))
		}
	}
	return "the published address lists they come from: " + strings.Join(said, "; ")
}

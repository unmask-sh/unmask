package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The exempt paths are compiled once for a published snapshot, one list for
// each site a row names and one for all the others: the Host header names the
// site, so a list per host was one a stranger could have made at will.
func TestExemptPathsAreKeptPerNamedSite(t *testing.T) {
	h := newTestHandler(t)
	snap := &settings.Settings{}
	snap.Nginx.Geo.ExemptPaths = []settings.BypassPath{{Path: "^/feed"}, {Path: "^/atom", Site: "shop.example.com"}}
	snap.Nginx.Asn.ExemptPaths = []settings.BypassPath{{Path: "^/rss", Site: "news.example.com"}}

	a, b := h.exemptPathsFor(snap, "a.example.com"), h.exemptPathsFor(snap, "b.example.com")
	if len(a.geo) != 1 || len(a.asn) != 0 || &a.geo[0] != &b.geo[0] {
		t.Errorf("two sites no row names have a list each: %v, %v", a, b)
	}
	if shop := h.exemptPathsFor(snap, "shop.example.com"); len(shop.geo) != 2 || len(shop.asn) != 0 {
		t.Errorf("shop's lists: %v", shop)
	}
	if news := h.exemptPathsFor(snap, "news.example.com"); len(news.geo) != 1 || len(news.asn) != 1 {
		t.Errorf("news's lists: %v", news)
	}
	if n := len(exemptNow.Load().of); n != 3 {
		t.Errorf("%d lists are kept, want one for each of the two named sites and one for the others", n)
	}

	// A save publishes another snapshot.
	snap2 := &settings.Settings{}
	if d := h.exemptPathsFor(snap2, "shop.example.com"); len(d.geo) != 0 {
		t.Errorf("the lists of the settings before are answered: %v", d)
	}
}

// The addresses nothing is asked of are one table for every site, made again
// on a save and when the crawler ranges are loaded again: a pull was not seen
// until the next save.
func TestTheBypassAddressesFollowTheRanges(t *testing.T) {
	h := newTestHandler(t)
	snap := &settings.Settings{}
	snap.Nginx.BypassIPs = []string{"198.51.100.0/24"}

	first := h.challengeBypass(snap)
	if !first.Match("198.51.100.7") || first.Match("203.0.113.9") {
		t.Fatal("the table does not hold the operator's range")
	}
	if h.challengeBypass(snap) != first {
		t.Error("made again without a change")
	}
	nginxconf.Reload()
	if h.challengeBypass(snap) == first {
		t.Error("the ranges were loaded again and the table is the one from before")
	}
	if h.challengeBypass(&settings.Settings{}).Match("198.51.100.7") {
		t.Error("a save took the range out, and the table still holds it")
	}
}

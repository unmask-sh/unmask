package handlers

import (
	"slices"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// bypassListState is what the whitelist-IP tab says beside a published list
// whose checkbox is not the whole answer: a crawler of it is stopped on the
// UA-filter tab (nginxconf/bypass_lists.go), or it was turned off and nginx has
// not been reloaded since (nginxconf/bypass_hold.go).
type bypassListState struct {
	Rests   bool   // on, and its addresses pass nobody
	Stopped string // the stopped crawlers of it, by name; "" where there are none
	Held    string // where it rests, the crawlers that pass by name and address
	Auto    bool   // the UA filter turned it on: the row keeps its tick and its opt-out
	Kept    bool   // off, or resting, and its addresses pass until nginx is reloaded
}

// bypassListStates: the lists there is something to say about, by id.
func bypassListStates(s settings.Settings) map[string]bypassListState {
	out := map[string]bypassListState{}
	for _, st := range nginxconf.BypassListStops(s.Nginx) {
		out[st.ID] = bypassListState{Rests: st.Rests, Auto: st.Auto, Stopped: crawlerNames(st.Stopped), Held: crawlerNames(st.Held)}
	}
	for _, id := range nginxconf.HeldBypassLists(s) {
		st := out[id]
		st.Kept = true
		out[id] = st
	}
	return out
}

// crawlerNames: the display names of the crawlers the patterns name, each once.
func crawlerNames(patterns []string) string {
	names := make([]string, 0, len(patterns))
	for _, p := range patterns {
		if name := classify.CrawlerNameFromPattern(p); !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	return strings.Join(names, ", ")
}

// uagate.go: crawler-list names that count only from their vendor's
// published addresses -- and count there for a name, no more.
//
// A range preset (iprange.go, uarange.go) answers "is this Googlebot?" with
// the address alone: inside the vendor's ranges every request passes,
// whatever it calls itself, past every axis.  That is right for a crawler --
// nobody else can send from Google's crawler ranges -- and wrong for a
// service whose addresses carry what its customers wrote.  A Datadog
// Synthetics test leaves Datadog's managed locations with the method,
// headers and body its author chose, for the URL its author chose, and
// anyone with a Datadog account can write one.  Bypassing those addresses
// would hand every such account what a trusted address gets.
//
// The name alone is no better.  A browser test's User-Agent is a browser's
// with "DatadogSynthetics" appended, the crawler list carries the word among
// its monitors, and a bot that sent it took pages with no challenge.
//
// So the two are held together, the way the notification-preview rescue
// holds a name to a TLS stack and the link-preview check holds one to a
// network (previewverify.go).  A gated name gets the name-only rescue
// ($is_search_bot: the global posture, on a GET or HEAD, counted by the
// name-only budget) when the request also comes from the vendor's list, and
// nothing when it does not.  No request passes that did not pass before;
// what stops passing is the name from everywhere else.
//
// The native render draws it.  The forward-auth path is frozen and does not
// read this table: there the name passes as any monitor's does.
package nginxconf

import (
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// UARangeGate: one crawler-list pattern and the address lists its name is
// held to.
type UARangeGate struct {
	Pattern string   // the upstream `pattern`, byte for byte (uagate_test.go pins it against the snapshot)
	Token   string   // the UA map's value: the pattern's id in the pair map's keys
	Groups  []string // BypassIPGroups ids; the name counts from the union of their prefixes
	Vendor  string   // for the settings page
}

// UARangeGates: the gated names, in UA-map order.  A pattern is here or in
// UARangePresets, never both: there the addresses pass on their own, here
// they only back the name.
var UARangeGates = []UARangeGate{
	// Browser tests only: an API test's default User-Agent is
	// "Datadog/Synthetics", which the crawler list does not carry, so it is
	// judged like any client, as before.  A test from a private location
	// leaves from the operator's own network, which is theirs to put in the
	// bypass list.
	{Pattern: `DatadogSynthetics`, Token: "datadog", Groups: []string{"datadog-synthetics"}, Vendor: "Datadog"},
}

// RangeGatesConfigured: the gates this configuration asks for, whatever the
// age of the address data -- the standing policy is on, the UA filter passes
// the name (a name set to normal checks or stopped has no rescue to narrow),
// and every list the name is held to is loaded.  Doctor reads it: these are
// the lists whose age matters.
func RangeGatesConfigured(n settings.Nginx) []UARangeGate {
	sb := n.SearchBots
	if !sb.RangeVerificationRequired() {
		return nil
	}
	cats := patternCategories()
	var out []UARangeGate
	for _, g := range UARangeGates {
		cat, known := cats[g.Pattern]
		if !known || classify.ResolvePatternMode(cat, g.Pattern, sb.UpstreamGroupMode, sb.UpstreamPatternMode) != classify.GroupModeWhite {
			continue
		}
		loaded := len(g.Groups) > 0
		for _, id := range g.Groups {
			if grp := bypassIPGroupByID(id); grp == nil || grp.PrefixCount() == 0 {
				loaded = false
			}
		}
		if loaded {
			out = append(out, g)
		}
	}
	return out
}

// RangeGatedUA: the gates in force.  They stand down on address data past
// the ceiling the auto-from-UA rule keeps (AutoBypassMaxSnapshotAge), for the
// reason it gives: an install judging a genuine sender by a months-old list
// challenges the vendor's newest addresses.  The name then passes as it did
// before the gate, and doctor says so (RangeGateSuspended).
func RangeGatedUA(n settings.Nginx) []UARangeGate {
	if !snapshotFreshEnough(snapshotDataAtFn(), time.Now()) {
		return nil
	}
	return RangeGatesConfigured(n)
}

// RangeGateSuspended reports the gates this configuration asks for that are
// standing down because the address data is past the ceiling, and that
// data's date.
func RangeGateSuspended(n settings.Nginx) (gates []UARangeGate, dataAt time.Time, suspended bool) {
	dataAt = snapshotDataAtFn()
	if snapshotFreshEnough(dataAt, time.Now()) {
		return nil, dataAt, false
	}
	gates = RangeGatesConfigured(n)
	return gates, dataAt, len(gates) > 0
}

// RangeGateFor: the gate that knows pattern, or nil.
func RangeGateFor(pattern string) *UARangeGate {
	for i := range UARangeGates {
		if UARangeGates[i].Pattern == pattern {
			return &UARangeGates[i]
		}
	}
	return nil
}

// uaGateRE: the gated patterns compiled once, the way nginx's "~*" map reads
// them (classify.MatchExpr inside a case-insensitive match).
var uaGateRE = func() map[string]*regexp.Regexp {
	out := make(map[string]*regexp.Regexp, len(UARangeGates))
	for _, g := range UARangeGates {
		if re, err := regexp.Compile(`(?i)(?:` + classify.MatchExpr(g.Pattern) + `)`); err == nil {
			out[g.Pattern] = re
		}
	}
	return out
}()

// rangeGatesHolding: the gates in force whose name ua wears.
func rangeGatesHolding(n settings.Nginx, ua string) []UARangeGate {
	var out []UARangeGate
	for _, g := range RangeGatedUA(n) {
		if re := uaGateRE[g.Pattern]; re != nil && re.MatchString(ua) {
			out = append(out, g)
		}
	}
	return out
}

// RangeGateHolds reports whether ua wears a name a gate in force holds to
// its vendor's addresses.
func RangeGateHolds(n settings.Nginx, ua string) bool {
	return len(rangeGatesHolding(n, ua)) > 0
}

// RangeGateOffAddress reports whether ua wears a name a gate in force holds
// to its vendor's addresses while ip is not one of them.  The honeypot ban
// asks: worn from anywhere else the name is not the vendor's, and buys no
// crawler's exemption from the trap.  The lists are the ones loaded, which
// the rendered geo block was drawn from.  An address that does not parse is
// on no list.
func RangeGateOffAddress(n settings.Nginx, ua, ip string) bool {
	gates := rangeGatesHolding(n, ua)
	if len(gates) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return true
	}
	for _, g := range gates {
		ids := append([]string(nil), g.Groups...)
		sort.Strings(ids)
		if crawlerRangeIndex(crawlerRangeSet{ids: ids, key: strings.Join(ids, ",")}).contains(addr) {
			return false
		}
	}
	return true
}

// RangeGateRender: the maps http.inc draws for the gates in force.
type RangeGateRender struct {
	Nets  []RangeGateNet // geo: prefix -> the id of the list it is on
	UAs   []RangeGateUA  // map $http_user_agent -> token, in UARangeGates order
	Pairs []string       // "<token>:<list id>" keys of the pair map
}

// RangeGateNet: one line of the geo block.
type RangeGateNet struct {
	Prefix string
	ID     string
}

// RangeGateUA: one entry of the UA map.
type RangeGateUA struct {
	Pattern string
	Token   string
}

// rangeGate builds the render for the gates in force whose name is on the
// upstream whitelist being rendered, and returns that whitelist without
// them: a gated name is passed by the pair map, never by the plain list.
// nil when no gate applies.
func rangeGate(n settings.Nginx, white []string) (*RangeGateRender, []string) {
	gates := RangeGatedUA(n)
	if len(gates) == 0 {
		return nil, white
	}
	onList := make(map[string]bool, len(white))
	for _, p := range white {
		onList[p] = true
	}
	var rg RangeGateRender
	gated := map[string]bool{}
	ids := map[string]bool{}
	for _, g := range gates {
		if !onList[g.Pattern] {
			continue
		}
		gated[g.Pattern] = true
		rg.UAs = append(rg.UAs, RangeGateUA{Pattern: g.Pattern, Token: g.Token})
		for _, id := range g.Groups {
			ids[id] = true
			rg.Pairs = append(rg.Pairs, g.Token+":"+id)
		}
	}
	if len(rg.UAs) == 0 {
		return nil, white
	}
	// The lists in a fixed order, each prefix once: nginx warns of a
	// network a geo block names twice, and the render diff must not move.
	order := make([]string, 0, len(ids))
	for id := range ids {
		order = append(order, id)
	}
	sort.Strings(order)
	seen := map[string]bool{}
	for _, id := range order {
		grp := bypassIPGroupByID(id)
		if grp == nil {
			continue
		}
		for _, p := range grp.Prefixes() {
			if seen[p] {
				continue
			}
			seen[p] = true
			rg.Nets = append(rg.Nets, RangeGateNet{Prefix: p, ID: id})
		}
	}
	rest := make([]string, 0, len(white))
	for _, p := range white {
		if !gated[p] {
			rest = append(rest, p)
		}
	}
	return &rg, rest
}

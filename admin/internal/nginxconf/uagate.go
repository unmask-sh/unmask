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
// would hand every such account what a trusted address gets.  An uptime
// check, a site audit and an agent sent to use a site for someone are the
// same: the vendor's address says whose machine it is, not whose request.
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
// A list several crawlers share, one of them stopped, is held the same way: the
// addresses no longer pass on their own, and the crawlers that are not stopped
// pass by name and address (bypass_lists.go).
//
// The native render draws it.
package nginxconf

import (
	"net/netip"
	"regexp"
	"strings"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// UARangeGate: one crawler-list pattern and the address lists its name is
// held to.
type UARangeGate struct {
	Pattern string   // the upstream `pattern`, byte for byte (uagate_test.go pins it against the snapshot)
	Token   string   // the UA map's value, and the end of the geo block's variable
	Groups  []string // BypassIPGroups ids; the name counts from the union of their prefixes
	Vendor  string   // for the settings page
	// Unlisted: the UA filter has the crawler at normal checks, so the plain
	// list does not name it, and the gate passes it all the same -- in place
	// of a list that passed its addresses until another crawler of the list
	// was stopped.
	Unlisted bool
}

// UARangeGates: the gated names, in UA-map order.  A pattern is here or in
// UARangePresets, never both: there the addresses pass on their own, here
// they only back the name.  (Until a crawler of its list is stopped: then a
// name of UARangePresets is gated too, RangeGatesConfigured.)
var UARangeGates = []UARangeGate{
	// Browser tests only: an API test's default User-Agent is
	// "Datadog/Synthetics", which the crawler list does not carry, so it is
	// judged like any client, as before.  A test from a private location
	// leaves from the operator's own network, which is theirs to put in the
	// bypass list.
	{Pattern: `DatadogSynthetics`, Token: "datadog", Groups: []string{"datadog-synthetics"}, Vendor: "Datadog"},
	// AhrefsBot is Ahrefs' own crawler, but it shares its addresses with
	// AhrefsSiteAudit, which crawls the site a customer names.
	{Pattern: `Ahrefs(Bot|SiteAudit)`, Token: "ahrefs", Groups: []string{"ahrefs"}, Vendor: "Ahrefs"},
	{Pattern: `UptimeRobot`, Token: "uptimerobot", Groups: []string{"uptimerobot"}, Vendor: "UptimeRobot"},
	{Pattern: `[pP]ingdom`, Token: "pingdom", Groups: []string{"pingdom"}, Vendor: "Pingdom"},
	// Google says to let this one by without a challenge where the name and
	// the address agree, forms it sends included.  Here the pair passes what
	// a crawler's name does, a GET or HEAD: a POST from it meets what a
	// visitor's does, unless the operator turns the list on as a preset.
	{Pattern: `Google-Agent`, Token: "google_agent", Groups: []string{"google-agent"}, Vendor: "Google"},
}

// RangeGatesConfigured: the gates this configuration asks for.  Those of
// UARangeGates -- the standing policy is on, the UA filter passes the name (a
// name set to normal checks or stopped has no rescue to narrow), and every
// list the name is held to is loaded -- and after them the crawlers whose list
// rests because another crawler of it is stopped (bypassLists.held).  Doctor
// reads it: these are lists whose age matters.
func RangeGatesConfigured(n settings.Nginx) []UARangeGate {
	return append(standingGates(n), bypassListsOf(n).held...)
}

// standingGates: the ones of UARangeGates.
func standingGates(n settings.Nginx) []UARangeGate {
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

// RangeGatedUA: the gates in force -- the ones configured, on address data
// that carries a date (addressDataDated).  Its age is not asked, as for the
// range presets (autobypass.go): a list that has stopped refreshing misses
// the addresses its vendor added since, and a request with the name from one
// of those is judged like any other client until the list catches up.
// Doctor warns once the data is more than 30 days old.  Until 0.1.63 the
// gates stood down past 30 days, and the name passed from any address again.
func RangeGatedUA(n settings.Nginx) []UARangeGate {
	if !addressDataDated() {
		return nil
	}
	return RangeGatesConfigured(n)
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
		if re := listCrawlerRE()[g.Pattern]; re != nil && re.MatchString(ua) {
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
		if publishedIndex(g.Groups).contains(addr) {
			return false
		}
	}
	return true
}

// RangeGateRender: one gate in force as http.inc draws it -- an entry of the
// UA map for each name, a geo block of its lists, and an entry of the map that
// reads the one by the other.  The names of one list share a gate.
//
// A block to a gate and not one for all of them: a geo block has one value
// for an address, the narrowest prefix's, so an address two vendors list --
// a cloud address one gave up and has not taken off its page -- would count
// for one of them, and the other's requests from it be challenged.
type RangeGateRender struct {
	Patterns []string
	Token    string
	Nets     []string // the prefixes of its lists, each once
}

// rangeGate builds the render for the gates in force whose name is on the
// upstream whitelist being rendered, in their order, and returns that
// whitelist without them: a gated name is passed by its gate, never by the
// plain list.  Empty when no gate applies.
func rangeGate(n settings.Nginx, white []string) ([]RangeGateRender, []string) {
	onList := make(map[string]bool, len(white))
	for _, p := range white {
		onList[p] = true
	}
	var out []RangeGateRender
	gated := map[string]bool{}
	byToken := map[string]int{}
	for _, g := range RangeGatedUA(n) {
		if !onList[g.Pattern] && !g.Unlisted {
			continue
		}
		gated[g.Pattern] = true
		if i, ok := byToken[g.Token]; ok {
			out[i].Patterns = append(out[i].Patterns, g.Pattern)
			continue
		}
		byToken[g.Token] = len(out)
		// Each prefix once: nginx warns of a network a geo block names twice.
		var nets []string
		seen := map[string]bool{}
		for _, id := range g.Groups {
			grp := bypassIPGroupByID(id)
			if grp == nil {
				continue
			}
			for _, p := range grp.Prefixes() {
				if !seen[p] {
					seen[p] = true
					nets = append(nets, p)
				}
			}
		}
		out = append(out, RangeGateRender{Patterns: []string{g.Pattern}, Token: g.Token, Nets: nets})
	}
	if len(out) == 0 {
		return nil, white
	}
	rest := make([]string, 0, len(white))
	for _, p := range white {
		if !gated[p] {
			rest = append(rest, p)
		}
	}
	return out, rest
}

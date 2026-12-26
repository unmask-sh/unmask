// Package cloudherd finds the crawler that goes by a browser's name and comes
// from a cloud, a new address with every few requests.  Nothing about one of
// its requests says so: the User-Agent is a current browser's, the script runs
// and the proof of work is solved, and no address asks often enough to meet a
// limit.  What gives it away is the herd: one browser, by its User-Agent, from
// dozens of a provider's addresses within a day, and hardly any of them sent
// by a search engine or another site, the way people arrive.
//
// People come from these networks as well -- a company's web gateway or its
// remote desktops may be in a cloud -- and a rule against a whole provider
// stands in the way of all of them.  A herd is one browser at one provider,
// and people keep theirs from being one: they search, and they follow links.
//
// The Watch only tells.  What a herd is asked for, and whom the rule leaves
// alone, is the caller's (handlers/cloud_herd.go).
package cloudherd

import (
	"container/list"
	"hash/maphash"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// A herd is found when a provider's addresses came with one User-Agent within
// Window, and at most FoundPercent of them were sent from outside, or would be
// with FoundMargin more: of MinAddresses none, of 100 two, of 200 seven.  The
// margin is for people.  Some of them come from outside, and not evenly: the
// share is looked at with every visit, and by chance alone a day's few dozen
// are short of it now and then.
//
// It stays one for Hold after that was last so, for a crawler that rests over a
// weekend -- or until more than FreedPercent of them come from outside: then
// people use that browser there too.  When fewer than MinAddresses came, that
// is FreedPercent of MinAddresses.
const (
	Window       = 24 * time.Hour
	FoundPercent = 5
	FoundMargin  = 3
	MinAddresses = FoundMargin * 100 / FoundPercent
	FreedPercent = 20
	Hold         = 7 * 24 * time.Hour
)

// IPv6Bits is the length of the IPv6 network that counts as one address
// (network).
const IPv6Bits = 64

// MaxUA is the longest User-Agent looked at, in bytes.  A browser's is under
// half of it.
const MaxUA = 512

// The bounds of what is kept in memory.  Full, the visitor not seen for the
// longest goes, so that a site busy enough to fill it looks back over less
// than a day; and the herd not met for the longest.  There is room for more
// herds than the visitors that are kept can make: one that goes is not found
// again by the next of its visitors.
const (
	maxVisitors = 32768
	maxHerds    = 1024
	maxASNs     = 16 // of one herd: a provider announces its cloud under a few
)

// Visit is one page asked for from a provider's network.
type Visit struct {
	Provider string     // the provider's id in the settings' catalog
	ASN      uint       // the network's AS number, one of the provider's
	UA       string     // the User-Agent as sent
	Addr     netip.Addr // the visitor's address
	Outside  bool       // sent by a search engine or another site
}

// Herd is one that was found, with the count of when it was last met and the
// AS numbers it has come from.
type Herd struct {
	Provider  string    `json:"provider"`
	ASNs      []uint    `json:"as_numbers"`
	UA        string    `json:"user_agent"`
	Since     time.Time `json:"since"`
	LastMet   time.Time `json:"last_met"`
	Addresses int       `json:"addresses"`
	Outside   int       `json:"from_outside"`
}

// groupKey names one browser at one provider.  The User-Agent is hashed: a
// day's visitors may bring thousands that nobody meets again, each as long as
// the client likes.
type groupKey struct {
	provider string
	ua       uint64
}

// visitorKey is one address of a group; an IPv6 one stands for its network
// (network).
type visitorKey struct {
	group groupKey
	addr  netip.Addr
}

type visitor struct {
	key     visitorKey
	seen    time.Time
	outside bool // on any of its visits since it was first seen
}

// count is what the group's visitors come to.
type count struct {
	addresses, outside int
	asns               []uint // the networks they came from since the first of them (withASN)
}

// Watch counts the visitors of a day and remembers the herds among them.  The
// zero value is not ready (New); a nil one sees nothing and holds nothing.
type Watch struct {
	seed maphash.Seed

	mu       sync.Mutex
	visitors map[visitorKey]*list.Element // of order
	order    *list.List                   // of *visitor, the one not seen for the longest first
	groups   map[groupKey]*count
	herds    map[groupKey]*Herd
	max      int // maxVisitors, less in a test

	// What Save has to write: the herds are others than in the file, or are
	// the same and were met since.
	changed, met bool
	saved        time.Time
}

// New returns a Watch that has seen nobody.
func New() *Watch {
	return &Watch{
		seed:     maphash.MakeSeed(),
		visitors: map[visitorKey]*list.Element{},
		order:    list.New(),
		groups:   map[groupKey]*count{},
		herds:    map[groupKey]*Herd{},
		max:      maxVisitors,
	}
}

func (w *Watch) group(provider, ua string) groupKey {
	return groupKey{provider: provider, ua: maphash.String(w.seed, ua)}
}

// See counts a visit and reports whether it is of a herd; found is the herd
// when this is the visit it was found by.
func (w *Watch) See(v Visit, now time.Time) (found *Herd, in bool) {
	if w == nil || v.Provider == "" || !usableUA(v.UA) || !v.Addr.IsValid() {
		return nil, false
	}
	g := w.group(v.Provider, v.UA)
	w.mu.Lock()
	defer w.mu.Unlock()
	n := w.count(visitorKey{group: g, addr: network(v.Addr)}, v.ASN, v.Outside, now)
	h := w.herd(g, now)
	switch {
	case (n.outside+FoundMargin)*100 <= n.addresses*FoundPercent:
		isNew := h == nil
		if isNew {
			w.room()
			h = &Herd{Provider: v.Provider, ASNs: n.asns, UA: v.UA, Since: now}
			w.herds[g], w.changed = h, true
		}
		h.LastMet, h.Addresses, h.Outside = now, n.addresses, n.outside
		w.met = true
		if isNew {
			is := *h
			found = &is
		}
	case h != nil && n.outside*100 > max(n.addresses, MinAddresses)*FreedPercent:
		delete(w.herds, g)
		h, w.changed = nil, true
	}
	if h != nil {
		if asns := withASN(h.ASNs, v.ASN); len(asns) != len(h.ASNs) {
			h.ASNs, w.changed = asns, true
		}
	}
	return found, h != nil
}

// withASN is the list with one AS number more, in order; the list as it is for
// one it has, or that there is no room for.  A longer one is made anew: the
// one before may be in other hands (Herds, count).
func withASN(asns []uint, asn uint) []uint {
	at, has := slices.BinarySearch(asns, asn)
	if has || asn == 0 || len(asns) >= maxASNs {
		return asns
	}
	return slices.Insert(slices.Clone(asns), at, asn)
}

// usableUA: one that can be told apart, kept in the file and shown.
func usableUA(ua string) bool {
	return ua != "" && len(ua) <= MaxUA && utf8.ValidString(ua)
}

// Holds reports whether the provider's visitors with this User-Agent are a
// herd, and counts nothing.
func (w *Watch) Holds(provider, ua string, now time.Time) bool {
	if w == nil || !usableUA(ua) {
		return false
	}
	g := w.group(provider, ua)
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.herd(g, now) != nil
}

// Herds lists the herds, the one found last first.
func (w *Watch) Herds(now time.Time) []Herd {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.list(now)
}

func (w *Watch) list(now time.Time) []Herd {
	out := make([]Herd, 0, len(w.herds))
	for g := range w.herds {
		if h := w.herd(g, now); h != nil {
			out = append(out, *h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case !a.Since.Equal(b.Since):
			return a.Since.After(b.Since)
		case a.Provider != b.Provider:
			return a.Provider < b.Provider
		}
		return a.UA < b.UA
	})
	return out
}

// herd is the group's, or nil: it has none, or one not met for Hold, which
// ends here.
func (w *Watch) herd(g groupKey, now time.Time) *Herd {
	h := w.herds[g]
	if h != nil && now.Sub(h.LastMet) > Hold {
		delete(w.herds, g)
		w.changed = true
		return nil
	}
	return h
}

// room makes way for one more herd.
func (w *Watch) room() {
	for len(w.herds) >= maxHerds {
		var last groupKey
		var at time.Time
		for g, h := range w.herds {
			if at.IsZero() || h.LastMet.Before(at) {
				last, at = g, h.LastMet
			}
		}
		delete(w.herds, last)
	}
}

// count notes the visitor as seen now and returns the count of its group,
// with whoever was last seen before the window taken out.
func (w *Watch) count(k visitorKey, asn uint, outside bool, now time.Time) count {
	for e := w.order.Front(); e != nil && now.Sub(e.Value.(*visitor).seen) > Window; e = w.order.Front() {
		w.drop(e)
	}
	n := w.groups[k.group]
	if n == nil {
		n = &count{}
		w.groups[k.group] = n
	}
	var v *visitor
	if e := w.visitors[k]; e != nil {
		v = e.Value.(*visitor)
		w.order.MoveToBack(e)
	} else {
		v = &visitor{key: k}
		w.visitors[k] = w.order.PushBack(v)
		n.addresses++
	}
	v.seen = now
	if outside && !v.outside {
		v.outside = true
		n.outside++
	}
	n.asns = withASN(n.asns, asn)
	for w.order.Len() > w.max {
		w.drop(w.order.Front())
	}
	return *n
}

func (w *Watch) drop(e *list.Element) {
	v := w.order.Remove(e).(*visitor)
	delete(w.visitors, v.key)
	n := w.groups[v.key.group]
	n.addresses--
	if v.outside {
		n.outside--
	}
	if n.addresses == 0 {
		delete(w.groups, v.key.group)
	}
}

// network is what counts as one address: an IPv4 address, or an IPv6 /64, which
// is one machine's as a rule.  It is what a pass is good for as well: whoever
// moves on to the next has to solve the page again.
func network(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a
	}
	p, err := a.Prefix(IPv6Bits)
	if err != nil {
		return a
	}
	return p.Addr()
}

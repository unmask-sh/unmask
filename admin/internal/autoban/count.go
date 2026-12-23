package autoban

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The rules the daemon feeds itself: each names its section under auto_ban
// in the settings, and the source of its bans.
//
// probe_api -- calls to the challenge page's own endpoints (the answer, the
// beacon) that no page of it sends.  The daemon counts a call it refused on
// a ground a working page does not give it: a body that is not the page's
// JSON or is larger than anything the page collects, a page token that is
// missing, forged, run out or another client's, an answer with nothing in
// it, a beacon for a phase the page has none for.  It does not count a
// wrong answer, a low score or an answer given too soon -- those are what a
// person gets -- nor a call the budget refused, nor a beacon under a token
// that has run out (a page left open goes on sending them), nor a call
// another site's page can make a visitor's browser send: a form-safe POST
// and a browser's cross-site request are refused before anything is
// counted, and nothing the question's endpoint refuses is counted at all,
// since an <img> on anyone's page is enough to have a browser send that
// GET.  What is left is a script feeling its way around the endpoints,
// which is how one written against the page starts.
//
// pass_no_page -- proof-of-work passes that reach the daemon with no sign of
// the challenge page behind them.  The page mints the pass itself, so what
// the daemon sees of a solve is what the page does next: its report (the
// pass beacon) and its call for the roaming credential (/api/bvj), both
// POSTs from the page's script, which a browser marks with an Origin or a
// Referer, and the request it moves on with, of which a browser says that a
// page sent it.  A pass is counted when, a few seconds after the daemon
// first saw it with no such mark, nothing carrying one has come for it: the
// report and the call came bare, or neither was made -- the pass turned up
// in the access log, on a request that said nothing of a page, and nowhere
// else.  A browser's pass arrives without the report too often for the
// report alone to decide anything (a beacon is the request a browser, an
// extension or a network is readiest to drop); a pass with no marked request
// at all is what a program that computes the answer itself leaves.  Only a pass
// solved within the last minutes is looked at, by the issue time it carries
// -- an old pass seen again says nothing of how it was made -- and only the
// page-minted kind: a pass the daemon issued for a CAPTCHA answer had a
// page token behind it.
//
// pass_rate -- passes of any kind, solved within the last minutes, counted
// per client whatever came with them.  One browser solves once per site for
// as long as its pass lasts; a client that solves over and over is asking
// for a new pass per page, or is many people behind one address.  The pass
// budget (rate_limit.pass_budget) counts the same passes over a day; this
// is the short window, for the client that stays under the day's number.
//
// What none of them is: a wall.  The page's code is public, and a program
// written against a rule adds a header, sends the report, or slows down.
// pass_no_page and probe_api find the program that was written before its
// author read this file, and say so in the list; pass_rate bounds what one
// client takes however it is written, at the price of naming a large office
// that arrives together.  Each is off until its mode says otherwise, and
// observing is the step to take first.
const (
	ProbeAPIID   = "probe_api"
	PassNoPageID = "pass_no_page"
	PassRateID   = "pass_rate"
)

// Counter is a rule that names a client once it has counted so many of one
// thing inside a window (settings.AutoBanCountConfig): the shape of the
// rules above, which differ in what the daemon tells them of.  A client is
// what the engine hands it: an address and a fingerprint, or the address
// alone (the rule's key); an IPv6 address is taken by its /64 (probeAddr).
//
// The count is the daemon's own and kept in memory: a restart forgets it,
// which errs towards the client.
type Counter struct {
	id     string
	cfg    func() settings.AutoBanCountConfig
	bounds settings.AutoBanCountBounds
	// what: the thing counted, as a ban's reason words it.
	what string
	// maxClients / maxItems: countClientsMax and countItemsMax (smaller in a
	// test).
	maxClients, maxItems int

	clients map[string]*countClient
	// held: the things kept over every client (the sum of their sets).
	held    int
	sweptAt time.Time
	// seq numbers a thing told without a name, so each is one of its own.
	seq uint64
}

// countClient is one client's window.
type countClient struct {
	// items: the things counted, by the hash of their name, each with when
	// it was first told (unix seconds).  Never more than the rule's number:
	// at that the client is named and the set starts over.
	items map[uint64]int64
	// samples: what a finding shows of them (countSamples at most, each
	// once).
	samples []string
	last    int64
	// quietUntil: the client was named, and is not counted again before
	// this (Rule.Quiet).
	quietUntil int64
}

const (
	// countClientsMax bounds the clients a rule counts at once, and
	// countItemsMax the things kept over all of them -- a client's set is as
	// large as the number set, which goes to 500.  Past either a tenth of
	// the table is let go (makeRoom).
	countClientsMax = 50000
	countItemsMax   = 500000
	// countSamples is how many samples a finding shows, and countSampleMax
	// how long one may be: they are the daemon's own words (an endpoint and
	// a ground of refusal), never the client's.
	countSamples   = 5
	countSampleMax = 64
)

// NewProbeAPI, NewPassNoPage and NewPassRate build the three rules over
// their live settings.
func NewProbeAPI(cfg func() settings.AutoBanCountConfig) *Counter {
	return newCounter(ProbeAPIID, cfg, settings.AutoBanProbeAPIBounds,
		"calls to the challenge page's endpoints that no page sends")
}

func NewPassNoPage(cfg func() settings.AutoBanCountConfig) *Counter {
	return newCounter(PassNoPageID, cfg, settings.AutoBanPassNoPageBounds,
		"proof-of-work passes with no sign of the challenge page")
}

func NewPassRate(cfg func() settings.AutoBanCountConfig) *Counter {
	return newCounter(PassRateID, cfg, settings.AutoBanPassRateBounds, "challenge passes")
}

func newCounter(id string, cfg func() settings.AutoBanCountConfig, b settings.AutoBanCountBounds, what string) *Counter {
	return &Counter{id: id, cfg: cfg, bounds: b, what: what, maxClients: countClientsMax, maxItems: countItemsMax}
}

func (p *Counter) ID() string { return p.id }

func (p *Counter) Policy() Policy { return PolicyOf(p.cfg().AutoBanRule) }

func (p *Counter) Reset() { p.clients, p.held, p.sweptAt = nil, 0, time.Time{} }

func (p *Counter) Quiet(c Client, until time.Time) {
	if cl := p.clients[countKey(c.IP, c.JA4)]; cl != nil {
		cl.quietUntil = until.Unix()
	}
}

// countKey is the client a rule counts for: the address (an IPv6 one's /64)
// with the fingerprint, or alone when the rule goes by it.
func countKey(ip, ja4 string) string { return probeAddr(ip) + "|" + ja4 }

// makeRoom lets go of a share of a full table, as the probe rule's does:
// what the window has passed first, then the clients with the fewest things
// counted -- the furthest from the number -- with a client named within its
// ban's time last, so it is not named again.
func (p *Counter) makeRoom(ts, horizon int64) {
	for k, c := range p.clients {
		if c.last < horizon && c.quietUntil < ts {
			p.held -= len(c.items)
			delete(p.clients, k)
			continue
		}
		p.expire(c, horizon)
	}
	clients, items := evict.Target(p.maxClients), evict.Target(p.maxItems)
	evict.Until(p.clients, func(a, b *countClient) bool {
		if qa, qb := a.quietUntil > ts, b.quietUntil > ts; qa != qb {
			return qb
		}
		if len(a.items) != len(b.items) {
			return len(a.items) < len(b.items)
		}
		return a.last < b.last
	}, func() bool {
		return len(p.clients) <= clients && p.held <= items
	}, func(_ string, c *countClient) {
		p.held -= len(c.items)
	})
}

// expire drops what the window has passed from c's set, and the samples
// with the last of it.
func (p *Counter) expire(c *countClient, horizon int64) {
	for h, at := range c.items {
		if at < horizon {
			delete(c.items, h)
			p.held--
		}
	}
	if len(c.items) == 0 {
		c.samples = nil
	}
}

func (p *Counter) Count(c Client, item, sample string, now time.Time) *Finding {
	if c.IP == "" {
		return nil
	}
	cfg := p.cfg()
	need := cfg.ResolvedCount(p.bounds)
	window := time.Duration(cfg.ResolvedWindowMinutes(p.bounds)) * time.Minute
	ts, horizon := now.Unix(), now.Add(-window).Unix()

	if p.clients == nil {
		p.clients, p.held, p.sweptAt = map[string]*countClient{}, 0, now
	} else if len(p.clients) >= p.maxClients || p.held >= p.maxItems {
		p.makeRoom(ts, horizon)
		p.sweptAt = now
	} else if now.Sub(p.sweptAt) > time.Minute {
		for k, cl := range p.clients {
			if cl.last < horizon && cl.quietUntil < ts {
				p.held -= len(cl.items)
				delete(p.clients, k)
			}
		}
		p.sweptAt = now
	}
	// The key is kept, so it is built anew: nothing of the request that
	// named the client stays alive through it.
	key := strings.Clone(countKey(c.IP, c.JA4))
	cl := p.clients[key]
	if cl == nil {
		cl = &countClient{items: map[uint64]int64{}}
		p.clients[key] = cl
	}
	cl.last = ts
	if cl.quietUntil > ts {
		return nil
	}
	p.expire(cl, horizon)

	var h uint64
	if item == "" {
		p.seq++
		h = p.seq
	} else {
		f := fnv.New64a()
		f.Write([]byte(item))
		h = f.Sum64()
	}
	// A thing is counted from when it was first told: told again -- a pass
	// has more than one trace -- it is the same thing at the same time.
	if _, seen := cl.items[h]; !seen {
		cl.items[h] = ts
		p.held++
	}
	if sample != "" && len(cl.samples) < countSamples {
		if len(sample) > countSampleMax {
			sample = sample[:countSampleMax]
		}
		known := false
		for _, s := range cl.samples {
			if s == sample {
				known = true
				break
			}
		}
		if !known {
			cl.samples = append(cl.samples, strings.Clone(sample))
		}
	}
	if len(cl.items) < need {
		return nil
	}
	n := len(cl.items)
	p.held -= n
	samples := append([]string(nil), cl.samples...)
	sort.Strings(samples)
	cl.items, cl.samples = map[uint64]int64{}, nil
	head := fmt.Sprintf("%d %s in %d min", n, p.what, int(window/time.Minute))
	if c.Site != "" {
		head += " on " + c.Site
	}
	return &Finding{Count: n, Window: window, Samples: samples, Reason: reasonWith(head, samples)}
}

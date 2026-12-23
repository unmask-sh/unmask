package autoban

import (
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Probe4xxID names the probe rule: auto_ban.probe_4xx in the settings, and
// the source of its bans.
const Probe4xxID = "probe_4xx"

// Probe4xx is the rule for a client working through a list of paths: it
// counts, per client, the different paths the site answered 4xx for inside
// a window, and names the client when they reach the number set.  A client
// is what the engine hands it: an address and a fingerprint, or the address
// alone (the rule's key); an IPv6 address is taken by its /64 (probeAddr).
//
// What it counts, and why each of the exceptions:
//
//   - A request the site answered -- the line's why= names what let it
//     through.  One unmask answered itself (the challenge page, a ban, a rate
//     limit: why= is empty) is not counted: a client without a pass is shown
//     the challenge on every gated path, and its 403s say nothing of what it
//     asked for.  So the clients this rule can name are the ones that reached
//     the site: a pass holder, a request in a location with no gate, one the
//     site's own configuration answered ahead of the gate (a `return 404`, a
//     `deny`).
//   - Not what the operator exempted or the configuration verified: a bypass
//     address (the crawlers checked by their vendor's ranges among them), a
//     bypass path, a verified signature or token, a link preview checked by
//     its network.  Nor a site in monitor mode, where nothing is enforced,
//     nor a request replayed while the daemon was down.  On a location with
//     no gate the line's why= is nogate for every request without a pass,
//     so the bypass, the preview and the crawler's name are read off the
//     line's own fields too (probeClientCounts).
//   - A crawler passed on its name alone only when the settings say so
//     (CountNamedCrawlers), wherever it asked; a pass holder that wears a
//     crawler's name is a pass holder, and counted.  A name is what a
//     scanner wears, and counting them is where the rule finds most; but a
//     crawler that really is one
//     asks for pages that are gone after every reorganisation of a site, and
//     a search engine answered 403 for the ban's time, again and again, is
//     the accident this project does not have twice.  The honeypot's ban
//     leaves the same clients alone for the same reason.
//   - 400, 403, 404, 405 and 410: the answers a path that is not there, or
//     not to be had, gets.  Not 401 (a page whose sign-in has run out asks
//     every one of its addresses again), not 429, not nginx's own 444 and
//     499.
//   - Different paths, not answers: a page that asks one address again and
//     again and is refused each time is one path.
//   - Not what a browser says it sent.  A path is a string anyone can put
//     on a page -- a frame for each of a dozen paths on a third party's
//     site, a dozen links in a post on this one, a page's own missing
//     images -- or behind a link sent to somebody.  The browser that opens
//     them asks for them in its owner's name, and counted, that is a way to
//     have any visitor banned by somebody who sent the site nothing, or a
//     dozen 404s nobody sent on purpose.  So a request counts only when it
//     says nothing of where it came from: no Sec-Fetch-Site (a page's
//     request carries one, and so does an address the browser's user
//     opened -- typed, a bookmark, a link from a mail or chat app), no
//     Referer, no Origin (a browser's WebSocket handshake carries that and
//     nothing else), not a subresource.  That is the judgment the honeypot's
//     ban makes of a trip (nginxlog.TripBannable), and a scanner's script
//     sends none of these headers.
//   - Nor a request over plain HTTP, where a browser sends no Sec-Fetch-*
//     at all and so says nothing of where any request came from.
//   - Of the requests that say nothing, not the files a page is made of
//     (staticExt) nor the few every client asks any site for
//     (everyonesPaths).  An old browser that sends no Sec-Fetch-* asks for
//     a page's images that way, and a page can tell it to send no Referer.
//
// What it is not: a wall.  The rule catches the scanner that sends what its
// library sends, which is nearly all of them.  One written against this rule
// steps around it -- the headers are the client's to write, and a Referer,
// or a browser's Sec-Fetch-Site, is enough; the number is there to stay
// under; and a client that shows a new TLS fingerprint with every request is
// a new client each time (three fingerprints banned from one address and the
// ban list takes the address: ban.escalateIP).  Each of those errs towards
// the visitor on purpose: a link on somebody's page, or one somebody sent, is
// not the visitor's doing, a gallery whose images moved is dozens of 404s
// from one person, and an office is one address.
//
// Nor is it proof against a browser in one case, the one the honeypot's ban
// has too: an old browser that sends no Sec-Fetch-* headers.  What it asks for from a page that tells it to
// send no Referer -- that page's links and frames -- and an address its user
// opened from outside any page reach the site as a scanner's request does,
// and are counted.
//
// The count is the daemon's own and kept in memory: a restart forgets it,
// which errs towards the client.
type Probe4xx struct {
	cfg func() settings.AutoBanProbe4xxConfig
	// maxClients / maxPaths: probeClientsMax and probePathsMax (smaller in a
	// test).
	maxClients, maxPaths int

	clients map[string]*probeClient
	// held: the paths kept over every client (the sum of their sets).
	held    int
	sweptAt time.Time
}

// NewProbe4xx builds the rule over its live settings.
func NewProbe4xx(cfg func() settings.AutoBanProbe4xxConfig) *Probe4xx {
	return &Probe4xx{cfg: cfg, maxClients: probeClientsMax, maxPaths: probePathsMax}
}

// probeClient is one client's window.
type probeClient struct {
	// paths: the different paths counted, by hash, each with when it was
	// last asked for (unix seconds).  Never more than the rule's number: at
	// that the client is named and the set starts over.
	paths map[uint64]int64
	// samples: a few of them as asked, for the record (probeSamples at
	// most; the rest are kept by hash alone).
	samples map[uint64]string
	last    int64
	// quietUntil: the client was named, and is not counted again before
	// this (Rule.Quiet).
	quietUntil int64
}

const (
	// probeClientsMax bounds the clients counted at once, and probePathsMax
	// the paths kept over all of them -- a client's set is as large as the
	// number set, which goes to 500.  Past either a tenth of the table is
	// let go (makeRoom).  Together they bound the rule's memory to tens of
	// megabytes whatever the traffic: a client's key and its sample paths
	// are copies of their own, so what a line kept alive is not counted
	// against them (TestProbeKeepsNoLineAlive).
	probeClientsMax = 50000
	probePathsMax   = 500000
	// probeSamples is how many paths a finding shows.
	probeSamples = 5
)

func (p *Probe4xx) ID() string { return Probe4xxID }

func (p *Probe4xx) Policy() Policy { return PolicyOf(p.cfg().AutoBanRule) }

func (p *Probe4xx) Reset() { p.clients, p.held, p.sweptAt = nil, 0, time.Time{} }

func (p *Probe4xx) Quiet(c Client, until time.Time) {
	if cl := p.clients[countKey(c.IP, c.JA4)]; cl != nil {
		cl.quietUntil = until.Unix()
	}
}

// probeStatus: the answers counted.
func probeStatus(st int) bool {
	switch st {
	case 400, 403, 404, 405, 410:
		return true
	}
	return false
}

// probeReason: does a request let through on this ground count?  named
// takes in the crawlers passed on their name alone.
func probeReason(why string, named bool) bool {
	switch why {
	case "":
		return false // unmask answered
	case nginxlog.LetIP, nginxlog.LetPath, nginxlog.LetSigned, nginxlog.LetPreview,
		nginxlog.LetWatch, nginxlog.LetDown:
		return false
	case nginxlog.LetName:
		return named
	}
	return true
}

// probeClientCounts: does a request count, by what the configuration makes
// of its client whatever let it through?  The why= of a line says what a
// gate decided, and a location with no gate (no protect.inc) says nogate
// for every request without a pass -- a crawler's name the configuration
// passes, a bypass address or path, a link preview it verified -- so the
// line's own flags for those are read here as well.  named takes in the
// crawlers passed on their name alone, as in probeReason.
//
// A pass holder is counted as the pass holder it is, whatever name its
// User-Agent wears (why= is cookie for a valid pass on every location, the
// ones with no gate included).  A crawler passed on its name is handed no
// pass, so the exception has nobody to spare there; and with it, a client
// that solved once would step out of this rule by naming a crawler.
func probeClientCounts(r nginxlog.Request, named bool) bool {
	if r.Bypassed || r.Preview {
		return false
	}
	return named || !r.Named || r.Why == nginxlog.LetCookie
}

// staticExt: the extensions of the files a page is made of.  A request with
// no Sec-Fetch-Dest (an old browser, a plain-HTTP page) for one of these is
// taken for the page's own.
//
// A streaming video is made of playlists (m3u8, mpd), segments (ts, m4s,
// aac) and subtitles (vtt), and a player that meets an expired or removed
// one asks for a dozen in a row: as many different 4xx paths as a scanner's.
// The encryption key such a playlist names is left out on purpose: a key
// file is what a scanner asks for (server.key and its kind), and a player
// asks for one key, not a dozen.
var staticExt = map[string]bool{
	"css": true, "js": true, "mjs": true, "map": true,
	"png": true, "jpg": true, "jpeg": true, "gif": true, "webp": true, "avif": true,
	"svg": true, "ico": true, "bmp": true, "cur": true,
	"woff": true, "woff2": true, "ttf": true, "otf": true, "eot": true,
	"mp3": true, "mp4": true, "m4a": true, "m4v": true, "webm": true, "ogg": true,
	"wav": true, "mov": true, "webmanifest": true,
	"m3u8": true, "mpd": true, "ts": true, "m4s": true, "aac": true, "vtt": true,
}

// everyonesPaths: what clients ask any site for, whether it has them or not
// -- a browser, an operating system, a crawler on its first visit.
var everyonesPaths = map[string]bool{
	"/robots.txt": true, "/favicon.ico": true, "/sitemap.xml": true,
	"/ads.txt": true, "/app-ads.txt": true, "/humans.txt": true,
	"/apple-app-site-association": true, "/browserconfig.xml": true,
	"/manifest.json": true,
}

// probePath: does a 4xx on this path count?
func probePath(path string) bool {
	if path == "" || everyonesPaths[path] || strings.HasPrefix(path, "/.well-known/") {
		return false
	}
	name := path[strings.LastIndexByte(path, '/')+1:]
	if i := strings.LastIndexByte(name, '.'); i >= 0 && i < len(name)-1 {
		if staticExt[strings.ToLower(name[i+1:])] {
			return false
		}
	}
	return true
}

// makeRoom lets go of a share of a full table.  It used to start over, and
// whoever filled it with keys of its own erased every count and every
// ban's quiet with it.  What the window has passed goes first; then, down
// to evict.Target of both bounds, the clients with the fewest paths -- the
// furthest from the number, so what is lost mattered least -- with a
// client named within its ban's time last, so it is not named again.
func (p *Probe4xx) makeRoom(ts, horizon int64) {
	for k, c := range p.clients {
		if c.last < horizon && c.quietUntil < ts {
			p.held -= len(c.paths)
			delete(p.clients, k)
			continue
		}
		for h, seen := range c.paths {
			if seen < horizon {
				delete(c.paths, h)
				delete(c.samples, h)
				p.held--
			}
		}
	}
	clients, paths := evict.Target(p.maxClients), evict.Target(p.maxPaths)
	evict.Until(p.clients, func(a, b *probeClient) bool {
		if qa, qb := a.quietUntil > ts, b.quietUntil > ts; qa != qb {
			return qb
		}
		if len(a.paths) != len(b.paths) {
			return len(a.paths) < len(b.paths)
		}
		return a.last < b.last
	}, func() bool {
		return len(p.clients) <= clients && p.held <= paths
	}, func(_ string, c *probeClient) {
		p.held -= len(c.paths)
	})
}

// probeAddr is the address a client is counted under: an IPv6 client holds a
// /64 at the least, and a ban of the rule's goes on the /64 (ban.AddAutoNet).
// IPv4 is itself.
func probeAddr(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	return netip.PrefixFrom(a, 64).Masked().Addr().String()
}

func (p *Probe4xx) Request(r nginxlog.Request, now time.Time) *Finding {
	cfg := p.cfg()
	if r.IP == "" || r.Monitor || !probeStatus(r.Status) || !probeReason(r.Why, cfg.CountNamedCrawlers) ||
		!probeClientCounts(r, cfg.CountNamedCrawlers) ||
		!nginxlog.TripBannable(r.FetchSite, r.FetchDest, r.RefHost, r.Origin, r.Plaintext) || !probePath(r.Path) {
		return nil
	}
	need := cfg.ResolvedPaths()
	window := time.Duration(cfg.ResolvedWindowMinutes()) * time.Minute
	ts, horizon := now.Unix(), now.Add(-window).Unix()

	if p.clients == nil {
		p.clients, p.held, p.sweptAt = map[string]*probeClient{}, 0, now
	} else if len(p.clients) >= p.maxClients || p.held >= p.maxPaths {
		p.makeRoom(ts, horizon)
		p.sweptAt = now
	} else if now.Sub(p.sweptAt) > time.Minute {
		for k, c := range p.clients {
			if c.last < horizon && c.quietUntil < ts {
				p.held -= len(c.paths)
				delete(p.clients, k)
			}
		}
		p.sweptAt = now
	}
	key := countKey(r.IP, r.JA4)
	c := p.clients[key]
	if c == nil {
		c = &probeClient{paths: map[uint64]int64{}, samples: map[uint64]string{}}
		p.clients[key] = c
	}
	c.last = ts
	if c.quietUntil > ts {
		return nil
	}
	for h, seen := range c.paths {
		if seen < horizon {
			delete(c.paths, h)
			delete(c.samples, h)
			p.held--
		}
	}
	f := fnv.New64a()
	f.Write([]byte(r.Path))
	h := f.Sum64()
	if _, seen := c.paths[h]; !seen {
		p.held++
		if len(c.samples) < probeSamples {
			// A copy: the path as the line carried it keeps the whole line
			// alive, User-Agent and all (nginxlog's ownLineMin).
			c.samples[h] = strings.Clone(r.Path)
		}
	}
	c.paths[h] = ts
	if len(c.paths) < need {
		return nil
	}
	n := len(c.paths)
	p.held -= n
	samples := make([]string, 0, len(c.samples))
	for _, path := range c.samples {
		samples = append(samples, path)
	}
	sort.Strings(samples)
	c.paths, c.samples = map[uint64]int64{}, map[uint64]string{}
	return &Finding{Count: n, Window: window, Samples: samples, Reason: probeBanReason(n, window, r.Site, samples)}
}

// reasonMax is the ban list's reason column (VARCHAR(255), counted in
// characters).
const reasonMax = 255

// probeBanReason is the ban's reason: the count, where, and the paths
// (reasonWith).
func probeBanReason(n int, window time.Duration, site string, samples []string) string {
	s := fmt.Sprintf("%d different paths answered 4xx in %d min", n, int(window/time.Minute))
	if site != "" {
		s += " on " + site
	}
	return reasonWith(s, samples)
}

// reasonWith is a ban's reason: head, and the samples that fit the column
// whole -- or, when not one does, the first of them cut short with an
// ellipsis, so the reason always shows something of what was counted.
func reasonWith(head string, samples []string) string {
	s := head
	used, sep, any := len([]rune(s)), ": ", false
	for _, sample := range samples {
		if need := len(sep) + len([]rune(sample)); used+need <= reasonMax {
			s, used, sep, any = s+sep+sample, used+need, " ", true
		}
	}
	if !any && len(samples) > 0 {
		if room := reasonMax - used - len(sep) - 1; room > 0 {
			s += sep + string([]rune(samples[0])[:room]) + "…"
		}
	}
	return s
}

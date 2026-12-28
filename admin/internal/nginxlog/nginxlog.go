// Package nginxlog: receive nginx's access_log over a Unix datagram
// socket, aggregate it into per-minute buckets, and write into the DB
// (= unmask_cookie_minute table).
//
// On the nginx side (= rendered by admin at /var/lib/unmask/nginx/http.inc):
//
//	log_format unmask_minimal '$msec site=$host kind=$bv_kind fc=$unmask_fc_log hp=$serve_bot_challenge ip=$remote_addr ja4=$effective_ja4 ua=$unmask_ua_log';
//	access_log syslog:server=unix:/run/unmask/log.sock unmask_minimal;
//
// The ua= field (always last — it contains spaces) is classified into crawler
// categories and aggregated into unmask_crawler_minute, which feeds the
// overview "crawler traffic" funnel.  This is the only place a rescued crawler
// is counted: it is passed straight through and never lands in unmask_event.
//
// One req is recorded as **one row**.  total is separate.  The
// classification goes into the kind column:
//   - "total"            : all reqs.  always +1
//   - "captcha"          : let in on a 3-seg _bv with HMAC OK
//   - "pow"              : let in on a 4-seg _bv with SHA-256 OK
//   - "challenge_served" : fc=1 (= the req was stopped: the challenge page, or
//     the page a ban, a deny rule or a rate limit answers with).  fc= is what
//     a gate did, not the judgement alone: http.inc logs $final_challenge only
//     for a request protect.inc (or server.inc's ban / deny rewrite) saw, so
//     a location without protect.inc -- which serves its content whatever the
//     judgement says -- logs fc=0 and bp=1, passed without judgement.
//   - "rebind"           : let in on a pass that was moved to the client's new
//     address, and the request the move was made on (fc=1, handedOver).
//   - "part_refused"     : fc=1 and pa=1 (= a page's own part, an image or a
//     fetch, got the 403 its page would have been a challenge for).  Not a
//     challenge served: the daemon records it under the phase of that name.
//   - extensibility: if the plugin returns a new kind ("signature" /
//     "webauthn" / "passkey" etc.), it gets recorded as a new
//     row automatically with no schema change.
//
// Mutual exclusion: each req is exactly total +1 + (one classification +1).
// A valid pass does not keep a req out of challenge_served: a ban, a deny
// rule, a rate limit and a path that asks for a CAPTCHA stop a client that
// holds one too, and its line says kind="pow" and fc=1.  So fc=1 is read
// first, and the pass counts where it let the req in.
//
// nginx sends one datagram per req.  The Reader in this package binds
// via `net.ListenUnixgram` and receives them, ++ing the counter in an
// in-memory map[(minute, site)].  Every 60s tick, UPSERT the buckets
// that are older than the current minute into the DB (= cnt = cnt +
// delta).
//
// Benefits:
//   - No intermediate file (= /var/log/nginx/unmask-access.log is gone).
//   - logrotate is irrelevant.
//   - DB writes don't scale with req count (= sites x 1/min).
//   - History survives admin restarts on the DB side.  The socket itself
//     survives them too where the unit allows it (handover.go): nginx's
//     workers stay connected and what they log during the restart waits
//     in the socket.  Elsewhere each worker loses its first line after a
//     restart, and every line logged while the daemon is down.
//
// syslog protocol:
//
//	nginx's `access_log syslog:` is RFC 3164.  The line head has a
//	<priority> prefix (e.g. "<134>") + optional timestamp/host, so
//	strip them on the parse side.
package nginxlog

import (
	"context"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/hll"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/live"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/selabel"
	"github.com/unmask-sh/unmask/admin/internal/sockperm"
)

// Reader: body of the recv goroutine + flush goroutine.  Disabled
// when Loaded()=false.
type Reader struct {
	socketPath string
	d          *db.DB
	conn       *net.UnixConn
	// stored: the socket is in the service manager's store (handover.go)
	// and outlives this process, so Close leaves its file in place.
	stored bool

	mu                   sync.Mutex
	buckets              map[bucketKey]*bucket
	crawlerBuckets       map[crawlerKey]*crawlerBucket
	crawlerDetailBuckets map[crawlerDetailKey]*crawlerBucket
	crawlerSiteBuckets   map[crawlerSiteKey]*crawlerSiteBucket
	namedBuckets         map[namedKey]*namedBucket
	countryHourlyBuckets map[countryHourKey]*countryHourBucket
	cookieIPBuckets      map[cookieIPKey]*cookieIPBucket
	// flushingFrom: the oldest minute (unix seconds / 60) of the buckets
	// unwrittenSince asks after that a flush has taken out of the maps
	// above and not yet written or put back; 0 when none is on its way.
	// Set in the same hold of mu as the buckets are taken out, so that
	// unwrittenSince finds the counts in one place or the other.
	flushingFrom int64
	// passBuckets / passHours / passIDs: the per-address, per-day count of
	// the passes presented (pass_ip.go); matchPass names the pass a line
	// rode on, nil until set.
	passBuckets map[passKey]*passBucket
	passHours   map[passHourKey]int
	passIDs     int
	matchPass   func(value, ip, host string) string
	// observePass hears of a pass an address presents for the first time in
	// a day (SetPassObserver); nil until set.
	observePass func(PassSeen)

	// letBuckets: what the site answered without a challenge, by reason
	// (let_through.go); letIPDetail / letPathDetail name the bypass range or
	// path row a line matched (SetLetThroughDetail).  letHourKeys is the
	// buckets held per hour and letAddrCount the addresses held in all of
	// them, for the two bounds (letKeysMax, letAddrsMax).
	letBuckets    map[letKey]*letBucket
	letHourKeys   map[int64]int
	letAddrCount  int
	letIPDetail   func(ip string) string
	letPathDetail func(host, path string) string
	// letFault hears, after each flush, of the requests it wrote under the
	// reason "none" (SetLetFaultObserver); nil until set.
	letFault func(hour int64, count int, sites map[string]int)

	// ai: what AI crawlers read and whom AI services sent (ai_reads.go);
	// aiNoted: a line that carried the fields it counts by has been seen.
	ai      aiState
	aiNoted atomic.Bool

	// geo: ipgeo reader for per-packet country lookup.  Drives the
	// unmask_traffic_country_hourly aggregation that powers the 30-day chart's
	// country breakdown.  nil-safe (= country bucket flushes with cc="").
	geo *ipgeo.Reader
	// live, when set, sees every request as it is read -- the dashboard's
	// "right now" strip, which the minute buckets above are too coarse for.
	live *live.Counter
	// ruleHit counts the custom rule a line names (cr=); nil until set.
	ruleHit func(id string)
	// renderSeen hears the render id every line carries (rv=, "" when the
	// line has none) and when the request began; nil until set.  Set before
	// Receive, read unlocked.
	renderSeen func(id string, began time.Time)
	// beforeFlush runs at the start of every flush; nil but in a test
	// (the flush loop's recovery is tested through it).
	beforeFlush func()
	// moduleSeen hears the module id every line carries (mo=: the hash of
	// the module file nginx loaded, "" when the line has none); nil until
	// set.  Set before Receive, read unlocked.
	moduleSeen func(id, caps string)
	// refused: the hostnames a gateway refused (refused_names.go).
	refused refusedNames

	// onHoneypot: callback for honeypot-path-trip events (= hp=1 lines).  site
	// (= $host from the access log) lets the callback resolve a per-site custom
	// honeypot URL's action override; scheme (http /
	// https, "" on a line from a configuration that predates the field) lets
	// the ban's reason name the URL in full.  Wired up by the ban manager via
	// SetHoneypotCallback.  nil-safe.
	onHoneypot func(ip, ja4, uri, site, scheme string)
	// onRequest: every parsed line, for the automatic bans
	// (SetRequestObserver).  Read under mu.
	onRequest func(Request)

	// isSearchBot: UA -> true for a rescued search/AI crawler.  Wired by main to
	// classify.IsBot==search_ai.  Native-mode honeypot bans are driven by the
	// access-log hp=1 line, which has no search-bot exemption of its own --
	// so without this, a Googlebot that crawls a page
	// containing a honeypot link gets its IP banned = a ranking accident, and an
	// attacker can <img src="victim/<honeypot>"> to ban victims' visitors.
	// nil-safe (no exemption when unset).
	isSearchBot func(ua string) bool
	// rangeVerifiedUA: UA -> true when the crawler it names is one the
	// configuration verifies against its vendor's published ranges.  For
	// such a name the search-bot exemption above holds only when the
	// request was in fact passed on that range (bp=1): the name alone is
	// what a scanner wears.  nil-safe (every rescued name stays exempt).
	rangeVerifiedUA func(ua string) bool
	// nameOffAddress: (UA, address) -> true when the UA wears a name the
	// configuration holds to its vendor's addresses (nginxconf/uagate.go)
	// and the address is not one of them.  The name is then nobody's, and
	// keeps no exemption.  nil-safe (every rescued name stays exempt).
	nameOffAddress func(ua, ip string) bool

	// classifyCrawler: UA -> crawler tag (= one of classify.CrawlerTagOrder
	// or "" when the UA is not a known crawler).  Wired by main via
	// SetCrawlerClassifier(classify.LookupTag).  Set once at startup before
	// traffic; nil-safe (no crawler aggregation when unset).
	classifyCrawler func(ua string) string

	// crawlerNamer: (UA, category) -> individual crawler name within that
	// category (= classify.LookupCrawlerIn -- "Googlebot", "Bingbot", ...).
	// Wired by main via SetCrawlerNamer.  Drives the per-crawler drill-down
	// aggregation (unmask_crawler_detail_hourly) layered on top of the
	// per-category crawler_minute one.  nil-safe (no detail aggregation when
	// unset); takes the category from classifyCrawler so the two always agree.
	crawlerNamer func(ua, tag string) string

	// crawlerInRange: (crawler name, client address) -> true when the address
	// is inside the ranges that crawler's vendor publishes.  Wired by main via
	// SetCrawlerRangeCheck (nginxconf.CrawlerVendorRange); the per-site rows
	// count those requests as verified, which is how they tell the vendor's
	// crawler from a client wearing its name.  nil-safe (nothing counts as
	// verified when unset).
	crawlerInRange func(name, ip string) bool

	// crawlerObserve: (ip, ua) for every access-log line, so the native rDNS
	// post-pass can verify a crawler-claiming visitor and auto-ban a forgery.
	// Wired by main via SetCrawlerObserver; nil-safe.  The callback itself is
	// cheap for non-crawler UAs (matchClaim short-circuits before any DNS/lock).
	crawlerObserve func(ip, ua string)

	// failed is what the system said when the socket could not be opened
	// (Failed); set before Start returns.
	failed string

	stop chan struct{}
	// ready: closed by Receive, once every callback is registered.  The
	// receive loop reads nothing before that -- a socket kept over a restart
	// comes with the lines logged meanwhile, and they are to be classified,
	// attributed and checked for honeypot hits like any other.
	ready     chan struct{}
	readyOnce sync.Once
	doneA     chan struct{} // recv goroutine completion signal
	doneB     chan struct{} // flush goroutine completion signal
	doneC     chan struct{} // work goroutine completion signal

	// lines carries what the receive goroutine read to the work goroutine
	// that handles it (recvLoop / workLoop).  The receiver closes it when
	// it ends; the worker handles what is left and ends after it.
	lines chan string
	// droppedLines counts the lines the receiver let go because the queue
	// was full (DroppedLines).  dropSaid is when the log last said so; the
	// receive goroutine's own.
	droppedLines atomic.Uint64
	dropSaid     time.Time
	// truncatedLines counts the datagrams that arrived longer than the
	// receive buffer and were dropped unread (TruncatedLines); truncSaid is
	// when the log last said so.  Only recvLoop touches truncSaid.
	truncatedLines atomic.Uint64
	truncSaid      time.Time

	// siteKnown answers whether a Host is a site to count on its own
	// (SetSiteCheck); nil accepts every Host.  Set before Receive, read
	// unlocked.
	siteKnown func(site string) bool
	// sitesSeen is the set of distinct sites counted in the minute
	// sitesMinute, for the cap in aggSite, each mapped to the copy of it the
	// buckets are keyed by.  Under mu.
	sitesSeen   map[string]string
	sitesMinute int64
}

// recvQueueSize is how many lines may wait between the receive goroutine
// and the work goroutine.  A line is handled in microseconds; a honeypot
// trip, which writes a ban and the ban file, in milliseconds -- the queue
// covers a burst of those.  A variable so a test can make it small.
var recvQueueSize = 8192

// OtherSite is the site the minute buckets file a request under when its
// Host is not one to count on its own: past siteCapPerMinute distinct hosts
// in a minute, or, with the site list in "defined" mode, a host that is
// not on it.  A catch-all vhost takes any Host a client sends, and every
// distinct one used to cost its own buckets (three 1 KiB sketches a minute)
// and its own rows in every per-site table, for as long as the client
// cared to vary it.  The parentheses keep it apart from any hostname.  No
// page shows it: the site lists come from the event table, and these
// tables are read by a picked site or as a whole.  The one place it is
// written out is the crawler CSV, which lists every site the per-site
// crawler rows are filed under, this one among them.
const OtherSite = "(other)"

// siteCapPerMinute bounds the distinct sites the minute buckets hold.
const siteCapPerMinute = 256

// SetHoneypotCallback: register a callback invoked on hp=1 lines (ip, ja4, trip
// URI, the request's site/$host for per-site action resolution, and its
// scheme for the reason's URL).
func (r *Reader) SetHoneypotCallback(f func(ip, ja4, uri, site, scheme string)) {
	if r == nil {
		return
	}
	r.onHoneypot = f
}

// SetSearchBotCheck: register a UA -> is-rescued-search-bot predicate so the
// honeypot ban skips search/AI crawlers (= never ban Googlebot/GPTBot etc.).
func (r *Reader) SetSearchBotCheck(f func(ua string) bool) {
	if r == nil {
		return
	}
	r.isSearchBot = f
}

// SetRangeVerifiedCheck registers the UA -> "this crawler's vendor publishes
// ranges" function (see rangeVerifiedUA).
func (r *Reader) SetRangeVerifiedCheck(f func(ua string) bool) {
	if r == nil {
		return
	}
	r.rangeVerifiedUA = f
}

// SetNameOffAddressCheck registers the (UA, address) -> "a name held to its
// vendor's addresses, worn from somewhere else" function (see
// nameOffAddress).
func (r *Reader) SetNameOffAddressCheck(f func(ua, ip string) bool) {
	if r == nil {
		return
	}
	r.nameOffAddress = f
}

// honeypotBanAllowed reports whether an hp=1 line may create an auto-ban.
// The crawler veto exists because the access-log line says only that the
// URI matched, never what was decided for the request.
func (r *Reader) honeypotBanAllowed(p parsed) bool {
	// The veto that reads fields of the line first: the one that reads the
	// User-Agent is the reader's dearest step, and a trip that bans nobody
	// anyway does not have to pay for it.
	if !TripBannable(p.sfs, p.sfd, p.rh, p.og, p.plaintext()) {
		return false
	}
	ua := p.uaClass
	if ua == "" {
		ua = classUA(p.ua) // a line a test built by hand
	}
	if r.isSearchBot != nil && r.isSearchBot(ua) {
		// A rescued search / AI crawler: banning it is a ranking accident.
		// Except a name the configuration can check against its vendor's
		// ranges that was NOT passed on that range: that is a scanner
		// wearing "Googlebot", and the name used to buy it immunity from
		// the trap it had just walked into.
		//
		// Nor a name the configuration holds to its vendor's addresses
		// (it bypasses none of them, so bp= does not say) when the
		// request came from somewhere else.  An address the operator
		// bypasses is theirs to vouch for -- their own test location --
		// and keeps the exemption.
		offRange := r.rangeVerifiedUA != nil && r.rangeVerifiedUA(ua)
		offGate := r.nameOffAddress != nil && r.nameOffAddress(ua, p.ip)
		if p.bypassed || !offRange && !offGate {
			return false
		}
	}
	return true
}

// TripBannable reports whether a honeypot trip may ban the client that made
// it, from the request's Sec-Fetch-Site, Sec-Fetch-Dest, the host its
// Referer names, whether it carried an Origin header and whether it came
// over plain HTTP.  The trip itself is answered as the trap says, whatever
// this says; the question here is only whether the (address, fingerprint)
// behind it gets the day-long ban.
//
// That goes for a client with a pass as well: a trap that ends in a CAPTCHA
// opens for a CAPTCHA's pass and for no other (http.inc, $unmask_hp_captcha).
// It opened for a proof of work's, and a scanner that had solved one, and was
// let off the ban here, had the site's own answer every time.
//
// A trap URL is a string anyone can put on a page: an <img src> on a third
// party's site, a link in a forum post on this one.  The browser that loads
// such a page then trips the trap on its owner's behalf, and that banned the
// owner -- a denial of service against any visitor the attacker could get to
// view a page, with no way out, since a ban precedes every cookie.  So a
// trip a page could have caused -- a subresource fetch, a navigation from a
// page (Sec-Fetch-Site same-origin, same-site or cross-site), any request
// with a Referer -- bans nobody.
//
// Nor does a trip the browser says its user started (Sec-Fetch-Site: none).
// A typed address carries that, and so does a link opened from a mail or
// chat app, a bookmark, a QR code -- and the browser keeps it through
// redirects, so a link to any address that redirects to a trap arrives so
// too.  Banned, that was the same denial of service with a link for a page:
// whoever opened the link was banned for a day.
//
// Nor does a trip that carries an Origin header, whatever its value ("null"
// from an opaque origin included).  A browser's WebSocket handshake carries
// no Sec-Fetch-* and no Referer -- Chrome sends neither on it, whatever the
// page's referrer policy -- but always Origin, which a page cannot take off.
// A page anywhere could open a WebSocket to a trap URL, and its visitor was
// banned as a scanner.  The same holds for any request a browser's network
// stack sends on a page's behalf with Origin and nothing else.
//
// What is banned is a trip that says nothing of where it came from: no
// Sec-Fetch-Site (anything but the four values a browser sends counts as no
// header: nginx's map lets only those four through), no Referer, no Origin,
// and not a subresource -- a scanner's
// script.  An
// old browser that sends no Sec-Fetch-* headers looks the same and is
// banned as before.
//
// Nor is a request over plain HTTP (plaintext) ever banned.  Browsers send
// Sec-Fetch-* only to an HTTPS destination, and a page can tell them to send
// no Referer, so over plain HTTP a link someone was sent, an <img> on a
// third party's page and a scanner all say nothing of where they came from:
// the absence of the headers there is no evidence.  And a plaintext request
// has no TLS fingerprint, so its ban held the whole address -- everyone
// behind the visitor's NAT, for a day, HTTPS included.  A site with no HTTPS
// at all therefore gets the trap's answer and no ban; a scanner that probes
// both ports is banned by its HTTPS trip.
//
// A scanner that fakes a Referer, an Origin or a browser's headers, sends
// X-Forwarded-Proto: http to a site that trusts it, or drives a real
// browser, escapes the ban and still meets the trap's answer on every trip;
// that trade is the right way round.
//
// The automatic bans ask the same of every request they count
// (autoban.Probe4xx): a dozen paths that are not there go on a page, or
// behind a dozen links, as easily as one trap.
func TripBannable(sfs, sfd, refHost string, origin, plaintext bool) bool {
	if plaintext || origin {
		return false
	}
	switch sfs {
	case "none", "same-origin", "same-site", "cross-site":
		return false
	}
	switch sfd {
	case "", "document", "empty":
	default:
		return false // image, script, style, iframe, ...: fetched by a page
	}
	return refHost == ""
}

// SetCrawlerClassifier: register the UA -> crawler-tag function (=
// classify.LookupTag).  Without it, crawler aggregation is skipped.
func (r *Reader) SetCrawlerClassifier(f func(ua string) string) {
	if r == nil {
		return
	}
	r.classifyCrawler = f
}

// SetCrawlerObserver: register the (ip, ua) hook fired for every access-log
// line, used by the native rDNS post-pass to verify a crawler-claiming visitor
// and auto-ban a forgery.  Without it, no post-pass runs.
func (r *Reader) SetCrawlerObserver(f func(ip, ua string)) {
	if r == nil {
		return
	}
	r.crawlerObserve = f
}

// SetCrawlerNamer: register the (UA, category) -> individual-crawler-name
// function (= classify.LookupCrawlerIn).  Layers the per-crawler drill-down
// aggregation on top of the per-category one.  Without it, only the per-
// category crawler_minute aggregation runs (= the drill-down stays empty).
func (r *Reader) SetCrawlerNamer(f func(ua, tag string) string) {
	if r == nil {
		return
	}
	r.crawlerNamer = f
}

// SetCrawlerRangeCheck: register the (crawler name, client address) ->
// "inside the ranges its vendor publishes" function
// (nginxconf.CrawlerVendorRange).  Without it the per-site rows' verified
// count stays at zero.  Set once at startup before traffic, like the
// classifier.
func (r *Reader) SetCrawlerRangeCheck(f func(name, ip string) bool) {
	if r == nil {
		return
	}
	r.crawlerInRange = f
}

// SetIPGeo: register the ipgeo reader for per-packet country lookup.  Without
// it (or when the mmdb is not loaded), the country-hourly aggregation rolls
// every request into country="" — the read side renders this as "Unknown".
func (r *Reader) SetIPGeo(g *ipgeo.Reader) {
	if r == nil {
		return
	}
	r.geo = g
}

// SetLive hands the reader the counter the dashboard's live strip reads.
// nil-safe on both sides.
func (r *Reader) SetLive(c *live.Counter) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.live = c
	r.mu.Unlock()
}

// SetRuleHit installs the custom-rule counter: f is called with the id of
// the rule that decided a request (the line's cr= field), once per line.
func (r *Reader) SetRuleHit(f func(id string)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.ruleHit = f
	r.mu.Unlock()
}

// SetRenderSeen installs the render watch: f is called with every line's
// render id (rv=; "" for a line without one) and the time its request began,
// which is when nginx had that configuration for new requests.  Call before
// Receive.
func (r *Reader) SetRenderSeen(f func(id string, began time.Time)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.renderSeen = f
	r.mu.Unlock()
}

// SetModuleSeen installs the module watch: f is called with every line's
// module id (mo=; "" for a line without one) and what that module says it
// verifies (mc=; "" for a line without the field, or from a module that
// does not say).  Call before Receive.
func (r *Reader) SetModuleSeen(f func(id, caps string)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.moduleSeen = f
	r.mu.Unlock()
}

// SetSiteCheck registers whether a Host is a site to count on its own: with
// the site list in "defined" mode, one on the list.  A Host f refuses is
// filed under OtherSite at once, without a bucket of its own.  Unset, every
// Host is counted, as "auto" mode has it (the per-minute cap still holds).
// Call before Receive.
func (r *Reader) SetSiteCheck(f func(site string) bool) {
	if r == nil {
		return
	}
	r.siteKnown = f
}

// aggSite is the site a line's buckets are keyed by: the Host as logged,
// or OtherSite when that Host is off the defined list (siteKnown) or is
// past the siteCapPerMinute-th distinct one this minute.  "default" (a
// line with no Host) is always its own.  The honeypot callback is given
// the Host as logged, not this: its per-site rule is the operator's.
func (r *Reader) aggSite(site string) string {
	if site == "" {
		return ""
	}
	if site == "default" {
		return "default" // the constant, not the line's bytes
	}
	if f := r.siteKnown; f != nil && !f(site) {
		return OtherSite
	}
	minute := time.Now().Unix() / 60
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.sitesMinute != minute || r.sitesSeen == nil {
		r.sitesMinute = minute
		r.sitesSeen = map[string]string{} // a Reader a test made by hand has none
	}
	// The site comes back as the map holds it, a copy of its own: every
	// bucket keyed by it then keeps that copy, not the line it was read
	// from (ownLineMin).
	if own, ok := r.sitesSeen[site]; ok {
		return own
	}
	if len(r.sitesSeen) >= siteCapPerMinute {
		return OtherSite
	}
	own := strings.Clone(site)
	r.sitesSeen[own] = own
	return own
}

type bucketKey struct {
	minute int64  // unix sec / 60
	site   string // "" is equivalent to "default"
}

// crawlerKey / crawlerBucket: per-minute, per-category aggregation for the
// overview crawler funnel.  total = every request of that crawler category;
// served = the subset that did not pass straight through (= challenged).
type crawlerKey struct {
	minute   int64
	category string
}

type crawlerBucket struct {
	total  int
	served int
}

// crawlerDetailKey: per-hour, per-(category, individual-crawler) aggregation
// for the crawler-traffic drill-down (= unmask_crawler_detail_hourly).  Hourly
// (not per-minute like crawlerKey) to keep the row count bounded; the popover
// only shows window totals.  Reuses crawlerBucket (total / served).
type crawlerDetailKey struct {
	hour     int64
	category string
	crawler  string
}

// crawlerSiteKey / crawlerSiteBucket: per-hour, per-(site, category,
// individual-crawler) aggregation for the crawler card once a site is picked
// and for the daily CSV (= unmask_crawler_site_hourly).  It is kept beside
// the install-wide drill-down above, not in its place: the card with no site
// picked reads that one, whose rows do not multiply with the number of
// sites, and a daemon from before this table goes on writing it as it always
// did.  site is the one the other per-site buckets use (aggSite), so the
// rows a client can mint by varying its Host are bounded here as they are
// there.
//
// total and served mean what they do in crawlerBucket; verified is the
// requests whose address is inside the ranges the crawler's vendor publishes
// (crawlerInRange), named the ones the configuration let through on the
// crawler's name alone.  The two say what kind of request the name was on: a
// crawler with published ranges and few verified requests is mostly someone
// else.
type crawlerSiteKey struct {
	hour     int64
	site     string
	category string
	crawler  string
}

type crawlerSiteBucket struct {
	total    int
	served   int
	verified int
	named    int
}

// crawlerSiteBucketsMax bounds the per-site crawler buckets kept between
// flushes.  A flush drains them every minute; the bound is reached only when
// flushes cannot write -- through a schema update's hold, a database that
// refuses writes -- and a client varying its Host and its crawler name must
// not grow them without limit meanwhile.  Past it a request for a site and
// crawler that have no bucket yet is counted under OtherSite, so the sites
// still add up to the install-wide rows.  A variable so a test can make it
// small.
var crawlerSiteBucketsMax = 200000

// namedKey / namedBucket: per-hour, per-crawler count of the requests the
// configuration let through on the crawler's name alone (sb=1, no challenge, no
// cookie, no bypass), with a HyperLogLog sketch of the addresses they came
// from (= unmask_crawler_named_hourly).  A name is free to claim; this is how
// the UA-filter tab and doctor show how much is being claimed, and from how
// many places.  Hourly like the drill-down it sits beside.
type namedKey struct {
	hour    int64
	crawler string
	// country: where the address is (the ipgeo reader), "" when unknown.
	// The country tab reads the split to say, before a rule is saved, which
	// named crawlers the last day's traffic says it would stop.
	country string
}

type namedBucket struct {
	cnt int
	ips hll.Sketch
}

// countryHourKey / countryHourBucket: per-hour, per-(site, country) request
// aggregation for the 30-day chart's country breakdown.  hour is the unix
// epoch hour (= time.Unix()/3600), matching the schema of
// unmask_traffic_country_hourly.
type countryHourKey struct {
	hour    int64
	site    string
	country string // "" if geo unavailable or IP unmappable
}

type countryHourBucket struct {
	total int
	kinds map[string]int
}

// cookieIPKey / cookieIPBucket: per-minute, per-(site, ip, kind) aggregation of
// cookie reuse.  A bucket is created ONLY for a request that carried a valid
// _bv cookie -- i.e. the actual reuse / scrape volume of a single cookie, which
// the challenge-event stream (unmask_event) never observes because no challenge
// fires when a valid cookie is presented.  kind separates the two ways that
// cookie was earned ("captcha" / "pow"); both matter, for opposite reasons:
// holding a CAPTCHA cookie is already a suspicion signal, while a PoW cookie is
// what every ordinary visitor holds -- so a PoW row only becomes interesting at
// high volume on a single fingerprint (= one solve being ridden).  Drives the
// cookie-reuse dashboard card via unmask_cookie_ip_minute.  ip is held as its
// raw string here (= map key) and packed to the canonical bytes form at flush
// time.
type cookieIPKey struct {
	minute int64
	site   string
	ip     string
	kind   string
}

type cookieIPBucket struct {
	cnt int
	// judged: the requests among cnt the gate judged (inside a protected
	// location, not a bypass address or path): what the reuse cap counts.
	// cnt is every line, the static files and the challenge page's own
	// parts among them.
	judged   int
	ja4      string // latest JA4 fingerprint seen for this IP in the bucket
	ua       string // latest User-Agent seen for this IP in the bucket
	lastSeen int64  // latest request time (unix sec, UTC)
}

// bucket: per-minute, per-site aggregation bucket.  total counts every
// req; kinds maps a classification name to a count (= "captcha" /
// "pow" / "challenge_served" / future additions).  Reqs with an
// unknown / empty kind only +1 total and don't show up in kinds
// (= the dashboard back-computes the "no cookie" classification as
// total - sum(kinds)).
type bucket struct {
	total int
	kinds map[string]int
	// Per-minute HyperLogLog sketches of client IPs, persisted to
	// unmask_traffic_hll so the overview can show non-human traffic by unique
	// client (not request volume).  ipAll = every request; ipChal = fc=1
	// (stopped), a refused page part and a request handed over aside; ipPass =
	// let in on a pow/captcha _bv cookie.
	ipAll  hll.Sketch
	ipChal hll.Sketch
	ipPass hll.Sketch
}

// Start: if socketPath is empty, return a disabled stub
// (= goroutines don't run).  Otherwise bind the Unix datagram socket
// and start the two recv + flush goroutines.  The socket's mode and group
// are the defaults (StartWith).
func Start(socketPath string, d *db.DB) *Reader {
	return StartWith(socketPath, d, sockperm.Spec{})
}

// StartWith is Start with the socket's mode and group as the operator set
// them (nginx_log.socket_mode / socket_group).
//
// An existing socket file is deleted and re-created (= residue from a
// prior admin).  The socket is shared by group with nginx's worker: mode
// 0660, owned by the worker's group (named, or the first web server group
// the host has), which the daemon must be a member of (the service unit
// adds it as a supplementary group).  When no group can be applied the
// socket is opened to every local user (0666) instead, so that nginx's
// lines are not lost silently, and the log says so; `unmask doctor`
// repeats it.  Any local process can then write lines into the daemon's
// counts, which is what the group share is for (sockperm).
func StartWith(socketPath string, d *db.DB, perm sockperm.Spec) *Reader {
	r := &Reader{
		socketPath:           socketPath,
		d:                    d,
		buckets:              map[bucketKey]*bucket{},
		crawlerBuckets:       map[crawlerKey]*crawlerBucket{},
		crawlerDetailBuckets: map[crawlerDetailKey]*crawlerBucket{},
		crawlerSiteBuckets:   map[crawlerSiteKey]*crawlerSiteBucket{},
		namedBuckets:         map[namedKey]*namedBucket{},
		countryHourlyBuckets: map[countryHourKey]*countryHourBucket{},
		cookieIPBuckets:      map[cookieIPKey]*cookieIPBucket{},
		passBuckets:          map[passKey]*passBucket{},
		passHours:            map[passHourKey]int{},
		stop:                 make(chan struct{}),
		ready:                make(chan struct{}),
		lines:                make(chan string, recvQueueSize),
		doneA:                make(chan struct{}),
		doneB:                make(chan struct{}),
		doneC:                make(chan struct{}),
	}
	if d == nil {
		close(r.doneA)
		close(r.doneB)
		close(r.doneC)
		return r
	}
	// The counts kept here unwritten hold the dashboard's rollups back from
	// their hours (unwrittenSince).
	d.KeepsUnwritten(db.UnwrittenAccessLog, r.unwrittenSince)
	// Even when socket path is unset, run the DB flush goroutine.  There
	// is no line to receive, so recvLoop is not started.
	if socketPath == "" {
		// A socket the service manager kept over the restart (handover.go)
		// is not wanted now: let it go, or nginx would log into it unread.
		Release()
		close(r.doneA) // no recv
		close(r.doneC) // and nothing to work off
		go r.flushLoop()
		return r
	}

	// The socket the service manager kept over a restart is the one
	// nginx's workers are still connected to: read on from it.
	if conn := adopt(socketPath); conn != nil {
		r.conn, r.stored = conn, true
		log.Printf("nginxlog: listening on unix:%s (kept over the restart)", socketPath)
		// The kept socket is the file at the path: it takes the mode and
		// group this version asks for, as a fresh bind would, and so does
		// its directory.
		shareDir(socketPath, applySocketPerms(socketPath, perm))
		go r.recvLoop()
		go r.workLoop()
		go r.flushLoop()
		return r
	}

	// Create the parent dir (= /run/unmask etc.).  Operationally we
	// expect systemd's RuntimeDirectory to create it (0750, the daemon's
	// own), but in dev / Docker admin may create it.  The worker, another
	// user, has to pass through it to reach the socket: once the socket
	// is bound and has its group, the directory takes the same group at
	// 0750 (shareDir) -- until 0.1.54 it was opened to every local user
	// (0755) here, whatever the unit said.
	if dir := filepath.Dir(socketPath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o750)
	}
	addr := &net.UnixAddr{Name: socketPath, Net: "unixgram"}
	var conn *net.UnixConn
	// Under SELinux the socket takes the web server's type: nginx may not
	// send to a socket of the daemon's own (selabel, which may run this
	// twice).
	labelled, err := selabel.ForWebServer(func() (err error) {
		// Delete any existing socket file (= residue from a prior admin.
		// If it's still there, bind fails).
		_ = os.Remove(socketPath)
		conn, err = net.ListenUnixgram("unixgram", addr)
		return err
	})
	if err != nil {
		log.Printf("nginxlog: ListenUnixgram %s failed: %v (= no line of the access log is received)", socketPath, err)
		r.failed = err.Error()
		forget() // nothing bound to replace what the store may hold (handover.go)
		close(r.doneA)
		close(r.doneB)
		close(r.doneC)
		return r
	}
	// No SetReadBuffer: on a unix datagram socket SO_RCVBUF does not bound
	// what waits to be read (unix(7)); net.unix.max_dgram_qlen does, as a
	// count of datagrams, and past it nginx's worker gets EAGAIN and drops
	// the line.  What keeps that queue short is a receiver that never waits
	// on a line: recvLoop hands each one to workLoop and reads on.
	shareDir(socketPath, applySocketPerms(socketPath, perm))
	r.conn = conn
	log.Printf("nginxlog: listening on unix:%s", socketPath)
	if labelled {
		log.Printf("nginxlog: the socket carries the web server's SELinux type (%s), so nginx may send to it", selabel.WebServerType)
	}
	if handoverOn() {
		if err := store(conn); err != nil {
			log.Printf("nginxlog: could not hand the socket to the service manager (%v); a restart will drop nginx's connections", err)
		} else {
			r.stored = true
		}
	}

	go r.recvLoop()
	go r.workLoop()
	go r.flushLoop()
	return r
}

// applySocketPerms gives the socket the mode and group the operator asked
// for (sockperm): 0660 shared with the worker's group, or open to every
// local user when no group can be applied -- said in the log either way,
// since which it is decides who can write lines into the daemon's counts.
// Returns the group the socket was given ("" when none).
func applySocketPerms(path string, perm sockperm.Spec) string {
	res, err := sockperm.Apply(path, perm, 0o660, true)
	for _, n := range res.Notes {
		log.Printf("nginxlog: %s", n)
	}
	if err != nil {
		log.Printf("nginxlog: %v (nginx's worker may not be able to write to the socket)", err)
		return ""
	}
	if res.Group != "" {
		log.Printf("nginxlog: %s is mode %#o, group %s", path, res.Mode, res.Group)
	} else if res.WorldWritable() {
		log.Printf("nginxlog: %s is mode %#o (open to every local user)", path, res.Mode)
	}
	return res.Group
}

// shareDir gives the socket's directory to the socket's group at 0750, so
// the worker passes through it and other local users do not
// (sockperm.ShareDir); 0755 when there is no group to share with.
func shareDir(socketPath, group string) {
	dir := filepath.Dir(socketPath)
	if dir == "" || dir == "." {
		return
	}
	mode, notes := sockperm.ShareDir(dir, group)
	for _, n := range notes {
		log.Printf("nginxlog: %s", n)
	}
	if mode == 0o750 {
		log.Printf("nginxlog: %s is mode 0750, group %s", dir, group)
	}
}

// Receive lets the reader take lines from the socket.  Start binds (or takes
// back) the socket and reads nothing yet; the caller registers its callbacks
// -- the classifier, the country lookup, the honeypot ban -- and then calls
// this, so that no line is handled without them.  Lines that arrive in
// between wait in the socket.
func (r *Reader) Receive() {
	if r == nil || r.ready == nil {
		return
	}
	r.readyOnce.Do(func() { close(r.ready) })
}

// Close: stop the goroutines.  Final-flush remaining buckets and
// delete the socket file -- unless the service manager keeps the socket for
// the next start, which reads on from its path.
func (r *Reader) Close() {
	if r == nil {
		return
	}
	select {
	case <-r.stop:
		return
	default:
		close(r.stop)
	}
	if r.conn != nil {
		// Use SetReadDeadline to break the blocking read and let recvLoop exit.
		_ = r.conn.SetReadDeadline(time.Unix(1, 0))
	}
	<-r.doneA
	<-r.doneC
	<-r.doneB
	r.flushOnce(true)
	if r.conn != nil {
		// The socket stays with the service manager only for a successor
		// that will read it (handover.go).
		if r.stored && !successorTakesOver() {
			log.Printf("nginxlog: the binary that starts next does not take the log socket over; not keeping it")
			letGo(r.conn)
			r.stored = false
		}
		_ = r.conn.Close()
	}
	if r.socketPath != "" && !r.stored {
		_ = os.Remove(r.socketPath)
	}
}

// Loaded: whether the socket is bound, i.e. nginx's lines can arrive.
func (r *Reader) Loaded() bool {
	return r != nil && r.conn != nil
}

// Failed says why the socket could not be opened; "" where it was, and where
// none was asked for.
func (r *Reader) Failed() string {
	if r == nil {
		return ""
	}
	return r.failed
}

// regex is the core of log_format unmask_minimal (= what remains
// after stripping the syslog prefix).
//
//	$msec site=$host kind=$bv_kind fc=$unmask_fc_log
//	  hp=$serve_bot_challenge ip=$remote_addr ja4=$effective_ja4
//	  ua=$unmask_ua_log
//
// nginx's syslog target puts "<priority>" + optionally timestamp +
// host at the head of the line, so we use a simple "find the
// $msec-looking number" anchor.
//
// kind values: the $unmask_bv_kind string the plugin returns
// ("captcha" / "pow" / "" / future additions).  [a-z0-9_-] is enough
// (= plugin implementations always use ASCII lowercase as a constraint).
//
// fc / hp / ip / ja4 / hpuri / bp / scheme / cr / ob / rv / bv / ua are optional groups (= degrade
// gracefully even with older config or mode mismatch).  ua is last and matched with .* —
// it contains spaces, so it must be the final field of the log line.
//
// bv is the pass cookie as the request carried it, once the plugin verified
// it (http.inc's $unmask_bv_log admits the cookie's own alphabet only); the
// per-address count of distinct passes is keyed by it (pass_ip.go).
//
// site is matched as \S* (any non-space): the field carries $host, which is a
// real vhost name with dots / colons (an earlier [A-Za-z0-9_-] charset failed
// to parse anything but a bare "default").
//
// ja4 is matched as \S* too: $effective_ja4 is "-" when the handshake yielded
// no fingerprint (TLS session resumption etc.).  An earlier [A-Za-z0-9_]+
// charset refused that "-", and because the groups are a sequential chain the
// mismatch also un-anchored every later field — hpuri and ua silently parsed
// empty on exactly those lines, so a resumption-visit honeypot ban lost its
// trip URL (reason showed a bare "honeypot") and its UA.  parse() normalizes
// the "-" placeholder to "" (= same meaning: no fingerprint).
var lineRE = regexp.MustCompile(
	`([0-9]+\.[0-9]+) site=(\S*) kind=([a-z0-9_-]*)` +
		`(?: fc=([01]))?(?: hp=([01]))?(?: ip=([0-9a-fA-F:.]+))?(?: ja4=(\S*))?(?: hpuri=(\S*))?` +
		// bp and scheme are optional: the binary is deployed before the config
		// that emits them, so both shapes have to parse for the length of that
		// window.
		`(?: bp=([01]))?(?: scheme=(\S*))?(?: cr=(\S*))?(?: ob=([01]))?(?: rv=([0-9a-f]{12}))?(?: rt=([0-9]+\.[0-9]+))?(?: pv=([01]))?(?: sb=([01]))?` +
		// rt: how long the request took ($request_time, seconds).  Absent from
		// configurations rendered before the field.
		//
		// sfs / sfd / rh: what the configuration logs of Sec-Fetch-Site,
		// Sec-Fetch-Dest and the Referer's host, each passed through a map
		// that admits only the known tokens (a client-written value cannot
		// smuggle a field into the line).  Absent from older configurations.
		// mo: the module file nginx loaded, by content hash (the module's
		// $unmask_module_id, 16 hex); "" from a configuration rendered
		// without the module, absent from older configurations.
		// bvid: the plugin's name for the pass that verified ($unmask_bv_id,
		// 16 hex), absent from configurations before 0.1.58.
		// mc: what the module nginx loaded verifies that older ones do not
		// (its $unmask_module_caps: words, "sig128" so far); "" from a module
		// that has no such variable, absent from configurations before
		// 0.1.58.
		// why / lp: what let the request through, for one the site answered
		// without a challenge (http.inc's $unmask_why_log; "" when unmask
		// answered itself), and the path it asked for (up to the query, 200
		// characters, no space; "" beside a pass cookie).  Absent from
		// configurations rendered before the fields.
		`(?: sfs=([a-z-]*))?(?: sfd=([a-z]*))?(?: rh=([A-Za-z0-9.:-]*))?(?: bv=([0-9A-Za-z.~]*))?(?: bvid=([0-9a-f]*))?(?: mo=([0-9a-f]*))?(?: mc=([a-z0-9,]*))?(?: why=([a-z]*))?(?: lp=(\S*))?` +
		// st: the status the request was answered with ($status, three
		// digits).  Absent from configurations rendered before the field.
		// bx: a bypass address or path matched the request, whether or not a
		// gate saw it (bp= says what a gate did, and is 1 on every line no
		// gate saw).  Absent from configurations rendered before the field.
		// og: the request carried an Origin header ("1"; "" without one).
		// Absent from configurations rendered before the field.
		// rq: what was asked for and what went back (doc, file, head,
		// other); ai: the AI service that sent the visitor ("" for none).
		// Absent from configurations rendered before 0.1.64.
		// pa: the challenge refused a page's own part ("1"; "" for any other
		// line).  Absent from configurations rendered before the field.
		`(?: st=([0-9]{3}))?(?: bx=([01]))?(?: og=(1?))?(?: rq=([a-z]*))?(?: ai=([a-z0-9]*))?(?: pa=(1?))?(?: ua=(.*))?` +
		// The match runs to the end of the line.  Unanchored, a line whose
		// Host carried a space and fields of its own (nginx before 1.21.1
		// passes such a Host through) parsed as those fields, the line's
		// real ones left over and ignored -- a honeypot ban on an address
		// of the client's choosing.  The configuration now logs the Host,
		// the forwarded JA4 and the trap URL without spaces (http.inc's
		// $unmask_site_log and its neighbours); this holds the parser to
		// the whole line as well.
		`$`)

// parsed: struct holding the regex match result.
type parsed struct {
	msec  float64
	site  string
	kind  string // "" / "captcha" / "pow" / future additions
	fc    bool
	hp    bool
	ip    string
	ja4   string
	hpuri string // honeypot trip URI ($request_uri); only set on hp=1 lines
	// bypassed: the configuration let this request through without judging it
	// (bypass IP or bypass path).  Absent on lines written before the config
	// carried the field, which read as false -- the same as "not bypassed",
	// which is the safe way round: it under-counts rather than inventing one.
	bypassed bool
	// scheme: the visitor's scheme, http or https ($unmask_forwarded_proto: the
	// edge's X-Forwarded-Proto behind a terminating LB, else $scheme).  Empty on
	// a line from a configuration that predates the field.
	scheme string
	// cr: the custom rule that decided the request (its id), "" when none
	// did or the configuration predates the field.
	cr string
	// observe: the site was in monitor mode, so the judgement (fc / hp) was
	// recorded and not enforced -- the request went through.  Absent on a
	// line from a configuration that predates the field, or from a site not
	// in the mode; both read the same: enforced.
	observe bool
	// rv: the render id of the configuration nginx logged this line under
	// (renderwatch).  "" on a line from a configuration written before
	// render ids.
	rv string
	// rt: how long the request took, in seconds ($request_time); 0 on a line
	// from a configuration that predates the field.
	rt float64
	// sb: the configuration passed this request on a crawler's name alone
	// (http.inc $is_search_bot: a UA on the list, no vendor range to check it
	// against, on a GET / HEAD).  With fc=0, no cookie and no bypass it is a
	// request that went through on the claim.  Absent on a line from a
	// configuration that predates the field.
	sb bool
	// pv: the configuration verified this request as a link-preview fetcher
	// by its name and the network it called from (http.inc
	// $unmask_preview_verified), so it did not go through on the name alone.
	// Absent on a line from a configuration that predates the field.
	pv bool
	// sfs / sfd / rh: the request's Sec-Fetch-Site and Sec-Fetch-Dest (known
	// tokens only) and the host its Referer names (hostname characters
	// only), as the configuration logged them; "" when absent or from a
	// configuration that predates the fields.  The honeypot ban reads them
	// (TripBannable).
	sfs string
	sfd string
	rh  string
	// bv: the pass cookie the request carried, as the configuration logged
	// it once the plugin verified it; "" without one, or from a
	// configuration that predates the field.
	bv string
	// bvid: the plugin's name for the pass that verified ($unmask_bv_id), the
	// one the daemon counts by: bv is the first _bv the request carried, and
	// the plugin may have let it in on another.  "" without a verified pass,
	// or from a configuration that predates the field.
	bvid string
	// mo: the hash of the module file nginx loaded (renderwatch); "" from a
	// configuration rendered without the module or one that predates the
	// field.
	mo string
	// mc: what that module says it verifies ($unmask_module_caps, words
	// joined by commas); "" from a module without the variable, or from a
	// configuration that predates the field.
	mc string
	// why: what let the request through ($unmask_why_log: cookie, ip, path,
	// name, global, signed, watch, nogate, down, none); "" for a request
	// unmask answered itself, and on a line from a configuration that
	// predates the field.
	why string
	// lp: the path the request asked for, as the configuration logged it
	// beside a reason other than a pass cookie, and beside a pass cookie
	// when the site answered 4xx or an AI service sent the visitor (ai); ""
	// otherwise.
	lp string
	// st: the status the request was answered with ($status); 0 on a line
	// from a configuration that predates the field.
	st int
	// bx: a bypass address or path matched the request (http.inc
	// $unmask_bypassed), read whether a gate saw the request or not --
	// unlike bypassed (bp=), which is 1 on every line of a location with no
	// gate.  false on a line from a configuration that predates the field.
	bx bool
	// og: the request carried an Origin header (http.inc
	// $unmask_origin_log: its presence only, "null" included).  false on a
	// line from a configuration that predates the field.  The honeypot ban
	// reads it (TripBannable).
	og bool
	// rq: what was asked for and what kind of answer went back (http.inc
	// $unmask_rq_log): ReqDoc, ReqFile, ReqHead or ReqOther.  "" on a line
	// from a configuration that predates the field, which ai_reads.go
	// counts nothing of.
	rq string
	// ai: the AI service whose link the visitor opened (http.inc
	// $unmask_ai_log, an aiagents.Service ID); "" for none, or from a
	// configuration that predates the field.
	ai string
	// part: what the challenge answered was a page's own part -- an image, a
	// fetch, the web app manifest -- refused with a 403 where a page would
	// have been served (http.inc $unmask_part_log, which makes the split the
	// daemon makes in its events).  false on a line from a configuration that
	// predates the field: the line then counts as a challenge served, as it
	// did.
	part bool
	ua   string
	// uaClass: the head of ua the classifiers are handed (classUA).
	uaClass string
}

// classifyUAMax is how much of a User-Agent the reader's classifiers read:
// its first bytes as logged.  A crawler names itself well within them, and
// so does a browser; the rest is the client's to fill, nginx logs kilobytes
// of it (8000 bytes, $unmask_ua_log, with a byte above 0x7e written as
// four), and every classifier's cost is in proportion to what it is handed.
// The log has one reader: lines it cannot keep up with are dropped at its queue,
// the honeypot's trips among them.  With the whole User-Agent classified,
// an ordinary line carrying eight kilobytes of it took the reader tens of
// milliseconds and a trip most of a second, so a client that sent such lines
// a few times a second held up the counters and the automatic bans of the
// whole install.
const classifyUAMax = 512

// wholeOr: whole when the line's User-Agent was cut for the match, else the
// field as matched.
func wholeOr(whole, matched string) string {
	if whole != "" {
		return whole
	}
	return matched
}

// classUA is ua as the classifiers read it: its first classifyUAMax bytes.
func classUA(ua string) string {
	if len(ua) > classifyUAMax {
		return ua[:classifyUAMax]
	}
	return ua
}

// plaintext reports whether the request came over the plaintext port.  The
// line says so itself once the configuration logs the scheme; a line from an
// older configuration is read the way it always was: no JA4 means no TLS,
// since the module fingerprints every handshake.
func (p parsed) plaintext() bool {
	if p.scheme != "" {
		return p.scheme == "http"
	}
	return p.ja4 == ""
}

func (r *Reader) parse(line string) (parsed, bool) {
	// The match is held to the end of the line (lineRE), and Go's $ does not
	// match before a trailing newline the way a PCRE $ does.
	line = strings.TrimRight(line, "\r\n")
	long := len(line) > ownLineMin
	// The User-Agent is the line's last field and the one field that holds
	// a space, so the first " ua=" is where it starts.  The match is made
	// over the line with the User-Agent cut to what the classifiers read
	// (classUA): matched whole, a User-Agent of some kilobytes cost the
	// reader in proportion before anything had looked at it.  The field
	// itself is kept as logged.
	uaWhole := ""
	if i := strings.Index(line, " ua="); i >= 0 && len(line)-(i+len(" ua=")) > classifyUAMax {
		uaWhole = line[i+len(" ua="):]
		line = line[:i+len(" ua=")+classifyUAMax]
	}
	m := lineRE.FindStringSubmatch(line)
	if m == nil {
		return parsed{}, false
	}
	v, err := strconv.ParseFloat(m[1], 64)
	if err != nil {
		return parsed{}, false
	}
	s := m[2]
	if s == "" || s == "-" {
		// A Host the configuration would not log as it was ($unmask_site_log
		// is empty then), or "-" for an unset one.
		s = "default"
	}
	if len(s) > 64 {
		// Match the DB site column width.  A longer $host (or a spoofed one)
		// would overflow it and, under MariaDB STRICT_TRANS_TABLES, abort the
		// whole batch upsert -- losing every row in that flush, not just this one.
		s = s[:64]
	}
	ja4 := m[7]
	if ja4 == "-" {
		// nginx renders an unavailable $effective_ja4 as "-"; internally the
		// empty string is the "no fingerprint" value (a ban keyed on it means
		// "any JA4").  Normalize so "-" never becomes a ban key or a stat bucket.
		ja4 = ""
	}
	p := parsed{
		msec: v, site: s,
		kind:     m[3],
		fc:       m[4] == "1",
		hp:       m[5] == "1",
		ip:       m[6],
		ja4:      ja4,
		hpuri:    m[8],
		bypassed: m[9] == "1",
		scheme:   m[10],
		cr:       strings.TrimSuffix(m[11], "-"),
		observe:  m[12] == "1",
		rv:       m[13],
		rt:       seconds(m[14]),
		pv:       m[15] == "1",
		sb:       m[16] == "1",
		sfs:      m[17],
		sfd:      m[18],
		rh:       m[19],
		bv:       m[20],
		bvid:     m[21],
		mo:       m[22],
		mc:       m[23],
		why:      m[24],
		lp:       m[25],
		st:       status3(m[26]),
		bx:       m[27] == "1",
		og:       m[28] == "1",
		rq:       m[29],
		ai:       m[30],
		part:     m[31] == "1",
		ua:       wholeOr(uaWhole, m[32]),
		uaClass:  classUA(m[32]),
	}
	if long {
		p.ownFields()
	}
	return p, true
}

// ownLineMin is the length past which parse gives a line's small fields
// memory of their own (ownFields).
//
// Every field parse returns is a substring of the line, and Go keeps a
// string's whole backing array alive for as long as any substring of it is.
// The line is as long as the client's User-Agent makes it -- nginx logs 8000
// bytes of the header ($unmask_ua_log), a byte above 0x7e as four characters
// -- so an address or a path of a few bytes, kept in one of the
// reader's tables or by one of its observers, kept tens of kilobytes alive:
// the tables' bounds, which count entries, did not bound their bytes.  An
// ordinary line is a few hundred bytes and pays nothing here; past
// ownLineMin the copies cost a few small allocations, on lines a browser
// rarely sends.  So a kept field holds at most ownLineMin bytes of its line,
// wherever it is kept.  The User-Agent, the one field that is long, is cut
// to what is kept and copied where it is kept (keepOwn).
const ownLineMin = 1024

// ownFields copies the small fields of p into memory of their own, off the
// line they were matched in (ownLineMin).  ua and uaClass stay as they are:
// they are the long part, and what keeps them cuts them first.
func (p *parsed) ownFields() {
	for _, f := range []*string{&p.site, &p.ip, &p.ja4, &p.hpuri, &p.scheme, &p.cr, &p.rv,
		&p.sfs, &p.sfd, &p.rh, &p.bv, &p.bvid, &p.mo, &p.mc, &p.why, &p.lp, &p.rq, &p.ai, &p.kind} {
		*f = strings.Clone(*f)
	}
}

// keepOwn is s as a table keeps it: old when the two are the same -- nearly
// every line of a client repeats its last one -- else a copy of s, so the
// table does not keep alive the line s was cut from (ownLineMin).
func keepOwn(old, s string) string {
	if s == old {
		return old
	}
	return strings.Clone(s)
}

// seconds reads the digits lineRE admits as a request's time; 0 for none.
func seconds(s string) float64 {
	v, _ := strconv.ParseFloat(s, 64)
	return v
}

// began is when nginx took the request: a line is written when the request
// is over.  On a line without rt= it is when the line was written.
func (p *parsed) began() time.Time {
	return time.UnixMilli(int64((p.msec-p.rt)*1000 + 0.5))
}

// status3 reads the three digits lineRE admits as a status; 0 for none.
func status3(s string) int {
	if len(s) != 3 {
		return 0
	}
	return int(s[0]-'0')*100 + int(s[1]-'0')*10 + int(s[2]-'0')
}

// Request is one request as the access log reported it, for an observer
// outside the reader (SetRequestObserver): what the automatic bans count.
type Request struct {
	// IP and JA4: the client, as the line names it ("" for no fingerprint).
	IP  string
	JA4 string
	// Site: the Host as logged.
	Site string
	// Status: what the request was answered with; 0 on a line from a
	// configuration that does not log it yet.
	Status int
	// Path: the path asked for, up to the query ("" where the line carries
	// none: unmask answered, or a pass holder's request the site did not
	// answer 4xx, unless an AI service sent them).
	Path string
	// Why: what let the request through to the site -- one of the Let*
	// grounds, LetPreview for a link preview the configuration checked by
	// its network -- or "" for a request unmask answered itself.
	Why string
	// FetchSite, FetchDest, RefHost: the request's Sec-Fetch-Site and
	// Sec-Fetch-Dest and the host its Referer names, each "" when it sent
	// none.  Together they say whether a browser says it sent the request,
	// for a page or for its user (TripBannable).
	FetchSite string
	FetchDest string
	RefHost   string
	// Origin: the request carried an Origin header, as a browser's
	// WebSocket handshake does in place of Sec-Fetch-* (TripBannable).
	Origin bool
	// Plaintext: the request came over plain HTTP, where a browser says
	// nothing of where a request came from (TripBannable).
	Plaintext bool
	// Named, Bypassed, Preview: what the configuration makes of the
	// client whether or not a gate saw the request -- a crawler's name it
	// lets through (sb=), a bypass address or path (bx=), a link preview it
	// verified by its network (pv=).  Why says only what a gate decided, and
	// on a location with no gate it is nogate whatever the request was.
	// Each false on a line from a configuration that predates its field.
	Named    bool
	Bypassed bool
	Preview  bool
	// Monitor: the site is in monitor mode (nothing is enforced on it).
	Monitor bool
	// UA: the User-Agent, as logged.
	UA string
}

// SetRequestObserver registers f to be told of every line the reader parses,
// on the reader's goroutine.  nil removes it.
func (r *Reader) SetRequestObserver(f func(Request)) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.onRequest = f
	r.mu.Unlock()
}

// handedOver: what answered the request was no refusal and no challenge, but
// a 307 that has the client send it again.  The daemon sends one to a client
// whose address has changed, with the pass of the old address moved to the
// new one (handlers, rebindInPlace; the event is "bv_rebind"), and one to a
// form the over-block breaker lets through.  A redirect of the site's own
// has a reason in why=.
func (p parsed) handedOver() bool {
	return p.st == http.StatusTemporaryRedirect && p.why == ""
}

// request is p as an observer is handed it.
func (p parsed) request() Request {
	why := p.why
	if why == LetName && p.pv {
		why = LetPreview
	}
	return Request{IP: p.ip, JA4: p.ja4, Site: p.site, Status: p.st, Path: p.lp, Why: why,
		FetchSite: p.sfs, FetchDest: p.sfd, RefHost: p.rh, Origin: p.og, Plaintext: p.plaintext(),
		Named: p.sb, Bypassed: p.bx, Preview: p.pv, Monitor: p.observe, UA: p.ua}
}

// seen passes on which render and which module nginx wrote the line with.
func (r *Reader) seen(p parsed) {
	if r.renderSeen != nil {
		r.renderSeen(p.rv, p.began())
	}
	if r.moduleSeen != nil {
		r.moduleSeen(p.mo, p.mc)
	}
}

// onLine: called from the recv goroutine.  Just increments the
// counter in the in-memory map.
//
// A line can carry both a pass (kind) and a stop (fc=1): a ban, a deny rule
// and a rate limit answer a client whatever it holds.  Counting priority:
//
//	fc (= stopped)  > kind != "" (= let in on "captcha" / "pow" / future additions)
//	> white (= no signals tripped.  Dashboard computes via total - sum(kinds))
func (r *Reader) onLine(line string) {
	p, ok := r.parse(line)
	if !ok {
		return
	}
	// Honeypot ban -- subject to the vetoes in honeypotBanAllowed (a trip
	// that may not ban: TripBannable; a rescued search/AI crawler).
	if p.hp && r.onHoneypot != nil && p.ip != "" && r.honeypotBanAllowed(p) {
		// The Host as logged: the trap's per-site rule is resolved by it.
		r.onHoneypot(p.ip, p.ja4, p.hpuri, p.site, p.scheme)
	}
	// The automatic bans' count of the line (SetRequestObserver).
	r.mu.Lock()
	onRequest := r.onRequest
	r.mu.Unlock()
	if onRequest != nil {
		onRequest(p.request())
	}
	if p.refusedName() {
		// Nobody's visit.  :443 refuses such a name in the TLS handshake and no
		// line says so; counted here, it would be one the site let in.
		r.refused.add(p.site)
		r.seen(p)
		return
	}
	// From here on the line counts under the site the buckets may hold
	// (OtherSite past the cap, or off the defined list).
	site := r.aggSite(p.site)
	kind := p.kind
	if p.fc {
		// What came of the request, not what it carried: a pass that did not
		// get it past a ban, a deny rule or a rate limit let nobody in.
		kind = "challenge_served"
		if p.part {
			// Refused, and no challenge shown: nobody could have answered one
			// in an image's place, so it is no bot stopped either.
			kind = "part_refused"
		}
		if p.observe {
			// Monitor mode: the judgement fired and nothing was served.  Its
			// own kind, so the composition card can name it and the landing
			// page can say what going live would have stopped.
			kind = "observe_pass"
		} else if p.handedOver() {
			kind = "rebind"
		}
	}
	r.bumpLine(site, kind)
	// crawler_pass / bypass_pass are shares of the same total the composition
	// card divides up, so exactly one of them may fire per request -- and
	// neither may fire for a request that already counted above, as stopped or
	// on a pass cookie, or that share is stolen from.
	//
	// Precedence, strongest statement first:
	//
	//   1. stopped (fc=1) -- the one thing that happened to it.  Who it was,
	//      and what it held, did not get it in.
	//   2. let in on a valid _bv (p.kind "pow" / "captcha") -- somebody already
	//      cleared a challenge for this client.  That it also happened to
	//      match a bypass rule says nothing extra: it would have passed
	//      regardless.
	//   3. a listed crawler -- we know what this client IS, and the card's
	//      benign share is a statement about the client, not about which code
	//      path let it past.  The crawler funnel further down the same page
	//      counts it as a crawler no matter what path it asked for, so filing
	//      it as "passed through" here made one page disagree with itself by
	//      3.2x: 239,996 against 775,973 over a day.
	//   4. bypassed -- the fallback, and it has to be last, because it is the
	//      one bucket that says nothing about the traffic.  It means "exempted
	//      from judgement", so anything we can actually name should be named
	//      first and this should keep only what is left (a package manager, a
	//      monitor, an API client).
	//
	// Both overlaps have been seen in production.  Crawler and bypass firing
	// TOGETHER drove the human remainder negative (fixed in 0.1.18 -- by
	// exclusivity, which is what mattered; the order chosen there was the
	// wrong way round).  Cookie-over-bypass was the bigger one and hid behind
	// it: on an install serving its own assets from bypassed paths a large
	// share of the day's requests was counted twice, and the excess tracked
	// each site's bypass-path share exactly -- heavy where the assets are
	// local, negligible where they sit on a CDN.
	// Classified once, from the head of the User-Agent (classUA): the
	// category serves this switch, the live strip and the crawler funnel
	// below, which used to ask for it a second time.
	cat := ""
	if r.classifyCrawler != nil && p.uaClass != "" {
		cat = r.classifyCrawler(p.uaClass)
	}
	isCrawler := cat != ""
	filed := kind
	switch {
	case kind != "":
		// counted by bumpLine above, as stopped ("observe_pass" on a site in
		// monitor mode) or on its pass; nothing further.
	case isCrawler:
		filed = "crawler_pass"
		r.bumpKind(site, filed)
	case p.bypassed:
		filed = "bypass_pass"
		r.bumpKind(site, filed)
	}
	r.liveHit(p, filed)
	r.seen(p)
	if p.cr != "" {
		r.mu.Lock()
		f := r.ruleHit
		r.mu.Unlock()
		if f != nil {
			f(p.cr)
		}
	}
	// Fold the client IP into the per-minute HLL sketches (= unique-client
	// stats).  Takes what came of the request (kind), not the pass it carried
	// (p.kind): a client whose every request was stopped is a blocked one,
	// whatever it holds.
	r.bumpTrafficHLL(site, p.ip, p.fc, kind, p.ua)
	// Country-hourly aggregation for the 30-day chart's country breakdown.
	// The kind passed here matches the unmask_cookie_minute kind: "" / pow /
	// captcha / challenge_served / part_refused — keep the catalogue aligned
	// so the two tables can be compared 1:1.
	r.bumpCountryHourly(site, p.ip, kind)
	// Per-IP cookie-reuse ranking: only lines carrying a valid _bv cookie
	// (kind="captcha" / "pow") are recorded; bumpCookieIP no-ops for every other
	// kind, so this is at most two string compares on the common path.  Uses the
	// raw p.kind (not the challenge_served alias): a pass shown once too often
	// is reuse, let in or not.  A line the gate judged (bp=0) is what the reuse
	// cap counts; the ranking shows that figure beside the whole.
	r.bumpCookieIP(site, p.ip, p.ja4, p.ua, p.kind, !p.bypassed)
	// The passes behind that reuse: which cookie the line rode on, per
	// address and day (pass_ip.go).  The host as logged is what the cookie is
	// bound to; the bucket's site is the one the other tables use.
	r.bumpPassSaid(site, p.site, p.ip, p.ja4, p.ua, p.bv, p.bvid, p.kind, !p.bypassed,
		saidByPage(p.sfs, p.rh, p.og), time.Now())
	// What the site answered without a challenge, and why (let_through.go):
	// a line whose why= names a reason.
	r.bumpLet(site, p)
	// What an AI read, and whom one sent (ai_reads.go).
	r.bumpAI(site, p, isCrawler)
	// Crawler funnel: every request carries a UA.  fc=1 (= a challenge was the
	// final action) counts as "served"; otherwise the request passed straight
	// through (rescued / valid cookie, or a pass moved to a new address / a
	// site in monitor mode, where nothing is served).  A refused page part is
	// neither, so it is not in the funnel at all: in its total alone it would
	// read as passed.
	// A line with sb=1 and nothing else passing it -- no challenge, no cookie,
	// no bypass -- went through on the crawler's name alone.  The per-site
	// rows are kept under the site the buckets above use.
	if cat != "" && r.d != nil && kind != "part_refused" {
		r.countCrawler(site, cat, p.uaClass, kind == "challenge_served", p.sb && !p.pv && !p.fc && !p.bypassed && p.kind == "", p.ip)
	}
	// Native rDNS post-pass: verify a crawler-claiming visitor and auto-ban a
	// forgery.  Cheap for the common (non-crawler) UA -- the callback short-
	// circuits before any DNS or lock.
	if r.crawlerObserve != nil {
		r.crawlerObserve(p.ip, p.ua)
	}
}

// liveHit counts one access-log line for the dashboard's live strip, by the
// kind the minute buckets filed it under ("" for none), so the two pages file
// a request alike.  Country comes from the same lookup the hourly country
// buckets use, which ipgeo caches.
func (r *Reader) liveHit(p parsed, kind string) {
	r.mu.Lock()
	c, geo := r.live, r.geo
	r.mu.Unlock()
	if c == nil {
		return
	}
	m := live.Of(live.Requests)
	switch kind {
	case "", "part_refused":
		// Judged and let through, on nothing the strip has a tile for; or a
		// page's own part refused, which it has none for either.
	case "challenge_served":
		// Answered by the daemon, and with which page the line does not say:
		// its serve event does, and live.ObserveEvent counts it as a challenge
		// or a refusal.
	case "crawler_pass":
		m |= live.Of(live.Crawler)
	case "bypass_pass", "observe_pass":
		// Past without enforcement: on a bypass, or on a site in monitor mode.
		m |= live.Of(live.Bypass)
	default:
		// In on a pass, whichever kind it is.
		m |= live.Of(live.Pass)
	}
	cc := ""
	if geo != nil && geo.Loaded() && p.ip != "" {
		cc = geo.Lookup(p.ip)
	}
	c.Hit(time.Now(), cc, m)
}

// bumpLine is the minute-bucket increment itself: one call per request.
func (r *Reader) bumpLine(site, kind string) {
	if r == nil || r.d == nil {
		return
	}
	key := bucketKey{minute: time.Now().Unix() / 60, site: site}
	r.mu.Lock()
	b, ok := r.buckets[key]
	if !ok {
		b = &bucket{kinds: map[string]int{}}
		r.buckets[key] = b
	}
	b.total++
	if kind != "" {
		b.kinds[kind]++
	}
	r.mu.Unlock()
}

// bumpKind increments one counter WITHOUT touching the bucket's total.
// bumpLine owns "total" -- one call per access-log line -- so a second
// counter for the same line has to stay out of it or every crawler request
// would be counted twice in the request volume.
func (r *Reader) bumpKind(site, kind string) {
	if r == nil || r.d == nil || kind == "" {
		return
	}
	key := bucketKey{minute: time.Now().Unix() / 60, site: site}
	r.mu.Lock()
	b, ok := r.buckets[key]
	if !ok {
		b = &bucket{kinds: map[string]int{}}
		r.buckets[key] = b
	}
	b.kinds[kind]++
	r.mu.Unlock()
}

// bumpTrafficHLL: fold one request's client IP into the per-minute HLL
// sketches.  ip="" (= the log line carried no ip= field) is a no-op.
//
//	ipAll  <- every request
//	ipChal <- fc == 1 (= the request was stopped), but for one handed over and
//	          a page's own part: an address that was refused nothing else is
//	          no client blocked
//	ipPass <- kind is pow / captcha (= let in on a pass cookie)
//
// kind is what the request is counted under (onLine), not the pass it carried.
// nil-safe (= no-op when the Reader isn't running).
func (r *Reader) bumpTrafficHLL(site, ip string, fc bool, kind, ua string) {
	if r == nil || r.d == nil || ip == "" {
		return
	}
	ipb := []byte(ip)
	key := bucketKey{minute: time.Now().Unix() / 60, site: site}
	r.mu.Lock()
	b, ok := r.buckets[key]
	if !ok {
		b = &bucket{kinds: map[string]int{}}
		r.buckets[key] = b
	}
	b.ipAll.Add(ipb)
	if fc && kind != "rebind" && kind != "part_refused" {
		b.ipChal.Add(ipb)
	}
	if kind == "pow" || kind == "captcha" {
		b.ipPass.Add(ipb)
	}
	r.mu.Unlock()
}

// bumpCountryHourly: resolve client country via ipgeo and increment the
// per-(hour, site, country) request bucket.  kind matches the
// unmask_cookie_minute catalogue ("" / pow / captcha / challenge_served /
// part_refused).
// "" only bumps total (= the "no signal" share is back-computed on read as
// total - SUM(kinds), same as cookie_minute).
//
// nil-safe (= no-op when the Reader isn't running).  geo == nil, or no
// database loaded, folds every public address into country="" (rendered as
// "Unknown" on read); a local address is ipgeo.Local whenever there is a
// reader, since telling one takes no database.  ip == "" (= log line
// carried no ip= field) also produces "".
func (r *Reader) bumpCountryHourly(site, ip, kind string) {
	if r == nil || r.d == nil {
		return
	}
	cc := ""
	if r.geo != nil && ip != "" {
		cc = r.geo.Lookup(ip)
	}
	key := countryHourKey{hour: time.Now().Unix() / 3600, site: site, country: cc}
	r.mu.Lock()
	b, ok := r.countryHourlyBuckets[key]
	if !ok {
		b = &countryHourBucket{kinds: map[string]int{}}
		r.countryHourlyBuckets[key] = b
	}
	b.total++
	if kind != "" {
		b.kinds[kind]++
	}
	r.mu.Unlock()
}

// countCrawler is bumpCrawler past the classification: cat is ua's category
// (crawlerCategory), never "".
func (r *Reader) countCrawler(site, cat, ua string, served, named bool, ip string) {
	if site == "" {
		site = "default" // a request without a host, as parse files it
	}
	now := time.Now().Unix()
	key := crawlerKey{minute: now / 60, category: cat}
	// Where a name-only request came from, for the country tab's estimate
	// (outside the lock: the mmdb lookup).
	cc := ""
	if named && r.geo != nil && ip != "" {
		cc = r.geo.Lookup(ip)
	}
	// Resolve the individual crawler within the category (= the drill-down
	// dimension) outside the lock -- regex matching must not hold r.mu.  Empty
	// when the namer is unwired (= only per-category aggregation runs).
	var dkey crawlerDetailKey
	haveDetail, verified := false, false
	if r.crawlerNamer != nil {
		if name := fitColumn(r.crawlerNamer(classUA(ua), cat), crawlerNameWidth); name != "" {
			dkey = crawlerDetailKey{hour: now / 3600, category: cat, crawler: name}
			haveDetail = true
			// Whether the address is one the crawler's vendor publishes: a
			// prefix lookup, outside the lock like the two above.
			if r.crawlerInRange != nil && ip != "" {
				verified = r.crawlerInRange(name, ip)
			}
		}
	}
	r.mu.Lock()
	b := r.crawlerBuckets[key]
	if b == nil {
		b = &crawlerBucket{}
		r.crawlerBuckets[key] = b
	}
	b.total++
	if served {
		b.served++
	}
	if haveDetail {
		if r.crawlerDetailBuckets == nil { // defensive: Start() inits it; direct-construct callers may not
			r.crawlerDetailBuckets = map[crawlerDetailKey]*crawlerBucket{}
		}
		db := r.crawlerDetailBuckets[dkey]
		if db == nil {
			db = &crawlerBucket{}
			r.crawlerDetailBuckets[dkey] = db
		}
		db.total++
		if served {
			db.served++
		}
		// The same request under its site, for the card with a site picked
		// and for the CSV.
		if r.crawlerSiteBuckets == nil { // as above: a Reader made by hand may have none
			r.crawlerSiteBuckets = map[crawlerSiteKey]*crawlerSiteBucket{}
		}
		skey := crawlerSiteKey{hour: dkey.hour, site: site, category: cat, crawler: dkey.crawler}
		sb := r.crawlerSiteBuckets[skey]
		if sb == nil {
			if len(r.crawlerSiteBuckets) >= crawlerSiteBucketsMax && site != OtherSite {
				// Only while nothing drains them (crawlerSiteBucketsMax): a
				// site and crawler with no bucket yet go under OtherSite.
				skey.site = OtherSite
				sb = r.crawlerSiteBuckets[skey]
			}
			if sb == nil {
				sb = &crawlerSiteBucket{}
				r.crawlerSiteBuckets[skey] = sb
			}
		}
		sb.total++
		if served {
			sb.served++
		}
		if verified {
			sb.verified++
		}
		if named {
			sb.named++
			if r.namedBuckets == nil {
				r.namedBuckets = map[namedKey]*namedBucket{}
			}
			nk := namedKey{hour: dkey.hour, crawler: dkey.crawler, country: cc}
			nb := r.namedBuckets[nk]
			if nb == nil {
				nb = &namedBucket{}
				r.namedBuckets[nk] = nb
			}
			nb.cnt++
			if ip != "" {
				nb.ips.Add([]byte(ip))
			}
		}
	}
	r.mu.Unlock()
}

// cookieIPUAMax bounds the UA stored in unmask_cookie_ip_minute to the column
// width (= unmask_event.user_agent VARCHAR(255)).  A longer UA under MariaDB
// STRICT_TRANS_TABLES would abort the whole flush batch, so clamp it here --
// mirroring parse()'s site truncation.
const cookieIPUAMax = 255

// fitColumn makes s a value a utf8mb4 column of n characters takes: bytes
// that are not UTF-8 are dropped, and what lies past n characters is cut, on
// a character.
//
// The User-Agent was cut at 255 bytes, which can fall inside a character.
// MariaDB refuses such a string, and with it the transaction it rides in --
// the whole minute's flush.  The rows go back into memory and are tried
// again the next minute, with the same value among them: one request, and
// the per-minute tables stood still until the daemon was restarted.
func fitColumn(s string, n int) string { return db.FitColumn(s, n) }

// crawlerNameWidth is the width of the crawler column in the three tables
// that keep a crawler's name.  classify cuts a name to as many bytes, which
// a pattern that is not ASCII can end inside a character; fitColumn makes
// it a value the column takes.
const crawlerNameWidth = 48

// cookieIPKinds: the _bv kinds whose reuse is ranked per IP.  Deliberately not
// every value $bv_kind can take: "challenge_served" is a challenge being shown
// (which does write an unmask_event row, so hunt already sees it) and "" is no
// cookie at all -- neither is a cookie being reused.
func cookieIPKinds(kind string) bool {
	return kind == "captcha" || kind == "pow" || kind == "rebind"
}

// bumpCookieIP: record one cookie-reuse request into the per-(minute, site, ip,
// kind) bucket.  Only a presented valid _bv cookie counts ("captcha" / "pow" /
// "rebind"); every other kind is a no-op, so the hot path adds at most two string compares
// per log line.  ja4 / ua keep the latest value seen for the IP within the
// minute bucket.
//
// "rebind" joined the list when the plugin learned to name that kind: those
// requests used to arrive labelled "captcha" and were ranked with the rest, so
// leaving them out would have quietly removed a re-binding client from the one
// ranking that shows its per-address volume -- a blind spot created by making
// the classification more honest, which is the worst way to acquire one.
//
// This runs on the log-reader goroutine, never on a request path: nginx already
// emits ip= and kind= on every line (log_format unmask_minimal) and the DB is
// touched once a minute by flushOnce, so widening the filter costs a map lookup
// per matching line and nothing in nginx.
//
// nil-safe (= no-op when the Reader isn't running).  ip="" (= log line carried
// no ip= field) is a no-op since there is no client to rank.
func (r *Reader) bumpCookieIP(site, ip, ja4, ua, kind string, judged bool) {
	if r == nil || r.d == nil || !cookieIPKinds(kind) || ip == "" {
		return
	}
	ua = fitColumn(ua, cookieIPUAMax)
	ja4 = fitColumn(ja4, passJA4Width)
	now := time.Now().Unix()
	key := cookieIPKey{minute: now / 60, site: site, ip: ip, kind: kind}
	r.mu.Lock()
	b, ok := r.cookieIPBuckets[key]
	if !ok {
		// A new key is kept: its strings get memory of their own
		// (ownLineMin).  A lookup needs none.
		key.site, key.ip, key.kind = strings.Clone(site), strings.Clone(ip), strings.Clone(kind)
		if len(r.cookieIPBuckets) >= cookieIPBucketsMax {
			// Only while nothing drains them -- a schema update's hold, a
			// database that refuses writes: a new address is not counted
			// rather than let the map grow for as long as that lasts.
			r.mu.Unlock()
			return
		}
		b = &cookieIPBucket{}
		r.cookieIPBuckets[key] = b
	}
	b.cnt++
	if judged {
		b.judged++
	}
	b.ja4 = keepOwn(b.ja4, ja4)
	b.ua = keepOwn(b.ua, ua)
	b.lastSeen = now
	r.mu.Unlock()
}

// cookieIPBucketsMax bounds the per-(minute, site, address) buckets kept
// between flushes.  A flush drains them every minute; the bound is reached
// only when flushes cannot write -- through a schema update's hold, which
// keeps them for as long as an index build takes -- and a flood of addresses
// must not grow them without limit meanwhile.
const cookieIPBucketsMax = 200000

// flushOnce: UPSERT buckets "older than the current minute" into the DB.
// final=true flushes everything including the current minute (= for shutdown).
// Cookie-minute, crawler-minute and country-hourly buckets all flush in the
// same transaction so a partial commit can never leave them inconsistent.
// logKeptAtStop says what a stop during a hold leaves unwritten: the
// minute buckets counted while the database's writes were held by a run
// from the shell, which the daemon cannot stop.  They are not carried over
// -- those minutes' statistics stay short -- and the loss is said, not
// silent (review finding S5).  The bans, events and audit rows of the same
// minutes are carried over (package spill).
func (r *Reader) logKeptAtStop() {
	r.mu.Lock()
	buckets, requests := len(r.buckets), int64(0)
	for _, b := range r.buckets {
		requests += int64(b.total)
	}
	r.mu.Unlock()
	if buckets > 0 {
		log.Printf("nginxlog: the database's writes are still held at the stop (a schema update or a compaction from the shell); "+
			"the counts of %d minute bucket(s), %d request(s), kept meanwhile are not written, and those minutes' statistics stay short", buckets, requests)
	}
}

// unwrittenSince is the start of the oldest minute whose counts the reader
// holds and has not written: in its buckets, or on their way to the
// database in a flush (flushingFrom).  Counted while the database's writes
// are held, or put back by a flush that failed, they can be hours old by the
// time they are written, and the dashboard's time-cursor rollups must not
// fold those hours before then (db.KeepsUnwritten).  Only the counts those
// rollups read are asked after -- the traffic sketches and pass counts of
// the minute buckets, and the country counts; the other tables are read as
// they stand.  ok is false when there are none.
func (r *Reader) unwrittenSince() (time.Time, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	oldest := r.flushingFrom
	for k := range r.buckets {
		if oldest == 0 || k.minute < oldest {
			oldest = k.minute
		}
	}
	for k := range r.countryHourlyBuckets {
		if m := k.hour * 60; oldest == 0 || m < oldest {
			oldest = m
		}
	}
	if oldest == 0 {
		return time.Time{}, false
	}
	return time.Unix(oldest*60, 0), true
}

// setFlushingFrom sets flushingFrom under mu.
func (r *Reader) setFlushingFrom(minute int64) {
	r.mu.Lock()
	r.flushingFrom = minute
	r.mu.Unlock()
}

func (r *Reader) flushOnce(final bool) {
	if r == nil || r.d == nil {
		return
	}
	if r.beforeFlush != nil {
		r.beforeFlush() // a test's seam
	}
	// A schema update holds the write lock: the buckets stay in memory,
	// keep counting, and go out with the first flush after it.
	if r.d.WritesHeld() {
		if final {
			r.logKeptAtStop()
		}
		return
	}
	nowMin := time.Now().Unix() / 60

	type entry struct {
		key bucketKey
		b   bucket
	}
	type crawlerEntry struct {
		key crawlerKey
		b   crawlerBucket
	}
	type crawlerDetailEntry struct {
		key crawlerDetailKey
		b   crawlerBucket
	}
	type crawlerSiteEntry struct {
		key crawlerSiteKey
		b   crawlerSiteBucket
	}

	type namedEntry struct {
		key namedKey
		b   namedBucket
	}
	type countryEntry struct {
		key countryHourKey
		b   countryHourBucket
	}
	type cookieIPEntry struct {
		key cookieIPKey
		b   cookieIPBucket
	}
	r.mu.Lock()
	// from: the oldest minute taken out of the buckets unwrittenSince asks
	// after, for flushingFrom.
	var from int64
	ready := make([]entry, 0, len(r.buckets))
	for k, b := range r.buckets {
		if final || k.minute < nowMin {
			if from == 0 || k.minute < from {
				from = k.minute
			}
			// deep copy to avoid sharing the kinds map with later mutations
			copyKinds := make(map[string]int, len(b.kinds))
			for kk, vv := range b.kinds {
				copyKinds[kk] = vv
			}
			ready = append(ready, entry{k, bucket{
				total: b.total, kinds: copyKinds,
				ipAll: b.ipAll, ipChal: b.ipChal, ipPass: b.ipPass,
			}})
			delete(r.buckets, k)
		}
	}
	crawlerReady := make([]crawlerEntry, 0, len(r.crawlerBuckets))
	for k, b := range r.crawlerBuckets {
		if final || k.minute < nowMin {
			crawlerReady = append(crawlerReady, crawlerEntry{k, *b})
			delete(r.crawlerBuckets, k)
		}
	}
	// crawler-detail buckets flush every tick (including the current hour),
	// same as country-hourly: the UPSERT accumulates, so re-flushing the same
	// (hour, category, crawler) keeps adding the new delta and the popover is
	// fresh within ~60s instead of waiting for an hour boundary.
	crawlerDetailReady := make([]crawlerDetailEntry, 0, len(r.crawlerDetailBuckets))
	for k, b := range r.crawlerDetailBuckets {
		crawlerDetailReady = append(crawlerDetailReady, crawlerDetailEntry{k, *b})
		delete(r.crawlerDetailBuckets, k)
	}
	// the per-site crawler buckets flush every tick too, for the same reason.
	crawlerSiteReady := make([]crawlerSiteEntry, 0, len(r.crawlerSiteBuckets))
	for k, b := range r.crawlerSiteBuckets {
		crawlerSiteReady = append(crawlerSiteReady, crawlerSiteEntry{k, *b})
		delete(r.crawlerSiteBuckets, k)
	}
	// name-only claims flush every tick too, for the same reason.
	namedReady := make([]namedEntry, 0, len(r.namedBuckets))
	for k, b := range r.namedBuckets {
		namedReady = append(namedReady, namedEntry{k, *b})
		delete(r.namedBuckets, k)
	}
	countryReady := make([]countryEntry, 0, len(r.countryHourlyBuckets))
	for k, b := range r.countryHourlyBuckets {
		// country buckets flush every tick (including the current hour) so the
		// 30-day chart reflects activity within ~60s instead of needing an
		// hour boundary.  The UPSERT accumulates, so re-flushing the same
		// (hour, site, country, kind) keeps adding the new delta safely.
		if m := k.hour * 60; from == 0 || m < from {
			from = m
		}
		copyKinds := make(map[string]int, len(b.kinds))
		for kk, vv := range b.kinds {
			copyKinds[kk] = vv
		}
		countryReady = append(countryReady, countryEntry{k, countryHourBucket{total: b.total, kinds: copyKinds}})
		delete(r.countryHourlyBuckets, k)
		_ = final
	}
	// cookie-ip buckets flush once the minute closes (like cookie_minute /
	// crawler_minute) so the current minute keeps accumulating until it is whole.
	cookieIPReady := make([]cookieIPEntry, 0, len(r.cookieIPBuckets))
	for k, b := range r.cookieIPBuckets {
		if final || k.minute < nowMin {
			cookieIPReady = append(cookieIPReady, cookieIPEntry{k, *b})
			delete(r.cookieIPBuckets, k)
		}
	}
	// pass-count buckets flush every tick: the row keeps the levels and
	// accumulates the deltas, so the day's figures are fresh within ~60s.
	passReady := r.collectPassLocked(time.Now())
	// let-through buckets flush every tick too: the rows accumulate deltas.
	letReady := r.collectLetLocked(time.Now())
	aiReady := r.collectAILocked(time.Now())
	r.flushingFrom = from
	r.mu.Unlock()
	// However the flush ends -- written, put back by restore below (which
	// runs first), or cut short by a panic -- its counts are no longer on
	// their way.  Left set, it would hold the rollups back for good.
	defer r.setFlushingFrom(0)

	if len(ready) == 0 && len(crawlerReady) == 0 && len(crawlerDetailReady) == 0 && len(crawlerSiteReady) == 0 && len(namedReady) == 0 && len(countryReady) == 0 && len(cookieIPReady) == 0 && len(passReady) == 0 && len(letReady) == 0 && aiReady.empty() {
		return
	}

	// Ten seconds for a minute's worth; more for the backlog of a hold, which
	// is written in this one transaction and would otherwise miss the
	// deadline at every try.
	rows := len(ready)*4 + len(crawlerReady) + len(crawlerDetailReady) + len(crawlerSiteReady) + len(namedReady) + len(countryReady)*2 + len(cookieIPReady) + len(passReady) + letRows(letReady) + aiReady.rows()
	within := 10*time.Second + time.Duration(rows)*time.Millisecond
	if within > 2*time.Minute {
		within = 2 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), within)
	defer cancel()

	// restore puts what was taken back into memory, merged with what has
	// been counted since, for the next flush to retry.  On every failure --
	// the transaction is rolled back, so nothing is counted twice.  It used
	// to happen only when the transaction could not begin: a statement or a
	// commit that failed lost every bucket it carried, and after a schema
	// update's hold that is everything counted during the build.
	restore := func() {
		r.mu.Lock()
		for _, e := range ready {
			b, ok := r.buckets[e.key]
			if !ok {
				bb := bucket{
					total: e.b.total, kinds: map[string]int{},
					ipAll: e.b.ipAll, ipChal: e.b.ipChal, ipPass: e.b.ipPass,
				}
				for k, v := range e.b.kinds {
					bb.kinds[k] = v
				}
				r.buckets[e.key] = &bb
			} else {
				b.total += e.b.total
				for k, v := range e.b.kinds {
					b.kinds[k] += v
				}
				b.ipAll.Merge(&e.b.ipAll)
				b.ipChal.Merge(&e.b.ipChal)
				b.ipPass.Merge(&e.b.ipPass)
			}
		}
		for _, e := range crawlerReady {
			if b, ok := r.crawlerBuckets[e.key]; ok {
				b.total += e.b.total
				b.served += e.b.served
			} else {
				bb := e.b
				r.crawlerBuckets[e.key] = &bb
			}
		}
		for _, e := range crawlerDetailReady {
			if b, ok := r.crawlerDetailBuckets[e.key]; ok {
				b.total += e.b.total
				b.served += e.b.served
			} else {
				bb := e.b
				r.crawlerDetailBuckets[e.key] = &bb
			}
		}
		for _, e := range crawlerSiteReady {
			if b, ok := r.crawlerSiteBuckets[e.key]; ok {
				b.total += e.b.total
				b.served += e.b.served
				b.verified += e.b.verified
				b.named += e.b.named
			} else {
				bb := e.b
				if r.crawlerSiteBuckets == nil {
					r.crawlerSiteBuckets = map[crawlerSiteKey]*crawlerSiteBucket{}
				}
				r.crawlerSiteBuckets[e.key] = &bb
			}
		}
		// The name-only claims were the one family taken out above and not
		// put back here: a failed flush lost the hour's count of requests
		// passed on a crawler's name, while the drill-down beside it kept its.
		for _, e := range namedReady {
			if b, ok := r.namedBuckets[e.key]; ok {
				b.cnt += e.b.cnt
				b.ips.Merge(&e.b.ips)
			} else {
				if r.namedBuckets == nil {
					r.namedBuckets = map[namedKey]*namedBucket{}
				}
				bb := e.b
				r.namedBuckets[e.key] = &bb
			}
		}
		for _, e := range countryReady {
			b, ok := r.countryHourlyBuckets[e.key]
			if !ok {
				bb := countryHourBucket{total: e.b.total, kinds: map[string]int{}}
				for k, v := range e.b.kinds {
					bb.kinds[k] = v
				}
				r.countryHourlyBuckets[e.key] = &bb
			} else {
				b.total += e.b.total
				for k, v := range e.b.kinds {
					b.kinds[k] += v
				}
			}
		}
		for _, e := range cookieIPReady {
			if b, ok := r.cookieIPBuckets[e.key]; ok {
				b.cnt += e.b.cnt
				b.judged += e.b.judged
				// keep the most recent ja4 / ua for the IP-minute
				if e.b.lastSeen >= b.lastSeen {
					b.lastSeen = e.b.lastSeen
					b.ja4 = e.b.ja4
					b.ua = e.b.ua
				}
			} else {
				bb := e.b
				r.cookieIPBuckets[e.key] = &bb
			}
		}
		r.restorePassLocked(passReady)
		r.restoreLetLocked(letReady)
		r.restoreAILocked(aiReady)
		r.mu.Unlock()
	}

	// On a MariaDB that several nodes share, one flush at a time: the
	// unique-address sketches below are read, merged and written back, and
	// two nodes doing that to one minute at once kept only the sketch
	// written last.  The lock is taken on the transaction's own connection
	// (db.BeginTrafficFlush); on SQLite there is nothing to take.
	tx, flushDone, got, err := r.d.BeginTrafficFlush(ctx)
	if err != nil {
		log.Printf("nginxlog: flush BeginTx: %v", err)
		restore() // retry on the next flush
		return
	}
	if !got {
		log.Printf("nginxlog: flush: another node's flush held the lock past the wait; these rows go out with the next flush")
		restore() // retry on the next flush
		return
	}
	// After the rollback below, which is deferred later and so runs first.
	defer flushDone()

	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
			restore()
		}
	}()

	stmtKind := upsertStmt(r.d.Driver)
	for _, e := range ready {
		// 1 row: kind="total" gets total +N
		if _, err := tx.ExecContext(ctx, stmtKind,
			e.key.minute, e.key.site, "total", e.b.total); err != nil {
			log.Printf("nginxlog: flush exec(total): %v", err)
			return
		}
		// 1 row per non-empty kind (= captcha / pow / challenge_served / future additions)
		for k, v := range e.b.kinds {
			if v == 0 || k == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmtKind,
				e.key.minute, e.key.site, k, v); err != nil {
				log.Printf("nginxlog: flush exec(kind=%s): %v", k, err)
				return
			}
		}
		// HLL sketches: read-merge-write so a restart / late datagram for an
		// already-flushed minute unions with the stored sketch instead of
		// overwriting it.  Empty sketches are skipped (no row).
		for _, sk := range []struct {
			kind string
			s    hll.Sketch
		}{{"ip", e.b.ipAll}, {"ipc", e.b.ipChal}, {"ipp", e.b.ipPass}} {
			if sk.s.Empty() {
				continue
			}
			var prev []byte
			row := tx.QueryRowContext(ctx,
				`SELECT sketch FROM unmask_traffic_hll WHERE bucket_min = ? AND site = ? AND kind = ?`,
				e.key.minute, e.key.site, sk.kind)
			if err := row.Scan(&prev); err == nil && len(prev) > 0 {
				sk.s.Merge(hll.Load(prev))
			}
			if _, err := tx.ExecContext(ctx, trafficHLLUpsert(r.d.Driver),
				e.key.minute, e.key.site, sk.kind, sk.s.Bytes()); err != nil {
				log.Printf("nginxlog: flush exec(hll=%s): %v", sk.kind, err)
				return
			}
		}
	}
	stmtCrawler := crawlerUpsertStmt(r.d.Driver)
	for _, e := range crawlerReady {
		if _, err := tx.ExecContext(ctx, stmtCrawler,
			e.key.minute, e.key.category, e.b.total, e.b.served); err != nil {
			log.Printf("nginxlog: flush exec(crawler=%s): %v", e.key.category, err)
			return
		}
	}
	stmtCrawlerDetail := crawlerDetailUpsertStmt(r.d.Driver)
	for _, e := range crawlerDetailReady {
		if _, err := tx.ExecContext(ctx, stmtCrawlerDetail,
			e.key.hour, e.key.category, e.key.crawler, e.b.total, e.b.served); err != nil {
			log.Printf("nginxlog: flush exec(crawler-detail %s/%s): %v", e.key.category, e.key.crawler, err)
			return
		}
	}
	stmtCrawlerSite := crawlerSiteUpsertStmt(r.d.Driver)
	for _, e := range crawlerSiteReady {
		if _, err := tx.ExecContext(ctx, stmtCrawlerSite,
			e.key.hour, e.key.site, e.key.category, e.key.crawler,
			e.b.total, e.b.served, e.b.verified, e.b.named); err != nil {
			log.Printf("nginxlog: flush exec(crawler-site %s/%s): %v", e.key.category, e.key.crawler, err)
			return
		}
	}
	// Name-only claims: the count accumulates; the address sketch is
	// read-merge-written like the traffic sketches, so a restart or a late
	// line unions with what is stored instead of overwriting it.
	stmtNamed := namedUpsertStmt(r.d.Driver)
	for _, e := range namedReady {
		var prev []byte
		row := tx.QueryRowContext(ctx,
			`SELECT ips FROM unmask_crawler_named_hourly WHERE bucket_hour = ? AND crawler = ? AND country = ?`,
			e.key.hour, e.key.crawler, e.key.country)
		if err := row.Scan(&prev); err == nil && len(prev) > 0 {
			e.b.ips.Merge(hll.Load(prev))
		}
		if _, err := tx.ExecContext(ctx, stmtNamed,
			e.key.hour, e.key.crawler, e.key.country, e.b.cnt, e.b.ips.Bytes()); err != nil {
			log.Printf("nginxlog: flush exec(named %s): %v", e.key.crawler, err)
			return
		}
	}
	stmtCountry := countryHourlyUpsertStmt(r.d.Driver)
	for _, e := range countryReady {
		// 1 row for kind="total" + 1 row per non-empty kind, mirroring the
		// cookie_minute upsert so the two tables read 1:1.
		if _, err := tx.ExecContext(ctx, stmtCountry,
			e.key.hour, e.key.site, e.key.country, "total", e.b.total); err != nil {
			log.Printf("nginxlog: flush exec(country total): %v", err)
			return
		}
		for k, v := range e.b.kinds {
			if v == 0 || k == "" {
				continue
			}
			if _, err := tx.ExecContext(ctx, stmtCountry,
				e.key.hour, e.key.site, e.key.country, k, v); err != nil {
				log.Printf("nginxlog: flush exec(country kind=%s): %v", k, err)
				return
			}
		}
	}
	stmtCookieIP := cookieIPUpsertStmt(r.d.Driver)
	for _, e := range cookieIPReady {
		// Pack the IP to the canonical bytes form (= unmask_event.ip_address: 4B
		// v4 / 16B v6) so the read side's ipFromBytes decodes it.  An unparseable
		// IP is skipped rather than stored as garbage.
		ipb := events.PackIP(e.key.ip)
		if ipb == nil {
			continue
		}
		lastSeen := time.Unix(e.b.lastSeen, 0).UTC().Format("2006-01-02 15:04:05.000")
		if _, err := tx.ExecContext(ctx, stmtCookieIP,
			e.key.minute, e.key.site, ipb, e.key.kind, e.b.ja4, e.b.ua, e.b.cnt, e.b.judged, lastSeen); err != nil {
			log.Printf("nginxlog: flush exec(cookie-ip): %v", err)
			return
		}
	}
	if err := r.execLet(ctx, tx, letReady); err != nil {
		log.Printf("nginxlog: flush exec(let): %v", err)
		return
	}
	if err := r.execAI(ctx, tx, aiReady); err != nil {
		log.Printf("nginxlog: flush exec(ai): %v", err)
		return
	}
	if err := r.execPass(ctx, tx, passReady); err != nil {
		log.Printf("nginxlog: flush exec(pass-ip): %v", err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("nginxlog: flush commit: %v", err)
		return
	}
	committed = true
	// After the commit: whoever follows the notice to the list finds the
	// rows there.
	r.tellLetFault(letReady)
	r.keepAISince(ctx)
}

// upsertStmt: accumulate cnt with (bucket_min, site, kind) as the unique key.
// Extensibility: kind can be any ASCII string.  New kinds don't require a schema change.
func upsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(bucket_min, site, kind) DO UPDATE SET
				cnt = cnt + excluded.cnt`
	}
	return `INSERT INTO unmask_cookie_minute (bucket_min, site, kind, cnt)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			cnt = cnt + VALUES(cnt)`
}

// crawlerUpsertStmt: accumulate total + served with (bucket_min, category) as
// the unique key, into unmask_crawler_minute.
func crawlerUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_crawler_minute (bucket_min, category, total, served)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(bucket_min, category) DO UPDATE SET
				total = total + excluded.total, served = served + excluded.served`
	}
	return `INSERT INTO unmask_crawler_minute (bucket_min, category, total, served)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			total = total + VALUES(total), served = served + VALUES(served)`
}

// crawlerDetailUpsertStmt: accumulate total + served with (bucket_hour,
// category, crawler) as the unique key, into unmask_crawler_detail_hourly.
// The per-crawler drill-down layered on crawlerUpsertStmt's per-category one.
func crawlerDetailUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_crawler_detail_hourly (bucket_hour, category, crawler, total, served)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(bucket_hour, category, crawler) DO UPDATE SET
				total = total + excluded.total, served = served + excluded.served`
	}
	return `INSERT INTO unmask_crawler_detail_hourly (bucket_hour, category, crawler, total, served)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			total = total + VALUES(total), served = served + VALUES(served)`
}

// crawlerSiteUpsertStmt: accumulate the four counters with (bucket_hour, site,
// category, crawler) as the unique key, into unmask_crawler_site_hourly.  The
// drill-down's rows once more, with the site kept.
func crawlerSiteUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_crawler_site_hourly (bucket_hour, site, category, crawler, total, served, verified, named)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(bucket_hour, site, category, crawler) DO UPDATE SET
				total = total + excluded.total, served = served + excluded.served,
				verified = verified + excluded.verified, named = named + excluded.named`
	}
	return `INSERT INTO unmask_crawler_site_hourly (bucket_hour, site, category, crawler, total, served, verified, named)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			total = total + VALUES(total), served = served + VALUES(served),
			verified = verified + VALUES(verified), named = named + VALUES(named)`
}

// namedUpsertStmt: accumulate cnt with (bucket_hour, crawler, country) as the
// unique key, into unmask_crawler_named_hourly; ips takes the merged sketch
// the caller computed (read-merge-write), so it is replaced, not added.
func namedUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_crawler_named_hourly (bucket_hour, crawler, country, cnt, ips)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(bucket_hour, crawler, country) DO UPDATE SET
				cnt = cnt + excluded.cnt, ips = excluded.ips`
	}
	return `INSERT INTO unmask_crawler_named_hourly (bucket_hour, crawler, country, cnt, ips)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			cnt = cnt + VALUES(cnt), ips = VALUES(ips)`
}

// countryHourlyUpsertStmt: accumulate cnt with (bucket_hour, site, country,
// kind) as the unique key, into unmask_traffic_country_hourly.  Mirrors the
// cookie_minute upsert pattern.
func countryHourlyUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_traffic_country_hourly (bucket_hour, site, country, kind, cnt)
			VALUES (?, ?, ?, ?, ?)
			ON CONFLICT(bucket_hour, site, country, kind) DO UPDATE SET
				cnt = cnt + excluded.cnt`
	}
	return `INSERT INTO unmask_traffic_country_hourly (bucket_hour, site, country, kind, cnt)
		VALUES (?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			cnt = cnt + VALUES(cnt)`
}

// cookieIPUpsertStmt: accumulate cnt with (bucket_min, site, ip, kind) as the
// unique key, into unmask_cookie_ip_minute.  ja4 / ua / last_seen take the
// latest write (= the most recent flush for that IP-minute wins), giving the
// read side a representative fingerprint + last-activity timestamp per IP.
func cookieIPUpsertStmt(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_cookie_ip_minute (bucket_min, site, ip, kind, ja4, ua, cnt, judged, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(bucket_min, site, ip, kind) DO UPDATE SET
				cnt = cnt + excluded.cnt, judged = judged + excluded.judged,
				ja4 = excluded.ja4, ua = excluded.ua, last_seen = excluded.last_seen`
	}
	return `INSERT INTO unmask_cookie_ip_minute (bucket_min, site, ip, kind, ja4, ua, cnt, judged, last_seen)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE
			cnt = cnt + VALUES(cnt), judged = judged + VALUES(judged),
			ja4 = VALUES(ja4), ua = VALUES(ua), last_seen = VALUES(last_seen)`
}

// trafficHLLUpsert: write an HLL sketch for (bucket_min, site, kind).  The
// caller has already merged any previously-stored sketch in, so a conflict
// just overwrites with the merged result.
func trafficHLLUpsert(drv db.Driver) string {
	if drv == db.DriverSQLite {
		return `INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch)
			VALUES (?, ?, ?, ?)
			ON CONFLICT(bucket_min, site, kind) DO UPDATE SET sketch = excluded.sketch`
	}
	return `INSERT INTO unmask_traffic_hll (bucket_min, site, kind, sketch)
		VALUES (?, ?, ?, ?)
		ON DUPLICATE KEY UPDATE sketch = VALUES(sketch)`
}

// flushEvery is the flush loop's tick (a variable for the tests).
var flushEvery = 60 * time.Second

// flushLoop: 60-second ticker.  A panic in a flush ends that flush, not
// the loop (safe.Guard): the buckets stay in memory and go out with the
// next tick, after the guard's wait.  Through 0.1.53 the loop as a whole
// was recovered, and one panic left the counters to grow in memory, and
// the statistics to stop, for the life of the process.
func (r *Reader) flushLoop() {
	defer close(r.doneB)
	guard := safe.NewGuard("nginxlog-flush")
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	for {
		select {
		case <-r.stop:
			return
		case <-tick.C:
			if guard.Ready() {
				guard.Run(func() { r.flushOnce(false) })
			}
		}
	}
}

// recvLoop: read from the Unix datagram socket and queue each datagram (=
// one line of access_log unmask_minimal) for workLoop.  Reading is all it
// does: a line is handled by the worker, so a slow one -- a honeypot trip
// writing a ban, a database that is busy -- does not hold the socket's
// queue, where nginx's worker drops lines once it is full.  A line that
// finds the queue between the two full is dropped here instead, counted
// (DroppedLines) and said once a minute: that is the daemon falling behind
// the log, which the socket would otherwise hide.
func (r *Reader) recvLoop() {
	defer close(r.doneA)
	// The worker ends when the queue is closed, after what is in it.
	defer close(r.lines)
	// Nothing is read until the callbacks are in place (Receive); what
	// arrives meanwhile waits in the socket.
	select {
	case <-r.ready:
	case <-r.stop:
		return
	}
	// One datagram per line, and a datagram longer than the buffer loses its
	// tail without a word -- the fields the honeypot ban's vetoes read come
	// after the trap URL, so a cut line banned what the whole one spares.
	// unmask_minimal is ~200 bytes.  http.inc bounds every field a client
	// writes -- the User-Agent to 8000 bytes, the trap URL to 1000, up to four
	// times that once nginx has escaped them -- so a line of it stays under
	// 40 KB and 64 KB is never reached.  One from a configuration rendered
	// before the User-Agent was bounded can be longer: it is counted and
	// dropped (MSG_TRUNC), never read.
	buf := make([]byte, 64*1024)
	for {
		select {
		case <-r.stop:
			return
		default:
		}
		n, _, flags, _, err := r.conn.ReadMsgUnix(buf, nil)
		if err == nil && flags&syscall.MSG_TRUNC != 0 {
			r.dropTruncated(n)
			continue
		}
		if err != nil {
			// When SetReadDeadline tripped, exit via the stop signal.
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				select {
				case <-r.stop:
					return
				default:
					continue
				}
			}
			// Any other error is fatal.  Log and exit.
			log.Printf("nginxlog: recv: %v (= aggregation stopped)", err)
			return
		}
		// Strip a trailing '\n'
		line := buf[:n]
		if len(line) > 0 && line[n-1] == '\n' {
			line = line[:n-1]
		}
		select {
		case r.lines <- string(line):
		default:
			r.dropLine()
		}
	}
}

// dropLine counts a line let go for a full queue and logs it at most once
// a minute.  Called on the receive goroutine only.
func (r *Reader) dropLine() {
	n := r.droppedLines.Add(1)
	if now := time.Now(); now.Sub(r.dropSaid) >= time.Minute {
		r.dropSaid = now
		log.Printf("nginxlog: the line queue is full (%d lines waiting): %d line(s) dropped so far -- the lines are handled slower than nginx logs them", cap(r.lines), n)
	}
}

// dropTruncated counts a datagram that arrived longer than the receive buffer
// (recvLoop): its tail is gone, so it is not read at all.  The log says so
// once a minute at most.
func (r *Reader) dropTruncated(kept int) {
	n := r.truncatedLines.Add(1)
	if now := time.Now(); now.Sub(r.truncSaid) >= time.Minute {
		r.truncSaid = now
		log.Printf("nginxlog: a line longer than %d bytes arrived cut and was dropped (%d so far)", kept, n)
	}
}

// TruncatedLines is how many lines arrived cut and were dropped (recvLoop),
// since the start.  nil-safe.
func (r *Reader) TruncatedLines() uint64 {
	if r == nil {
		return 0
	}
	return r.truncatedLines.Load()
}

// DroppedLines is how many lines the receiver let go for a full queue
// (recvLoop), since the start.  nil-safe.
func (r *Reader) DroppedLines() uint64 {
	if r == nil {
		return 0
	}
	return r.droppedLines.Load()
}

// workLoop handles the lines recvLoop queued, one at a time and in the
// order they were read: the parse, the classifier, the country lookup, the
// custom-rule counter and the honeypot ban all run here.  Ends when the
// receiver has closed the queue and what was in it is handled, so a line
// read before a stop still reaches the final flush.
func (r *Reader) workLoop() {
	defer close(r.doneC)
	for ls := range r.lines {
		// Per-line recovery: a malformed/attacker-influenced log line that
		// panics onLine must not kill the whole reader (and the daemon).
		safe.Run("nginxlog-line", func() { r.onLine(ls) })
	}
}

// PendingBuckets: for debug (= count of in-memory buckets not yet flushed).
func (r *Reader) PendingBuckets() int {
	if r == nil {
		return 0
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.buckets)
}

package handlers

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/evict"
)

// passTrace is what the daemon keeps in memory about the challenge page's
// beacons and the passes they report.
//
// The beacon's per-address limit used to be read off the event table: the
// rows of the last five minutes, the serve rows the daemon writes itself
// among them.  An address challenged twenty times in five minutes could then
// send no beacon at all, and a client that solves the proof-of-work on every
// page -- the one an operator most wants to see -- lost nearly all of its
// pass beacons (one in seventy kept, in the reported case).  The limit counts
// beacons now, here, without a query per beacon.  A pass beacon the request's
// own cookie vouches for is outside the limit, since nobody sends one without
// a solve behind it; a pass is one record whichever of its two traces arrives
// first, the page's beacon or the /bvj issue; and the beacons the limit drops
// are counted per address, so the hunt can say what the log does not hold.
type passTrace struct {
	mu sync.Mutex

	// budget is the beacons each address sent in the current window.  The
	// window is one for every address, as the held-beacon count's was: a
	// coarse clock, and a cheap one.
	budget      map[string]int
	budgetSince time.Time

	// dropped is the beacons the budget refused, per address, kept for a day
	// past the last one.
	dropped map[string]*droppedBeacons

	// seen is the passes recorded, by bind key and entry, for as long as a
	// pass can still be reported.  One whose beacon could not vouch for it is
	// there by the network of the beacon (unvouchedKey).
	seen    map[string]*passSeen
	sweptAt time.Time
}

// droppedBeacons is one address's count of refused beacons.
type droppedBeacons struct {
	Total int
	Last  time.Time
}

// passSeen is one pass's record state: which trace kept it.
type passSeen struct {
	at         time.Time
	beacon     bool // the page's beacon was kept
	bvj        bool // the /bvj issue's record was written
	bvjPending bool // the /bvj issue is waiting for the page's beacon
}

const (
	// passTraceWindow is the beacon budget's window.
	passTraceWindow = 5 * time.Minute
	// passTraceFresh is how old a pass may be and still be this page's: the
	// beacon token's own lifetime.
	passTraceFresh = beaconTokenTTL
	// passTraceDroppedKeep is how long an address's dropped count outlives
	// its last drop.
	passTraceDroppedKeep = 24 * time.Hour
	// passTraceAddrsMax bounds the addresses counted.  Past it an address
	// the window has not counted yet is not counted in it, erring towards
	// keeping a beacon; the counts it has stand (they used to start over,
	// every address's with them, for whoever brought the new ones).  The
	// dropped counts let a tenth go, the oldest first.
	passTraceAddrsMax = 100000
	// passTraceSeenMax bounds the passes remembered: past it a tenth goes,
	// the oldest first and a /bvj issue still in its grace last.
	passTraceSeenMax = 200000
	// passTraceDefaultLimit stands in for a limit the settings left at zero.
	passTraceDefaultLimit = 20
)

// passTraceGrace is how long the /bvj issue waits for the page's own beacon
// before it writes the pass itself.  The two leave the page in the same tick
// and arrive in either order.
var passTraceGrace = 3 * time.Second

// passTraceAfter schedules the end of an issue's grace: time.AfterFunc in the
// daemon.  A test replaces it with a trigger of its own, so whether a beacon
// lands inside the grace is the test's decision rather than the clock's --
// the one race a loaded runner kept losing.
var passTraceAfter = func(d time.Duration, f func()) { time.AfterFunc(d, f) }

// take counts one beacon against the budget of key (the address it counts
// under, limitAddr) and says whether it is within it.  A refused beacon is
// counted as dropped for addr, the address itself: what the hunt and the
// "my IP" page ask about.
func (p *passTrace) take(key, addr string, limit int, now time.Time) bool {
	if limit <= 0 {
		limit = passTraceDefaultLimit
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.budgetHolds(key, now) {
		return true
	}
	if p.budget[key] >= limit {
		p.drop(addr, now)
		return false
	}
	p.budget[key]++
	return true
}

// budgetHolds starts a new window when the last one is over, and says
// whether key is counted in this one: it is unless the window counts
// passTraceAddrsMax addresses already and key is not one of them.  The
// caller holds the lock.
func (p *passTrace) budgetHolds(key string, now time.Time) bool {
	if p.budget == nil || now.Sub(p.budgetSince) > passTraceWindow {
		p.budget, p.budgetSince = map[string]int{}, now
	}
	if _, held := p.budget[key]; !held && len(p.budget) >= passTraceAddrsMax {
		return false
	}
	return true
}

// limitAddr is the address a per-address budget of the challenge's endpoints
// counts under -- the beacon's, the answer's (VerifyJSON), the question's
// (CaptchaNew).  An IPv6 address folds to its /64, the least one client is
// given: counted per address, one machine drew on as many budgets as its
// prefix holds addresses, which is to say without limit.  The pass cookie is
// bound to the /64 the same way.  IPv4, and IPv4 written as IPv6, is itself.
func limitAddr(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	return netip.PrefixFrom(a.WithZone(""), 64).Masked().String()
}

// takeQuiet is take for a budget that is not a beacon's: the refusal is
// counted against the key like any other, but not recorded as a dropped
// beacon of the address (the hunt would otherwise report questions a
// script drew as beacons it lost).
func (p *passTrace) takeQuiet(key string, limit int, now time.Time) bool {
	if limit <= 0 {
		limit = passTraceDefaultLimit
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.budgetHolds(key, now) {
		return true
	}
	if p.budget[key] >= limit {
		return false
	}
	p.budget[key]++
	return true
}

// over reports whether key has reached limit in the current window, without
// counting anything: the question a count kept by bump is asked.  A key the
// window has no room for was never counted, and is not over.
func (p *passTrace) over(key string, limit int, now time.Time) bool {
	if limit <= 0 {
		limit = passTraceDefaultLimit
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budget == nil || now.Sub(p.budgetSince) > passTraceWindow {
		return false
	}
	return p.budget[key] >= limit
}

// bump counts one against key in the current window, whatever it stands at:
// a count that is asked about (over) rather than taken from.
func (p *passTrace) bump(key string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.budgetHolds(key, now) {
		p.budget[key]++
	}
}

// drop counts a refused beacon from addr.  The caller holds the lock.
func (p *passTrace) drop(addr string, now time.Time) {
	if p.dropped == nil {
		p.dropped = map[string]*droppedBeacons{}
	}
	d := p.dropped[addr]
	if d == nil && len(p.dropped) >= passTraceAddrsMax {
		for k, o := range p.dropped {
			if now.Sub(o.Last) > passTraceDroppedKeep {
				delete(p.dropped, k)
			}
		}
		target := evict.Target(passTraceAddrsMax)
		evict.Until(p.dropped, func(a, b *droppedBeacons) bool { return a.Last.Before(b.Last) },
			func() bool { return len(p.dropped) <= target }, nil)
	}
	// A count a day past its last drop is over, and is not added to: the
	// entry may still be there, since only a full map is swept.
	if d == nil || now.Sub(d.Last) > passTraceDroppedKeep {
		d = &droppedBeacons{}
		p.dropped[addr] = d
	}
	d.Total++
	d.Last = now
}

// droppedFor is how many beacons from addr the budget refused, and when the
// last was; zero once a day has passed since the last.
func (p *passTrace) droppedFor(addr string, now time.Time) (int, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	d := p.dropped[addr]
	if d == nil || now.Sub(d.Last) > passTraceDroppedKeep {
		return 0, time.Time{}
	}
	return d.Total, d.Last
}

// droppedAmong is droppedFor over many addresses: what the budget refused
// from every address that holds says yes to, together, and when the last was.
// The counts are kept by address, so all of them are read, passTraceAddrsMax
// at the most.
func (p *passTrace) droppedAmong(holds func(addr netip.Addr) bool, now time.Time) (int, time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	total, last := 0, time.Time{}
	for k, d := range p.dropped {
		if now.Sub(d.Last) > passTraceDroppedKeep {
			continue
		}
		addr, ok := netip.AddrFromSlice([]byte(k))
		if !ok || !holds(addr) {
			continue
		}
		total += d.Total
		if d.Last.After(last) {
			last = d.Last
		}
	}
	return total, last
}

// beaconPass records that the page's beacon reports the pass key and says
// whether it is the first trace of it: true keeps the beacon, false means the
// pass is recorded already (the same beacon again, or the /bvj issue's record
// written after its grace).  A /bvj issue still waiting is overtaken: its
// timer finds the beacon kept and writes nothing.
func (p *passTrace) beaconPass(key string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seenEntry(key, now)
	if s.beacon || s.bvj {
		return false
	}
	s.beacon = true
	return true
}

// bvjPass records that the /bvj issue saw the pass key and says whether its
// record is to be scheduled: false when the page's beacon was kept already,
// or an issue's record is pending or written.
func (p *passTrace) bvjPass(key string, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seenEntry(key, now)
	if s.beacon || s.bvj || s.bvjPending {
		return false
	}
	s.bvjPending = true
	return true
}

// reportedPass is the key of the pass a page's beacon reports when the request
// cannot vouch for it: the first entry of the _bv, where the page puts the one
// it has just earned.  Behind a proxy with a pool of exits the beacon comes
// from another address than the page went to, and does not say which; the /bvj
// issue knows, and finds the beacon by the entry (bvjFire).  "" when there is
// no entry a pass could be.
func reportedPass(r *http.Request) string {
	c, err := r.Cookie("_bv")
	if err != nil {
		return ""
	}
	entry, _, _ := strings.Cut(c.Value, "~")
	if entry == "" || len(entry) > cookies.MaxEntryLen {
		return ""
	}
	return unvouchedKey(bindKeyFor(r), entry)
}

// unvouchedKey is a pass and the network its beacon comes from: the /24 of an
// address, which is as far as a pool of exits goes (cookies.SeedAddress).  From
// farther off it says nothing of the pass, and must not stand for the row of
// the address the pass was earned at.
func unvouchedKey(bind, entry string) string {
	if a, err := netip.ParseAddr(bind); err == nil && a.Is4() {
		bind = netip.PrefixFrom(a, 24).Masked().String()
	}
	return "~" + bind + "|" + entry // no bind key begins so
}

// unvouchedBeacon records that the beacon of a pass it could not vouch for
// (reportedPass) is about to be written, and says whether it is to be: false
// when the /bvj issue's record of the pass is there already.
func (p *passTrace) unvouchedBeacon(key string, now time.Time) bool {
	if key == "" {
		return true
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seenEntry(key, now)
	s.beacon = true
	return !s.bvj
}

// bvjFire runs when the /bvj issue's grace is over.  count: the page's beacon
// did not vouch for the pass, and this is its one trace for the budget.  row:
// nor is there a beacon that could not, so nothing is written of the pass yet
// and the issue's record is to be.
func (p *passTrace) bvjFire(key string, now time.Time) (row, count bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.seen[key]; s != nil { // else forgotten meanwhile (the table was full); written rather than lost
		s.bvjPending = false
		if s.beacon {
			return false, false
		}
		s.bvj = true
	}
	earnedAt, entry, _ := strings.Cut(key, "|")
	unvouched := p.seenEntry(unvouchedKey(earnedAt, entry), now)
	if unvouched.beacon {
		return false, true
	}
	unvouched.bvj = true
	return true, true
}

// seenEntry returns the record for key, made if new, sweeping the passes
// that can no longer be reported.  The caller holds the lock.
func (p *passTrace) seenEntry(key string, now time.Time) *passSeen {
	if p.seen == nil {
		p.seen, p.sweptAt = map[string]*passSeen{}, now
	} else if _, held := p.seen[key]; (!held && len(p.seen) >= passTraceSeenMax) || now.Sub(p.sweptAt) > time.Minute {
		full := !held && len(p.seen) >= passTraceSeenMax
		for k, s := range p.seen {
			if !s.bvjPending && now.Sub(s.at) > passTraceFresh+passTraceGrace {
				delete(p.seen, k)
			}
		}
		p.sweptAt = now
		if full {
			// A tenth goes, the oldest first and an issue in its grace last
			// (its timer, finding it gone, writes the record rather than
			// lose it: bvjFire).
			target := evict.Target(passTraceSeenMax)
			evict.Until(p.seen, func(a, b *passSeen) bool {
				if a.bvjPending != b.bvjPending {
					return b.bvjPending
				}
				return a.at.Before(b.at)
			}, func() bool { return len(p.seen) <= target }, nil)
		}
	}
	s := p.seen[key]
	if s == nil {
		s = &passSeen{at: now}
		p.seen[key] = s
	}
	return s
}

// isPassPhase: the beacon phases that report a pass, the "bv_" + mode family.
// The rebind phases are the daemon's own rows.
func isPassPhase(phase string) bool {
	switch phase {
	case string(events.PhaseBVPowOnly), string(events.PhaseBVCaptchaOnly), string(events.PhaseBVPowThenCaptcha):
		return true
	}
	return false
}

// vouchedPass finds, among the request's _bv cookies, a fresh entry that
// verifies for the request's bind key and host: the pass the request itself
// proves it holds.  It returns the pass key (bind key and entry), the
// entry's kind and the pass's identity (the budget's key, cookies.
// MatchingEntryID), or "" when the request holds none.  A rebound entry does
// not count: it records a roam, not a solve, and the rebind path writes its
// own row.  Freshness is the beacon token's lifetime, measured from the
// issue time the entry carries, which the server supplied.
//
// refused is the other answer the daemon has first-hand: the request carries
// a _bv and no entry of it verifies for the request's bind key and host
// under the site's settings -- the page reports a pass the daemon would not
// let through itself (a proxy in front whose addresses the web server was
// not told to look through, a challenge script solving for other settings).
// An entry that verifies but is not fresh, or is a rebound one, is a pass
// the client holds: neither vouched nor refused.  A request with no _bv at
// all is neither: a client that keeps no cookie looks the same.
func (h *Handler) vouchedPass(r *http.Request, site string, now time.Time) (key, kind, id string, refused bool) {
	cfg := h.cfg()
	ch := cfg.Challenge.Resolve(site)
	bind := bindKeyFor(r)
	host := requestHost(r)
	seen, verified := false, false
	for _, c := range r.Cookies() {
		if c.Name != "_bv" || c.Value == "" || len(c.Value) > 1024 {
			continue
		}
		seen = true
		entry, k, pid, issued, ok := cookies.MatchingEntryID(c.Value, cfg.Secret.BVSecret, bind, host,
			ch.PowCookieValidSecondsResolved(), ch.CaptchaCookieValidSecondsResolved(), ch.ResolvedPowDifficulty())
		if !ok {
			continue
		}
		verified = true
		if k == "rebind" {
			continue
		}
		if age := now.Unix() - issued; age > int64(passTraceFresh/time.Second) || age < -60 {
			continue
		}
		return bind + "|" + entry, k, pid, false
	}
	return "", "", "", seen && !verified
}

// recordBVJPass keeps the pass the /bvj issue proves, should the page's own
// beacon not arrive within the grace.  The proof-of-work path mints its
// cookie on the client, so that beacon and this issue are the daemon's only
// traces of the solve, and the beacon's budget used to drop nearly all of
// them.  The CAPTCHA path's passes are issued by the daemon, in the verify
// response, and their beacons are vouched for the same way.
//
// ip is the address the pass was earned at, which behind a proxy with a pool of
// exits is not where the beacon and the call come from (pageWentTo).  The
// beacon has its row then, and this is the trace the budget counts the pass by.
func (h *Handler) recordBVJPass(r *http.Request, site, ip, key, kind, id string) {
	if kind != "pow2" {
		return
	}
	ev := h.passEvent(r, ip, site, events.PhaseBVPowOnly, "bvj")
	if ev == nil || !h.passTrace.bvjPass(key, time.Now()) {
		return
	}
	passTraceAfter(passTraceGrace, func() {
		row, count := h.passTrace.bvjFire(key, time.Now())
		if row {
			events.InsertAsync(h.DB, ev)
		}
		if count {
			h.countPass(ip, ev.JA4, site, kind, id)
		}
	})
}

// passEvent is the pass row the daemon writes itself, in the beacon's shape
// so the hunt, the funnels and the advisor read it as one.  The payload's
// "trace" names the path that wrote it; the page's beacons carry none.  The
// row says what the request that proved the pass carried of a page's script
// (requestMarks): it is the one place an operator can read that of a pass
// whose page reported nothing.  ip is the address the pass was earned at; nil
// when it is none.
func (h *Handler) passEvent(r *http.Request, ip, site string, phase events.Phase, trace string) *events.Event {
	pkt := events.PackIP(ip)
	if pkt == nil {
		return nil
	}
	ja4 := safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4")))
	verdict := h.resolvedVerdictName(ja4) // unmask-derived (not the X-JA4-Verdict header)
	return &events.Event{
		Site:         site,
		Host:         h.HostID,
		Scheme:       schemeFromRequest(r),
		Port:         portFromRequest(r),
		IPPacked:     pkt,
		UserAgent:    r.Header.Get("User-Agent"),
		JA4:          ja4,
		JA4Verdict:   verdict,
		JA4VerdictID: h.VerdictNameToID(verdict),
		Phase:        string(phase),
		CookieBV:     readCookieMax(r, "_bv", 1024),
		CookieBR:     readCookieMax(r, "_br", 8),
		Payload: requestMarks(r, map[string]any{
			"trace":         trace,
			"pass_verified": 1,
		}),
	}
}

// The daemon's marks for what a request to one of the page's endpoints
// carried of the headers a browser puts on a page's script's request:
// req_origin and req_referer are 1 or 0 for the header being there, req_sfs
// the Sec-Fetch-Site a browser sent ("" for none; anything but the four
// values a browser sends is none).  They are the daemon's own reading of the
// request, never the page's word (DebugBeacon drops the keys from a body).
const (
	markOrigin  = "req_origin"
	markReferer = "req_referer"
	markSFS     = "req_sfs"
)

// requestMarks writes r's marks into p and returns it.
func requestMarks(r *http.Request, p map[string]any) map[string]any {
	has := func(name string) int {
		if r.Header.Get(name) != "" {
			return 1
		}
		return 0
	}
	p[markOrigin], p[markReferer] = has("Origin"), has("Referer")
	sfs := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	switch sfs {
	case "none", "same-origin", "same-site", "cross-site":
	default:
		sfs = ""
	}
	p[markSFS] = sfs
	return p
}

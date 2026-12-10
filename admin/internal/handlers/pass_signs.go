package handlers

import (
	"net/http"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/evict"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
)

// passSigns is what the daemon keeps, for the automatic bans' two pass rules
// (autoban.PassNoPageID, autoban.PassRateID), about the passes solved in the
// last few minutes: which it has heard of, and whether a sign of the
// challenge page came with each.
//
// The proof-of-work pass is minted by the page, so the daemon hears of a
// solve from what happens next, three ways: the page's report (the pass
// beacon, vouched by the pass the request carries), the page's call for the
// roaming credential (/api/bvj), and the access log, where the pass turns up
// on the first request that rides on it.  A browser says of each that a page
// sent it (a marked trace).  On the two POSTs of the page's script it puts
// an Origin, as every browser of today does, or a Referer, as the ones
// before them did (pageMark).  On the request the page moves on with it
// puts a Sec-Fetch-Site of a document's request, or a Referer
// (nginxlog.PassSeen.Said).  A program that computes the answer itself sends
// the calls bare, or not at all, and its requests say nothing of a page --
// or say "none", which a program dressed as a browser says of every request
// and which is no word of a page.
//
// pass_rate is told of each pass once, whichever trace came first.
// pass_no_page is told of a page-minted pass when, passSignGrace after its
// first bare trace, no marked one has come.  The log's bare trace counts for
// that rule only for a pass whose page this daemon served (served): a
// daemon that has just started has seen nothing of the pages before it, and
// of a pass it did not hand the seed out for it cannot say that the page
// was silent.  Where requests are spread over several daemons, a page's two
// POSTs may reach another daemon than the one that served it; what the
// serving one then has is the log's line, and a browser's line is marked.
//
// And for no pass at all until a marked call has reached this daemon
// (marked): behind a proxy that takes the headers off, every pass would look
// like a program's, and the rule would name every visitor.  The log's bare
// trace waits for a marked line as well (logMarked): a configuration
// rendered before nginx logged what a request says of itself shows every
// line bare.  Nor is anything counted while the table has lately had no
// room (blindUntil): a trace it could not keep may have been a pass's
// marked one.
//
// In memory, and only for as long as a pass is fresh (passTraceFresh): a
// restart forgets it, which errs towards the client.
type passSigns struct {
	mu sync.Mutex
	// marked: a marked call of a page's script has reached the daemon since
	// it started -- what a browser puts on one gets here; no pass is counted
	// before.  logMarked: a marked line has come through the log -- the log
	// says what a request said; the log's bare trace waits for that too.
	marked, logMarked bool
	// blindUntil: a trace found the table full, and no pass is counted
	// before this: until every pass whose marked trace may have been the one
	// lost is fresh no longer.
	blindUntil time.Time
	// served: the seeds this daemon handed out with a challenge page, by the
	// identity of the pass each makes, with when (unix seconds).  A pass is
	// named by the first seed its nonce clears, of the MACs the verifier
	// tries (cookies.SigHashes): where the daemon hands out SHA-1's seed, a
	// nonce that clears SHA-256's as well -- one in two to the power of the
	// difficulty -- makes a pass that is not found here, and is not counted
	// by its trace in the log.  That errs towards the client.
	served map[uint64]int64
	// seen: the fresh passes heard of, by identity.
	seen    map[uint64]*passSign
	sweptAt time.Time
}

// passSign is one fresh pass.
type passSign struct {
	at int64 // the first trace (unix seconds)
	// paged: a marked trace of the pass has come.
	paged bool
	// bare: how the pass was seen without that, for the finding's sample
	// ("" when it was not).
	bare string
	// timed: pass_no_page's grace is running.  done: it has had its say.
	timed, done bool
}

// The traces of a pass (notePass).
const (
	passByReport = iota // the page's pass beacon, vouched by the pass it carries
	passByBVJ           // the page's call for the roaming credential
	passByLog           // the access log: a request rode on the pass
)

// The samples a pass_no_page finding shows: how the passes it counted were
// seen.
const (
	passBareBVJ    = "bvj-bare"    // the call for the credential, with no mark
	passBareReport = "report-bare" // the page's report, with no mark
	passBareLog    = "log-bare"    // neither call: a request on the pass that said nothing of a page
)

// passSignsMax bounds the passes remembered, and the seeds: past it the
// oldest tenth of the seeds goes, and a pass with no room is not watched
// (pass_rate still hears of it, and counts it by its name; pass_no_page
// counts nothing for a while: blindUntil).  A variable for the tests.
var passSignsMax = 200000

// passSignsKeep is how long a pass, or a seed, is kept: for as long as any
// trace of it is still taken for fresh, and the grace after.
const passSignsKeep = passTraceFresh + time.Minute

// passSignGrace is how long pass_no_page waits, after the first bare trace
// of a pass, for a marked one.  The page sends its report and its call in
// the same tick as it moves on, and the three traces reach the daemon in
// any order -- the log's line is written when the next page has been
// answered, a beacon when the browser gets to it.
var passSignGrace = 10 * time.Second

// passSignsAfter schedules the end of a grace: time.AfterFunc in the daemon,
// a trigger of its own in a test (as passTraceAfter).
var passSignsAfter = func(d time.Duration, f func()) { time.AfterFunc(d, f) }

// sweep drops what is no longer fresh, once a minute.  The caller holds the
// lock.
func (p *passSigns) sweep(now time.Time) {
	if p.seen == nil {
		p.seen, p.served, p.sweptAt = map[uint64]*passSign{}, map[uint64]int64{}, now
		return
	}
	if now.Sub(p.sweptAt) <= time.Minute {
		return
	}
	horizon := now.Add(-passSignsKeep).Unix()
	for k, s := range p.seen {
		if s.at < horizon && !s.timed {
			delete(p.seen, k)
		}
	}
	for k, at := range p.served {
		if at < horizon {
			delete(p.served, k)
		}
	}
	p.sweptAt = now
}

// serve remembers that the seed of pass id went out with a challenge page.
func (p *passSigns) serve(id uint64, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep(now)
	if _, held := p.served[id]; !held && len(p.served) >= passSignsMax {
		target := evict.Target(passSignsMax)
		evict.Until(p.served, func(a, b int64) bool { return a < b },
			func() bool { return len(p.served) <= target }, nil)
	}
	p.served[id] = now.Unix()
}

// note records one trace of pass id.  marked: the trace says a page sent it
// (the file's comment).  watch: pass_no_page runs and the pass is of the kind
// it looks at.  first: the daemon had not heard of the pass.  judge: the
// caller is to start the rule's grace.
func (p *passSigns) note(id uint64, by int, marked, watch bool, now time.Time) (first, judge bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.sweep(now)
	switch {
	case marked && by == passByLog:
		p.logMarked = true
	case marked:
		p.marked = true
	}
	s := p.seen[id]
	if s == nil {
		if len(p.seen) >= passSignsMax {
			p.blindUntil = now.Add(passSignsKeep)
			return true, false
		}
		s = &passSign{at: now.Unix()}
		p.seen[id] = s
		first = true
	}
	switch {
	case marked:
		s.paged = true
	case by == passByLog:
		// The log alone says the page was silent only of a page this daemon
		// served, and only where its lines say such things at all.
		if _, here := p.served[id]; !here || !p.logMarked {
			return first, false
		}
		if s.bare == "" {
			s.bare = passBareLog
		}
	case by == passByBVJ:
		s.bare = passBareBVJ
	case s.bare == "" || s.bare == passBareLog:
		s.bare = passBareReport
	}
	if watch && !s.paged && !s.timed && !s.done && s.bare != "" {
		s.timed, judge = true, true
	}
	return first, judge
}

// judge ends the grace of pass id: count is whether pass_no_page is told of
// it, and sample how it was seen.  A pass forgotten meanwhile is let go, and
// so is every pass while no marked call has reached the daemon, or while
// the table has lately had no room.
func (p *passSigns) judge(id uint64, now time.Time) (sample string, count bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	s := p.seen[id]
	if s == nil {
		return "", false
	}
	s.timed, s.done = false, true
	return s.bare, !s.paged && p.marked && !now.Before(p.blindUntil)
}

// markSeen reports whether a marked call of a page's script has reached the
// daemon since it started (the rule's page says so while none has).
func (p *passSigns) markSeen() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.marked
}

// servedSeed is ServeChallenge's word that it handed seed out with a page:
// kept while pass_no_page is set to run, for the pass the seed makes
// (passSigns).  It asks the rule's settings alone (autoban.Engine.On): a
// challenge page is not to wait behind a finding being settled.
func (h *Handler) servedSeed(seed string) {
	if len(seed) < cookies.PassIDLen || !h.AutoBan.On(autoban.PassNoPageID) {
		return
	}
	h.passSigns.serve(passIDHash(seed[:cookies.PassIDLen]), time.Now())
}

// pageMark reports whether r carries what a browser puts on a request that
// a page's script sends: an Origin, which every browser of today puts on a
// POST and no script can take off, or a Referer, which the browsers before
// them sent and today's send as well unless the site tells them not to.
func pageMark(r *http.Request) bool {
	return r.Header.Get("Origin") != "" || r.Header.Get("Referer") != ""
}

// notePass tells the automatic bans' pass rules of one trace of a pass
// solved in the last minutes -- the caller has checked that it is fresh, and
// that it verifies.  id is the pass's identity (cookies.MatchingEntryID) and
// kind its kind ("pow2" for the page-minted one); marked says whether the
// trace says a page sent it (pageMark, nginxlog.PassSeen.Said).
//
// Like the pass budget (countPass), not for an address on the bypass list,
// nor one inside a relay's published range: a relay's passes are used from
// every exit of it, so each exit would be put down for everyone behind the
// relay.
func (h *Handler) notePass(by int, c autoban.Client, id, kind string, marked bool) {
	if h.AutoBan == nil || id == "" || c.IP == "" || kind == "rebind" {
		return
	}
	noPage, rate := h.AutoBan.Running(autoban.PassNoPageID), h.AutoBan.Running(autoban.PassRateID)
	if !noPage && !rate {
		return
	}
	if h.bypassMatchers(h.cfg(), "").ipBypass.Match(c.IP) || relayBindKey(c.IP) != "" {
		return
	}
	idh := passIDHash(id)
	first, judge := h.passSigns.note(idh, by, marked, noPage && kind == "pow2", time.Now())
	if first && rate {
		h.AutoBan.Count(autoban.PassRateID, c, id, passKindName(kind))
	}
	if judge {
		passSignsAfter(passSignGrace, func() {
			if sample, count := h.passSigns.judge(idh, time.Now()); count {
				h.AutoBan.Count(autoban.PassNoPageID, c, id, sample)
			}
		})
	}
}

// noteLoggedPass is the log's trace of a pass (ObservePass): the line names
// the pass and carries the cookie, and the cookie's entry says when the pass
// was issued and of which kind it is.  An old pass seen again -- the first
// request of a day, the first after a restart -- is no solve of now, and is
// left alone; so is a line that carries no cookie, and one whose cookie does
// not hold the pass the line names.
func (h *Handler) noteLoggedPass(p nginxlog.PassSeen, ja4 string) {
	if h.AutoBan == nil || p.BV == "" || p.ID == "" {
		return
	}
	if !h.AutoBan.Running(autoban.PassNoPageID) && !h.AutoBan.Running(autoban.PassRateID) {
		return
	}
	kind, id, issued, ok := h.matchLoggedPass(p.BV, p.IP, p.Host)
	if !ok || id != p.ID {
		return
	}
	if age := time.Now().Unix() - issued; age > int64(passTraceFresh/time.Second) || age < -60 {
		return
	}
	h.notePass(passByLog, autoban.Client{IP: p.IP, JA4: ja4, Site: p.Host, UA: p.UA}, id, kind, p.Said)
}

// passKindName is a pass's kind as a pass_rate finding's sample names it:
// the proof-of-work's (the page-minted pass and the one the daemon issues
// are one kind to an operator) or the CAPTCHA's.
func passKindName(kind string) string {
	if kind == "captcha" {
		return "captcha"
	}
	return "pow"
}

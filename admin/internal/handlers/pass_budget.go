package handlers

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"log"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/nginxlog"
)

// solveBudget counts, per client -- an address and a TLS fingerprint -- the
// distinct passes of the last day, for the pass budget
// (settings.RateLimit.PassBudget).  A pass is counted once whichever trace
// brings it: the page's own report, the /bvj issue, or the access log, where
// every request names the pass it rode on.  The log is what makes the count
// the daemon's rather than the client's: a client that mints its cookies
// itself sends no report, but it cannot use a pass without presenting it.
// In memory: the count is a day's, and a restart forgets it, which errs
// towards the client.
type solveBudget struct {
	mu      sync.Mutex
	counts  map[string]*solveCount
	sweptAt time.Time
	// perAddr is the keys of counts each address (an IPv6 /48) holds, for
	// solveBudgetKeysPerAddr (at most that many each; drop maintains it).
	perAddr map[string]map[string]struct{}
	// seq numbers a pass reported without an identity, so each is its own.
	seq uint64
	// sig is the part of the settings whose change makes every client solve
	// again -- the cookie secret, the difficulty, the cookie's lifetime --
	// and changedAt when it last did.  For a day after, nothing is banned: a
	// shared address re-solving for everyone behind it looks exactly like a
	// page-by-page solver.
	sig       string
	changedAt time.Time
	// evicted counts the keys a full table dropped (unmask_pass_budget_evicted_total),
	// and evictLoggedAt is when a drop was last logged (once a minute);
	// withheldLoggedAt the same for a ban withheld (settle).
	evicted          uint64
	evictLoggedAt    time.Time
	withheldLoggedAt time.Time
	// passes is how many pass identities the table holds in all -- the sum
	// of len(ids) over counts -- kept where the sets change, so /metrics
	// can show the table's memory without walking it under the lock the
	// access-log reader waits on.
	passes int
}

// solveCount is one client's day: the passes seen, by identity, up to one
// past the budget, and how many that is.  Once the client is over the
// budget and settled -- banned, or the ban withheld -- the set has said what
// it has to say and is dropped; n and settled keep it banned once a day.
type solveCount struct {
	ids     map[uint64]struct{}
	n       int
	since   time.Time
	settled bool
	// subs: for an IPv6 client, the passes each /64 of the /48 brought, so
	// the ban goes on the /64 that spent the budget rather than on the one
	// that happened to show the pass over it.  At most solveBudgetSubsMax.
	subs []solveSub
}

// solveSub is one /64's share of a key's passes, and the last address of it
// seen (what the ban is placed through: ban.AddAutoNet folds it to the /64,
// or bans the address alone where the /64 reaches into the allowlist).
type solveSub struct {
	net  netip.Prefix
	n    int
	last string
}

const (
	// solveBudgetWindow is the budget's day.
	solveBudgetWindow = 24 * time.Hour
	// solveBudgetKeysMax bounds the clients counted.  At it the table makes
	// room by dropping the keys with the fewest passes, solveBudgetEvictBatch
	// at a time (makeRoom).
	solveBudgetKeysMax = 200000
	// solveBudgetEvictBatch: how many keys one eviction drops.  A batch buys
	// that many new keys before the next whole-table pass.
	solveBudgetEvictBatch = solveBudgetKeysMax / 10
	// solveBudgetKeysPerAddr bounds the fingerprints one address (an IPv6
	// /48) is counted under.  A browser build shows one JA4 (the extension
	// order it shuffles is sorted away), so the fingerprints of an address
	// are the browser builds and TLS stacks behind it: an office NAT with
	// the four big browsers, two or three versions of each, desktop and
	// mobile, and the HTTP stacks of a few apps comes to a few dozen.  64
	// leaves room over that.  A new fingerprint past it takes the place of
	// the address's weakest key (displaceFor), so a client that rotates its
	// fingerprint cannot fill the table from one address, and its throw-away
	// keys displace each other rather than a client with a real count.
	solveBudgetKeysPerAddr = 64
	// solveBudgetSubsMax bounds the /64s tracked per key.  A newcomer past
	// it takes the place of the /64 with the fewest passes, whose count is
	// lost: a /64's tally can only be short of its share, never over it, so
	// what settle reads as a majority is one.
	solveBudgetSubsMax = 8
)

// add counts the pass id for key -- addr, the address it is counted under,
// and the fingerprint -- under the settings signature sig, once however
// many times it is reported, and returns the day's count of distinct passes
// and whether the budget is settling after a settings change (when nothing
// is banned).  ip is the address that showed the pass (an IPv6 one is
// tallied by its /64).  limit bounds the identities kept per client.  An id
// of zero is a pass with no identity, counted as one of its own.  A new
// key past solveBudgetKeysPerAddr for its address is not counted: n is 0.
func (b *solveBudget) add(key, addr, ip, sig string, id uint64, limit int, now time.Time) (n int, settling bool) {
	b.mu.Lock()
	n, settling, evicted, size := b.addLocked(key, addr, ip, sig, id, limit, now)
	say := evicted > 0 && now.Sub(b.evictLoggedAt) > time.Minute
	if say {
		b.evictLoggedAt = now
	}
	b.mu.Unlock()
	if say {
		log.Printf("pass budget: the table was full (%d clients): dropped the %d with the fewest passes of the day", size, evicted)
	}
	return n, settling
}

func (b *solveBudget) addLocked(key, addr, ip, sig string, id uint64, limit int, now time.Time) (n int, settling bool, evicted, size int) {
	if id == 0 {
		b.seq++
		id = b.seq
	}
	if b.sig != sig {
		if b.sig != "" { // the first sight is not a change
			b.changedAt = now
		}
		b.sig = sig
		b.counts, b.passes = nil, 0
	}
	settling = !b.changedAt.IsZero() && now.Sub(b.changedAt) < solveBudgetWindow
	if b.counts == nil {
		b.counts, b.perAddr, b.sweptAt = map[string]*solveCount{}, map[string]map[string]struct{}{}, now
	} else if now.Sub(b.sweptAt) > time.Hour {
		b.sweepStale(now)
	}
	c := b.counts[key]
	if c == nil {
		if len(b.perAddr[addr]) >= solveBudgetKeysPerAddr {
			weak := b.displaceFor(addr, now)
			if weak == "" {
				return 0, settling, 0, len(b.counts)
			}
			b.drop(weak)
		}
		size = len(b.counts)
		evicted = b.makeRoom(now)
		c = &solveCount{since: now}
		b.counts[key] = c
		keys := b.perAddr[addr]
		if keys == nil {
			keys = map[string]struct{}{}
			b.perAddr[addr] = keys
		}
		keys[key] = struct{}{}
	} else if now.Sub(c.since) > solveBudgetWindow {
		b.passes -= len(c.ids)
		*c = solveCount{since: now}
	}
	if c.settled {
		return c.n, settling, evicted, size
	}
	if c.ids == nil {
		c.ids = map[uint64]struct{}{}
	}
	if _, seen := c.ids[id]; !seen && len(c.ids) <= limit {
		c.ids[id] = struct{}{}
		b.passes++
		c.n = len(c.ids)
		c.tally(ip)
	}
	return c.n, settling, evicted, size
}

// tally adds one pass to the /64 of ip, for an IPv6 address.
func (c *solveCount) tally(ip string) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return
	}
	net := netip.PrefixFrom(a.WithZone(""), 64).Masked()
	least := -1
	for i := range c.subs {
		if c.subs[i].net == net {
			c.subs[i].n++
			c.subs[i].last = ip
			return
		}
		if least < 0 || c.subs[i].n < c.subs[least].n {
			least = i
		}
	}
	if len(c.subs) < solveBudgetSubsMax {
		c.subs = append(c.subs, solveSub{net: net, n: 1, last: ip})
		return
	}
	c.subs[least] = solveSub{net: net, n: 1, last: ip}
}

// makeRoom bounds the table before a new key goes in.  The caller holds
// b.mu.  Starting over when full, as the table used to, let a client that
// makes keys cheaply -- one valid pass shown under many fingerprints --
// wipe every count, its own included, as often as it liked; refusing new
// keys instead would let whoever filled the table first keep every later
// client uncounted.  So the stale keys go first, then the keys with the
// fewest passes: the keys a flood is made of hold one pass each and go
// before a client that has spent much of its budget, and a settled key
// goes last of all.  Both steps walk the whole table and so run once per
// batch of new keys, not once per key.
// Returns how many keys the eviction dropped.
func (b *solveBudget) makeRoom(now time.Time) int {
	if len(b.counts) < solveBudgetKeysMax {
		return 0
	}
	if now.Sub(b.sweptAt) > time.Minute {
		b.sweepStale(now)
	}
	if len(b.counts) < solveBudgetKeysMax {
		return 0
	}
	return b.evictFewest(len(b.counts) - solveBudgetKeysMax + solveBudgetEvictBatch)
}

// sweepStale drops the keys whose day is over.  The caller holds b.mu.
func (b *solveBudget) sweepStale(now time.Time) {
	for k, c := range b.counts {
		if now.Sub(c.since) > solveBudgetWindow {
			b.drop(k)
		}
	}
	b.sweptAt = now
}

// evictFewest drops the n keys with the fewest passes, unsettled before
// settled and the older of two equal counts first.  The caller holds b.mu.
func (b *solveBudget) evictFewest(n int) int {
	type keyCount struct {
		key     string
		settled bool
		n       int
		since   time.Time
	}
	all := make([]keyCount, 0, len(b.counts))
	for k, c := range b.counts {
		all = append(all, keyCount{k, c.settled, c.n, c.since})
	}
	slices.SortFunc(all, func(x, y keyCount) int {
		if x.settled != y.settled {
			if x.settled {
				return 1
			}
			return -1
		}
		return cmp.Or(cmp.Compare(x.n, y.n), x.since.Compare(y.since))
	})
	n = min(n, len(all))
	for _, kc := range all[:n] {
		b.drop(kc.key)
	}
	b.evicted += uint64(n)
	return n
}

// drop removes key and its address's claim on it.  The caller holds b.mu.
func (b *solveBudget) drop(key string) {
	if c := b.counts[key]; c != nil {
		b.passes -= len(c.ids)
	}
	delete(b.counts, key)
	addr := budgetKeyAddr(key)
	if keys := b.perAddr[addr]; keys != nil {
		delete(keys, key)
		if len(keys) == 0 {
			delete(b.perAddr, addr)
		}
	}
}

// displaceFor picks the key of addr a new fingerprint takes the place of,
// once the address holds solveBudgetKeysPerAddr: a key whose day is over
// first, then the fewest passes of the day, the older of two equals.  A
// settled key (banned, or its ban withheld) is not displaced while its day
// lasts -- it is what keeps the ban once a day -- so "" when every key of
// the address is settled, and the newcomer goes uncounted.  A linear look
// over at most solveBudgetKeysPerAddr keys.  The caller holds b.mu.
func (b *solveBudget) displaceFor(addr string, now time.Time) string {
	var weak string
	var wc *solveCount
	for k := range b.perAddr[addr] {
		c := b.counts[k]
		if now.Sub(c.since) > solveBudgetWindow {
			return k
		}
		if c.settled {
			continue
		}
		if wc == nil || c.n < wc.n || (c.n == wc.n && c.since.Before(wc.since)) {
			weak, wc = k, c
		}
	}
	return weak
}

// budgetKeyAddr is the address part of a budget key (address "|" JA4).
func budgetKeyAddr(key string) string {
	for i := 0; i < len(key); i++ {
		if key[i] == '|' {
			return key[:i]
		}
	}
	return key
}

// Evicted is how many keys a full table has dropped since the daemon started.
func (b *solveBudget) Evicted() uint64 {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.evicted
}

// Clients is how many clients the table holds (at most solveBudgetKeysMax).
func (b *solveBudget) Clients() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.counts)
}

// Passes is how many pass identities the table holds over all its clients:
// what its memory grows with beyond the clients themselves.
func (b *solveBudget) Passes() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.passes
}

// settle decides key's ban, once a day: false when it is already decided.
// It drops the pass set, which has said what it had to say, and returns the
// address to ban through -- ip itself for IPv4, the /64 that brought most of
// the key's passes for IPv6 -- or "" when the ban is withheld.  A /64
// "stands out" when it brought more than half of the key's passes: the
// client that spent the budget, against neighbours of the same /48 and
// fingerprint who each showed a few.  When none does, banning any of them
// would shut a neighbour out for the ban's lifetime (a ban is enforced
// before any pass, so it cannot be solved away), and nobody is banned.
// brought is how many of the key's passes the target's /64 brought (for
// IPv6; 0 for IPv4).
func (b *solveBudget) settle(key, ip string) (target string, brought int, ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c := b.counts[key]
	if c == nil || c.settled {
		return "", 0, false
	}
	subs, n := c.subs, c.n
	b.passes -= len(c.ids)
	c.settled, c.ids, c.subs = true, nil, nil
	if budgetAddr(ip) == ip { // IPv4: the key is the address
		return ip, 0, true
	}
	var top *solveSub
	for i := range subs {
		if top == nil || subs[i].n > top.n {
			top = &subs[i]
		}
	}
	if top == nil || top.n*2 <= n {
		return "", 0, true
	}
	return top.last, top.n, true
}

// withheldLog says once a minute that a client over the budget was not
// banned because no /64 of it stood out.
func (b *solveBudget) withheldLog(key string, n, limit int) {
	b.mu.Lock()
	say := time.Since(b.withheldLoggedAt) > time.Minute
	if say {
		b.withheldLoggedAt = time.Now()
	}
	b.mu.Unlock()
	if say {
		log.Printf("pass budget: %s showed %d challenge passes in a day (budget %d), spread over its /64s with none bringing most: nobody banned", logsafe.String(key), n, limit)
	}
}

// countPass counts one challenge pass for the client and bans it when its
// day's distinct passes are over the pass budget.  id is the pass's
// identity (cookies.MatchingEntryID: what the plugin's $unmask_bv_id names,
// so a pass is one whichever trace reports it -- the page's beacon, the
// /bvj issue, or the access log through ObservePass); "" is a pass of its
// own.  An address on the bypass list, with the crawler ranges it carries,
// is not counted, nor is an address inside a relay's published range: its
// passes are bound to the range and used from every exit of it, so the
// exits would each see the passes of everyone behind the relay.  A CAPTCHA
// pass counts like a proof-of-work pass: a client that clears the
// challenge on every page is the client this budget is for, whichever leg
// it cleared.  Five hundred passes of either kind in a day is not a person.
//
// The ban is the client's, not the one address's (ban.AddAutoNet): an IPv6
// client is counted by its /48 and holds a pass bound to its /64, so a ban
// on the address that happened to cross the budget -- placed once a day per
// client, like any -- left it the rest of the /64 with the pass in hand.
// For IPv4 the address and the fingerprint are banned, as before.  For IPv6
// the /64 is banned, and it is the /64 that brought most of the passes, not
// the one that showed the pass over the budget: that was whoever of the
// /48 came next, a neighbour as often as the client that spent the budget.
// When no /64 brought most of them the ban is withheld (solveBudget.settle).
func (h *Handler) countPass(ip, ja4, site, kind, id string) {
	if kind == "pow" {
		kind = "pow2" // the log names the proof-of-work kind the way the plugin does
	}
	if (kind != "pow2" && kind != "captcha") || ip == "" || h.BanMgr == nil {
		return
	}
	cfg := h.cfg()
	if !nginxconf.PassBudgetActive(*cfg) {
		return
	}
	if h.bypassMatchers(cfg, "").ipBypass.Match(ip) || relayBindKey(ip) != "" {
		return
	}
	// The settings every client re-solves after: the default challenge's,
	// since one signature serves every site.
	def := cfg.Challenge.Default
	sig := cfg.Secret.BVSecret + "|" + strconv.Itoa(def.ResolvedPowDifficulty()) + "|" + strconv.Itoa(def.PowCookieValidSecondsResolved())
	pb := cfg.RateLimit.PassBudget
	addr := budgetAddr(ip)
	key := addr + "|" + ja4
	n, settling := h.solveBudget.add(key, addr, ip, sig, passIDHash(id), pb.ResolvedPerDay(), time.Now())
	if settling || n <= pb.ResolvedPerDay() {
		return
	}
	target, brought, first := h.solveBudget.settle(key, ip)
	if !first {
		return
	}
	if target == "" {
		h.solveBudget.withheldLog(key, n, pb.ResolvedPerDay())
		return
	}
	scope := ban.ScopeIPJA4
	if ja4 == "" {
		scope = ban.ScopeIPOnly
	}
	reason := fmt.Sprintf("pass budget: %d challenge passes in a day (budget %d)", n, pb.ResolvedPerDay())
	if site != "" {
		reason += " on " + site
	}
	if addr != ip {
		// An IPv6 client: the row is the /64's that brought most of the
		// passes, which does not show an address of it.
		reason += fmt.Sprintf(", %d of them from this /64, the last seen from %s", brought, target)
	}
	h.BanMgr.AddAutoNet(context.Background(), target, ja4, scope, ban.SourceRateLimitAbuse, reason,
		pb.ResolvedAction(), int64(pb.ResolvedBanHours())*3600)
}

// ObservePass is the access-log reader's report of a pass an address
// presented for the first time in a day (nginxlog.Reader.SetPassObserver):
// the budget's count from what the daemon saw rather than what the client
// reported.  Once the reader's table of the day is full it reports a pass it
// has no room to remember on every line that carries it; the budget's own
// set counts a pass once however often it hears of it.  The automatic bans'
// pass rules hear of it as well, as the log's trace of the pass
// (noteLoggedPass).  Runs on the reader's goroutine.
func (h *Handler) ObservePass(p nginxlog.PassSeen) {
	ja4 := safeJA4(p.JA4)
	h.countPass(p.IP, ja4, p.Site, p.Kind, p.ID)
	h.noteLoggedPass(p, ja4)
}

// passIDHash folds a pass's identity to the key the budget's set holds; 0
// for none.
func passIDHash(id string) uint64 {
	if id == "" {
		return 0
	}
	f := fnv.New64a()
	f.Write([]byte(id))
	return f.Sum64()
}

// budgetAddr is the address the pass budget counts under.  An IPv6 client
// holds a /64 at the least and a VPS a /48, so counting per address let one
// machine draw on sixty-five thousand budgets; the pass cookie is bound to
// the /64, and the budget folds further to the /48.  IPv4 is itself.
func budgetAddr(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() {
		return ip
	}
	return netip.PrefixFrom(a, 48).Masked().Addr().String()
}

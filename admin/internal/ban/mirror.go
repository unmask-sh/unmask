package ban

import (
	"context"
	"fmt"
	"hash/maphash"
	"log"
	"net/netip"
	"sort"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/logsafe"
)

// mirrorEntry is one live ban as the checks see it: a row of the table, or
// a ban written since the last load, whose row the next load reads back.
type mirrorEntry struct {
	id        int64 // the row's; 0 for a ban written since the last load
	ip, ja4   string
	scope     string // the scope the ban enforces under (EffectiveScope)
	source    string
	action    string
	bannedBy  string
	bannedAt  int64
	expiresAt int64
}

// live reports whether the entry is in force at now.
func (e *mirrorEntry) live(now int64) bool {
	return e.expiresAt == 0 || e.expiresAt > now
}

// mirrorPrefix is an ip_only ban on a whole prefix ("2001:db8:1:2::/64").
type mirrorPrefix struct {
	prefix netip.Prefix
	e      mirrorEntry
}

// mirror holds the table's live bans in memory, by the key each row's scope
// makes of it -- the keys the module holds the file by.  The checks read it
// on every line of the access log, so the table is not asked each time: the
// manager's own writes keep it current (mirrorPut), and every load from the
// table (loadMirror: each write of the file, an operator's edit) rebuilds it
// whole.  Expiry is judged at lookup, so a load is never owed for it.
type mirror struct {
	tuple  map[string][]mirrorEntry // "<ip>|<ja4>": the ip_ja4 rows
	ja4    map[string][]mirrorEntry // "<ja4>": the ja4_only rows
	ip     map[string][]mirrorEntry // "<ip>": the ip_only rows on one address
	prefix []mirrorPrefix           // the ip_only rows on a prefix, longest first
	byIP   map[string][]mirrorEntry // every row naming one address, any scope: the JA4-less check
	// by64: the single IPv6 addresses an automatic row names, by their /64,
	// with how many such rows each has -- what escalate64 counts from, so
	// that it does not walk every address of the mirror at every IPv6 ban.
	// An address whose rows have run out stays until the next load; the
	// count reads each row's end.
	by64 map[netip.Prefix]map[string]int
	n    int
	// auto, autoPrefix: the automatic entries held, and those of them on a
	// prefix -- what the caps on automatic bans count (makeRoom).  An entry
	// that has run out counts until the next load, which follows every
	// write of the file.
	auto, autoPrefix int
	// before says which of two live entries with one key holds, as the file's
	// writer picks its line (Manager.holdsBefore); nil takes the first.
	before func(a, b *mirrorEntry) bool
	// ops: the operator's bans among them once more, for the question whether
	// one stands behind an automatic ban (overruled).  nil in ops itself.
	ops *mirror
}

func newMirror(before func(a, b *mirrorEntry) bool) *mirror {
	mr := newOperators(before)
	mr.ops = newOperators(before)
	return mr
}

// newOperators is a mirror for an operator's bans alone.
func newOperators(before func(a, b *mirrorEntry) bool) *mirror {
	return &mirror{
		tuple:  map[string][]mirrorEntry{},
		ja4:    map[string][]mirrorEntry{},
		ip:     map[string][]mirrorEntry{},
		byIP:   map[string][]mirrorEntry{},
		by64:   map[netip.Prefix]map[string]int{},
		before: before,
	}
}

// automatic reports whether the entry is an automatic ban (isOperatorRow).
func (e *mirrorEntry) automatic() bool {
	return !isOperatorRow(e.bannedBy, e.source)
}

// slash64 is the /64 of a single IPv6 address; ok is false for anything
// else (an IPv4 or v4-mapped address, a prefix, what does not parse).
func slash64(ip string) (netip.Prefix, bool) {
	a, err := netip.ParseAddr(ip)
	if err != nil || !a.Is6() || a.Is4In6() || a.Zone() != "" {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, 64).Masked(), true
}

// Net64 is the /64 an IPv6 address is in, as a ban on it is written
// ("2001:db8:1:2::/64"), and "" for whatever a ban goes on as it is: an IPv4
// or v4-mapped address, a prefix, no address at all.  It is where an
// automatic ban on an IPv6 client goes (AddAutoNet says why) and what the
// admin's BAN buttons offer first.
func Net64(ip string) string {
	p, ok := slash64(normalizeIP(ip))
	if !ok {
		return ""
	}
	return p.String()
}

// count keeps the mirror's tallies as e comes in (d = 1) or goes (d = -1).
func (mr *mirror) count(e mirrorEntry, prefix bool, d int) {
	mr.n += d
	if !e.automatic() {
		return
	}
	mr.auto += d
	if prefix {
		mr.autoPrefix += d
		return
	}
	p, ok := slash64(e.ip)
	if !ok {
		return
	}
	set := mr.by64[p]
	if set == nil {
		if d < 0 {
			return
		}
		set = map[string]int{}
		mr.by64[p] = set
	}
	if set[e.ip] += d; set[e.ip] <= 0 {
		delete(set, e.ip)
		if len(set) == 0 {
			delete(mr.by64, p)
		}
	}
}

// EffectiveScope is the scope a row enforces under, from its columns: the
// stored scope when its key field is there, else the one the key fields
// imply (a legacy row without a scope; an ip_ja4 row missing one side, whose
// file line has the shape of the other scope anyway).
func EffectiveScope(ip, ja4, scope string) string {
	switch scope {
	case ScopeJA4Only:
		if ja4 != "" {
			return ScopeJA4Only
		}
	case ScopeIPOnly:
		if ip != "" {
			return ScopeIPOnly
		}
	}
	return DeriveScope(ip, ja4)
}

// sameBan reports whether the entry holds on the same requests as a ban on
// (ip, ja4, scope), the scope an effective one: the two are one line of the
// ban file (banKey).  A ban on an address is, whatever fingerprint is kept
// beside it -- the BAN buttons keep the one they were pressed for -- and a
// ban on a fingerprint, whatever address.
func (e *mirrorEntry) sameBan(ip, ja4, scope string) bool {
	switch {
	case e.scope != scope:
		return false
	case scope == ScopeJA4Only:
		return e.ja4 == ja4
	case scope == ScopeIPOnly:
		return e.ip == ip
	}
	return e.ip == ip && e.ja4 == ja4
}

// banKey is the key the ban file carries for a row, the module's bsearch
// handle: "<ip>|<ja4>" for the tuple, "|<ja4>" for a fingerprint alone,
// "<ip>|" for an address or a prefix alone.
func banKey(ip, ja4, scope string) string {
	switch EffectiveScope(ip, ja4, scope) {
	case ScopeJA4Only:
		return "|" + ja4
	case ScopeIPOnly:
		return ip + "|"
	default:
		return ip + "|" + ja4
	}
}

// add files e under its key.  e.scope is the effective scope.  A prefix is
// appended: a load puts the prefixes in order once at its end
// (sortPrefixes), and a single ban goes into its place (put).  Sorting at
// every prefix made a load of P prefix rows cost P squared.
func (mr *mirror) add(e mirrorEntry) {
	if mr.ops != nil && !e.automatic() {
		mr.ops.add(e)
	}
	switch e.scope {
	case ScopeJA4Only:
		mr.ja4[e.ja4] = append(mr.ja4[e.ja4], e)
	case ScopeIPOnly:
		if p, ok := parsePrefixKey(e.ip); ok {
			mr.prefix = append(mr.prefix, mirrorPrefix{prefix: p, e: e})
			mr.count(e, true, 1)
			return
		}
		mr.ip[e.ip] = append(mr.ip[e.ip], e)
	default:
		mr.tuple[e.ip+"|"+e.ja4] = append(mr.tuple[e.ip+"|"+e.ja4], e)
	}
	if e.ip != "" {
		mr.byIP[e.ip] = append(mr.byIP[e.ip], e)
	}
	mr.count(e, false, 1)
}

// sortPrefixes puts the prefixes longest first: the more specific row wins,
// as in the module.  Stable, so rows of one length keep the load's order.
func (mr *mirror) sortPrefixes() {
	if mr.ops != nil {
		mr.ops.sortPrefixes()
	}
	sort.SliceStable(mr.prefix, func(i, j int) bool { return mr.prefix[i].prefix.Bits() > mr.prefix[j].prefix.Bits() })
}

// remove takes out the entries on the upsert's key (ip, ja4, scope).
func (mr *mirror) remove(ip, ja4, scope string) {
	if mr.ops != nil {
		mr.ops.remove(ip, ja4, scope)
	}
	same := func(e mirrorEntry) bool { return e.ip == ip && e.ja4 == ja4 && e.scope == scope }
	drop := func(m map[string][]mirrorEntry, key string, counted bool) {
		list := m[key]
		kept := list[:0]
		for _, e := range list {
			if same(e) {
				if counted {
					mr.count(e, false, -1)
				}
				continue
			}
			kept = append(kept, e)
		}
		if len(kept) == 0 {
			delete(m, key)
		} else {
			m[key] = kept
		}
	}
	switch scope {
	case ScopeJA4Only:
		drop(mr.ja4, ja4, true)
	case ScopeIPOnly:
		if _, ok := parsePrefixKey(ip); ok {
			kept := mr.prefix[:0]
			for _, mp := range mr.prefix {
				if same(mp.e) {
					mr.count(mp.e, true, -1)
					continue
				}
				kept = append(kept, mp)
			}
			mr.prefix = kept
			return
		}
		drop(mr.ip, ip, true)
	default:
		drop(mr.tuple, ip+"|"+ja4, true)
	}
	if ip != "" {
		// byIP is the second index of the same rows: not counted twice.
		drop(mr.byIP, ip, false)
	}
}

// put replaces the entries on e's key with e, as the table's upsert does.
// A prefix goes into its place among the others, after those of its length.
func (mr *mirror) put(e mirrorEntry) {
	mr.remove(e.ip, e.ja4, e.scope)
	if e.scope == ScopeIPOnly {
		if p, ok := parsePrefixKey(e.ip); ok {
			if mr.ops != nil && !e.automatic() {
				mr.ops.put(e)
			}
			i := sort.Search(len(mr.prefix), func(i int) bool { return mr.prefix[i].prefix.Bits() < p.Bits() })
			mr.prefix = append(mr.prefix, mirrorPrefix{})
			copy(mr.prefix[i+1:], mr.prefix[i:])
			mr.prefix[i] = mirrorPrefix{prefix: p, e: e}
			mr.count(e, true, 1)
			return
		}
	}
	mr.add(e)
}

// cover finds the live row that already bans every request an automatic
// ban on (ip, ja4, scope) would: for a ban on an address and a fingerprint,
// a row on the address alone, in either spelling (altSpelling); for that
// and for a ban on an address alone, a prefix row that holds the address (a
// v4-mapped address read as IPv4, as match reads it); for a ban on a
// prefix, a shorter prefix row that holds it.
func (mr *mirror) cover(ip, ja4, scope string, now int64, skip func(*mirrorEntry) bool) (mirrorEntry, bool) {
	p, isPrefix := parsePrefixKey(ip)
	switch {
	case scope == ScopeIPJA4 && ja4 != "" && !isPrefix:
		if e, ok := mr.first(mr.ip[ip], now, skip); ok {
			return e, true
		}
		if alt := altSpelling(ip); alt != "" {
			if e, ok := mr.first(mr.ip[alt], now, skip); ok {
				return e, true
			}
		}
	case scope == ScopeIPOnly:
	default:
		return mirrorEntry{}, false
	}
	// The address parsed once, and containment tested first: this runs for
	// every automatic ban recentlyPlaced does not catch, on the access log's
	// receive loop, over up to autoPrefixMax rows and the operator's.  The
	// end and skip (the lifted rows, the CDN egress lookup) are asked only
	// of a row that holds the address.
	var a netip.Addr
	if !isPrefix {
		var err error
		if a, err = netip.ParseAddr(ip); err != nil {
			return mirrorEntry{}, false
		}
	}
	return mr.firstPrefix(func(q netip.Prefix) bool {
		if isPrefix {
			return q.Bits() < p.Bits() && q.Addr().Is4() == p.Addr().Is4() && q.Contains(p.Addr())
		}
		return prefixHolds(q, a)
	}, now, skip)
}

// first returns the entry of list that holds at now, of those skip does not
// rule out.  The entries of one list are bans on the same key: two rows of
// the table can be, an operator's ban on an address with the fingerprint it
// was placed for beside it and an automatic one without (sameBan), and the
// one that holds is before's first.
func (mr *mirror) first(list []mirrorEntry, now int64, skip func(*mirrorEntry) bool) (mirrorEntry, bool) {
	var best *mirrorEntry
	for i := range list {
		e := &list[i]
		if !e.live(now) || (skip != nil && skip(e)) {
			continue
		}
		if best == nil || (mr.before != nil && mr.before(e, best)) {
			best = e
		}
	}
	if best == nil {
		return mirrorEntry{}, false
	}
	return *best, true
}

// firstPrefix is first over the prefix rows: the longest prefix that holds,
// and of the rows on it the one that counts.
func (mr *mirror) firstPrefix(holds func(netip.Prefix) bool, now int64, skip func(*mirrorEntry) bool) (mirrorEntry, bool) {
	var best *mirrorPrefix
	for i := range mr.prefix {
		mp := &mr.prefix[i]
		if best != nil && mp.prefix.Bits() < best.prefix.Bits() {
			break // the rows are in order of length
		}
		// Containment first, a few nanoseconds a row; the end and skip (the
		// lifted rows, the CDN egress lookup) only for a row that holds.
		if !holds(mp.prefix) || !mp.e.live(now) || (skip != nil && skip(&mp.e)) {
			continue
		}
		if best == nil || (mr.before != nil && mr.before(&mp.e, &best.e)) {
			best = mp
		}
	}
	if best == nil {
		return mirrorEntry{}, false
	}
	return best.e, true
}

// match finds the ban in force on a request, in the module's order: the
// tuple, the fingerprint alone, the address alone, then the prefixes (the
// longest first).  A request without a fingerprint -- a page asking whether
// an address is banned at all -- takes any row naming the address, as the
// table lookup did, then the prefixes.  A
// row that names the address is looked for under both spellings of it
// (altSpelling), the one the request carries first.
func (mr *mirror) match(ip, ja4 string, now int64, skip func(*mirrorEntry) bool) (mirrorEntry, bool) {
	alt := altSpelling(ip)
	if ja4 != "" {
		if e, ok := mr.first(mr.tuple[ip+"|"+ja4], now, skip); ok {
			return e, true
		}
		if alt != "" {
			if e, ok := mr.first(mr.tuple[alt+"|"+ja4], now, skip); ok {
				return e, true
			}
		}
		if e, ok := mr.first(mr.ja4[ja4], now, skip); ok {
			return e, true
		}
		if e, ok := mr.first(mr.ip[ip], now, skip); ok {
			return e, true
		}
		if alt != "" {
			if e, ok := mr.first(mr.ip[alt], now, skip); ok {
				return e, true
			}
		}
	} else {
		if e, ok := mr.first(mr.byIP[ip], now, skip); ok {
			return e, true
		}
		if alt != "" {
			if e, ok := mr.first(mr.byIP[alt], now, skip); ok {
				return e, true
			}
		}
	}
	if len(mr.prefix) > 0 {
		a, err := netip.ParseAddr(ip)
		if err != nil {
			return mirrorEntry{}, false
		}
		return mr.firstPrefix(func(q netip.Prefix) bool { return prefixHolds(q, a) }, now, skip)
	}
	return mirrorEntry{}, false
}

// place is where match looks an entry up for a request that shows the
// fingerprint ja4: 0 the first, a prefix the later the shorter it is.
func (e *mirrorEntry) place(ja4 string) int {
	if e.scope == ScopeIPOnly {
		if p, ok := parsePrefixKey(e.ip); ok {
			return 3 + 128 - p.Bits()
		}
	}
	switch {
	case ja4 == "" || e.scope == ScopeIPJA4:
		return 0
	case e.scope == ScopeJA4Only:
		return 1
	}
	return 2
}

// behind is the ban of mr that would hold on every request of e if e were not
// there: the first that match finds for them.  A ban on a fingerprint is on
// requests from everywhere, which no other covers.
func (mr *mirror) behind(e *mirrorEntry, now int64, skip func(*mirrorEntry) bool) (mirrorEntry, bool) {
	if mr.n == 0 {
		return mirrorEntry{}, false
	}
	switch e.scope {
	case ScopeJA4Only:
		return mirrorEntry{}, false
	case ScopeIPOnly:
		if _, ok := parsePrefixKey(e.ip); ok {
			return mr.cover(e.ip, "", ScopeIPOnly, now, skip)
		}
		return mr.match(e.ip, noRowsFingerprint, now, skip)
	}
	return mr.match(e.ip, e.ja4, now, skip)
}

// overruled reports whether e is an automatic ban that the operator's behind it
// (operatorBehind) is to hold in place of: one on all of its requests that asks
// at least as much.  The narrower ban is looked up first, so an address that a
// trap had banned to a CAPTCHA went on getting one after an operator had banned
// its whole range with 403, for as long as the trap's ban lasted.  (An
// automatic ban on a client an operator's covers already gets no row; covered.)
func (m *Manager) overruled(e *mirrorEntry, behind func(*mirrorEntry) (mirrorEntry, bool)) bool {
	if !e.automatic() {
		return false
	}
	op, ok := behind(e)
	return ok && m.atLeastAsStrict(op.action, op.source, e.action, e.source)
}

// keptOps is the operator's bans kept for the end of a hold.  Each stands in
// place of the row on its key: in the file and the checks from now, in the
// table once the lock is free.
type keptOps struct {
	*mirror
	keys map[[3]string]bool
}

// keptOperators is the operator's of the kept bans in force, nil without one.
func (m *Manager) keptOperators(now int64) *keptOps { return m.operatorsOf(m.liveHeld(now)) }

// operatorsOf is the operator's of the live kept bans held, nil without one.
func (m *Manager) operatorsOf(held []mirrorEntry) (kept *keptOps) {
	for _, e := range held {
		if e.automatic() {
			continue
		}
		if kept == nil {
			kept = &keptOps{mirror: newOperators(m.holdsBefore), keys: map[[3]string]bool{}}
		}
		kept.add(e)
		kept.keys[[3]string{e.ip, e.ja4, e.scope}] = true
	}
	if kept != nil {
		kept.sortPrefixes()
	}
	return kept
}

// replaces reports whether one of them stands in place of the row e.
func (k *keptOps) replaces(e *mirrorEntry) bool {
	return k != nil && k.keys[[3]string{e.ip, e.ja4, e.scope}]
}

// operatorBehind is the operator's ban that holds, or would if no automatic one
// were in front of it, on every request of e: of the kept ones and the rows,
// the one nginx finds first.  The caller holds mirrorMu.
func (m *Manager) operatorBehind(kept *keptOps, e *mirrorEntry, now int64, lifted func(*mirrorEntry) bool) (b mirrorEntry, found bool) {
	if m.mirror != nil {
		b, found = m.mirror.ops.behind(e, now, func(row *mirrorEntry) bool { return lifted(row) || kept.replaces(row) })
	}
	if kept != nil {
		if k, ok := kept.behind(e, now, nil); ok && (!found || !m.nearer(&b, &k, e.ja4)) {
			return k, true
		}
	}
	return b, found
}

// operatorsOver is the operator's ban behind a ban on (ip, ja4, scope).
func (m *Manager) operatorsOver(ip, ja4, scope string, now int64) (standingBan, bool) {
	m.ensureMirror()
	kept, lifted := m.keptOperators(now), m.skipLifted()
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	e, found := m.operatorBehind(kept, &mirrorEntry{ip: ip, ja4: ja4, scope: scope}, now, lifted)
	return standingBan{e: e}, found
}

// nearer reports whether, of two bans in force on a request that shows ja4, a
// is the one nginx goes by: the one looked up first, else the one that has the
// line of the file (holdsBefore).
func (m *Manager) nearer(a, b *mirrorEntry, ja4 string) bool {
	if p, q := a.place(ja4), b.place(ja4); p != q {
		return p < q
	}
	return m.holdsBefore(a, b)
}

// inForce finds the ban in force on a request, among the mirror's and the ones
// kept for the end of a schema update: the one nginx finds in the file (flush).
// loaded is false when there is no mirror to ask.
func (m *Manager) inForce(ip, ja4 string) (b standingBan, found, loaded bool) {
	loaded = m.ensureMirror()
	now := time.Now().Unix()
	held, kept := m.heldNow(ip, ja4, now)
	ops, lifted := m.operatorsOf(held), m.skipLifted()
	out := m.notInFile(ops, now)
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	find := func(out func(*mirrorEntry) bool) {
		if m.mirror != nil {
			b.e, found = m.mirror.match(ip, ja4, now, func(row *mirrorEntry) bool { return lifted(row) || ops.replaces(row) || out(row) })
		}
		for _, h := range kept {
			if e := h.entry(); !out(&e) && (!found || !m.nearer(&b.e, &e, ja4)) {
				b, found = standingBan{e: e, reason: h.reason, haveReason: true}, true
			}
		}
	}
	find(out)
	if !found && ja4 == "" {
		// Whether the address is banned at all: a trap's ban there counts,
		// also where an operator's on the fingerprint holds in its place.
		find(m.leftOut)
	}
	return b, found, loaded
}

// prefixHolds reports whether p holds the address a, a v4-mapped address
// read as IPv4 against an IPv4 prefix (addrInPrefix, with the address
// parsed once by the caller).
func prefixHolds(p netip.Prefix, a netip.Addr) bool {
	if a.Is4In6() && p.Addr().Is4() {
		a = a.Unmap()
	}
	return p.Contains(a)
}

// rowSeed is of the marks of one process (liveRows).
var rowSeed = maphash.MakeSeed()

// markOf is what one ban adds to the mark of a list.
func (m *Manager) markOf(e *mirrorEntry) uint64 {
	return maphash.Comparable(rowSeed, struct {
		row mirrorEntry
		out bool
	}{*e, m.leftOut(e)})
}

// liveRows hands the table's live rows to fn as they are stored, in order (an
// ORDER BY clause, or "" for none), and returns a mark of them: the same rows
// give the same mark in any order, and any difference in one of them another --
// as does a CDN's range that is new, or gone, where a row is in it (leftOut).
func (m *Manager) liveRows(order string, fn func(mirrorEntry)) (mark uint64, err error) {
	rows, err := m.DB.QueryContext(context.Background(),
		`SELECT id, ip, ja4, source, action, scope, COALESCE(banned_by,''), banned_at, expires_at FROM unmask_ban
		 WHERE expires_at = 0 OR expires_at > ? `+order, time.Now().Unix())
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var e mirrorEntry
		if err := rows.Scan(&e.id, &e.ip, &e.ja4, &e.source, &e.action, &e.scope, &e.bannedBy, &e.bannedAt, &e.expiresAt); err != nil {
			return 0, err
		}
		mark += m.markOf(&e)
		if fn != nil {
			fn(e)
		}
	}
	return mark, rows.Err()
}

// loadMirror reads the live rows of the table into a new mirror and installs
// it, and returns them in the file's order for the writer, with their mark
// (liveRows).  One load at a time, so two cannot install each other's older
// picture.
func (m *Manager) loadMirror() ([]mirrorEntry, uint64, error) {
	m.loadMu.Lock()
	defer m.loadMu.Unlock()
	lifted := m.liftedIDs()
	mr := newMirror(m.holdsBefore)
	all := []mirrorEntry{}
	mark, err := m.liveRows("ORDER BY ip, ja4, id", func(e mirrorEntry) {
		if lifted[e.id] {
			return // unbanned during a hold: out of the file and the checks from now
		}
		// A row written before the spelling was fixed at the door (Start
		// rewrites those once) still matches the request's spelling.
		e.ip = normalizeIP(e.ip)
		e.scope = EffectiveScope(e.ip, e.ja4, e.scope)
		mr.add(e)
		all = append(all, e)
	})
	if err != nil {
		return nil, 0, err
	}
	mr.sortPrefixes()
	m.mirrorMu.Lock()
	m.mirror = mr
	m.mirrorMu.Unlock()
	return all, mark, nil
}

// ensureMirror loads the mirror when none is installed yet (a manager
// before its first flush).  Reports whether one is there now.
func (m *Manager) ensureMirror() bool {
	m.mirrorMu.RLock()
	have := m.mirror != nil
	m.mirrorMu.RUnlock()
	if have {
		return true
	}
	if m.DB == nil {
		return false
	}
	if _, _, err := m.loadMirror(); err != nil {
		log.Printf("ban: loading the ban list into memory: %v", err)
		return false
	}
	return true
}

// mirrorPut files a ban just written to the table (or kept for it), so the
// checks see it before the next load.  A manager with no mirror yet loads
// one instead: the table has the row.
func (m *Manager) mirrorPut(e mirrorEntry) {
	e.ip = normalizeIP(e.ip)
	e.scope = EffectiveScope(e.ip, e.ja4, e.scope)
	m.mirrorMu.Lock()
	if m.mirror == nil {
		m.mirrorMu.Unlock()
		m.ensureMirror()
		return
	}
	m.mirror.put(e)
	m.mirrorMu.Unlock()
}

// reloadMirror rebuilds the mirror from the table after a change the
// manager cannot apply in place (a row edited or deleted, the kept bans
// written).
func (m *Manager) reloadMirror() {
	if m.DB == nil {
		return
	}
	if _, _, err := m.loadMirror(); err != nil {
		log.Printf("ban: reloading the ban list into memory: %v", err)
	}
}

// notInFile tells the automatic bans that do not hold and are not in the file:
// on a CDN's egress (leftOut), or overruled by an operator's.  For a caller
// that holds mirrorMu.
func (m *Manager) notInFile(kept *keptOps, now int64) func(*mirrorEntry) bool {
	lifted := m.skipLifted()
	behind := func(e *mirrorEntry) (mirrorEntry, bool) { return m.operatorBehind(kept, e, now, lifted) }
	return func(e *mirrorEntry) bool { return m.leftOut(e) || m.overruled(e, behind) }
}

// skipLifted tells the rows lifted during a hold, which do not hold.
func (m *Manager) skipLifted() func(*mirrorEntry) bool {
	lifted := m.liftedIDs()
	return func(e *mirrorEntry) bool { return e.id != 0 && lifted[e.id] }
}

// MirrorSize is the number of live bans held in memory, for diagnostics.
func (m *Manager) MirrorSize() int {
	if m == nil {
		return 0
	}
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	if m.mirror == nil {
		return 0
	}
	return m.mirror.n
}

// recentlyPlaced reports whether an automatic ban on (ip, ja4), from the
// same source and with the same action, is in force and was written within
// the refresh interval: the client tripped the trap again.  The row is not
// rewritten, the file not written again, nothing announced -- a banned
// scanner that keeps probing used to cost an upsert, a full write of the
// file and a notification at every hit.  Counted (RepeatedTrips).
func (m *Manager) recentlyPlaced(ip, ja4, source, action string, now int64) bool {
	scope := DeriveScope(ip, ja4)
	since := now - int64(m.refreshInterval()/time.Second)
	fresh := func(e mirrorEntry) bool {
		return e.ip == ip && e.ja4 == ja4 && e.scope == scope && e.source == source && e.action == action &&
			e.bannedBy == "" && e.bannedAt > since && e.live(now)
	}
	m.mu.Lock()
	for _, h := range m.held {
		if fresh(mirrorEntry{ip: h.ip, ja4: h.ja4, scope: EffectiveScope(h.ip, h.ja4, h.scope), source: h.source,
			action: h.action, bannedBy: h.bannedBy, bannedAt: h.bannedAt, expiresAt: h.expiresAt}) {
			m.mu.Unlock()
			return true
		}
	}
	m.mu.Unlock()
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	if m.mirror == nil {
		return false
	}
	var list []mirrorEntry
	switch scope {
	case ScopeJA4Only:
		list = m.mirror.ja4[ja4]
	case ScopeIPOnly:
		list = m.mirror.ip[ip]
	default:
		list = m.mirror.tuple[ip+"|"+ja4]
	}
	for _, e := range list {
		if fresh(e) {
			return true
		}
	}
	return false
}

// refreshInterval is how often a repeated trip rewrites an automatic ban's
// row (its banned_at and expiry): once an hour, or half the ban's lifetime
// when that is shorter, so a short ban is still extended by a client that
// keeps tripping.
func (m *Manager) refreshInterval() time.Duration {
	const refreshEvery = time.Hour
	if m.duration > 0 && m.duration/2 < refreshEvery {
		return m.duration / 2
	}
	return refreshEvery
}

// RepeatedTrips is how many automatic bans were asked for on a client
// already banned the same way since the daemon started, for diagnostics.
func (m *Manager) RepeatedTrips() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.repeatTrips
}

// escalate64 widens a run of automatic bans on addresses of one IPv6 /64 to
// the /64 itself.  A /64 is the smallest allocation a host or a customer
// gets, and a client that walks its interface identifiers arrives with a
// fresh address, a fresh pass budget and a fresh ban each time, so the bans
// never catch up with it.  Three distinct addresses of one /64 banned
// inside a day is one client, not a neighbourhood; from then on the /64 is
// banned whatever address it presents, with the action and for the time asked
// for the address that tipped it.  One row per /64: one in force is left,
// unless it gives way (givesWay).
const (
	prefix64EscalateMin    = 3
	prefix64EscalateWindow = 24 * time.Hour
)

// clientsOn is how many clients of key -- the fingerprints of an address, in
// either spelling of it, or the addresses of a /64 -- have an automatic ban that
// was placed within the last day and is in force at the time at: now, for an
// escalation.  kept are the bans that wait for the end of a hold.
func (mr *mirror) clientsOn(key string, now, at int64, kept []mirrorEntry) int {
	seen := map[string]bool{}
	counts := func(e *mirrorEntry, window time.Duration) bool {
		return e.automatic() && e.bannedAt >= now-int64(window/time.Second) && e.live(at)
	}
	if p, ok := parsePrefixKey(key); ok {
		take := func(list []mirrorEntry) {
			for i := range list {
				if e := &list[i]; counts(e, prefix64EscalateWindow) {
					if q, ok := slash64(e.ip); ok && q == p {
						seen[e.ip] = true
					}
				}
			}
		}
		for addr := range mr.by64[p] {
			take(mr.byIP[addr])
		}
		take(kept)
		return len(seen)
	}
	alt := altSpelling(key)
	take := func(list []mirrorEntry) {
		for i := range list {
			if e := &list[i]; e.scope == ScopeIPJA4 && (e.ip == key || e.ip == alt) && counts(e, ipEscalateWindow) {
				seen[e.ja4] = true
			}
		}
	}
	take(mr.byIP[key])
	take(mr.byIP[alt])
	take(kept)
	return len(seen)
}

// enough reports whether the clients whose bans outlast the ban row, on the
// address ip or on the /64 it is in, are as many as an escalation wants: of that
// address, or of the /64 where row is on it.  One whose own ban ends with row's,
// as those of the rule that placed row do, is not among them.
func (mr *mirror) enough(ip string, row *mirrorEntry, now int64, kept []mirrorEntry) bool {
	if mr.clientsOn(ip, now, row.expiresAt, kept) >= ipEscalateMinJA4 {
		return true
	}
	_, prefix := parsePrefixKey(row.ip)
	return prefix && mr.clientsOn(row.ip, now, row.expiresAt, kept) >= prefix64EscalateMin
}

// skip64Log says once a minute that a /64 was not banned for overlapping
// the allowlist.
func (m *Manager) skip64Log(key string) {
	m.mu.Lock()
	say := time.Since(m.skip64LoggedAt) > time.Minute
	if say {
		m.skip64LoggedAt = time.Now()
	}
	m.mu.Unlock()
	if say {
		log.Printf("ban: the /64 %s is not banned: it overlaps a bypass range, or one a crawler's vendor publishes", logsafe.String(key))
	}
}

func (m *Manager) escalate64(ctx context.Context, asked autoBan) {
	key, now := Net64(asked.ip), asked.bannedAt
	if key == "" {
		return
	}
	b := autoBan{ip: key, scope: ScopeIPOnly, source: asked.source, action: asked.action, bannedAt: now, expiresAt: asked.expiresAt}
	n := m.clientsOn(key, now)
	if n < prefix64EscalateMin || m.stays(&b, now) {
		return
	}
	// The module reads the ban list before the bypass: a /64 that shares
	// an address with the operator's allowlist would take that address
	// with it.  The allowlist test reads a prefix as "overlaps any range".
	if m.isWhitelisted(key) || m.isSpared(key) {
		m.skip64Log(key)
		return
	}
	if m.onProxySide(key, "") {
		m.refuseProxySide(key, "the /64-wide ban")
		return
	}
	b.reason = fmt.Sprintf("escalated: %d addresses in the same /64 were banned within a day", n)
	if !m.settleAuto(&b, now) {
		return
	}
	if written, err := m.writeAuto(ctx, autoBanWriteWithin, b, now); err != nil || !written {
		if err == nil {
			m.notTaken()
		}
		return
	}
	m.mirrorPut(mirrorEntry{ip: key, scope: ScopeIPOnly, source: b.source, action: b.action, bannedAt: now, expiresAt: b.expiresAt})
	m.markDirty()
	m.requestFlush()
	if m.OnCreated != nil {
		m.OnCreated(key, "", b.source, b.reason, "")
	}
}

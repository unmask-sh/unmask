package ban

import (
	"context"
	"fmt"
	"log"
	"math"
	"slices"
	"sort"
	"time"

	"gorm.io/gorm"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// An automatic ban -- a trap's, the pass budget's, a forged crawler's, an
// escalation -- lands on the table's key (ip, ja4, scope), and the upsert
// used to rewrite whatever row held the key: an operator's ban for good, or
// with action deny, became a trap's ban that ends in a day the first time the
// client tripped a trap, and a long, strict automatic ban was replaced by a
// later short, mild one.  The rule engine refused to place over a standing
// ban for this reason (autoban.RefusedStanding); the other paths did not.
// Now every automatic ban is settled against the ban on its key first
// (settleAuto) and written by a statement that leaves an operator's row
// alone (writeAuto).  An operator's own writes replace any row, as before.

// isOperatorRow reports whether a ban was placed by an operator.  The admin's
// pages and the CLI place an operator's ban under the manual source with the
// user's name in banned_by; an automatic ban has an empty banned_by and
// another source.  Either mark is taken as the operator's.
func isOperatorRow(bannedBy, source string) bool {
	return bannedBy != "" || source == SourceManual
}

// actionRank orders the chain modes a ban can carry by how much they ask of
// a client, the order the request path picks the harshest of several axes'
// votes by (handlers.axisSeverity): pow_only, captcha_only,
// pow_then_captcha, deny.  A mode this package does not know ranks lowest.
func actionRank(action string) int {
	switch action {
	case "pow_only":
		return 1
	case "captcha_only":
		return 2
	case "pow_then_captcha":
		return 3
	case "deny":
		return 4
	}
	return 0
}

// atLeastAsStrict reports whether the ban (action, source) asks at least as
// much of a client as (otherAction, otherSource), each as it is enforced: an
// empty action is the source's default (EffectiveAction).
func (m *Manager) atLeastAsStrict(action, source, otherAction, otherSource string) bool {
	return actionRank(m.EffectiveAction(action, source)) >= actionRank(m.EffectiveAction(otherAction, otherSource))
}

// holdsBefore reports whether, of two bans on the same requests (sameBan), a
// is the one in force and b not: an operator's before an automatic one, then
// the stricter.  The checks ask it, and the file's writer picks its line by
// it: the order of the table used to decide, and an automatic ban without a
// fingerprint, sorted before an operator's that kept one, stood in the file in
// place of their deny.
func (m *Manager) holdsBefore(a, b *mirrorEntry) bool {
	if auto := a.automatic(); auto != b.automatic() {
		return !auto
	}
	return !m.atLeastAsStrict(b.action, b.source, a.action, a.source)
}

// laterEnd is the later of two ends, a ban that never ends (0) the latest.
func laterEnd(a, b int64) int64 {
	if a == 0 || b == 0 {
		return 0
	}
	return max(a, b)
}

// autoBan is an automatic ban about to be placed on one key.
type autoBan struct {
	ip, ja4, scope, source, reason, action string
	bannedAt, expiresAt                    int64
}

// shorter reports whether the automatic ban e was placed for less time than one
// from now to end is.
func (e *mirrorEntry) shorter(end, now int64) bool {
	return e.automatic() && e.expiresAt != 0 && (end == 0 || e.expiresAt-e.bannedAt < end-now)
}

// givesWay reports whether the ban e, on an address or a /64, makes room for an
// escalation's b: an automatic one that was placed for less time and asks no
// more.  One that asks more stays until it ends.  The two on one key are one row,
// with the stricter action and the later end (mergeOnto): a rule's 403 of ten
// minutes became a 403 of a trap's day for everybody on the address.
func (m *Manager) givesWay(e *mirrorEntry, b *autoBan, now int64) bool {
	return e.shorter(b.expiresAt, now) && m.atLeastAsStrict(b.action, b.source, e.action, e.source)
}

// clientsOn is mirror.clientsOn for the escalations, which run as writes are free.
func (m *Manager) clientsOn(key string, now int64) int {
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	if m.mirror == nil {
		return 0
	}
	return m.mirror.clientsOn(key, now, now, nil)
}

// stays reports whether a ban keeps an escalation's b off its key, an address or
// a /64: the one the checks read there, of the key's own, that on the other
// spelling of the address and that on the /64 it is in, does not give way; or one
// has still to be written on the key.
func (m *Manager) stays(b *autoBan, now int64) bool {
	if m.behindKept(b.ip, "", ScopeIPOnly) {
		return true
	}
	for _, key := range []string{b.ip, altSpelling(b.ip), Net64(b.ip)} {
		if cur, ok := m.onKey(key, "", ScopeIPOnly, now); ok && key != "" {
			return !m.givesWay(&cur.e, b, now)
		}
	}
	return false
}

// standingBan is the live ban on a key, from the kept bans or the mirror.
type standingBan struct {
	e          mirrorEntry
	reason     string
	haveReason bool // the mirror does not hold the reason; a kept ban does
}

// onKey finds the live ban on the requests a ban on (ip, ja4, scope) would be
// on (sameBan): of the kept ones and the mirror's, the one that holds
// (holdsBefore), a kept one before a row where neither does -- it is the
// newer.  A row lifted during a hold is not one.
func (m *Manager) onKey(ip, ja4, scope string, now int64) (cur standingBan, found bool) {
	scope = EffectiveScope(ip, ja4, scope)
	take := func(b standingBan) {
		if b.e.sameBan(ip, ja4, scope) && b.e.live(now) && (!found || m.holdsBefore(&b.e, &cur.e)) {
			cur, found = b, true
		}
	}
	m.mu.Lock()
	var kept []heldBan
	for _, h := range m.held {
		if e := h.entry(); e.sameBan(ip, ja4, scope) {
			kept = append(kept, h)
		}
	}
	m.mu.Unlock()
	for _, h := range kept {
		take(standingBan{e: h.entry(), reason: h.reason, haveReason: true})
	}
	lifted := m.liftedIDs()
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	if m.mirror == nil {
		return cur, found
	}
	var list []mirrorEntry
	switch scope {
	case ScopeJA4Only:
		list = m.mirror.ja4[ja4]
	case ScopeIPOnly:
		if _, ok := parsePrefixKey(ip); ok {
			for i := range m.mirror.prefix {
				if e := m.mirror.prefix[i].e; !lifted[e.id] {
					take(standingBan{e: e})
				}
			}
			return cur, found
		}
		list = m.mirror.ip[ip]
	default:
		list = m.mirror.tuple[ip+"|"+ja4]
	}
	for _, e := range list {
		if !lifted[e.id] {
			take(standingBan{e: e})
		}
	}
	return cur, found
}

// settleAuto settles the automatic ban b against the live ban on its key,
// and reports whether there is anything to write.
//
//   - No live ban there (none, or one that has run out): b as it is.
//   - An operator's: nothing.  Their ban stays as they placed it, and the
//     client stays banned by it.  Counted (OperatorBansKept).
//   - An automatic one: nothing is written -- counted as a repeated trip
//     (RepeatedTrips) -- unless b is strictly stricter, was asked for a
//     longer time than the one there, or moves the end by a refresh
//     interval or more (mergeOnto).  Otherwise the later of
//     the two ends and the stricter of the two actions (actionRank); the
//     source and the reason go with the action -- b's when its action is
//     the one kept, b's too when the two are equally strict (the newer ban
//     says why).
//
// A ban that will be a new row makes room for itself first when the
// automatic bans are at their cap (makeRoom).
func (m *Manager) settleAuto(b *autoBan, now int64) bool {
	cur, ok := m.onKey(b.ip, b.ja4, b.scope, now)
	if !ok {
		m.makeRoom(b.ip, now)
		return true
	}
	if isOperatorRow(cur.e.bannedBy, cur.e.source) {
		m.mu.Lock()
		m.operatorKept++
		m.mu.Unlock()
		return false
	}
	if !m.mergeOnto(cur, b) {
		m.mu.Lock()
		m.repeatTrips++
		m.mu.Unlock()
		return false
	}
	return true
}

// mergeOnto merges the automatic ban b with the automatic ban cur standing
// on its key, the way settleAuto says, and reports whether there is
// anything to write.
//
// Nothing is, decided from memory alone, when b is not strictly stricter
// than cur and does not move cur's end by a refresh interval or more (cur
// never ends, or ends within an interval of b): the bound recentlyPlaced
// puts on a repeated trip -- at most one write a refresh interval per key,
// and a few more as the action gets stricter or the time longer (the row is
// of b's length then, and the next ban like b no longer).  A client under a
// stricter or
// another source's ban that kept tripping a trap otherwise moved the end a
// second at a time, a write of the row and the file a second, and read the
// standing reason from the table at every trip.  A change of the source or
// the reason alone is never worth a write.
func (m *Manager) mergeOnto(cur standingBan, b *autoBan) bool {
	end := laterEnd(cur.e.expiresAt, b.expiresAt)
	moves := cur.e.shorter(b.expiresAt, b.bannedAt) ||
		cur.e.expiresAt != 0 && (end == 0 || end-cur.e.expiresAt >= int64(m.refreshInterval()/time.Second))
	stricter := !m.atLeastAsStrict(cur.e.action, cur.e.source, b.action, b.source)
	if !stricter && !moves {
		return false
	}
	if !m.atLeastAsStrict(b.action, b.source, cur.e.action, cur.e.source) {
		b.source, b.action = cur.e.source, cur.e.action
		if cur.haveReason {
			b.reason = cur.reason
		} else if r, ok := m.storedReason(cur.e.ip, cur.e.ja4, cur.e.scope); ok {
			b.reason = r
		}
	}
	b.expiresAt = end
	return true
}

// covered handles an automatic ban whose client a wider live row bans
// already (mirror.cover): an address-wide row for a ban on the address and
// a fingerprint, a prefix row for a ban on an address in it -- and, for a ban
// on an address and a fingerprint, a row on that fingerprint everywhere, as
// long as it asks at least as much.  (The checks read the row of the address
// and the fingerprint first: a trap's challenge there took the place of the
// 403 an operator had put on the fingerprint.  A stricter one is placed, and
// holds for its client: a mild ban on a fingerprint many share is no reason
// to spare the one that trips a trap.)  It reports
// whether it did, and then b gets no row of its own.  A client that showed a
// new fingerprint on every connection to a trap URL, or a new address of its
// /64, added a row a request, past the address-wide ban and the /64 ban the
// escalations had placed, and nothing bounded the list.
//
// The covering row is an operator's: nothing is written.  An automatic one
// is refreshed the way a ban on its own key would refresh it (mergeOnto): its
// end moves to the later of the two, where that is a refresh interval or more
// away, and its action to the stricter.  Counted as a repeated trip either way.
// Nothing is announced: the client was announced when the covering ban was
// placed.
//
// An automatic one placed for less time than b is no such cover.  Under the ten
// minutes a rule had put on an address, or on the /64 of an IPv6 client, a
// trap's day was dropped, and the client was free when they were over.  b gets
// its row then, on the client it is for and on nobody else of the address, and
// asks no less than the wider ban, whose place it takes in the checks for as
// long as both run.
//
// The escalations keep these rows few: a shorter ban that asks no more gives way
// to theirs.  One that asks more does not (givesWay).  It covers whoever comes
// after as many clients as an escalation wants, of those whose bans outlast it
// (enough): they are refused with the rest, and once it has run out the next trap
// can widen the ban.
func (m *Manager) covered(ctx context.Context, b *autoBan, now int64) bool {
	if !m.ensureMirror() {
		return false
	}
	held, on := m.heldNow(b.ip, b.ja4, now)
	kept, lifted := m.operatorsOf(held), m.skipLifted()
	out := m.notInFile(kept, now)
	skip := func(row *mirrorEntry) bool { return lifted(row) || kept.replaces(row) || out(row) }
	milder := func(e *mirrorEntry) bool { return !m.atLeastAsStrict(e.action, e.source, b.action, b.source) }
	stricter := func(e *mirrorEntry, action string) bool {
		return !m.atLeastAsStrict(action, b.source, e.action, e.source)
	}
	m.mirrorMu.RLock()
	// The wider bans b's client is under, in the order the checks read them: those
	// kept through a hold, each in place of the row it is to refresh, and the rows.
	var wide []mirrorEntry
	for i := range on {
		if e := on[i].entry(); e.automatic() && e.scope == ScopeIPOnly && !e.sameBan(b.ip, b.ja4, b.scope) && !out(&e) {
			wide = append(wide, e)
		}
	}
	waiting := wide
	m.mirror.cover(b.ip, b.ja4, b.scope, now, func(row *mirrorEntry) bool {
		refreshed := func(e mirrorEntry) bool { return e.sameBan(row.ip, row.ja4, row.scope) }
		if !skip(row) && !(row.automatic() && slices.ContainsFunc(waiting, refreshed)) {
			wide = append(wide, *row)
		}
		return true
	})
	slices.SortStableFunc(wide, func(x, y mirrorEntry) int {
		at := func(e *mirrorEntry) int { // the other spelling of an address after b's own
			if e.ip == b.ip {
				return 0
			}
			return e.place(noRowsFingerprint)
		}
		return at(&x) - at(&y)
	})
	var cov mirrorEntry
	var front *mirrorEntry // the first of the shorter ones that asks less than b
	asks, ok, full := b.action, false, false
	for i := range wide {
		row := &wide[i]
		if !row.shorter(b.expiresAt, now) {
			cov, ok = *row, true
			break
		}
		// b gets a row beside the shorter one.
		if front == nil && !full && milder(row) {
			front = row
		}
		if stricter(row, b.action) {
			full = full || m.mirror.enough(b.ip, row, now, held)
			if stricter(row, asks) {
				asks = m.EffectiveAction(row.action, row.source)
			}
		}
	}
	// What the checks read before the covering ban is in force in place of it, and
	// has to ask as much as b.  A shorter wider one takes b on, for the clients it
	// is on; where a ban on the fingerprint or one of the client's own asks less, b
	// goes on the client.
	if front != nil && (ok && cov.automatic() || !ok && full) {
		cov, ok = *front, true
	}
	if b.scope == ScopeIPJA4 && b.ja4 != "" {
		if e, is := m.mirror.first(m.mirror.ja4[b.ja4], now, skip); is && milder(&e) {
			full, ok = false, ok && !cov.automatic()
		} else if is && !ok {
			cov, ok = e, true
		}
	}
	m.mirrorMu.RUnlock()
	for _, ip := range []string{b.ip, altSpelling(b.ip)} {
		if own, has := m.onKey(ip, b.ja4, b.scope, now); has && ip != "" {
			full = false
			ok = ok && (!cov.automatic() || !milder(&own.e))
			if ip != b.ip && own.e.automatic() && stricter(&own.e, asks) { // b's row is read before it
				asks = m.EffectiveAction(own.e.action, own.e.source)
			}
		}
	}
	if !ok && !full {
		b.action = asks
		return false
	}
	m.mu.Lock()
	m.repeatTrips++
	m.mu.Unlock()
	if !ok || !cov.automatic() {
		return true
	}
	r := autoBan{ip: cov.ip, ja4: cov.ja4, scope: cov.scope, source: b.source, reason: b.reason,
		action: b.action, bannedAt: now, expiresAt: b.expiresAt}
	// What is on that key now, a ban kept through a hold before the row: one
	// trip of a hold refreshed it already.
	cur, ok := m.onKey(cov.ip, cov.ja4, cov.scope, now)
	if !ok || isOperatorRow(cur.e.bannedBy, cur.e.source) || !m.mergeOnto(cur, &r) {
		return true
	}
	later := heldBan{ip: r.ip, ja4: r.ja4, source: r.source, reason: r.reason, action: r.action, scope: r.scope,
		bannedAt: now, expiresAt: r.expiresAt, announced: !cur.haveReason} // a kept one says whether it was (hold)
	if m.DB.WritesHeld() || m.behindKept(r.ip, r.ja4, r.scope) {
		m.keep(later)
		return true
	}
	written, err := m.writeAuto(ctx, autoBanWriteWithin, r, now)
	if err != nil {
		m.keep(later)
		return true
	}
	if !written {
		m.notTaken()
		return true // the covering ban stands as it is
	}
	m.mirrorPut(mirrorEntry{ip: r.ip, ja4: r.ja4, scope: r.scope, source: r.source, action: r.action, bannedAt: now, expiresAt: r.expiresAt})
	m.markDirty()
	m.requestFlush()
	return true
}

// The caps on automatic bans.  Every row is a line of the ban file, which
// the daemon rewrites whole at every change and every nginx worker reads
// whole when it changes, and past 64 MiB (banFileMax) the module does not
// read at all -- so no ban, an operator's included, would hold in a worker
// started after that.  50,000 automatic rows is a few MiB of file and far
// above what a site's traps and budgets place in a day; the prefix rows
// have a cap of their own, 5,000, because the module compares a request
// that matched no exact key with the prefix rows one by one.  An operator's
// rows are not counted and never dropped.  Variables for the tests.
var (
	autoBansMax   = 50000
	autoPrefixMax = 5000
)

// roomBatch is how many rows one making of room drops at a cap: about 5%,
// so that it does not happen at every ban.
func roomBatch(limit int) int {
	return max(1, limit/20)
}

// makeRoom drops the automatic bans that end soonest when a new automatic
// row on ip would pass a cap, from the table, the mirror and (at the write
// that follows the new ban) the file.  New bans are not refused at a full
// list: whoever filled it first could then switch automatic bans off for
// everyone.  The bans kept during a schema update count towards the caps;
// while it holds the writes nothing can be deleted, and the kept bans have
// a limit of their own (heldBansMax).
func (m *Manager) makeRoom(ip string, now int64) {
	_, isPrefix := parsePrefixKey(ip)
	heldAll, heldPrefix := 0, 0
	m.mu.Lock()
	for _, h := range m.held {
		if !isOperatorRow(h.bannedBy, h.source) && (h.expiresAt == 0 || h.expiresAt > now) {
			heldAll++
			if _, ok := parsePrefixKey(h.ip); ok {
				heldPrefix++
			}
		}
	}
	m.mu.Unlock()
	m.mirrorMu.RLock()
	mr := m.mirror
	if mr == nil {
		m.mirrorMu.RUnlock()
		return
	}
	needPrefix := isPrefix && mr.autoPrefix+heldPrefix >= autoPrefixMax
	needAll := mr.auto+heldAll >= autoBansMax
	if !needPrefix && !needAll {
		m.mirrorMu.RUnlock()
		return
	}
	var all, prefixes []mirrorEntry
	for _, idx := range []map[string][]mirrorEntry{mr.tuple, mr.ja4, mr.ip} {
		for _, list := range idx {
			for _, e := range list {
				if e.automatic() {
					all = append(all, e)
				}
			}
		}
	}
	for _, mp := range mr.prefix {
		if mp.e.automatic() {
			all = append(all, mp.e)
			prefixes = append(prefixes, mp.e)
		}
	}
	m.mirrorMu.RUnlock()
	if m.DB.WritesHeld() {
		return
	}
	victims := map[string]mirrorEntry{}
	if needPrefix {
		for _, e := range soonest(prefixes, roomBatch(autoPrefixMax)) {
			victims[banKey(e.ip, e.ja4, e.scope)] = e
		}
	}
	if needAll {
		for _, e := range soonest(all, roomBatch(autoBansMax)) {
			victims[banKey(e.ip, e.ja4, e.scope)] = e
		}
	}
	dropped := m.dropAuto(victims)
	if dropped == 0 {
		return
	}
	m.mu.Lock()
	m.autoDropped += uint64(dropped)
	say := time.Since(m.dropLoggedAt) > time.Minute
	if say {
		m.dropLoggedAt = time.Now()
	}
	m.mu.Unlock()
	m.markDirty()
	if say {
		log.Printf("ban: the automatic bans reached their cap (%d, of them %d on a prefix): the %d that end soonest were dropped to make room; an operator's bans are never dropped", autoBansMax, autoPrefixMax, dropped)
	}
}

// soonest is the n entries of list that end soonest, a ban that never ends
// last, the older first among equal ends.
func soonest(list []mirrorEntry, n int) []mirrorEntry {
	end := func(e mirrorEntry) int64 {
		if e.expiresAt == 0 {
			return math.MaxInt64
		}
		return e.expiresAt
	}
	sort.Slice(list, func(i, j int) bool {
		if a, b := end(list[i]), end(list[j]); a != b {
			return a < b
		}
		return list[i].bannedAt < list[j].bannedAt
	})
	return list[:min(n, len(list))]
}

// notOperator is the condition on a row of unmask_ban that it is an automatic
// one; its argument is SourceManual.
const notOperator = `COALESCE(banned_by, '') = '' AND source <> ?`

// dropAuto deletes the automatic bans victims from the table and the
// mirror, and reports how many rows went.  The statements name automatic
// rows only, so an operator's row put on one of the keys meanwhile stays.
func (m *Manager) dropAuto(victims map[string]mirrorEntry) int {
	if len(victims) == 0 {
		return 0
	}
	var ids []int64
	dropped := 0
	for _, e := range victims {
		if e.id != 0 {
			ids = append(ids, e.id)
			continue
		}
		// Written since the last load: no id in the mirror yet.
		res := m.DB.Gorm.Exec(`DELETE FROM unmask_ban WHERE ip = ? AND ja4 = ? AND scope = ? AND `+notOperator,
			e.ip, e.ja4, e.scope, SourceManual)
		if res.Error != nil {
			log.Printf("ban: dropping automatic bans to make room: %v", res.Error)
			return dropped
		}
		dropped += int(res.RowsAffected)
	}
	for len(ids) > 0 {
		chunk := ids[:min(500, len(ids))]
		ids = ids[len(chunk):]
		res := m.DB.Gorm.Exec(`DELETE FROM unmask_ban WHERE id IN ? AND `+notOperator, chunk, SourceManual)
		if res.Error != nil {
			log.Printf("ban: dropping automatic bans to make room: %v", res.Error)
			break
		}
		dropped += int(res.RowsAffected)
	}
	// Out of the mirror too; a row whose delete failed comes back at the
	// next load.
	m.mirrorMu.Lock()
	if m.mirror != nil {
		for _, e := range victims {
			m.mirror.remove(e.ip, e.ja4, e.scope)
		}
	}
	m.mirrorMu.Unlock()
	return dropped
}

// AutoBansDropped is how many automatic bans were dropped at a cap to make
// room for newer ones since the daemon started.
func (m *Manager) AutoBansDropped() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.autoDropped
}

// storedReason reads the reason of the row on a key: the mirror does not
// hold reasons, and a ban that keeps a standing row's action keeps its
// reason with it.
func (m *Manager) storedReason(ip, ja4, scope string) (string, bool) {
	if m.DB == nil {
		return "", false
	}
	var reason string
	err := m.DB.QueryRowContext(context.Background(),
		`SELECT COALESCE(reason,'') FROM unmask_ban WHERE ip = ? AND ja4 = ? AND scope = ?`, ip, ja4, scope).Scan(&reason)
	if err != nil {
		return "", false
	}
	return reason, true
}

// writeAuto writes an automatic ban settled against its key (settleAuto),
// and reports whether the table took it.  The statement leaves a live
// operator's row alone by itself: the mirror settleAuto read can be a moment
// behind an operator's ban.  within bounds the wait for SQLite's write lock
// as upsertWithin does; 0 waits the busy timeout.
func (m *Manager) writeAuto(ctx context.Context, within time.Duration, b autoBan, now int64) (bool, error) {
	if within <= 0 || m.DB.Driver != db.DriverSQLite {
		return autoWriteOn(m.DB.Gorm.WithContext(ctx), b, now)
	}
	var taken bool
	err := m.DB.Gorm.Connection(func(tx *gorm.DB) error {
		if err := tx.Exec(fmt.Sprintf("PRAGMA busy_timeout=%d", within.Milliseconds())).Error; err != nil {
			return err
		}
		defer tx.Exec("PRAGMA busy_timeout=5000")
		var err error
		taken, err = autoWriteOn(tx.WithContext(ctx), b, now)
		return err
	})
	return taken, err
}

// autoWriteOn writes b through g: an update of the row on the key unless an
// operator's ban in force holds it, then, when no row was updated, an insert
// that does nothing on the key.  Two statements rather than one upsert
// because MariaDB's ON DUPLICATE KEY UPDATE takes no condition, and the same
// two on both databases.  Reports whether either wrote: neither does when an
// operator's ban holds the key.
//
// The insert is written out rather than built by GORM: on MariaDB GORM adds
// RETURNING to it and reports the row returned as a row written, whether
// the key was free or not.
func autoWriteOn(g *gorm.DB, b autoBan, now int64) (bool, error) {
	res := g.Model(&db.Ban{}).
		Where("ip = ? AND ja4 = ? AND scope = ?", b.ip, b.ja4, b.scope).
		Where("NOT ((COALESCE(banned_by, '') <> '' OR source = ?) AND (expires_at = 0 OR expires_at > ?))", SourceManual, now).
		Updates(map[string]any{
			"source":     b.source,
			"reason":     b.reason,
			"banned_at":  b.bannedAt,
			"expires_at": b.expiresAt,
			"banned_by":  "",
			"action":     b.action,
		})
	if res.Error != nil {
		return false, res.Error
	}
	if res.RowsAffected > 0 {
		return true, nil
	}
	onKey := ` ON CONFLICT (ip, ja4, scope) DO NOTHING`
	if g.Name() == "mysql" {
		onKey = ` ON DUPLICATE KEY UPDATE id = id`
	}
	res = g.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, banned_by, action, scope)
		VALUES (?, ?, ?, ?, ?, ?, '', ?, ?)`+onKey,
		b.ip, b.ja4, b.source, b.reason, b.bannedAt, b.expiresAt, b.action, b.scope)
	if res.Error != nil {
		return false, res.Error
	}
	return res.RowsAffected > 0, nil
}

// notTaken: the table did not take an automatic ban -- an operator's ban
// holds its key that the mirror did not know of yet.  Counted with the
// others, and the mirror is read again so that the next ban on the key is
// settled against that row.
func (m *Manager) notTaken() {
	m.mu.Lock()
	m.operatorKept++
	m.mu.Unlock()
	m.reloadMirror()
}

// OperatorBansKept is how many automatic bans were not placed because an
// operator's ban holds the same key, since the daemon started, for
// diagnostics.
func (m *Manager) OperatorBansKept() uint64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.operatorKept
}

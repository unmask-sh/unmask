// Package ban: manage the persistent BAN list (= DB backed + file flush for nginx).
//
// How it works:
//   - source of truth: the DB (= unmask_ban table).  Carries metadata
//     (= source / reason / banned_by).  Used for admin UI listing, manual
//     unban, and statistics.
//   - nginx integration: write out a ban file
//     (= "<ip>|<ja4>|<source>|<action>" per line).  The unmask module
//     watches mtime, reloads, and exposes $unmask_banned (= 0/1) plus
//     $unmask_ban_action (= the chain mode for the ban source so the
//     server-block render can return 403 / redirect to challenge).
//
// Positioned as the shared substrate used by multiple features:
//   - source="honeypot" : tripped a honeypot path (= nginxlog hp=1 -> Add)
//   - source="manual"   : added manually from the admin UI / CLI
//   - source="protected_failed" / "rate_limit_abuse" / "ja4_loop" : v0.2+
//
// Design:
//   - IPs in the whitelist (= bypass_ips) are never banned.
//   - expires_at = 0 means permanent.  > 0 is a unix-sec deadline.
//   - prune deletes expired rows + file flush every 60s in a goroutine.
//   - Restored from DB across admin restart (= file is regenerated automatically).
package ban

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/spill"
)

const (
	SourceHoneypot        = "honeypot"
	SourceCrawlerForged   = "crawler_forged" // rDNS proved a UA's crawler claim false
	SourceManual          = "manual"
	SourceProtectedFailed = "protected_failed" // v0.2+
	SourceRateLimitAbuse  = "rate_limit_abuse" // v0.2+
	SourceJA4Loop         = "ja4_loop"         // v0.2+
	// SourceJA4Ranking: hunt → "上位 JA4" ranking から operator が選んで報告した
	// (= 特定 IP ではなく JA4 fingerprint 自体への評価).  hub はこれを受け取ると
	// 該当 entry を ja4_only として強く分類する (= judge.applySourceLean).
	SourceJA4Ranking = "ja4_ranking"
)

// ScopeIPJA4 / ScopeJA4Only / ScopeIPOnly drive which fields the C plugin
// matches against at request time.  The (ip, ja4) data columns hold full
// operator-entered info regardless of scope, so flipping the scope in the
// BAN modal does not lose the context.
const (
	ScopeIPJA4   = "ip_ja4"
	ScopeJA4Only = "ja4_only"
	ScopeIPOnly  = "ip_only"
)

// ValidateScope normalises operator input.  Empty / unknown values fall
// back to ScopeIPJA4 so the file flush never emits a malformed marker.
func ValidateScope(s string) string {
	switch s {
	case ScopeIPJA4, ScopeJA4Only, ScopeIPOnly:
		return s
	default:
		return ScopeIPJA4
	}
}

// DeriveScope: pick a scope from (ip, ja4) emptiness when the caller has
// not specified one explicitly.  Mirrors the legacy semantics: an empty
// IP with a JA4 fingerprint becomes ja4_only; the opposite becomes
// ip_only; everything else stays ip_ja4 (= exact tuple match).
func DeriveScope(ip, ja4 string) string {
	switch {
	case ip == "" && ja4 != "":
		return ScopeJA4Only
	case ja4 == "" && ip != "":
		return ScopeIPOnly
	default:
		return ScopeIPJA4
	}
}

// Entry: one ban record.
type Entry struct {
	ID        int64
	IP        string
	JA4       string
	Source    string
	Reason    string
	BannedAt  time.Time
	ExpiresAt time.Time // zero = permanent
	BannedBy  string    // username (= for manual) or empty (= automatic)
	Action    string    // per-row override; empty = source default at flush time
	Scope     string    // ip_ja4 / ja4_only / ip_only (= ScopeIPJA4 etc.)
	// Held: not a row yet.  Placed while a schema update held the database's
	// writes: in force from the file and the checks, written when the lock
	// is free.  No ID, so the page lifts it by its key (LiftKept).
	Held bool
}

// ActionResolver maps a ban source (= "honeypot" / "manual" /
// "community_bans") to the chain mode written into the ban file
// (= "deny" / "pow_only" / "pow_then_captcha" / "captcha_only").
// The admin wires this to settings.BansConfig.ResolveAction so the
// ban package keeps its zero-deps-on-settings boundary.  Nil = the
// action column flushes as "deny" for every row (= the safe default
// the nginx module treats as hard ban).
type ActionResolver func(source string) string

// Manager: ban management with the DB as the source of truth.  When
// filePath is empty, file flushing is skipped (= used in tests where
// nginx integration is unnecessary).
type Manager struct {
	DB       *db.DB
	filePath string
	flushed  bool          // the list has been written since start (see Flushed)
	duration time.Duration // default TTL for honeypot/auto bans.  0 = permanent
	// whitelistFn reports whether an IP is on the bypass allowlist (= preset
	// crawler ranges + operator bypass_ips, CIDR-aware).  Injected by the admin
	// via SetWhitelist over the live settings' IPBypassMatcher, so toggling a
	// preset / adding a bypass IP takes effect without a manager restart; nil =
	// nothing whitelisted.  wlMu guards it because honeypot auto-bans (the flush
	// goroutine via AddWithSource) read it while AdminSettingsSave swaps it.
	whitelistFn func(ip string) bool
	wlMu        sync.RWMutex
	// sparedFn reports whether an address is one a crawler's vendor publishes
	// on a list that passes nobody just now, since the operator stopped a
	// crawler that comes from it.  The vendor's others come from the same
	// addresses, and pass by their names: no automatic ban is placed there,
	// as none was while the list was on.  An operator's own ban is placed as
	// ever.  Injected by the admin like whitelistFn; nil = no address is one.
	sparedFn func(ip string) bool
	// egressFn names the CDN an address is the origin-facing egress of
	// (cdn package: CloudFront, Cloudflare, Fastly, the operator's own), or
	// "" and false.  Such an address is shared by every customer of the
	// CDN, so no automatic ban is placed on it (AddWithSourceAction, AddAuto,
	// escalateIP), and one that is there -- from before, or placed by hand
	// elsewhere -- is left out of the file and the checks unless an
	// operator put it there (banned_by).  Injected by the admin like
	// whitelistFn, reading the live settings; nil = no address is one.
	egressFn func(ip string) (string, bool)
	// sharedExitFn reports the relay an address is a shared exit of (iCloud
	// Private Relay, a secure web gateway: the relay list), or "" and false.
	// Everyone the relay sends out through the address shares it, so no
	// automatic ban is placed on it either -- one visitor's request to a
	// trap would ban them all.  Unlike a CDN's egress, a ban that is there
	// already stays in force until it expires, and an operator's own ban is
	// placed as ever.  Injected by the admin; nil = no address is one.
	sharedExitFn func(ip string) (string, bool)
	// trustedProxyFn reports whether an address is one of a load balancer's
	// the operator trusts: no automatic ban goes there (proxy_side.go).
	trustedProxyFn func(ip string) bool
	// proxySideIP, proxySideAt: the address an automatic ban was last
	// withheld from for being a proxy's, and when (ProxySideRefusal).
	// proxySideLoggedAt: that log line's once-a-minute clock.  Under mu.
	proxySideIP       string
	proxySideAt       time.Time
	proxySideLoggedAt time.Time
	// egressSkipped: the active rows the last flush left out of the file
	// for sitting on a CDN egress (EgressSkipped, for the pages).
	egressSkipped int
	mu            sync.Mutex
	dirty         bool
	stopCh        chan struct{}
	doneCh        chan struct{}

	// actionResolver: per-source action picker injected by the admin.
	// Read on every flush() so a settings change reflects on the next
	// 60s tick without a manager restart.
	actionResolver ActionResolver
	// actionsWritten: what the resolver answered for each source when the
	// file was last written (actionsFingerprint).  The tick compares it
	// with what it answers now: a changed default action marks the file
	// for writing.  Under mu.
	actionsWritten string
	// rowsWritten: the mark of the bans the file was last written from: the
	// table's live rows (liveRows) and the kept ones.  The tick compares it
	// with what there is now: nodes that share a database each write a file
	// for their own nginx, and a kept ban can run out during a hold.  Under mu.
	rowsWritten uint64

	// OnCreated: callback invoked when a ban is successfully added (= so
	// notifier can stay decoupled).  Nil is fine.  Assigned by the caller
	// (= so the ban package does not depend on notifier).  ip is "" when the
	// ban is on a fingerprint whatever address it comes from (created).
	OnCreated func(ip, ja4, source, reason, bannedBy string)

	// held: the bans that arrived while the database's writes were held by a
	// schema update -- automatic ones from the access log, an operator's --
	// written once the lock is free.  heldFull: the list reached heldBansMax
	// and that has been logged.  lifted: the rows an operator unbanned
	// meanwhile, out of the file, the checks and the list from then on,
	// deleted once the lock is free; the map is never changed in place
	// (setLifted), so a reader keeps the one it was given.  All under mu.
	held     []heldBan
	heldFull bool
	lifted   map[int64]bool

	// flushMu makes one flush at a time.  A flush follows every addition,
	// and runs on the loop's tick too: an addition from the access log's
	// receive loop and a tick at the same moment would both write the one
	// temporary file, and the list nginx loads could be a mix of the two.
	flushMu sync.Mutex
	// writeHeldMu makes one writeHeld at a time: the loop's tick and the
	// daemon's shutdown (FlushHeld) can meet, and the kept bans stay listed
	// until they are written -- two at once would write and announce each
	// of them twice.
	writeHeldMu sync.Mutex
	// placeMu: a kept ban on its way into the table, one at a time, and the
	// lifts and edits.  writeHeld works through a copy of the list, and a ban
	// lifted meanwhile was written all the same: the page said it was gone,
	// and the client was banned again.  Taken before mu, mirrorMu and loadMu,
	// and not kept through a write of the file.
	placeMu sync.Mutex
	// outsideDataRootOnce: the one log line about a list outside the data
	// directory (ensureReadable).
	outsideDataRootOnce sync.Once
	// wake asks the loop to write the kept bans and the file now rather
	// than at its next tick: an automatic ban the receive loop could not
	// write at once.  Buffered by one; a wake while one waits is the same.
	wake chan struct{}
	// keptLoggedAt: when a ban kept for the loop was last logged (one line
	// a minute, not one a hit).  Under mu.
	keptLoggedAt   time.Time
	egressLoggedAt time.Time
	// sharedExitLoggedAt: the same once-a-minute clock for sharedExitLog.
	sharedExitLoggedAt time.Time
	skip64LoggedAt     time.Time // skip64Log: a /64 withheld for a bypass range, once a minute

	// mirror: the table's live bans in memory, what the checks read (see
	// mirror.go).  mirrorMu guards it; loadMu makes one load at a time.
	mirror   *mirror
	mirrorMu sync.RWMutex
	loadMu   sync.Mutex
	// flushTimer: a write of the file due at the end of the debounce window
	// (requestFlush).  lastFlushAt: when the file was last written; flushes:
	// how many times (the tests).  repeatTrips: automatic bans asked for on
	// a client already banned the same way (RepeatedTrips).  operatorKept:
	// automatic bans not placed because an operator's ban holds the key
	// (OperatorBansKept).  autoDropped: automatic bans dropped at a cap
	// (AutoBansDropped); dropLoggedAt, oversizeLoggedAt: once-a-minute
	// clocks for makeRoom's line and flush's warning.  All under mu.
	flushTimer       *time.Timer
	lastFlushAt      time.Time
	lastFlushTook    time.Duration // how long the last write took (flushWindow)
	flushTimerWait   time.Duration // the wait the due write was armed with (the tests)
	flushes          int
	repeatTrips      uint64
	operatorKept     uint64
	autoDropped      uint64
	dropLoggedAt     time.Time
	oversizeLoggedAt time.Time
	// flushFailingSince, flushFailedAt, flushErr: while the writes of the
	// file fail, when the first did, when the last did and why
	// (FlushFailing).  Under mu.
	flushFailingSince, flushFailedAt time.Time
	flushErr                         string
}

// flushDebounce is the window within which requests to write the file are
// made one write: a burst of bans from the access log -- a scanner walking
// a subnet, a backlog after a hold -- wrote the whole file, with an fsync,
// once per ban.  The first request of a quiet period writes at once, so a
// lone ban reaches nginx without the wait; the rest of the window is one
// write at its end.  The checks do not wait for it: a ban is in the mirror
// (or kept) the moment it is placed.
const flushDebounce = 200 * time.Millisecond

// flushRetry is how long after a write that failed -- a full disk, a
// directory the daemon cannot write -- no ban tries again: the loop's tick
// does, once a minute.  A write reads the whole table, for a trap's ban on
// the goroutine that reads the access log, and only a write that succeeded
// used to start the window: every ban tried again at once.
const flushRetry = time.Minute

// autoBanWriteWithin bounds the write of an automatic ban on the access log's
// receive loop.  Against another writer's transaction -- a backlog being
// written after a hold, the hourly aggregate -- the write would otherwise
// wait out the busy timeout, five seconds a hit, and the socket behind the
// loop drops what it cannot hold meanwhile (2026-10-17).
const autoBanWriteWithin = 300 * time.Millisecond

// SetActionResolver installs the per-source action picker.  Safe to call
// after Start (= reads happen on the flush goroutine).
func (m *Manager) SetActionResolver(r ActionResolver) {
	m.mu.Lock()
	m.actionResolver = r
	m.mu.Unlock()
}

// EffectiveAction reports how a ban record is enforced, using the SAME
// precedence flush() writes into the ban file: the per-row action if set, else
// the source's default via the resolver, else "deny" (the safe hard-ban
// fallback).  Used by the hunt UI to show an operator how a ban acts.
func (m *Manager) EffectiveAction(action, source string) string {
	m.mu.Lock()
	resolver := m.actionResolver
	m.mu.Unlock()
	return ActionOf(action, source, resolver)
}

// ActionOf is EffectiveAction where no Manager runs: the row's own action,
// else its source's by bySource (settings.BansConfig.ResolveAction; nil when
// there is none to ask), else "deny".
func ActionOf(action, source string, bySource func(source string) string) string {
	if a := strings.TrimSpace(action); a != "" {
		return a
	}
	if bySource != nil {
		if a := strings.TrimSpace(bySource(source)); a != "" {
			return a
		}
	}
	return "deny"
}

// RowsFor reads from the table the bans an address falls under: the rows on
// the address, in either spelling, and on every prefix that holds it -- the
// /64 most automatic bans on an IPv6 client are on, a range an operator
// banned.  At most limit rows, those in force first and each group newest
// first; a row on a fingerprint alone names no address and is not among them.
func RowsFor(ctx context.Context, d *db.DB, ip string, limit int) ([]db.Ban, error) {
	keys := keysHolding(ip)
	if len(keys) == 0 {
		return nil, fmt.Errorf("not an IP address: %q", ip)
	}
	var rows []db.Ban
	err := d.Gorm.WithContext(ctx).Where("ip IN ?", keys).
		Order(fmt.Sprintf("CASE WHEN expires_at = 0 OR expires_at > %d THEN 0 ELSE 1 END", time.Now().Unix())).
		Order("banned_at DESC").Order("id DESC").Limit(limit).Find(&rows).Error
	return rows, err
}

// SetWhitelist installs the bypass-allowlist test.  Safe to call after Start
// (= reads happen on the flush goroutine + admin handlers).  The admin injects
// a closure over the live settings' IPBypassMatcher so a bypass change applies
// without a restart, and so honeypot auto-bans respect preset crawler CIDRs
// (Googlebot / Bingbot / GPTBot).  The previous literal-IP map could do neither
// -- the M-3 / DB-4 bug: a crawler that landed on a honeypot URI got banned,
// and a freshly added bypass IP was ignored until the next restart.
func (m *Manager) SetWhitelist(fn func(ip string) bool) {
	m.wlMu.Lock()
	m.whitelistFn = fn
	m.wlMu.Unlock()
}

// SetSpared installs the test for the addresses of a resting list (see
// sparedFn).  nil clears it.
func (m *Manager) SetSpared(fn func(ip string) bool) {
	if m == nil {
		return
	}
	m.wlMu.Lock()
	m.sparedFn = fn
	m.wlMu.Unlock()
}

// isSpared: an address, or a prefix that holds one, of a resting list.
func (m *Manager) isSpared(ip string) bool {
	if ip == "" {
		return false
	}
	m.wlMu.RLock()
	fn := m.sparedFn
	m.wlMu.RUnlock()
	return fn != nil && fn(ip)
}

// SetEgress installs the CDN-egress lookup (see egressFn).  Swapped on a
// settings save like the whitelist; nil clears it.
func (m *Manager) SetEgress(fn func(ip string) (string, bool)) {
	if m == nil {
		return
	}
	m.wlMu.Lock()
	m.egressFn = fn
	m.wlMu.Unlock()
}

// leftOut reports whether the ban is in the table and not in force: an
// automatic one on an address that is a CDN's.
func (m *Manager) leftOut(e *mirrorEntry) bool {
	if e.bannedBy != "" || e.ip == "" {
		return false
	}
	_, ok := m.isEgress(e.ip)
	return ok
}

// isEgress: the CDN ip is the egress of, if any.
func (m *Manager) isEgress(ip string) (string, bool) {
	if m == nil || ip == "" {
		return "", false
	}
	m.wlMu.RLock()
	fn := m.egressFn
	m.wlMu.RUnlock()
	if fn == nil {
		return "", false
	}
	return fn(ip)
}

// SetSharedExit installs the relay-exit lookup (see sharedExitFn).  nil
// clears it.
func (m *Manager) SetSharedExit(fn func(ip string) (string, bool)) {
	if m == nil {
		return
	}
	m.wlMu.Lock()
	m.sharedExitFn = fn
	m.wlMu.Unlock()
}

// isSharedExit: the relay ip is a shared exit of, if any.
func (m *Manager) isSharedExit(ip string) (string, bool) {
	if m == nil || ip == "" {
		return "", false
	}
	m.wlMu.RLock()
	fn := m.sharedExitFn
	m.wlMu.RUnlock()
	if fn == nil {
		return "", false
	}
	return fn(ip)
}

// sharedExitLog says once a minute that an automatic ban was withheld from
// a relay's exit.
func (m *Manager) sharedExitLog(ip, relay, what string) {
	m.mu.Lock()
	say := time.Since(m.sharedExitLoggedAt) > time.Minute
	if say {
		m.sharedExitLoggedAt = time.Now()
	}
	m.mu.Unlock()
	if say {
		// The address came off the wire and the relay's name out of the
		// relay list: neither may end the line early (logsafe).
		log.Printf("ban: %s is an exit of %s, shared by everyone the relay sends out through it: %s not placed (a ban placed by hand still is)", logsafe.String(ip), logsafe.String(relay), logsafe.String(what))
	}
}

// EgressSkipped: how many active bans the last flush left out of the file
// for sitting on a CDN's egress.
func (m *Manager) EgressSkipped() int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.egressSkipped
}

// egressLog says once a minute that an automatic ban was withheld.
func (m *Manager) egressLog(ip, vendor, what string) {
	m.mu.Lock()
	say := time.Since(m.egressLoggedAt) > time.Minute
	if say {
		m.egressLoggedAt = time.Now()
	}
	m.mu.Unlock()
	if say {
		// The address came off the wire and the vendor's name out of the CDN
		// list: neither may end the line early (logsafe).
		log.Printf("ban: %s is %s's origin-facing address, shared by every site behind that CDN: %s not placed (settings > Network: CDN egress)", logsafe.String(ip), logsafe.String(vendor), logsafe.String(what))
	}
}

// isWhitelisted reports whether ip is on the bypass allowlist.  An empty ip or
// a nil fn (= not yet wired / test stub) means "not whitelisted".
func (m *Manager) isWhitelisted(ip string) bool {
	if ip == "" {
		return false
	}
	m.wlMu.RLock()
	fn := m.whitelistFn
	m.wlMu.RUnlock()
	return fn != nil && fn(ip)
}

// What AutoBanRefused answers: why no automatic ban goes on an address.
const (
	// RefusedBypass: the address is on the bypass list (the crawler ranges
	// it carries among them).
	RefusedBypass = "bypass"
	// RefusedCrawler: a crawler's vendor publishes the address, on a list
	// that rests because the operator stopped one of its crawlers.
	RefusedCrawler = "crawler"
	// RefusedEgress: a CDN's origin-facing address, shared by every site
	// behind that CDN.  Followed by ":" and the CDN's name.
	RefusedEgress = "egress"
	// RefusedRelay: a relay's exit, shared by everyone the relay sends out
	// through it.  Followed by ":" and the relay's name.
	RefusedRelay = "relay"
	// RefusedProxy: a proxy's or a load balancer's own address, which every
	// visitor behind it comes from (proxy_side.go).
	RefusedProxy = "proxy"
)

// AutoBanRefused says why an automatic ban on ip -- on it and ja4 together,
// where ja4 is not "" -- would not be placed: one of the Refused* words,
// RefusedEgress and RefusedRelay with ":" and a name behind them, or "" when
// it would.  The same questions AddAuto asks, for a caller that wants the
// answer without the ban: a rule that only observes lists what it would have
// banned, and an address no ban goes on is not that.
func (m *Manager) AutoBanRefused(ip, ja4 string) string {
	if m == nil {
		return ""
	}
	ip = normalizeIP(ip)
	if ip == "" {
		return ""
	}
	if m.isWhitelisted(ip) {
		return RefusedBypass
	}
	if m.isSpared(ip) {
		return RefusedCrawler
	}
	if vendor, ok := m.isEgress(ip); ok {
		return RefusedEgress + ":" + vendor
	}
	if relay, ok := m.isSharedExit(ip); ok {
		return RefusedRelay + ":" + relay
	}
	if m.onProxySide(ip, strings.TrimSpace(ja4)) {
		return RefusedProxy
	}
	return ""
}

// New: initialize the ban manager.  filePath="" disables file flush
// (= test stub).
func New(d *db.DB, filePath string, duration time.Duration) *Manager {
	return &Manager{
		DB:       d,
		filePath: filePath,
		duration: duration,
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		wake:     make(chan struct{}, 1),
	}
}

// wakeLoop asks the loop to write what is kept, now.  Never waits.
func (m *Manager) wakeLoop() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Start: launch the prune + flush goroutine.  Initial flush of the ban file.
func (m *Manager) Start() {
	if m == nil {
		return
	}
	// Migration (2026-05-31): community feed entries no longer copy into
	// unmask_ban.  Cleanup leftover rows from older installs once at startup
	// so the BAN management UI immediately reflects the new policy (= local
	// list shows only this install's own decisions).  nginx maps remain the
	// enforcement surface for community entries.  Best-effort: ignore errors.
	if res := m.DB.Gorm.Exec(`DELETE FROM unmask_ban WHERE source = ?`, "community_bans"); res.Error == nil && res.RowsAffected > 0 {
		log.Printf("ban: cleaned up %d legacy community_bans rows (= now map-only)", res.RowsAffected)
	}
	m.normalizeStoredIPs()
	if m.filePath != "" {
		_ = m.flush() // it says so itself when it fails
	} else {
		m.ensureMirror()
	}
	go m.loop()
}

// normalizeStoredIPs rewrites, once at start, the rows whose address is not
// in the spelling the request carries (normalizeIP): typed into a ban as
// "2001:DB8::1" or "2001:0db8::1" before the door fixed it, such a row
// matched nothing in nginx and nothing here.  A row whose fixed spelling
// another row already has is dropped for that row.  Few rows, so one at a
// time, on either database.
func (m *Manager) normalizeStoredIPs() {
	if m.DB == nil || m.DB.WritesHeld() {
		return
	}
	type row struct {
		id             int64
		ip, ja4, scope string
	}
	var fix []row
	rows, err := m.DB.QueryContext(context.Background(), `SELECT id, ip, ja4, scope FROM unmask_ban WHERE ip <> ''`)
	if err != nil {
		log.Printf("ban: reading the list to fix address spellings: %v", err)
		return
	}
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.ip, &r.ja4, &r.scope); err != nil {
			rows.Close()
			log.Printf("ban: reading the list to fix address spellings: %v", err)
			return
		}
		if normalizeIP(r.ip) != r.ip {
			fix = append(fix, r)
		}
	}
	rows.Close()
	fixed, dropped := 0, 0
	for _, r := range fix {
		want := normalizeIP(r.ip)
		var dup int64
		if err := m.DB.Gorm.Model(&db.Ban{}).Where("ip = ? AND ja4 = ? AND scope = ? AND id <> ?", want, r.ja4, r.scope, r.id).Count(&dup).Error; err != nil {
			log.Printf("ban: fixing the spelling of %q: %v", r.ip, err)
			continue
		}
		if dup > 0 {
			if err := m.DB.Gorm.Where("id = ?", r.id).Delete(&db.Ban{}).Error; err != nil {
				log.Printf("ban: dropping the duplicate row for %q: %v", r.ip, err)
				continue
			}
			dropped++
			continue
		}
		if err := m.DB.Gorm.Model(&db.Ban{}).Where("id = ?", r.id).Update("ip", want).Error; err != nil {
			log.Printf("ban: fixing the spelling of %q: %v", r.ip, err)
			continue
		}
		fixed++
	}
	if fixed > 0 || dropped > 0 {
		log.Printf("ban: %d address(es) rewritten in the spelling requests carry, %d duplicate row(s) dropped", fixed, dropped)
		m.markDirty()
	}
}

// Close: stop the goroutine + final flush.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	select {
	case <-m.stopCh:
		return
	default:
		close(m.stopCh)
	}
	<-m.doneCh
	m.mu.Lock()
	if m.flushTimer != nil {
		m.flushTimer.Stop()
		m.flushTimer = nil
	}
	m.mu.Unlock()
	if m.filePath != "" {
		_ = m.flush()
	}
}

// Add: add a ban originating from a honeypot (= automatic).  Ignores
// whitelisted IPs.  An existing entry has its expires_at refreshed
// (= re-trip extends TTL, source is kept).
func (m *Manager) Add(ip, ja4 string) {
	m.AddWithSource(context.Background(), ip, ja4, SourceHoneypot, "", "")
}

// AddWithSource: add a ban with explicit source / reason / banned_by.
//
//	source="manual"    + bannedBy="admin"   - manual via admin UI / CLI
//	source="honeypot"  + bannedBy=""        - automatic (= via nginxlog hp=1)
//	source="protected_failed" etc.          - reserved for v0.2+
//
// reason is a free-form string (= shown in the UI).
func (m *Manager) AddWithSource(ctx context.Context, ip, ja4, source, reason, bannedBy string) {
	m.AddWithSourceAction(ctx, ip, ja4, source, reason, bannedBy, "")
}

// AddWithSourceAction is AddWithSource with an explicit per-row action (= the
// ban-file "<key>|<source>|<action>" action column).  action="" defers to the
// source default at flush/resolve time (= identical to AddWithSource); a valid
// chain mode (deny / pow_only / pow_then_captcha / captcha_only) pins the ban to
// that mode regardless of later DefaultAction edits.  The honeypot path uses
// this to make a per-preset action override persist on the ban itself, so the
// module (the ban-file read) enforces the operator's per-preset choice on every
// subsequent request -- not just the first trip.  flush() writes EffectiveAction(action, source), so "" stays dynamic.
func (m *Manager) AddWithSourceAction(ctx context.Context, ip, ja4, source, reason, bannedBy, action string) {
	if m == nil {
		return
	}
	ip = normalizeIP(ip)
	ja4 = strings.TrimSpace(ja4)
	action = strings.TrimSpace(action)
	if ip == "" {
		return
	}
	if m.isWhitelisted(ip) {
		return
	}
	if bannedBy == "" {
		if m.isSpared(ip) {
			return
		}
		if vendor, ok := m.isEgress(ip); ok {
			m.egressLog(ip, vendor, "the "+source+" ban")
			return
		}
		if relay, ok := m.isSharedExit(ip); ok {
			m.sharedExitLog(ip, relay, "the "+source+" ban")
			return
		}
		if m.onProxySide(ip, ja4) {
			m.refuseProxySide(ip, "the "+source+" ban")
			return
		}
	}
	now := time.Now().Unix()
	// The client is banned this way already, and recently: nothing to
	// write, write out or announce (recentlyPlaced).
	if bannedBy == "" && m.recentlyPlaced(ip, ja4, source, action, now) {
		m.mu.Lock()
		m.repeatTrips++
		m.mu.Unlock()
		return
	}
	var expires int64
	// For manual permanent bans (= the caller manages duration separately),
	// use AddPermanent (provided separately).
	if m.duration > 0 {
		expires = now + int64(m.duration.Seconds())
	}
	var asked autoBan // as it was asked for: what an escalation puts on the rest
	if bannedBy == "" {
		// Settled against the bans already there: a wider row that bans the
		// client already takes the place of a row of its own (covered); an
		// operator's ban on the key is left as it is, an automatic one
		// keeps its later end and its stricter action (settleAuto).
		b := autoBan{ip: ip, ja4: ja4, scope: DeriveScope(ip, ja4), source: source, reason: reason,
			action: action, bannedAt: now, expiresAt: expires}
		asked = b
		if m.covered(ctx, &b, now) || !m.settleAuto(&b, now) {
			return
		}
		source, reason, action, expires = b.source, b.reason, b.action, b.expiresAt
	}
	if m.DB.WritesHeld() || m.behindKept(ip, ja4, DeriveScope(ip, ja4)) {
		// A schema update holds the write lock.  This runs on the access
		// log's receive loop (a honeypot hit), which must not stand still
		// for the busy timeout at every hit; and a ban that fails to write
		// is a ban that never happens.  Keep it, and write it when the lock
		// is free (loop).  It is enforced meanwhile: the ban file is
		// written from the database and the kept bans (reading goes on
		// under the hold), and the checks look at both.
		m.keep(heldBan{ip: ip, ja4: ja4, source: source, reason: reason, bannedBy: bannedBy,
			action: action, scope: DeriveScope(ip, ja4), bannedAt: now, expiresAt: expires})
		return
	}
	// The write, within a bound (autoBanWriteWithin): this runs on the
	// access log's receive loop.  A write that cannot be made at once is
	// kept the way a hold keeps it -- in force from the file and the checks
	// -- and the loop writes it the moment it can.
	var err error
	if bannedBy == "" {
		var written bool
		written, err = m.writeAuto(ctx, autoBanWriteWithin, autoBan{ip: ip, ja4: ja4, scope: DeriveScope(ip, ja4),
			source: source, reason: reason, action: action, bannedAt: now, expiresAt: expires}, now)
		if err == nil && !written {
			m.notTaken()
			return
		}
	} else {
		err = m.upsertWithin(ctx, autoBanWriteWithin, ip, ja4, source, reason, now, expires, bannedBy, action, DeriveScope(ip, ja4))
	}
	if err != nil {
		m.hold(heldBan{ip: ip, ja4: ja4, source: source, reason: reason, bannedBy: bannedBy,
			action: action, scope: DeriveScope(ip, ja4), bannedAt: now, expiresAt: expires})
		m.markDirty()
		m.mu.Lock()
		say := time.Since(m.keptLoggedAt) > time.Minute
		if say {
			m.keptLoggedAt = time.Now()
		}
		m.mu.Unlock()
		if say {
			log.Printf("ban: the database did not take the write at once (%v); the ban is kept and enforced, and written when it can be", err)
		}
		m.wakeLoop()
		return
	}
	m.mirrorPut(mirrorEntry{ip: ip, ja4: ja4, scope: DeriveScope(ip, ja4), source: source, action: action,
		bannedBy: bannedBy, bannedAt: now, expiresAt: expires})
	m.markDirty()
	m.requestFlush()
	m.created(ip, ja4, DeriveScope(ip, ja4), source, reason, bannedBy)
	if bannedBy == "" {
		if ja4 != "" {
			m.escalateIP(ctx, asked)
		}
		m.escalate64(ctx, asked)
	}
}

// AddAuto places a ban the daemon decided -- the proof-of-work pass budget's
// -- with an explicit scope, action and lifetime under its own source.  The
// bypass allowlist is honoured as everywhere; the write goes the way an
// automatic ban's does (kept and enforced when the database cannot take it
// at once); the row's action is pinned, since these sources have no default
// of their own and the fallback would be a hard deny.
func (m *Manager) AddAuto(ctx context.Context, ip, ja4, scope, source, reason, action string, expiresSec int64) {
	m.addAuto(ctx, ip, ja4, scope, source, reason, action, expiresSec, false)
}

// AddAutoNet is AddAuto for a ban on the client rather than on the one
// address it showed.  An IPv6 client holds a /64 at the least, and its pass
// is bound to that /64: a ban on the address it happened to send from left
// it every other address of the /64, pass in hand.  So for IPv6 the ban goes
// on the /64 -- the row escalate64 writes after three addresses, an address
// row without a fingerprint, which is all a prefix row can be.  IPv4 is
// AddAuto.
//
// What the allowlist, the CDN egress list and the relay exits are asked
// about is still the address.  A /64 that overlaps the allowlist is left
// alone, as escalate64 leaves it -- the module reads the ban list before the
// bypass, so the /64 would take the allowlisted address with it -- and the
// ban goes on the address instead.
func (m *Manager) AddAutoNet(ctx context.Context, ip, ja4, scope, source, reason, action string, expiresSec int64) {
	m.addAuto(ctx, ip, ja4, scope, source, reason, action, expiresSec, true)
}

func (m *Manager) addAuto(ctx context.Context, ip, ja4, scope, source, reason, action string, expiresSec int64, net bool) {
	if m == nil {
		return
	}
	ip, ja4 = normalizeIP(ip), strings.TrimSpace(ja4)
	if ip == "" || m.isWhitelisted(ip) || m.isSpared(ip) || validateBanKey(ip, ja4) != nil {
		return
	}
	if vendor, ok := m.isEgress(ip); ok {
		m.egressLog(ip, vendor, "the "+source+" ban")
		return
	}
	if relay, ok := m.isSharedExit(ip); ok {
		m.sharedExitLog(ip, relay, "the "+source+" ban")
		return
	}
	limitedTo := ja4
	if scope == ScopeIPOnly {
		limitedTo = ""
	}
	if m.onProxySide(ip, limitedTo) {
		m.refuseProxySide(ip, "the "+source+" ban")
		return
	}
	// A private address keeps its fingerprint: the /64 of an intranet, or of
	// a proxy, is everyone's there.
	if net && !m.onProxySide(ip, "") {
		if a, err := netip.ParseAddr(ip); err == nil && a.Is6() && !a.Is4In6() && a.Zone() == "" {
			if key := netip.PrefixFrom(a, 64).Masked().String(); m.isWhitelisted(key) || m.isSpared(key) {
				m.skip64Log(key)
			} else {
				ip, ja4, scope = key, "", ScopeIPOnly
			}
		}
	}
	if scope == "" || (ja4 == "" && (scope == ScopeIPJA4 || scope == ScopeJA4Only)) {
		scope = DeriveScope(ip, ja4)
	} else {
		scope = ValidateScope(scope)
	}
	action = strings.TrimSpace(action)
	now := time.Now().Unix()
	var expires int64
	if expiresSec > 0 {
		expires = now + expiresSec
	}
	b := autoBan{ip: ip, ja4: ja4, scope: scope, source: source, reason: reason, action: action, bannedAt: now, expiresAt: expires}
	asked := b // what an escalation puts on the rest
	if m.covered(ctx, &b, now) || !m.settleAuto(&b, now) {
		return
	}
	source, reason, action, expires = b.source, b.reason, b.action, b.expiresAt
	kept := heldBan{ip: ip, ja4: ja4, source: source, reason: reason, action: action, scope: scope, bannedAt: now, expiresAt: expires}
	if m.DB.WritesHeld() || m.behindKept(ip, ja4, scope) {
		m.keep(kept)
		return
	}
	written, err := m.writeAuto(ctx, autoBanWriteWithin, b, now)
	if err != nil {
		m.keep(kept)
		return
	}
	if !written {
		m.notTaken()
		return
	}
	m.mirrorPut(mirrorEntry{ip: ip, ja4: ja4, scope: scope, source: source, action: action, bannedAt: now, expiresAt: expires})
	m.markDirty()
	m.requestFlush()
	m.created(ip, ja4, scope, source, reason, "")
	if scope == ScopeIPJA4 && ja4 != "" {
		m.escalateIP(ctx, asked)
	}
	m.escalate64(ctx, asked)
}

// AddManual: manual BAN from the admin / CLI.  expiresSec=0 -> permanent.
// action="" defers to settings.Bans.ManualDefaultAction at flush time;
// pass a valid chain mode (= deny / pow_only / pow_then_captcha /
// captcha_only) to override per row.
// validateBanKey rejects an ip or ja4 containing the ban-file field separator
// '|' or a newline, which would corrupt a line of the flushed ban file
// ("<key>|<source>|<action>") and could smuggle an extra entry.  Manual entry
// is admin-role only, so this is defense-in-depth against a self-inflicted
// malformed file (L-1).
func validateBanKey(ip, ja4 string) error {
	if strings.ContainsAny(ip, "|\n\r") || strings.ContainsAny(ja4, "|\n\r") {
		return errors.New("ip / ja4 must not contain '|' or newline characters")
	}
	return nil
}

// ErrBypassed refuses a manual ban on an address of the bypass allowlist, or
// on a prefix that holds one.
var ErrBypassed = errors.New("ip is on bypass whitelist")

func (m *Manager) AddManual(ctx context.Context, ip, ja4, reason, bannedBy, action string, expiresSec int64) error {
	return m.AddManualWithScope(ctx, ip, ja4, "", reason, bannedBy, action, expiresSec)
}

// AddManualWithScope is the explicit-scope variant.  Pass scope="" to fall
// back to DeriveScope(ip, ja4) — the BAN modal hands it explicitly so the
// operator's dropdown choice survives even when both fields are filled.
func (m *Manager) AddManualWithScope(ctx context.Context, ip, ja4, scope, reason, bannedBy, action string, expiresSec int64) error {
	if m == nil {
		return errors.New("manager nil")
	}
	ip = normalizeIP(ip)
	ja4 = strings.TrimSpace(ja4)
	if ip == "" && ja4 == "" {
		return errors.New("ip or ja4 is required")
	}
	if m.isWhitelisted(ip) {
		return ErrBypassed
	}
	if err := validateBanKey(ip, ja4); err != nil {
		return err
	}
	if scope == "" {
		scope = DeriveScope(ip, ja4)
	} else {
		scope = ValidateScope(scope)
	}
	if err := validateScopeKey(ip, ja4, scope); err != nil {
		return err
	}
	now := time.Now().Unix()
	var expiresAt int64
	if expiresSec > 0 {
		expiresAt = now + expiresSec
	}
	if m.DB.WritesHeld() || m.behindKept(ip, ja4, scope) {
		// A schema update holds the write lock.  The operator's ban is kept
		// the way an automatic one is -- in force from the file and the
		// checks at once, written when the lock is free -- and announced
		// now, since the operator is here now; the write does not announce
		// it again.  A full list is an error the operator sees, not a ban
		// that silently never happens.
		if !m.keep(heldBan{ip: ip, ja4: ja4, source: SourceManual, reason: reason, bannedBy: bannedBy,
			action: strings.TrimSpace(action), scope: scope, bannedAt: now, expiresAt: expiresAt, announced: true}) {
			return ErrHeldFull
		}
		m.created(ip, ja4, scope, SourceManual, reason, bannedBy)
		return nil
	}
	if err := m.upsert(ctx, ip, ja4, SourceManual, reason, now, expiresAt, bannedBy, strings.TrimSpace(action), scope); err != nil {
		return err
	}
	m.mirrorPut(mirrorEntry{ip: ip, ja4: ja4, scope: scope, source: SourceManual, action: strings.TrimSpace(action),
		bannedBy: bannedBy, bannedAt: now, expiresAt: expiresAt})
	m.markDirty()
	m.requestFlush()
	m.created(ip, ja4, scope, SourceManual, reason, bannedBy)
	return nil
}

// created hands a new ban to OnCreated.  A ban on a fingerprint alone goes
// without the address the operator filled in beside it: it is a note of where
// the client was seen, the ban stops the fingerprint from everywhere, and a
// notice that names the address reads as a ban on that one address.
func (m *Manager) created(ip, ja4, scope, source, reason, bannedBy string) {
	if m.OnCreated == nil {
		return
	}
	if scope == ScopeJA4Only {
		ip = ""
	}
	m.OnCreated(ip, ja4, source, reason, bannedBy)
}

// validateScopeKey checks that the key fields a scope matches on are there,
// and that a prefix ("203.0.113.0/24", "2001:db8:1:2::/64") is used only as
// an address-wide ban: the module matches a prefix row against the address
// alone, so a fingerprint beside it would be a condition it never reads.
func validateScopeKey(ip, ja4, scope string) error {
	if scope == ScopeIPJA4 && (ip == "" || ja4 == "") {
		return errors.New("ip_ja4 scope requires both ip and ja4")
	}
	if scope == ScopeJA4Only && ja4 == "" {
		return errors.New("ja4_only scope requires ja4")
	}
	if scope == ScopeIPOnly && ip == "" {
		return errors.New("ip_only scope requires ip")
	}
	if strings.IndexByte(ip, '/') >= 0 {
		if _, ok := parsePrefixKey(ip); !ok {
			return errors.New("ip is neither an address nor a prefix (CIDR)")
		}
		if scope != ScopeIPOnly {
			return errors.New("a prefix (CIDR) bans the addresses in it: use the ip_only scope")
		}
	}
	return nil
}

// KeepExpiry, as UpdateManual's expiresSec: the ban ends when it was going to.
const KeepExpiry = -1

// UpdateManual edits an existing manual-source row's mutable fields
// (= ip, ja4, reason, action, expires).  expiresSec counts from now, 0 is no
// end, KeepExpiry leaves the end alone.  Restricted to source=manual so
// the honeypot / community_bans flusher that owns those rows is never
// raced by an operator click.  Same (ip, ja4) constraints as AddManual:
// at least one of the pair must be non-empty, and a non-empty ip must
// not be on the bypass whitelist.  UNIQUE (ip, ja4) collisions are
// surfaced as a user-friendly error so the dialog can show "another row
// already covers this fingerprint" instead of a generic SQL message.
//
// Returns the ban as it was, for the audit log.
func (m *Manager) UpdateManual(ctx context.Context, id int64, ip, ja4, scope, reason, action string, expiresSec int64) (Entry, error) {
	if m == nil {
		return Entry{}, errors.New("manager nil")
	}
	if m.DB.WritesHeld() {
		// An edit rewrites a row: nothing to keep in memory for it.  The
		// page says why and when to come back.
		return Entry{}, db.ErrWritesHeld
	}
	ip = normalizeIP(ip)
	ja4 = strings.TrimSpace(ja4)
	if ip == "" && ja4 == "" {
		return Entry{}, errors.New("ip or ja4 is required")
	}
	if m.isWhitelisted(ip) {
		return Entry{}, ErrBypassed
	}
	if err := validateBanKey(ip, ja4); err != nil {
		return Entry{}, err
	}
	if scope == "" {
		scope = DeriveScope(ip, ja4)
	} else {
		scope = ValidateScope(scope)
	}
	if err := validateScopeKey(ip, ja4, scope); err != nil {
		return Entry{}, err
	}
	was, err := m.updateRow(ctx, id, ip, ja4, scope, reason, action, expiresSec)
	if err != nil {
		return Entry{}, err
	}
	m.reloadMirror()
	m.markDirty()
	m.requestFlush()
	return was, nil
}

// updateRow is UpdateManual's part in the table, on fields it has checked.
func (m *Manager) updateRow(ctx context.Context, id int64, ip, ja4, scope, reason, action string, expiresSec int64) (Entry, error) {
	m.placeMu.Lock()
	defer m.placeMu.Unlock()
	notEditable := errors.New("not found or row is not editable (= non-manual source)")
	was, err := m.Row(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && (was.Source != SourceManual || m.liftedIDs()[id]) {
		return Entry{}, notEditable
	}
	if err != nil {
		return Entry{}, err
	}
	fields := map[string]any{
		"ip":     ip,
		"ja4":    ja4,
		"reason": reason,
		"action": strings.TrimSpace(action),
		"scope":  scope,
	}
	switch {
	case expiresSec > 0:
		fields["expires_at"] = time.Now().Unix() + expiresSec
	case expiresSec == 0:
		fields["expires_at"] = 0
	}
	// Pre-check the UNIQUE (ip, ja4) collision so the SQL error never
	// reaches the caller (= portable across sqlite / mariadb).
	var dup []int64
	if err := m.DB.Gorm.WithContext(ctx).Model(&db.Ban{}).
		Where("ip = ? AND ja4 = ? AND scope = ? AND id <> ?", ip, ja4, scope, id).
		Pluck("id", &dup).Error; err != nil {
		return Entry{}, err
	}
	if len(dup) > 0 {
		if !m.liftedIDs()[dup[0]] {
			return Entry{}, errors.New("another entry already covers this (ip, ja4, scope)")
		}
		// Lifted during a hold and not deleted yet: it goes now.
		if err := m.deleteLifted(ctx, dup); err != nil {
			return Entry{}, err
		}
	}
	res := m.DB.Gorm.WithContext(ctx).Model(&db.Ban{}).
		Where("id = ? AND source = ?", id, SourceManual).
		Updates(fields)
	if res.Error != nil {
		return Entry{}, res.Error
	}
	if res.RowsAffected == 0 {
		// Or an edit that changes nothing, the dialog saved as it opened:
		// MariaDB counts the rows an update changed, not the ones it found.
		var there int64
		if err := m.DB.Gorm.WithContext(ctx).Model(&db.Ban{}).
			Where("id = ? AND source = ?", id, SourceManual).Count(&there).Error; err != nil {
			return Entry{}, err
		}
		if there == 0 {
			return Entry{}, notEditable
		}
	}
	// A ban kept on the row's key, or on the one it has now, is older than the
	// edit, and would be written over it.
	m.dropHeld(was.IP, was.JA4, was.Scope)
	m.dropHeld(ip, ja4, scope)
	return was, nil
}

// Remove: unban (= remove the entry).  Disappears from the file on the next flush.
//
// A ban kept on the row's key goes with it: the list shows the two as one
// line (Snapshot).  The row alone was lifted: the client stayed banned by the
// kept one, which became a row again when the update was over.
//
// Returns the ban as it was, for the audit log: the row is gone.
func (m *Manager) Remove(ctx context.Context, id int64) (Entry, error) {
	was, err := m.lift(ctx, id)
	if err != nil {
		return Entry{}, err
	}
	m.markDirty()
	m.requestFlush()
	return was, nil
}

func (m *Manager) lift(ctx context.Context, id int64) (Entry, error) {
	m.placeMu.Lock()
	defer m.placeMu.Unlock()
	was, err := m.Row(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return Entry{}, errors.New("not found")
	}
	if err != nil {
		return Entry{}, err
	}
	if err := m.liftRow(ctx, id); err != nil {
		return Entry{}, err
	}
	m.dropHeld(was.IP, was.JA4, was.Scope)
	return was, nil
}

// liftRow takes one row out of the table and the mirror.  While a schema
// update holds the write lock it cannot be deleted, and it is lifted all the
// same: out of the file, the checks and the list from here, deleted when the
// lock is free.  The caller holds placeMu.
func (m *Manager) liftRow(ctx context.Context, id int64) error {
	if m.DB.WritesHeld() {
		m.setLifted(func(ids map[int64]bool) { ids[id] = true })
		return nil
	}
	res := m.DB.Gorm.WithContext(ctx).Where("id = ?", id).Delete(&db.Ban{})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return errors.New("not found")
	}
	m.reloadMirror()
	return nil
}

// setLifted changes the rows lifted during a hold: a new map each time, since
// the checks go on reading the one they were given (liftedIDs).
func (m *Manager) setLifted(change func(ids map[int64]bool)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := make(map[int64]bool, len(m.lifted)+1)
	maps.Copy(next, m.lifted)
	change(next)
	m.lifted = next
}

// deleteLifted deletes rows lifted during a hold, of ids those that still are:
// the caller holds placeMu, and may have waited for it.
func (m *Manager) deleteLifted(ctx context.Context, ids []int64) error {
	lifted := m.liftedIDs()
	ids = slices.DeleteFunc(slices.Clone(ids), func(id int64) bool { return !lifted[id] })
	if len(ids) == 0 {
		return nil
	}
	if err := m.DB.Gorm.WithContext(ctx).Where("id IN ?", ids).Delete(&db.Ban{}).Error; err != nil {
		return err
	}
	m.setLifted(func(lifted map[int64]bool) {
		for _, id := range ids {
			delete(lifted, id)
		}
	})
	return nil
}

// heldBan is a ban that could not be written while the database's writes
// were held: an automatic one from the access log, or an operator's.
type heldBan struct {
	ip, ja4, source, reason, bannedBy, action, scope string
	bannedAt, expiresAt                              int64
	// announced: OnCreated ran when the ban was kept (an operator's, told at
	// once), so the write does not run it again.
	announced bool
}

// entry is the ban as the checks and the file see it.
func (b *heldBan) entry() mirrorEntry {
	return mirrorEntry{ip: b.ip, ja4: b.ja4, scope: EffectiveScope(b.ip, b.ja4, b.scope), source: b.source, action: b.action,
		bannedBy: b.bannedBy, bannedAt: b.bannedAt, expiresAt: b.expiresAt}
}

// listed is the ban as the list shows it: the row it will be.
func (b *heldBan) listed() Entry {
	e := Entry{IP: b.ip, JA4: b.ja4, Source: b.source, Reason: b.reason, BannedAt: time.Unix(b.bannedAt, 0),
		BannedBy: b.bannedBy, Action: b.action, Scope: b.scope, Held: true}
	if b.expiresAt > 0 {
		e.ExpiresAt = time.Unix(b.expiresAt, 0)
	}
	return e
}

// ErrHeldFull: the list of bans kept for the end of a schema update is full.
var ErrHeldFull = errors.New("too many bans are waiting for the database update to finish; try again when it has")

// LiftKept lifts a ban the list showed as one still to be written, by its key:
// it had no ID.  It may be a row by now -- the page was drawn before the write,
// or the write is this moment's -- and then the row goes.  Returns the ban as
// it was, for the audit log.
func (m *Manager) LiftKept(ctx context.Context, ip, ja4, scope string) (Entry, error) {
	if m == nil {
		return Entry{}, errors.New("manager nil")
	}
	ip, ja4 = normalizeIP(ip), strings.TrimSpace(ja4)
	if scope == "" {
		scope = DeriveScope(ip, ja4)
	}
	was, err := m.liftKey(ctx, ip, ja4, scope)
	if err != nil {
		return Entry{}, err
	}
	m.markDirty()
	m.requestFlush()
	return was, nil
}

func (m *Manager) liftKey(ctx context.Context, ip, ja4, scope string) (Entry, error) {
	m.placeMu.Lock()
	defer m.placeMu.Unlock()
	was, kept := m.dropHeld(ip, ja4, scope)
	row, err := scanEntry(m.DB.QueryRowContext(ctx,
		`SELECT `+entryColumns+` FROM unmask_ban WHERE ip = ? AND ja4 = ? AND scope = ?`, ip, ja4, scope))
	switch {
	case err == nil && !m.liftedIDs()[row.ID]:
		if err := m.liftRow(ctx, row.ID); err != nil {
			return Entry{}, err
		}
		if !kept {
			was = row
		}
	case kept: // no row, or a table that cannot be read, which has not taken it
	case err == nil || errors.Is(err, sql.ErrNoRows):
		return Entry{}, errors.New("not found")
	default:
		return Entry{}, err
	}
	return was, nil
}

// dropHeld takes the ban kept on a key off the list, and returns it.  The
// caller holds placeMu, or writeHeld may be writing it.
func (m *Manager) dropHeld(ip, ja4, scope string) (was Entry, found bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.held {
		if h := &m.held[i]; h.ip == ip && h.ja4 == ja4 && h.scope == scope {
			was = h.listed()
			m.held = slices.Delete(m.held, i, i+1)
			return was, true
		}
	}
	return Entry{}, false
}

// keep holds b, in force from now on, for the loop to write: when the lock is
// free, and now where it is.  It reports whether there was room for it (hold).
func (m *Manager) keep(b heldBan) bool {
	if !m.hold(b) {
		return false
	}
	m.markDirty()
	m.requestFlush()
	if !m.DB.WritesHeld() {
		m.wakeLoop()
	}
	return true
}

// behindKept reports whether a ban on the key waits behind what a hold left to
// write, now that writes are free again.  A ban kept on the same key would be
// written over the new one, and a row lifted is deleted by its ID, which a ban
// placed on that row's key takes over.
func (m *Manager) behindKept(ip, ja4, scope string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.lifted) > 0 || slices.ContainsFunc(m.held, func(h heldBan) bool {
		return h.ip == ip && h.ja4 == ja4 && h.scope == scope
	})
}

// stillHeld reports whether b, the at-th of the list when it was copied, is on
// it yet: not lifted since, nor replaced by a newer ban on its key.  A ban only
// ever moves towards the front.
func (m *Manager) stillHeld(b heldBan, at int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := min(at, len(m.held)-1); i >= 0; i-- {
		if m.held[i] == b {
			return true
		}
	}
	return false
}

// heldBansMax bounds the bans kept while writes are held.  One per offending
// client, over the minutes an index build takes: far below this unless under
// attack, and an attack must not grow the list without limit.
const heldBansMax = 10000

// hold keeps b for the end of the hold, and reports whether it did: the list
// has a limit.
func (m *Manager) hold(b heldBan) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	// One entry per ban, as in the table (the upsert's key): a scanner that
	// trips the honeypot again and again refreshes its entry instead of
	// filling the list.  An entry announced once stays announced.  An
	// operator's entry is not replaced by an automatic ban, as their row is
	// not (settleAuto has merged an automatic ban with an automatic entry
	// already).
	for i := range m.held {
		if h := &m.held[i]; h.ip == b.ip && h.ja4 == b.ja4 && h.scope == b.scope {
			if !isOperatorRow(b.bannedBy, b.source) && isOperatorRow(h.bannedBy, h.source) &&
				(h.expiresAt == 0 || h.expiresAt > time.Now().Unix()) {
				return true
			}
			b.announced = b.announced || h.announced
			*h = b
			return true
		}
	}
	if len(m.held) >= heldBansMax {
		if !m.heldFull {
			m.heldFull = true
			log.Printf("ban: %d bans are waiting for the schema update to finish; further ones are not kept", heldBansMax)
		}
		return false
	}
	m.held = append(m.held, b)
	return true
}

// FlushHeld writes the bans kept while writes were held, if the database
// takes writes now.  For the daemon's shutdown, after it has stopped the
// schema update it started: the list is in memory only.
func (m *Manager) FlushHeld() {
	if m == nil || m.DB.WritesHeld() {
		return
	}
	m.writeHeld()
}

// liveHeld is the kept bans in force at now, as the checks see them.
func (m *Manager) liveHeld(now int64) (out []mirrorEntry) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.held {
		if e := m.held[i].entry(); e.live(now) {
			out = append(out, e)
		}
	}
	return out
}

// heldNow is the kept bans in force (liveHeld), and those of them that hold on
// (ip, ja4), by the shape their scope gives them as in the mirror; with ja4 == ""
// any ban naming the address.  Both of one moment: a ban that is written between
// two looks stands in the first as the one in place of its row, and is gone from
// the second.
func (m *Manager) heldNow(ip, ja4 string, now int64) (all []mirrorEntry, on []heldBan) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, h := range m.held {
		e := h.entry()
		if !e.live(now) {
			continue
		}
		all = append(all, e)
		if heldMatches(h, ip, ja4) {
			on = append(on, h)
		}
	}
	return all, on
}

// heldMatches: whether the kept ban h holds on a request from (ip, ja4).
func heldMatches(h heldBan, ip, ja4 string) bool {
	onAddress := func() bool {
		if p, ok := parsePrefixKey(h.ip); ok {
			return addrInPrefix(p, ip)
		}
		return sameAddr(h.ip, ip)
	}
	if ja4 == "" {
		return onAddress()
	}
	switch EffectiveScope(h.ip, h.ja4, h.scope) {
	case ScopeJA4Only:
		return h.ja4 == ja4
	case ScopeIPOnly:
		return onAddress()
	default:
		return (h.ip == ip || sameAddr(h.ip, ip)) && h.ja4 == ja4
	}
}

// writeHeld writes the bans kept while writes were held.  Called from loop
// once the lock is free.
func (m *Manager) writeHeld() {
	m.writeHeldMu.Lock()
	defer m.writeHeldMu.Unlock()
	m.mu.Lock()
	held := append([]heldBan(nil), m.held...)
	lifted := slices.Sorted(maps.Keys(m.lifted))
	m.mu.Unlock()
	if len(held) == 0 && len(lifted) == 0 {
		return
	}
	// The lifted rows first: a ban placed again during the hold on a lifted
	// row's key is a row of its own, not a refresh of the one on its way
	// out.  A row already gone counts as lifted.  Where a delete fails all of
	// it waits for the next pass, in force as it is: a ban written now would
	// take over a lifted row, and go with it then.
	deleted := 0
	var err error
	for chunk := range slices.Chunk(lifted, 500) {
		m.placeMu.Lock()
		err = m.deleteLifted(context.Background(), chunk)
		m.placeMu.Unlock()
		if err != nil {
			log.Printf("ban delete (lifted during the schema update; what was kept waits with it): %v", err)
			break
		}
		deleted += len(chunk)
	}
	// What is deleted is on the lifted list no more, and out of the mirror now:
	// the kept bans can take a while to write, and the checks go by it meanwhile.
	if deleted > 0 {
		m.reloadMirror()
	}
	if err != nil {
		return
	}
	// written: the kept bans whose row is in the table now.  One whose
	// write fails -- the database busy with the backlog that follows a hold,
	// or away -- stays on the list: enforced and in the file from there, and
	// tried again at the loop's next pass.  The list of what was done used
	// to be every ban of the pass, so a failed write took the ban off the
	// list with no row behind it, and the next write of the ban file left
	// it out.
	written := make(map[heldBan]bool, len(held))
	n := 0
	for i, b := range held {
		m.placeMu.Lock()
		if !m.stillHeld(b, i) {
			m.placeMu.Unlock()
			continue
		}
		// An automatic ban is written the way it is at once (writeAuto): an
		// operator's row placed on its key since it was kept is left alone,
		// and the kept ban leaves the list unwritten and unannounced.
		taken := true
		var err error
		if isOperatorRow(b.bannedBy, b.source) {
			err = m.upsert(context.Background(), b.ip, b.ja4, b.source, b.reason, b.bannedAt, b.expiresAt, b.bannedBy, b.action, b.scope)
		} else {
			taken, err = m.writeAuto(context.Background(), 0, autoBan{ip: b.ip, ja4: b.ja4, scope: b.scope, source: b.source,
				reason: b.reason, action: b.action, bannedAt: b.bannedAt, expiresAt: b.expiresAt}, time.Now().Unix())
		}
		m.placeMu.Unlock()
		if err != nil {
			log.Printf("ban upsert (kept during the schema update; it stays kept and is tried again): %v", err)
			continue
		}
		written[b] = true
		if !taken {
			m.mu.Lock()
			m.operatorKept++
			m.mu.Unlock()
			continue
		}
		n++
		if !b.announced {
			m.created(b.ip, b.ja4, b.scope, b.source, b.reason, b.bannedBy)
		}
	}
	// The mirror reads the rows back before the kept bans leave the list:
	// a check in between must find each ban in one or the other.
	if n > 0 {
		m.reloadMirror()
	}
	// Off the list only now that the rows are written: until then the file
	// has them from here, and a flush in the meantime -- an addition's --
	// must not write it without them.  One kept or refreshed since the copy
	// (a hold begun again) stays for the next time, and so does one whose
	// write failed.
	m.mu.Lock()
	rest := m.held[:0]
	for _, b := range m.held {
		if !written[b] {
			rest = append(rest, b)
		}
	}
	m.held, m.heldFull = rest, false
	m.mu.Unlock()
	log.Printf("ban: wrote %d of %d ban(s) kept and deleted %d of %d lifted during the schema update", n, len(held), deleted, len(lifted))
	if n > 0 || deleted > 0 {
		m.markDirty()
		m.requestFlush()
	}
}

func (m *Manager) markDirty() {
	m.mu.Lock()
	m.dirty = true
	m.mu.Unlock()
}

// actionSources: the sources a ban row can carry, whose default action the
// resolver decides.
var actionSources = []string{SourceHoneypot, SourceManual, SourceCrawlerForged, SourceProtectedFailed, SourceRateLimitAbuse}

// actionsFingerprint: the resolver's answer for every source, as one string.
func (m *Manager) actionsFingerprint() string {
	m.mu.Lock()
	resolver := m.actionResolver
	m.mu.Unlock()
	if resolver == nil {
		return ""
	}
	var b strings.Builder
	for _, src := range actionSources {
		b.WriteString(src)
		b.WriteByte('=')
		b.WriteString(strings.TrimSpace(resolver(src)))
		b.WriteByte(';')
	}
	return b.String()
}

// actionsChangedSinceWrite: the resolver answers otherwise than when the
// file was last written.
func (m *Manager) actionsChangedSinceWrite() bool {
	fp := m.actionsFingerprint()
	m.mu.Lock()
	defer m.mu.Unlock()
	return fp != m.actionsWritten
}

// rowsChangedSinceWrite reports whether the bans in force -- the table's live
// rows, and the kept ones -- are others than the ones the file was last written
// from.
//
// The file was written for this node's own changes only.  On a database that
// several nodes share, a ban placed on one was not enforced by the nginx of
// another, and one lifted there went on being enforced here, until this node
// had a change of its own or was restarted.
func (m *Manager) rowsChangedSinceWrite() bool {
	mark, err := m.liveRows("", nil)
	if err != nil {
		log.Printf("ban: looking for changes in the ban list: %v", err)
		return false
	}
	for _, e := range m.liveHeld(time.Now().Unix()) {
		mark += m.markOf(&e)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return mark != m.rowsWritten
}

// SettingsChanged: the settings were saved, or read anew.  Where they make
// another file -- a default action, the CDN ranges -- it is written now, not
// at the next tick.
func (m *Manager) SettingsChanged() {
	if m == nil || m.filePath == "" || !m.outdated() {
		return
	}
	m.markDirty()
	m.requestFlush()
}

// outdated reports whether the file would be another one if it were written
// now, for a reason that does not mark it itself:
//   - a default action changed in the settings, which the rows that defer to
//     it are written with.  Only a ban added or lifted marked the file before,
//     so a changed default waited for the next one, however long.
//   - the table's rows are others than the file was written from: a node on the
//     same database placed, edited or lifted a ban, or one ran out that this
//     node did not take out itself -- another did, or a hold kept it from doing
//     so.
//   - a CDN has a range it did not have, or lost one: the automatic bans in it
//     are not in the file.
func (m *Manager) outdated() bool {
	return m.actionsChangedSinceWrite() || m.rowsChangedSinceWrite()
}

// upsert: update on conflict by the unique key (ip + ja4).  clause.OnConflict
// renders portably -- ON CONFLICT on sqlite, ON DUPLICATE KEY UPDATE on
// mariadb -- so the prior two-branch driver switch collapses to one path.
func (m *Manager) upsert(ctx context.Context, ip, ja4, source, reason string, bannedAt, expiresAt int64, bannedBy, action, scope string) error {
	return upsertOn(m.DB.Gorm.WithContext(ctx), ip, ja4, source, reason, bannedAt, expiresAt, bannedBy, action, scope)
}

// upsertWithin is upsert with the wait for the write lock bounded to within
// on SQLite -- the busy timeout of the one connection the write uses, put
// back after -- for a write made on the access log's receive loop.  A context
// deadline does not cut that wait short: it sits in SQLite's busy handler,
// not in a step the interrupt reaches.  MariaDB waits its own way.
func (m *Manager) upsertWithin(ctx context.Context, within time.Duration, ip, ja4, source, reason string, bannedAt, expiresAt int64, bannedBy, action, scope string) error {
	if m.DB.Driver != db.DriverSQLite {
		return m.upsert(ctx, ip, ja4, source, reason, bannedAt, expiresAt, bannedBy, action, scope)
	}
	return m.DB.Gorm.Connection(func(tx *gorm.DB) error {
		if err := tx.Exec(fmt.Sprintf("PRAGMA busy_timeout=%d", within.Milliseconds())).Error; err != nil {
			return err
		}
		defer tx.Exec("PRAGMA busy_timeout=5000")
		return upsertOn(tx.WithContext(ctx), ip, ja4, source, reason, bannedAt, expiresAt, bannedBy, action, scope)
	})
}

// upsertOn writes the row through g.
func upsertOn(g *gorm.DB, ip, ja4, source, reason string, bannedAt, expiresAt int64, bannedBy, action, scope string) error {
	row := db.Ban{
		IP: ip, JA4: ja4, Source: source, Reason: reason,
		BannedAt: bannedAt, ExpiresAt: expiresAt,
		BannedBy: bannedBy, Action: action, Scope: scope,
	}
	return g.Clauses(clause.OnConflict{
		// scope is part of the conflict key (DB-3): a honeypot ip_ja4 ban and a
		// manual ja4_only ban on the SAME (ip, ja4) are distinct rows, not an
		// overwrite.  Without scope here the upsert silently rewrote one into the
		// other -- which could widen a single-device ban into a JA4-wide ban
		// (every IP with that JA4), the search-ranking accident the crawler rescue guards against.
		Columns: []clause.Column{{Name: "ip"}, {Name: "ja4"}, {Name: "scope"}},
		DoUpdates: clause.AssignmentColumns([]string{
			"source", "reason", "banned_at", "expires_at", "banned_by", "action",
		}),
	}).Create(&row).Error
}

// IsBanned: returns whether the (ip, ja4) tuple is banned.  ja4 == "" is
// an IP-only check (a page asking whether an address is banned at all).
// Fast path that runs a single indexed query.
// Expired entries are treated as false.
func (m *Manager) IsBanned(ctx context.Context, ip, ja4 string) bool {
	_, _, banned := m.IsBannedActionSource(ctx, ip, ja4)
	return banned
}

// IsBannedActionSource: same as IsBannedSource but ALSO returns the per-row
// action override from the matching ban row (= the `action` column; empty means
// "use the source's default action").  The access-log reader's deny check
// uses it, so a row set to "deny" in the UI reads as the module enforces it
// (native bakes the same column into the ban file via EffectiveAction).  The
// action column always exists (db.migrate ensures it); old rows scan "".
// First live row wins on multiple entries.
func (m *Manager) IsBannedActionSource(ctx context.Context, ip, ja4 string) (action, source string, banned bool) {
	if m == nil || ip == "" {
		return "", "", false
	}
	ip = normalizeIP(ip)
	// The mirror and the kept bans answer; the table is asked only while
	// there is no mirror (it could not be read), one line at a time as
	// before.
	if b, found, loaded := m.inForce(ip, ja4); found || loaded {
		return b.e.action, b.e.source, found
	}
	now := time.Now().Unix()
	var (
		rows *sql.Rows
		err  error
	)
	if ja4 != "" {
		// The tuple, then the two wider shapes the module also tries: an
		// ip_only row ("<ip>|", every fingerprint from the address) and a
		// ja4_only row ("|<ja4>", the fingerprint from every address).  The
		// check used to take the tuple alone, so a ban placed on the address
		// itself -- by hand, or by the escalation above -- held in nginx and
		// not on this wire.
		rows, err = m.DB.QueryContext(ctx,
			`SELECT id, action, source, COALESCE(banned_by,''), ip FROM unmask_ban
			 WHERE ((ip = ? AND ja4 = ?) OR (ip = ? AND ja4 = '') OR (ip = '' AND ja4 = ?))
			   AND (expires_at = 0 OR expires_at > ?)
			 ORDER BY id`, ip, ja4, ip, ja4, now)
	} else {
		// JA4 absent (an address-only lookup): decide by IP only.
		rows, err = m.DB.QueryContext(ctx,
			`SELECT id, action, source, COALESCE(banned_by,''), ip FROM unmask_ban
			 WHERE ip = ? AND (expires_at = 0 OR expires_at > ?)
			 ORDER BY id`, ip, now)
	}
	if err != nil {
		// A real DB failure.  Fail open (not-banned) for availability --
		// failing closed would block every visitor incl. search bots on a
		// DB blip -- but LOG it, else a degraded ban check is silently
		// invisible.
		log.Printf("ban: IsBannedActionSource query failed, treating as not-banned: %v", err)
		return "", "", false
	}
	defer rows.Close()
	// A row lifted during a hold is unbanned although still there: the
	// first live row that is not one wins.
	lifted := m.liftedIDs()
	for rows.Next() {
		var id int64
		var bannedBy, rowIP string
		if err := rows.Scan(&id, &action, &source, &bannedBy, &rowIP); err != nil {
			log.Printf("ban: IsBannedActionSource scan failed, treating as not-banned: %v", err)
			return "", "", false
		}
		if lifted[id] {
			continue
		}
		// An automatic ban on a CDN's egress does not hold here either (it
		// is left out of nginx's file the same way): the address is every
		// customer's.  An operator's own does.
		if bannedBy == "" && rowIP != "" {
			if _, ok := m.isEgress(rowIP); ok {
				continue
			}
		}
		return action, source, true
	}
	return "", "", false // genuinely not banned (the common case)
}

// noRowsFingerprint is a fingerprint no row carries: validateBanKey refuses
// the ban file's separator in one.  Asked with it, the lookup finds nothing
// at the tuple and nothing at the fingerprint alone, and answers for the
// address itself.
const noRowsFingerprint = "|"

// IsAddressBanned: whether a ban is in force on the address as a whole -- an
// address-only row, or a prefix that holds it -- whatever fingerprint a
// request from it shows.  A row on the address and one fingerprint, which is
// what most automatic bans are, is not that.
//
// IsBanned without a fingerprint asks another question: whether any row
// names the address (what a page showing an address wants to know).  A
// caller about to place an address-wide ban that asked it would find one
// already there in the ban on a single fingerprint, and leave every other
// fingerprint at the address unbanned.
func (m *Manager) IsAddressBanned(ctx context.Context, ip string) bool {
	_, _, banned := m.IsBannedActionSource(ctx, ip, noRowsFingerprint)
	return banned
}

// IsFingerprintBanned: whether a ban is in force on the fingerprint wherever
// it comes from (a ja4_only row).
func (m *Manager) IsFingerprintBanned(ja4 string) bool {
	if m == nil || ja4 == "" {
		return false
	}
	_, found := m.onKey("", ja4, ScopeJA4Only, time.Now().Unix())
	return found
}

// On returns the ban in force on a request from ip that showed the
// fingerprint ja4 ("" for none), as nginx finds it, for a page that says why
// a client is stopped.  Without the row's ID, which a ban has only once the
// list has been read again; the reason is read from the table, which the
// checks have no need of.
func (m *Manager) On(ip, ja4 string) (Entry, bool) {
	if m == nil || ip == "" {
		return Entry{}, false
	}
	if ja4 == "" {
		ja4 = noRowsFingerprint
	}
	b, found, _ := m.inForce(normalizeIP(ip), ja4)
	if !found {
		return Entry{}, false
	}
	return m.entryOf(b), true
}

// OperatorsBan returns the operator's ban that a new one on (ip, ja4, scope)
// from a button beside a client would undo: the one on the same requests,
// which it would replace, or a wider one that asks as much, which it would be
// looked up before.  The new one's action is what a manual ban does by default.
func (m *Manager) OperatorsBan(ip, ja4, scope string) (Entry, bool) {
	if m == nil {
		return Entry{}, false
	}
	ip, ja4 = normalizeIP(ip), strings.TrimSpace(ja4)
	scope = EffectiveScope(ip, ja4, scope)
	now := time.Now().Unix()
	b, found := m.onKey(ip, ja4, scope, now)
	if !found || b.e.automatic() {
		b, found = m.operatorsOver(ip, ja4, scope, now)
		found = found && m.atLeastAsStrict(b.e.action, b.e.source, "", SourceManual)
	}
	if !found {
		return Entry{}, false
	}
	return m.entryOf(b), true
}

// entryOf is a ban the checks found as the list shows it.
func (m *Manager) entryOf(b standingBan) Entry {
	e := Entry{IP: b.e.ip, JA4: b.e.ja4, Source: b.e.source, Reason: b.reason, BannedAt: time.Unix(b.e.bannedAt, 0),
		BannedBy: b.e.bannedBy, Action: b.e.action, Scope: b.e.scope, Held: b.haveReason}
	if b.e.expiresAt > 0 {
		e.ExpiresAt = time.Unix(b.e.expiresAt, 0)
	}
	if !b.haveReason {
		e.Reason, _ = m.storedReason(e.IP, e.JA4, e.Scope)
	}
	return e
}

// IsBannedSource: returns the ban source string (= "honeypot" | "manual" |
// "communitybans" etc.) and whether the IP/JA4 is banned, for callers that
// don't need the per-row action.  Thin wrapper over IsBannedActionSource.
func (m *Manager) IsBannedSource(ctx context.Context, ip, ja4 string) (string, bool) {
	_, src, banned := m.IsBannedActionSource(ctx, ip, ja4)
	return src, banned
}

// entryColumns are the columns of unmask_ban an Entry is read from, in
// scanEntry's order.
const entryColumns = `id, ip, ja4, source, COALESCE(reason,''), banned_at, expires_at, COALESCE(banned_by,''), COALESCE(action,''), COALESCE(scope,'')`

// scanEntry reads one row of entryColumns.
func scanEntry(row interface{ Scan(...any) error }) (Entry, error) {
	var e Entry
	var bannedAt, expiresAt int64
	if err := row.Scan(&e.ID, &e.IP, &e.JA4, &e.Source, &e.Reason, &bannedAt, &expiresAt, &e.BannedBy, &e.Action, &e.Scope); err != nil {
		return Entry{}, err
	}
	e.BannedAt = time.Unix(bannedAt, 0)
	if expiresAt > 0 {
		e.ExpiresAt = time.Unix(expiresAt, 0)
	}
	if e.Scope == "" {
		e.Scope = DeriveScope(e.IP, e.JA4)
	}
	return e, nil
}

// Row is one ban of the table by its ID, as the list shows it: what the audit
// log says of one that is lifted or edited.  sql.ErrNoRows when it is gone.
func (m *Manager) Row(ctx context.Context, id int64) (Entry, error) {
	if m == nil {
		return Entry{}, errors.New("manager nil")
	}
	return scanEntry(m.DB.QueryRowContext(ctx, `SELECT `+entryColumns+` FROM unmask_ban WHERE id = ?`, id))
}

// Snapshot: return the current ban list (= excluding expired) sorted, or none
// of it where it cannot be read (List).
func (m *Manager) Snapshot() []Entry {
	out, err := m.List(context.Background())
	if err != nil {
		log.Printf("ban snapshot: %v", err)
	}
	return out
}

// List is the bans in force, by address and fingerprint.  For the page that
// lists them.
func (m *Manager) List(ctx context.Context) ([]Entry, error) {
	if m == nil {
		return nil, nil
	}
	now := time.Now().Unix()
	rows, err := m.DB.QueryContext(ctx,
		`SELECT `+entryColumns+`
		 FROM unmask_ban
		 WHERE expires_at = 0 OR expires_at > ?
		 ORDER BY ip, ja4`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	lifted := m.liftedIDs()
	out := []Entry{}
	keys := map[[3]string]bool{}
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			log.Printf("ban scan: %v", err)
			continue
		}
		if lifted[e.ID] {
			continue // unbanned during a hold; the row goes when the lock is free
		}
		keys[[3]string{e.IP, e.JA4, e.Scope}] = true
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// The bans kept while the database's writes are held: in force, so
	// listed, as the rows they will be.  One whose key the table has (a
	// refresh of that row) is the row.
	m.mu.Lock()
	kept := false
	for _, h := range m.held {
		if h.expiresAt != 0 && h.expiresAt <= now {
			continue
		}
		if keys[[3]string{h.ip, h.ja4, h.scope}] {
			continue
		}
		out = append(out, h.listed())
		kept = true
	}
	m.mu.Unlock()
	if kept {
		sort.SliceStable(out, func(i, j int) bool {
			if out[i].IP != out[j].IP {
				return out[i].IP < out[j].IP
			}
			return out[i].JA4 < out[j].JA4
		})
	}
	return out, nil
}

// Count is the number of entries Snapshot lists -- of those from source when
// source is not "" -- without reading them.
//
// The admin asks for it on every page (the navigation's community-bans
// badge) and on every poll of the live figures, and Snapshot reads, sorts and
// copies each ban in force: a cost that grows with the table, paid each time
// to take a length.  The table's count is the answer outside a hold.  During one, the rows lifted and the
// bans kept in memory change what Snapshot lists, and the count is taken
// from it, as before.
func (m *Manager) Count(source string) int {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	holding := len(m.held) > 0 || len(m.lifted) > 0
	m.mu.Unlock()
	if holding {
		n := 0
		for _, e := range m.Snapshot() {
			if source == "" || e.Source == source {
				n++
			}
		}
		return n
	}
	q := `SELECT COUNT(*) FROM unmask_ban WHERE (expires_at = 0 OR expires_at > ?)`
	args := []any{time.Now().Unix()}
	if source != "" {
		q += ` AND source = ?`
		args = append(args, source)
	}
	var n int
	if err := m.DB.QueryRowContext(context.Background(), q, args...).Scan(&n); err != nil {
		log.Printf("ban count: %v", err)
		return 0
	}
	return n
}

// liftedIDs is the rows lifted during a hold, not to be changed (setLifted);
// nil when there are none, the common case.
func (m *Manager) liftedIDs() map[int64]bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.lifted) == 0 {
		return nil
	}
	return m.lifted
}

func (m *Manager) loop() {
	defer close(m.doneCh)
	// A panic in a tick ends that tick, not the loop (safe.Guard): the
	// next tick prunes and writes again, after the guard's wait.  Through
	// 0.1.53 the loop as a whole was recovered, and one panic left the
	// expired bans in nginx's file and the kept ones out of the table for
	// the life of the process.  A tick that panicked in the write leaves
	// the file to write again (rearmOnPanic): the flush had cleared the
	// mark first.
	guard := safe.NewGuard("ban-loop")
	tick := time.NewTicker(60 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-tick.C:
			if !guard.Ready() {
				continue
			}
			guard.Run(m.minute)
		case <-m.wake:
			if !guard.Ready() {
				continue // the next tick takes it: the mark is still set
			}
			guard.Run(func() {
				defer m.rearmOnPanic()
				// A ban kept by the receive loop: into the file now, and
				// into the table when the lock is free.
				if m.flushDue() && m.filePath != "" {
					_ = m.flush()
				}
				if !m.DB.WritesHeld() {
					m.writeHeld()
				}
			})
		}
	}
}

// minute is the loop's tick: the kept bans into the table, the expired ones
// out of it, and the file written when its list is not the table's any more.
func (m *Manager) minute() {
	defer m.rearmOnPanic()
	// Under a hold the table cannot be written, but it can be read: the file
	// (the table and the kept bans) is still kept current.
	if !m.DB.WritesHeld() {
		m.writeHeld()
		if pruned := m.prune(); pruned > 0 {
			m.markDirty()
		}
	}
	if m.filePath == "" {
		return
	}
	if m.outdated() {
		m.markDirty()
	}
	if m.shouldFlush() {
		_ = m.flush()
	}
}

// rearmOnPanic, deferred at the top of a guarded tick, marks the file to
// write again when the tick panics -- before the guard recovers and reports
// the panic, since the report is what a test waits on -- and lets the panic
// go on to the guard.  A flush clears the mark first, so without this a
// write that died in the middle left nothing to write next time.
func (m *Manager) rearmOnPanic() {
	if r := recover(); r != nil {
		m.markDirty()
		panic(r)
	}
}

// prune: delete entries with expires_at <= now.  Returns the number deleted.
func (m *Manager) prune() int {
	ctx := context.Background()
	res := m.DB.Gorm.WithContext(ctx).
		Where("expires_at > 0 AND expires_at <= ?", time.Now().Unix()).
		Delete(&db.Ban{})
	if res.Error != nil {
		log.Printf("ban prune: %v", res.Error)
		return 0
	}
	return int(res.RowsAffected)
}

func (m *Manager) shouldFlush() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dirty
}

// flushDue is shouldFlush between the loop's ticks: not after a write that
// just failed (flushRetry).
func (m *Manager) flushDue() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.dirty && !m.flushOnHold()
}

// flushWindowMax caps the window between two writes of the file
// (flushWindow).
const flushWindowMax = 5 * time.Second

// flushWindow is the window between two writes of the file after one that
// took took: flushDebounce, or ten times the write when that is longer, at
// most flushWindowMax.  A write reads the whole table and writes the whole
// file, on the caller's goroutine -- the access log's receive loop for a
// trap's ban -- and every nginx worker reads the file again: with tens of
// thousands of rows one write took a good part of the fixed 200 ms, and a
// stream of new bans kept the loop writing most of the time.  A ban on a
// small list still goes out at once.
func flushWindow(took time.Duration) time.Duration {
	return min(max(flushDebounce, 10*took), flushWindowMax)
}

// requestFlush asks for the file to be written: at once when none was
// written within the window (flushWindow), else once at the end of the
// window for every request made meanwhile.  Nothing to do without a file.
func (m *Manager) requestFlush() {
	if m.filePath == "" {
		return
	}
	m.mu.Lock()
	if m.flushTimer != nil {
		m.mu.Unlock()
		return // one is due, and writes the list as it is then
	}
	if m.flushOnHold() {
		m.mu.Unlock()
		return // the file is marked, and the loop's tick writes it
	}
	wait := flushWindow(m.lastFlushTook) - time.Since(m.lastFlushAt)
	if wait <= 0 {
		m.mu.Unlock()
		_ = m.flush() // it says so itself when it fails
		return
	}
	m.flushTimerWait = wait
	m.flushTimer = time.AfterFunc(wait, func() {
		m.mu.Lock()
		m.flushTimer = nil
		m.mu.Unlock()
		_ = m.flush()
	})
	m.mu.Unlock()
}

// flushOnHold reports whether the last write failed within flushRetry.  The
// caller holds mu.
func (m *Manager) flushOnHold() bool {
	return !m.flushFailedAt.IsZero() && time.Since(m.flushFailedAt) < flushRetry
}

// noteFlush keeps how a write of the file went, and says so in the log when
// that changed: the first of a run of failures, another reason, the end of it.
func (m *Manager) noteFlush(err error) {
	m.mu.Lock()
	was := m.flushErr
	if err == nil {
		m.flushFailingSince, m.flushFailedAt, m.flushErr = time.Time{}, time.Time{}, ""
	} else {
		m.flushFailedAt, m.flushErr = time.Now(), err.Error()
		if was == "" {
			m.flushFailingSince = m.flushFailedAt
		}
	}
	m.mu.Unlock()
	switch {
	case err == nil && was != "":
		log.Printf("ban: the ban file is written again")
	case err != nil && was != err.Error():
		log.Printf("ban: writing the ban file: %v; nginx keeps the list it has, and the write is tried again every minute", err)
	}
}

// FlushFailing reports why the ban file could not be written, and since when,
// while that lasts; "" otherwise.  Until it is written again, nginx enforces
// the list from before: a ban placed since is not in it, and one lifted since
// still is.
func (m *Manager) FlushFailing() (since time.Time, why string) {
	if m == nil {
		return time.Time{}, ""
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flushFailingSince, m.flushErr
}

// settle writes a write that is due now rather than at the end of the
// window.  For the tests, which read the file right after a burst.
func (m *Manager) settle() {
	m.mu.Lock()
	t := m.flushTimer
	m.flushTimer = nil
	m.mu.Unlock()
	if t != nil {
		t.Stop()
	}
	if m.filePath != "" {
		_ = m.flush()
	}
}

// flushCount is how many times the file was written (the tests).
func (m *Manager) flushCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flushes
}

// flush: atomic-write the current DB contents to the ban file.  The mirror
// is rebuilt from the same read.
func (m *Manager) flush() (err error) {
	if m.filePath == "" {
		return nil
	}
	m.flushMu.Lock()
	defer m.flushMu.Unlock()
	started := time.Now()
	fp := m.actionsFingerprint()
	m.mu.Lock()
	resolver := m.actionResolver
	// A change from here on belongs to the next write: the loop's tick
	// writes again if one comes in while this write is under way.
	m.dirty = false
	m.actionsWritten = fp
	m.mu.Unlock()
	defer func() {
		if err != nil {
			m.markDirty()
		}
		m.noteFlush(err)
	}()
	now := time.Now().Unix()
	// Read before the table: a kept ban that becomes a row meanwhile is in
	// the one or the other.
	kept := m.liveHeld(now)
	rows, mark, err := m.loadMirror()
	if err != nil {
		return err
	}
	// The bans kept while a schema update holds the writes: enforced now,
	// written to the table when the lock is free.  Ahead of the table's
	// rows, so that of two that ask the same the kept ban -- the newer --
	// has the line.  An operator's replaces the row on its key whatever that
	// one asks, as it will in the table.
	keys := make([]mirrorEntry, 0, len(rows)+len(kept))
	replaced := map[[3]string]bool{}
	for _, e := range kept {
		if !e.automatic() {
			replaced[[3]string{e.ip, e.ja4, e.scope}] = true
		}
		mark += m.markOf(&e)
		keys = append(keys, e)
	}
	m.mu.Lock()
	m.rowsWritten = mark
	m.mu.Unlock()
	for _, e := range rows {
		if len(replaced) == 0 || !replaced[[3]string{e.ip, e.ja4, e.scope}] {
			keys = append(keys, e)
		}
	}

	// An automatic ban on a CDN's origin-facing address is kept in the table
	// (it says what happened) and left out of the file (it must not hold):
	// the address is every customer's.  An operator's own ban on such an
	// address holds -- it is their call.
	skipped := 0
	filtered := keys[:0]
	for _, e := range keys {
		if m.leftOut(&e) {
			skipped++
			continue
		}
		filtered = append(filtered, e)
	}
	keys = filtered
	m.mu.Lock()
	m.egressSkipped = skipped
	m.mu.Unlock()

	// Nor is an automatic ban in the file that an operator's wider one is to
	// hold in place of (overruled): nginx takes the narrower line first.
	ops := newOperators(m.holdsBefore)
	for _, e := range keys {
		if !e.automatic() {
			ops.add(e)
		}
	}
	ops.sortPrefixes()
	behind := func(e *mirrorEntry) (mirrorEntry, bool) { return ops.behind(e, now, nil) }
	filtered = keys[:0]
	for _, e := range keys {
		if !m.overruled(&e, behind) {
			filtered = append(filtered, e)
		}
	}
	keys = filtered

	// File-line shape per scope (banKey).  DB always carries both ip + ja4
	// so the operator never loses the captured context; the file only
	// carries what the C plugin's bsearch needs to match against.
	//
	//   ip_ja4   -> "<ip>|<ja4>|src|act"   (= exact tuple, the legacy default)
	//   ja4_only -> "|<ja4>|src|act"       (= IP omitted; plugin pass 2 hits)
	//   ip_only  -> "<ip>||src|act"        (= JA4 omitted; plugin pass 3 hits)
	//
	// An ip_only row on a prefix is "<addr>/<len>||src|act": the plugin keeps
	// the keys with a '/' before the '|' apart and tries them by prefix after
	// the exact passes.
	type line struct {
		key string
		ban *mirrorEntry
	}
	lines := make([]line, 0, len(keys))
	at := make(map[string]int, len(keys)) // the key's line
	for i := range keys {
		e := &keys[i]
		key := banKey(e.ip, e.ja4, e.scope)
		if n, ok := at[key]; ok {
			// Two bans on the same requests, and one line for them: the one
			// the checks go by.
			if m.holdsBefore(e, lines[n].ban) {
				lines[n].ban = e
			}
			continue
		}
		at[key] = len(lines)
		lines = append(lines, line{key: key, ban: e})
	}

	// sort by key so the C plugin's bsearch finds entries.  Required for
	// each pass independently -- pass 1 (= "<ip>|<ja4>"), pass 2 (= "|<ja4>"),
	// pass 3 (= "<ip>|") all share one sorted list since the keys are
	// distinguishable by their inner '|' position.
	sort.Slice(lines, func(i, j int) bool { return lines[i].key < lines[j].key })

	var buf strings.Builder
	buf.WriteString("# unmask ban list (= managed by unmask; do not edit)\n")
	buf.WriteString("# format: <key>|<source>|<action> per line; key is one of\n")
	buf.WriteString("#         <ip>|<ja4>  (exact tuple),  |<ja4>  (ja4-only),  <ip>|  (ip-only; <addr>/<len>| for a prefix)\n")
	fmt.Fprintf(&buf, "# count: %d\n", len(lines))
	fmt.Fprintf(&buf, "# generated_at: %s\n\n", time.Now().UTC().Format(time.RFC3339))
	for _, l := range lines {
		// The row's own action, else its source's default (the resolver:
		// settings.Bans.ResolveAction), else "deny".
		source := l.ban.source
		if strings.TrimSpace(source) == "" {
			source = SourceManual
		}
		buf.WriteString(l.key)
		buf.WriteByte('|')
		buf.WriteString(source)
		buf.WriteByte('|')
		buf.WriteString(ActionOf(l.ban.action, l.ban.source, resolver))
		buf.WriteByte('\n')
	}
	if buf.Len() > banFileMax {
		m.mu.Lock()
		say := time.Since(m.oversizeLoggedAt) > time.Minute
		if say {
			m.oversizeLoggedAt = time.Now()
		}
		m.mu.Unlock()
		if say {
			log.Printf("ban: ERROR: the ban file is %d bytes, above the %d MiB the nginx module reads: nginx keeps the list it had, and a worker started now enforces no ban at all; lift bans (BAN page) until it is smaller", buf.Len(), banFileMax>>20)
		}
	}

	if dir := filepath.Dir(m.filePath); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := m.filePath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(buf.String()); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, m.filePath); err != nil {
		return err
	}
	m.ensureReadable()
	m.mu.Lock()
	m.flushed = true
	m.lastFlushAt = time.Now()
	m.lastFlushTook = m.lastFlushAt.Sub(started)
	m.flushes++
	m.mu.Unlock()
	return nil
}

// banFileMax is the largest ban file the nginx module reads:
// UNMASK_BAN_FILE_MAX in nginx-module/src/ngx_http_unmask_module.c.  A
// larger one is not loaded at all.
const banFileMax = 64 << 20

// dataRoot is the package's data directory: the one tree whose directories
// the daemon opens for nginx's worker (ensureReadable).
const dataRoot = "/var/lib/unmask"

// underDir reports whether path is dir or inside it (both clean, absolute).
func underDir(path, dir string) bool {
	path, dir = filepath.Clean(path), filepath.Clean(dir)
	return path == dir || strings.HasPrefix(path, dir+string(filepath.Separator))
}

// ensureReadable: the list is read by nginx's WORKER, which runs as
// nginx.conf's `user`, not as the daemon.  The file is 0644 whatever the
// daemon's umask (the unit's UMask=0027 would make it 0640), and every
// directory above it that the daemon owns, down to the package's data
// directory, lets others pass through (x: the package shipped
// /var/lib/unmask as 0750 through 0.1.53-rc12, and nginx enforced no ban on
// any install whose worker is another user).  Only the x bit is added, only
// on the daemon's own directories, and only under /var/lib/unmask: a list
// the operator put elsewhere (a home directory, say) is theirs to make
// reachable, and the daemon says so once -- the admin's notice bar and
// `unmask doctor` (ban file worker read) name the directory in the way and
// the command.  What else is in an opened directory keeps its own mode
// (the database 0640, http.inc 0640).
func (m *Manager) ensureReadable() {
	if err := os.Chmod(m.filePath, 0o644); err != nil {
		log.Printf("ban: %s: chmod 0644: %v", m.filePath, err)
	}
	if !underDir(filepath.Dir(m.filePath), dataRoot) {
		m.outsideDataRootOnce.Do(func() {
			log.Printf("ban: %s is outside %s, so the daemon leaves the directories above it as they are; if nginx's worker cannot reach the list, `unmask doctor` names the directory and the command", m.filePath, dataRoot)
		})
		return
	}
	uid := uint32(os.Getuid())
	for d := filepath.Dir(m.filePath); underDir(d, dataRoot); d = filepath.Dir(d) {
		fi, err := os.Stat(d)
		if err != nil {
			return
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != uid {
			return // not ours to change: the package or the operator owns it
		}
		if perm := fi.Mode().Perm(); perm&0o001 == 0 {
			if err := os.Chmod(d, perm|0o001); err != nil {
				log.Printf("ban: %s: chmod o+x (so nginx's worker can reach the ban list): %v", d, err)
				return
			}
			log.Printf("ban: %s: %#o -> %#o so nginx's worker can reach the ban list", d, perm, perm|0o001)
		}
	}
}

// Flushed: whether the list has been written since the daemon started.
// The admin's notice about a worker that cannot read the list waits for
// this: a list the daemon could not write is another problem (the doctor's
// "ban file dir"), and a test instance writing nowhere has no list to
// speak of.
func (m *Manager) Flushed() bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.flushed
}

// escalateIP widens a run of automatic bans on one address to the address
// itself.  An automatic ban is scoped to the (address, JA4) pair, and a
// client that varies its ClientHello from one connection to the next -- a
// few lines of TLS client configuration -- arrived with a fresh fingerprint,
// a fresh pass budget and a fresh ban each time, so the bans never caught
// up with it.  Three distinct fingerprints banned from one address inside a
// day is not a household behind a NAT; from then on the address is banned
// whatever it presents, with the action and for the time that were asked for
// the client that tipped it -- not those its own row got from another ban on
// it (mergeOnto, covered), which are no reason to refuse the others.
const (
	ipEscalateMinJA4 = 3
	ipEscalateWindow = 24 * time.Hour
)

func (m *Manager) escalateIP(ctx context.Context, asked autoBan) {
	ip, now := asked.ip, asked.bannedAt
	if ip == "" || m.DB == nil || m.DB.Gorm == nil {
		return
	}
	// A CDN's egress carries every customer's traffic and more than one
	// fingerprint of the CDN's own: never the address as a whole.
	if vendor, ok := m.isEgress(ip); ok {
		m.egressLog(ip, vendor, "the address-wide ban")
		return
	}
	// A relay's exit likewise: the fingerprints on it are its visitors'.
	if relay, ok := m.isSharedExit(ip); ok {
		m.sharedExitLog(ip, relay, "the address-wide ban")
		return
	}
	// A private address with several fingerprints on it is more likely a
	// proxy's than one client's.
	if m.onProxySide(ip, "") {
		m.refuseProxySide(ip, "the address-wide ban")
		return
	}
	b := autoBan{ip: ip, scope: ScopeIPOnly, source: asked.source, action: asked.action, bannedAt: now, expiresAt: asked.expiresAt}
	n := m.clientsOn(ip, now)
	if n < ipEscalateMinJA4 || m.stays(&b, now) {
		return
	}
	b.reason = fmt.Sprintf("escalated: %d fingerprints from this address were banned within a day", n)
	if !m.settleAuto(&b, now) {
		return
	}
	if written, err := m.writeAuto(ctx, autoBanWriteWithin, b, now); err != nil || !written {
		if err == nil {
			m.notTaken()
		}
		return
	}
	m.mirrorPut(mirrorEntry{ip: ip, scope: ScopeIPOnly, source: b.source, action: b.action, bannedAt: now, expiresAt: b.expiresAt})
	m.markDirty()
	m.requestFlush()
	m.created(ip, "", ScopeIPOnly, b.source, b.reason, "")
}

// HeldSpillFile is the file the bans kept through a hold are carried in
// across a stop of the daemon (package spill), in its data directory.
const HeldSpillFile = "held-bans.json"

// spilledBans is what the spill file carries: the bans kept, and the rows
// an operator lifted, during the hold.  A lift lost at the stop put the ban
// back in force at the next start.
type spilledBans struct {
	Held   []spilledBan
	Lifted []int64
}

// spilledBan is a heldBan as the spill file carries it.
type spilledBan struct {
	IP, JA4, Source, Reason, BannedBy, Action, Scope string
	BannedAt, ExpiresAt                              int64
	Announced                                        bool
}

// SpillHeld writes the bans still kept, and the lifts still to write -- the
// database's writes were held to the end, by a run from the shell -- to dir
// for the next start, and reports how many.  For the shutdown, after
// FlushHeld: what that wrote is gone from the lists.
func (m *Manager) SpillHeld(dir string) (int, error) {
	if m == nil {
		return 0, nil
	}
	var out spilledBans
	m.mu.Lock()
	for _, h := range m.held {
		out.Held = append(out.Held, spilledBan{
			IP: h.ip, JA4: h.ja4, Source: h.source, Reason: h.reason, BannedBy: h.bannedBy,
			Action: h.action, Scope: h.scope, BannedAt: h.bannedAt, ExpiresAt: h.expiresAt,
			Announced: h.announced,
		})
	}
	for id := range m.lifted {
		out.Lifted = append(out.Lifted, id)
	}
	m.mu.Unlock()
	n := len(out.Held) + len(out.Lifted)
	if n == 0 {
		return 0, nil
	}
	return n, spill.Save(dir, HeldSpillFile, out)
}

// RestoreSpilled takes back what a stop during a hold carried over, and
// reports how much it kept: the bans kept again as they were -- in the ban
// file at the next flush, in the table once writes are free (the loop's
// writeHeld) -- those already expired left out, and the lifts, out of the
// file at once and deleted once writes are free.  For the start, after
// Start.
func (m *Manager) RestoreSpilled(dir string) (int, error) {
	if m == nil {
		return 0, nil
	}
	var in spilledBans
	found, err := spill.Take(dir, HeldSpillFile, &in)
	if !found || err != nil {
		return 0, err
	}
	n := 0
	if len(in.Lifted) > 0 {
		m.setLifted(func(ids map[int64]bool) {
			for _, id := range in.Lifted {
				ids[id] = true
				n++
			}
		})
		m.reloadMirror()
	}
	now := time.Now().Unix()
	for _, s := range in.Held {
		if s.ExpiresAt != 0 && s.ExpiresAt <= now {
			continue
		}
		if m.hold(heldBan{
			ip: s.IP, ja4: s.JA4, source: s.Source, reason: s.Reason, bannedBy: s.BannedBy,
			action: s.Action, scope: s.Scope, bannedAt: s.BannedAt, expiresAt: s.ExpiresAt,
			announced: s.Announced,
		}) {
			n++
		}
	}
	if n > 0 {
		m.markDirty()
		m.requestFlush()
	}
	return n, nil
}

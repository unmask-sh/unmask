package ban

import (
	"context"
	"fmt"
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

// standingBan is the live ban on a key, from the kept bans or the mirror.
type standingBan struct {
	e          mirrorEntry
	reason     string
	haveReason bool // the mirror does not hold the reason; a kept ban does
}

// onKey finds the live ban on the key (ip, ja4, scope): a kept one first --
// it is the newer, and the file carries it ahead of the row -- then the
// mirror's.  A row lifted during a hold is not one.
func (m *Manager) onKey(ip, ja4, scope string, now int64) (standingBan, bool) {
	scope = effectiveScope(ip, ja4, scope)
	m.mu.Lock()
	for _, h := range m.held {
		if h.ip == ip && h.ja4 == ja4 && effectiveScope(h.ip, h.ja4, h.scope) == scope && (h.expiresAt == 0 || h.expiresAt > now) {
			m.mu.Unlock()
			return standingBan{e: mirrorEntry{ip: h.ip, ja4: h.ja4, scope: scope, source: h.source, action: h.action,
				bannedBy: h.bannedBy, bannedAt: h.bannedAt, expiresAt: h.expiresAt}, reason: h.reason, haveReason: true}, true
		}
	}
	m.mu.Unlock()
	lifted := m.liftedIDs()
	m.mirrorMu.RLock()
	defer m.mirrorMu.RUnlock()
	if m.mirror == nil {
		return standingBan{}, false
	}
	var list []mirrorEntry
	switch scope {
	case ScopeJA4Only:
		list = m.mirror.ja4[ja4]
	case ScopeIPOnly:
		if _, ok := parsePrefixKey(ip); ok {
			for i := range m.mirror.prefix {
				if e := m.mirror.prefix[i].e; e.ip == ip && e.live(now) && !lifted[e.id] {
					return standingBan{e: e}, true
				}
			}
			return standingBan{}, false
		}
		list = m.mirror.ip[ip]
	default:
		list = m.mirror.tuple[ip+"|"+ja4]
	}
	for _, e := range list {
		if e.ip == ip && e.ja4 == ja4 && e.scope == scope && e.live(now) && !lifted[e.id] {
			return standingBan{e: e}, true
		}
	}
	return standingBan{}, false
}

// settleAuto settles the automatic ban b against the live ban on its key,
// and reports whether there is anything to write.
//
//   - No live ban there (none, or one that has run out): b as it is.
//   - An operator's: nothing.  Their ban stays as they placed it, and the
//     client stays banned by it.  Counted (OperatorBansKept).
//   - An automatic one: the later of the two ends, and the stricter of the
//     two actions (actionRank); the source and the reason go with the
//     action -- b's when its action is the one kept, b's too when the two
//     are equally strict (the newer ban says why).  When that leaves the
//     ban as it stands -- the same source, action and end; a reason alone
//     is not worth a write of the file -- nothing is written, as for a
//     repeated trip, and it is counted as one (RepeatedTrips).
func (m *Manager) settleAuto(b *autoBan, now int64) bool {
	cur, ok := m.onKey(b.ip, b.ja4, b.scope, now)
	if !ok {
		return true
	}
	if isOperatorRow(cur.e.bannedBy, cur.e.source) {
		m.mu.Lock()
		m.operatorKept++
		m.mu.Unlock()
		return false
	}
	if !m.atLeastAsStrict(b.action, b.source, cur.e.action, cur.e.source) {
		b.source, b.action = cur.e.source, cur.e.action
		if cur.haveReason {
			b.reason = cur.reason
		} else if r, ok := m.storedReason(b.ip, b.ja4, b.scope); ok {
			b.reason = r
		}
	}
	b.expiresAt = laterEnd(cur.e.expiresAt, b.expiresAt)
	if b.source == cur.e.source && b.action == cur.e.action && b.expiresAt == cur.e.expiresAt {
		m.mu.Lock()
		m.repeatTrips++
		m.mu.Unlock()
		return false
	}
	return true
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

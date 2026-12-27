// audit log: append "who / when / what / how" entries to unmask_user_audit.
//
// What to log:
//   - login / logout / login_failed
//   - settings save (= per section)
//   - ban clear
//   - user create / delete / set_role / reset_password
//   - call Record() before/after each mutation handler
//
// detail is a JSON string.  The schema may differ per action (= free payload).
package user

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// AuditEntry: one record (= for the viewer UI).
type AuditEntry struct {
	ID       int64
	UserID   sql.NullInt64
	Username string
	Action   string
	Target   sql.NullString
	Detail   sql.NullString
	IP       sql.NullString // client IP; empty for pre-0024 rows and CLI callers
	At       string         // ISO8601-ish.  Driver-dependent (= easy to scan as string).
}

// auditWriteWait bounds the write of a row (Record).
const auditWriteWait = 10 * time.Second

// Record: append one audit entry.  Best-effort: the caller continues even on
// failure, which the daemon's log then says.
//
// The row is of something that has happened, so it does not depend on the
// client staying for the answer.  Written on the request's own context, a
// save whose connection was closed at once was made and left no row -- by
// accident, or by an admin who meant it.
//
// userID == 0 is anonymous (= login failure / bootstrap etc.).
func (r *Repository) Record(ctx context.Context, userID int64, username, action, target, detailJSON string) {
	// The name, the action and the target fit their columns (64, 64 and 128
	// characters): a failed login records the name it was sent, which a
	// client chooses, and SQLite kept 3 MB of it in a row the audit keeps
	// for good, while MariaDB refused the row outright.
	row := db.UserAudit{Username: auditField(username, 64), Action: auditField(action, 64), At: time.Now()}
	if userID > 0 {
		row.UserID = &userID
	}
	if target != "" {
		target = auditField(target, 128)
		row.Target = &target
	}
	if detailJSON != "" {
		row.Detail = &detailJSON
	}
	// Filled by the admin middleware, which already resolves the real client
	// address behind any proxy.  Absent for CLI / cron callers.
	if ip := ClientIPFromContext(ctx); ip != "" {
		row.IP = &ip
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditWriteWait)
	defer cancel()
	if row.Username == "" && userID > 0 {
		// The callers look the name up on the request's context, which may
		// have ended by then.
		if u, err := r.GetByID(wctx, userID); err == nil {
			row.Username = auditField(u.Username, 64)
		}
	}
	// While a schema update holds the write lock the row waits in memory,
	// with its time, and is written when the lock is free (held.go).
	if r.holdAudit(row) {
		return
	}
	// Omit At from the insert so the DB's CURRENT_TIMESTAMP default fires --
	// but we still set it above for safety; either way is fine.
	if err := r.DB.Gorm.WithContext(wctx).Create(&row).Error; err != nil {
		// Refused as held: the hold went up between the check above and the
		// write (a run this daemon has just started).  Kept like the rest.
		if errors.Is(err, db.ErrWritesHeld) {
			r.keepAudit(row)
			return
		}
		log.Printf("audit: the row of %q by %q was not written: %v", row.Action, row.Username, err)
	}
}

// PruneOldAudit deletes audit rows older than retentionDays.  retentionDays <= 0
// disables pruning (= keep forever).  Mirrors events.PruneOldEvents: the cutoff
// is computed in Go and bound as a time.Time so the "<" comparison stays portable
// across the mysql + glebarez/modernc drivers (no datetime() vs DATE_SUB branch).
// Without this the admin-action log grew unbounded.
//
// A settings snapshot stays: it is no record of the log's own but a copy an
// operator took by hand to come back to, and there is no other.
func (r *Repository) PruneOldAudit(ctx context.Context, retentionDays int) (int64, error) {
	if retentionDays <= 0 || r.DB == nil {
		return 0, nil
	}
	// .UTC(): `at` is stored UTC-at-rest; a host-local cutoff would skew the
	// retention boundary by the host TZ offset under the sqlite driver.
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)
	res, err := r.DB.ExecContext(ctx, `DELETE FROM unmask_user_audit WHERE at < ? AND action <> 'settings_snapshot'`, cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListAudit: paging for the viewer UI.  Newest first.  limit / offset paging.
// If userIDFilter > 0, restrict to that user.
func (r *Repository) ListAudit(ctx context.Context, limit, offset int, userIDFilter int64) ([]*AuditEntry, error) {
	if limit <= 0 || limit > 1000 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}
	q := `SELECT id, user_id, username, action, target, detail, ip, at
	      FROM unmask_user_audit`
	args := []any{}
	if userIDFilter > 0 {
		q += ` WHERE user_id = ?`
		args = append(args, userIDFilter)
	}
	q += ` ORDER BY at DESC, id DESC LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := r.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*AuditEntry{}
	for rows.Next() {
		var e AuditEntry
		var atRaw any
		if err := rows.Scan(&e.ID, &e.UserID, &e.Username, &e.Action, &e.Target, &e.Detail, &e.IP, &atRaw); err != nil {
			return nil, err
		}
		e.At = formatAt(atRaw)
		out = append(out, &e)
	}
	return out, rows.Err()
}

// CountAudit: row count for the same filter ListAudit uses, so callers can
// build a numbered pager (= "1-50 of 697").  Cheap on unmask_user_audit
// because the table stays compact (~10^3 rows in practice); large append-
// only logs (= unmask_event) should use seek pagination instead.
func (r *Repository) CountAudit(ctx context.Context, userIDFilter int64) (int, error) {
	q := `SELECT COUNT(*) FROM unmask_user_audit`
	args := []any{}
	if userIDFilter > 0 {
		q += ` WHERE user_id = ?`
		args = append(args, userIDFilter)
	}
	var n int
	if err := r.DB.QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// GetAuditByID fetches a single audit row.  Returns (nil, nil) if not found.
// Used by the audit restore handler to retrieve the `before` snapshot.
func (r *Repository) GetAuditByID(ctx context.Context, id int64) (*AuditEntry, error) {
	row := r.DB.QueryRowContext(ctx,
		`SELECT id, user_id, username, action, target, detail, ip, at
		 FROM unmask_user_audit WHERE id = ?`, id)
	var e AuditEntry
	var atRaw any
	if err := row.Scan(&e.ID, &e.UserID, &e.Username, &e.Action, &e.Target, &e.Detail, &e.IP, &atRaw); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	e.At = formatAt(atRaw)
	return &e, nil
}

// formatAt: drivers return the timestamp as time.Time / string / []byte; absorb.
// modernc.org/sqlite (= pure-Go) returns DATETIME columns as time.Time, so we
// stringify with a stable ISO-ish layout that matches what the MariaDB driver
// would hand back as a string (= "2026-05-19 10:53:09").
func formatAt(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case []byte:
		return string(x)
	case time.Time:
		return x.Format("2006-01-02 15:04:05")
	default:
		return ""
	}
}

// auditField: s as valid UTF-8, cut to at most n characters with an
// ellipsis as the last one when it was longer.
func auditField(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

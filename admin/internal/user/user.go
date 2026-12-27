// Package user: internal user management (= local DB).
//
// Three-tier role hierarchy (= zabbix-style):
//   - superadmin : user management + every feature
//   - admin      : every setting + ban operations.  cannot manage users
//   - viewer     : read-only
//
// Passwords are hashed with argon2id (= memory-hard, PHC string format).
// OWASP 2024 baseline parameters: m=64MiB, t=2, p=1.
//
// Authentication flow:
//  1. Login form receives username + password.
//  2. CheckPassword(stored, plain) runs argon2id verification.
//  3. On success, issue a session cookie (= cookies pkg) with user_id +
//     role in the payload.
package user

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

const (
	RoleSuperadmin = "superadmin"
	RoleAdmin      = "admin"
	RoleViewer     = "viewer"
)

// IsValidRole: validate a role string coming from yml / form / cli.
func IsValidRole(r string) bool {
	return r == RoleSuperadmin || r == RoleAdmin || r == RoleViewer
}

// CanManageUsers: superadmin only.
func CanManageUsers(role string) bool { return role == RoleSuperadmin }

// CanWrite: whether the role can mutate (= save settings / clear bans / etc.).
// superadmin / admin only.  viewer can only GET.
func CanWrite(role string) bool { return role == RoleSuperadmin || role == RoleAdmin }

// CanReadAudit: whether the role can view other people's audit log.
// admin and above.  viewer cannot.  editor is gone (= merged into admin).
func CanReadAudit(role string) bool { return role == RoleSuperadmin || role == RoleAdmin }

// User: one row of unmask_user.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
	Role         string
	// Email: optional.  Destination for notifications / password reset.
	Email sql.NullString
	// AlertOptOut: 1 means don't deliver alert mail.  default 0.
	AlertOptOut bool
	// Disabled: 1 suspends the account — sign-in refused, sessions cut on the
	// next request, alert mail skipped — while the row (role, email, history)
	// is kept for re-enabling.  The deletion-free way to lock someone out.
	Disabled bool
	// PasswordLocked: 1 keeps the account from changing its own password --
	// the profile page's form and the forgot-password link leave it alone --
	// so a login shared by a team stays as the administrator set it.  The
	// users page (and the CLI) still set the password, and a setup link an
	// administrator sends still works.
	PasswordLocked bool
	// SessionGen: the account's session generation (migration 0046), the
	// number a session cookie carried until SessionStamp took its place.
	// Nothing compares it now, and it is still advanced wherever the
	// account's sessions end (endSessionsColumns): a release from before the
	// stamp (0.1.61 and earlier) checks its cookies against it, so after a
	// downgrade a session ended while this release ran stays ended.
	SessionGen int64
	// SessionStamp: a random value (sessionStampBytes, as hex) every session
	// cookie of the account carries and is refused without (migration 0056).
	// SetPassword, a suspension and signing out draw a new one, so each of
	// them ends every session the account has, on every device.  Random
	// where the generation was a count: an account with the same id in
	// another database has a stamp of its own, so a daemon whose
	// admin_secret signs another database's sessions too does not take them
	// as its own account's.  "" for an account from before the migration
	// until a session is issued for it (EnsureSessionStamp).
	SessionStamp string
	// ResetToken / ResetTokenExpiresAt: for the password reset link.  Expires is unix-sec.
	ResetToken          sql.NullString
	ResetTokenExpiresAt sql.NullInt64
	CreatedAt           time.Time
	LastLogin           sql.NullTime
	// UILang: the language this account last saw the admin in ("" before
	// its first visit) -- what its alert mail is written in.
	UILang string
}

// HasResetLink reports whether the account holds a link that sets its
// password and is still good at now (UserByResetLink finds it by one).
func (u *User) HasResetLink(now time.Time) bool {
	return u.ResetToken.Valid && u.ResetToken.String != "" &&
		u.ResetTokenExpiresAt.Valid && u.ResetTokenExpiresAt.Int64 >= now.Unix()
}

// GetsAlerts reports whether alert mail goes to the account: AlertRecipients'
// condition, for the pages that show it.
func (u *User) GetsAlerts() bool {
	return MailsAlerts(u.Role) && !u.Disabled && !u.AlertOptOut && u.Email.Valid && strings.TrimSpace(u.Email.String) != ""
}

// MailsAlerts reports whether accounts with role are sent alert mail at all:
// a viewer is not, whatever its opt-out says.
func MailsAlerts(role string) bool { return role == RoleSuperadmin || role == RoleAdmin }

// ErrNotFound: user not found.  Also used for "auth failed" so that the
// caller can treat "username doesn't exist" vs "wrong password"
// identically to avoid a timing leak.
var ErrNotFound = errors.New("user not found")

// ErrUsernameTaken: clash with an existing username.
var ErrUsernameTaken = errors.New("username already taken")

// ErrEmailTaken: the email address belongs to another account (uk_user_email).
var ErrEmailTaken = errors.New("email address already in use by another account")

// ErrLastSuperadmin: returned when trying to delete / demote a
// superadmin while they are the only one.  Prevents "delete yourself
// and end up with zero users."
var ErrLastSuperadmin = errors.New("cannot remove the last superadmin")

// ErrSessionsEnded: EnsureSessionStamp found the account changed since the
// caller read it -- another password, or suspended.  No session is issued
// on what the caller read; signing in again reads the account anew.
var ErrSessionsEnded = errors.New("the account changed while its session was being issued")

// sessionStampBytes: a session stamp is 128 random bits, written as 32
// lowercase hex digits.
const sessionStampBytes = 16

// newSessionStamp draws a session stamp (User.SessionStamp).
func newSessionStamp() (string, error) {
	b := make([]byte, sessionStampBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// IsSessionStamp reports whether s has the form newSessionStamp gives a
// stamp: 32 lowercase hex digits.  "" is not one.
func IsSessionStamp(s string) bool {
	if len(s) != 2*sessionStampBytes {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// endSessionsColumns adds to values, an update of one account's row, what
// ends every session the account holds: a new stamp, which a cookie of this
// release must carry, and the next generation, which is what a release from
// before the stamp checks (see User.SessionGen).
func endSessionsColumns(values map[string]any) (map[string]any, error) {
	stamp, err := newSessionStamp()
	if err != nil {
		return nil, err
	}
	values["session_stamp"] = stamp
	values["session_gen"] = gorm.Expr("session_gen + 1")
	return values, nil
}

// endResetLink adds to values, an update of one account's row, what ends the
// link the account was last mailed to set its password with (reset_token): a
// reset's, good for an hour, or an administrator's invitation, for three
// days.  Until it is used the link is worth the account, so it ends with
// what it was sent for: when the password is set in any other way, when the
// address it was mailed to is no longer the account's, when the account is
// suspended, and when it is kept from changing its own password.  Signing
// out does not end it: nothing about the account has changed, and its owner
// may be waiting for that mail.
func endResetLink(values map[string]any) map[string]any {
	values["reset_token"], values["reset_token_expires_at"] = nil, nil
	return values
}

// otherAddress reports whether two e-mail addresses are different ones;
// capitals and spaces around them are not a difference.
func otherAddress(a, b string) bool {
	return !strings.EqualFold(strings.TrimSpace(a), strings.TrimSpace(b))
}

// argon2id parameters (= OWASP 2024 baseline).  Memory is the dominant cost
// factor for an attacker with a GPU farm, so push memory before iterations.
const (
	argon2Memory  uint32 = 64 * 1024 // 64 MiB
	argon2Time    uint32 = 2
	argon2Threads uint8  = 1
	argon2KeyLen  uint32 = 32
	argon2SaltLen        = 16
	// MaxPasswordLen: argon2 itself has no length limit, but a multi-MB
	// password input would force the host to hash megabytes per login attempt.
	// 1 KiB is well over any realistic passphrase.
	MaxPasswordLen = 1024
)

// Every argon2id run holds argon2Memory (64 MiB) for as long as it computes,
// and nothing else bounds how many run at once: the login lockout counts a
// failure only after its hash has been checked, so a burst of parallel login
// POSTs from one address had the daemon allocate the burst's size times
// 64 MiB (a few dozen requests was gigabytes).  The runs share hashSlots
// instead -- a few at once, which is all a login endpoint ever needs -- and a
// caller that gets no slot within hashWait is told ErrBusy without having
// spent the memory.
var hashSlots = make(chan struct{}, hashParallelism())

// hashWait bounds how long a caller waits for a slot.  A variable so a test
// can shorten it.
var hashWait = 10 * time.Second

// ErrBusy: every hashing slot stayed taken for hashWait.  The password was
// NOT checked, so the caller answers "try again shortly", not "wrong
// password" -- and does not count the attempt as a failure.
var ErrBusy = errors.New("password hashing is busy; try again shortly")

// hashParallelism: how many argon2id runs may be in flight at once.  Four at
// most (= 256 MiB), fewer on a box with fewer cores -- each run is single-
// threaded (argon2Threads), so more slots than cores only adds memory.
func hashParallelism() int {
	n := runtime.NumCPU()
	if n > 4 {
		n = 4
	}
	if n < 1 {
		n = 1
	}
	return n
}

// acquireHashSlot takes a slot, waiting up to hashWait for one.  Pair with
// releaseHashSlot.
func acquireHashSlot() error {
	timer := time.NewTimer(hashWait)
	defer timer.Stop()
	select {
	case hashSlots <- struct{}{}:
		return nil
	case <-timer.C:
		return ErrBusy
	}
}

func releaseHashSlot() { <-hashSlots }

// argon2Key is the key derivation the hashing and the check run under a slot.
// A variable so a test can stand in for it and watch how many run at once.
var argon2Key = argon2.IDKey

// MinPasswordLen is the minimum length for a new admin password.  Shared by the
// setup wizard and the `user` CLI so the CLI (which can create the first
// superadmin) cannot mint a weaker account than the wizard allows.
const MinPasswordLen = 8

// ValidatePassword enforces the length policy for a NEW password (not the verify
// path -- an existing short password must still authenticate).
func ValidatePassword(plain string) error {
	if len(plain) < MinPasswordLen {
		return fmt.Errorf("password must be at least %d characters", MinPasswordLen)
	}
	if len(plain) > MaxPasswordLen {
		return fmt.Errorf("password too long (max %d bytes)", MaxPasswordLen)
	}
	return nil
}

// HashPassword: hash with argon2id and return a PHC string
// (= `$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).  Reject empty /
// pathologically long inputs.
func HashPassword(plain string) (string, error) {
	if plain == "" {
		return "", errors.New("password is empty")
	}
	if len(plain) > MaxPasswordLen {
		return "", fmt.Errorf("password too long (max %d bytes)", MaxPasswordLen)
	}
	salt := make([]byte, argon2SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	if err := acquireHashSlot(); err != nil {
		return "", err
	}
	defer releaseHashSlot()
	key := argon2Key([]byte(plain), salt, argon2Time, argon2Memory, argon2Threads, argon2KeyLen)
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, argon2Memory, argon2Time, argon2Threads,
		enc(salt), enc(key)), nil
}

// CheckPassword: verify against an argon2id PHC string.  Returns nil on match,
// ErrBusy when no hashing slot came free in time (the password was not
// checked), any other error on a mismatch.
func CheckPassword(hash, plain string) error {
	if err := acquireHashSlot(); err != nil {
		return err
	}
	defer releaseHashSlot()
	return checkArgon2id(hash, plain)
}

// NeedsRehash reports whether a stored argon2id PHC hash was produced with cost
// parameters that differ from the current HashPassword defaults, so a
// successful login can transparently re-hash at the stronger cost (AUTH-6).  An
// unparseable or non-argon2id string also returns true, upgrading a legacy
// format on next login.
func NeedsRehash(encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return true
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return true
	}
	return m != argon2Memory || t != argon2Time || p != argon2Threads
}

// errBadHash: parse failure or argon2id mismatch.  Returned as a single value
// to avoid leaking which step failed (= argon2 verify is constant-time, so
// don't unmask the failure mode either).
var errBadHash = errors.New("password mismatch")

func checkArgon2id(encoded, plain string) error {
	parts := strings.Split(encoded, "$")
	// PHC format: "" / argon2id / v=N / m=...,t=...,p=... / salt / hash
	if len(parts) != 6 || parts[1] != "argon2id" {
		return errBadHash
	}
	var version int
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return errBadHash
	}
	var memory, time uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &time, &threads); err != nil {
		return errBadHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return errBadHash
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return errBadHash
	}
	keyLen := uint32(len(expected))
	if keyLen == 0 {
		return errBadHash
	}
	actual := argon2Key([]byte(plain), salt, time, memory, threads, keyLen)
	if subtle.ConstantTimeCompare(expected, actual) != 1 {
		return errBadHash
	}
	return nil
}

// dummyHash is a real argon2id hash (same params as HashPassword) computed once
// at startup.  DummyCheckPassword verifies against it so a login for a
// non-existent username spends the same CPU as a real one -- no username
// enumeration via response timing.
var dummyHash, _ = HashPassword("unmask-login-timing-equalizer")

// DummyCheckPassword runs a verify against the fixed dummy hash and discards the
// result.  Call it on the user-not-found login path to match the cost of a real
// CheckPassword.  It waits for a hashing slot like the real check and returns
// ErrBusy the same way, so a busy daemon answers the two paths alike; nil
// otherwise.
func DummyCheckPassword(plain string) error {
	if err := CheckPassword(dummyHash, plain); errors.Is(err, ErrBusy) {
		return err
	}
	return nil
}

// Repository: thin CRUD wrapper for the unmask_user table.
type Repository struct {
	DB *db.DB
	// held: audit rows and sign-in times kept while a schema update holds
	// the database's write lock (held.go).
	held heldWrites
}

func New(d *db.DB) *Repository { return &Repository{DB: d} }

// Count: number of registered users.  Used by bootstrap to decide
// "if there are no users, seed one."
func (r *Repository) Count(ctx context.Context) (int, error) {
	var n int
	err := r.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM unmask_user`).Scan(&n)
	return n, err
}

// Superadmins: how many accounts can administer the install -- a suspended
// one cannot, nor can an admin or a viewer.
func (r *Repository) Superadmins(ctx context.Context) (int, error) {
	var n int
	err := r.DB.QueryRowContext(ctx, `SELECT COUNT(*) FROM unmask_user WHERE role = ? AND disabled = 0`, RoleSuperadmin).Scan(&n)
	return n, err
}

// Create: a new user.  Pass plaintext for password.  Hashing happens here.
// Clash with an existing username -> ErrUsernameTaken.
func (r *Repository) Create(ctx context.Context, username, plainPassword, role string) (*User, error) {
	hash, err := HashPassword(plainPassword)
	if err != nil {
		return nil, err
	}
	return r.CreateWithHash(ctx, username, hash, role)
}

// CreateWithHash is Create but takes an already-argon2id-hashed password (PHC
// string) instead of plaintext.  The setup wizard hashes the operator password
// the moment it is entered and never keeps the plaintext (AUTH-7), so install
// commits the stored hash directly.
func (r *Repository) CreateWithHash(ctx context.Context, username, passwordHash, role string) (*User, error) {
	return r.createRow(ctx, username, passwordHash, role, "", false)
}

// createRow inserts the account, with its email address and alert opt-out
// when it has them: one statement, so an address another account holds
// refuses the whole account rather than its second half.
func (r *Repository) createRow(ctx context.Context, username, passwordHash, role, email string, alertOptOut bool) (*User, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		return nil, errors.New("username is empty")
	}
	if !IsValidRole(role) {
		return nil, fmt.Errorf("invalid role: %q", role)
	}
	if passwordHash == "" {
		return nil, errors.New("password hash is empty")
	}
	// A new account has its stamp from the start; only the rows from before
	// migration 0056 wait for their first session to get one.
	stamp, err := newSessionStamp()
	if err != nil {
		return nil, err
	}
	row := db.User{Username: username, PasswordHash: passwordHash, Role: role, SessionStamp: stamp, CreatedAt: time.Now()}
	cols := []string{"Username", "PasswordHash", "Role", "SessionStamp"}
	if email = strings.TrimSpace(email); email != "" {
		row.Email = &email
		cols = append(cols, "Email")
	}
	if alertOptOut {
		row.AlertOptOut = 1
		cols = append(cols, "AlertOptOut")
	}
	if err := r.DB.Gorm.WithContext(ctx).Select(cols).Create(&row).Error; err != nil {
		return nil, takenErr(err)
	}
	return r.GetByUsername(ctx, username)
}

// takenErr says what a write to unmask_user was refused for when another
// account holds it: ErrEmailTaken or ErrUsernameTaken; any other error, and
// nil, as it is.  Both SQLite and MariaDB produce driver-specific UNIQUE
// violation messages, so do a coarse string check: which constraint it was
// is in the message too (SQLite names the column, MariaDB the index).
func takenErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	if strings.Contains(msg, "UNIQUE constraint") || strings.Contains(msg, "Duplicate entry") {
		if strings.Contains(msg, "unmask_user.email") || strings.Contains(msg, "uk_user_email") {
			return ErrEmailTaken
		}
		return ErrUsernameTaken
	}
	return err
}

// GetByUsername: primary lookup used during authentication.
func (r *Repository) GetByUsername(ctx context.Context, username string) (*User, error) {
	row := r.DB.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, email, alert_opt_out, disabled, password_locked, reset_token, reset_token_expires_at, created_at, last_login, ui_lang, session_gen, session_stamp
		 FROM unmask_user WHERE username = ?`, username)
	return scanUser(row)
}

// GetByID: load the user from the session cookie payload (= user_id).
func (r *Repository) GetByID(ctx context.Context, id int64) (*User, error) {
	row := r.DB.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, email, alert_opt_out, disabled, password_locked, reset_token, reset_token_expires_at, created_at, last_login, ui_lang, session_gen, session_stamp
		 FROM unmask_user WHERE id = ?`, id)
	return scanUser(row)
}

// List: for the superadmin user-management UI.  Ascending by username.
func (r *Repository) List(ctx context.Context) ([]*User, error) {
	rows, err := r.DB.QueryContext(ctx,
		`SELECT id, username, password_hash, role, email, alert_opt_out, disabled, password_locked, reset_token, reset_token_expires_at, created_at, last_login, ui_lang, session_gen, session_stamp
		 FROM unmask_user ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// SetPassword: password reset.  Shared by CLI / admin UI.  Ends the
// account's sessions in the same statement (a new session stamp), so every
// session the account holds -- on every device, however long its cookie had
// left -- ends with the old password; the one that made the change gets a
// fresh cookie from its handler.  A link mailed to set the password ends
// with it too (endResetLink).  Done here rather than at the callers so no
// path that sets a password (profile page, users page, reset link, CLI) can
// forget to.
func (r *Repository) SetPassword(ctx context.Context, userID int64, plainPassword string) error {
	return r.setPassword(r.DB.Gorm.WithContext(ctx).Where("id = ?", userID), plainPassword)
}

// setPassword writes plainPassword to the one account row finds; ErrNotFound
// when it finds none.
func (r *Repository) setPassword(row *gorm.DB, plainPassword string) error {
	hash, err := HashPassword(plainPassword)
	if err != nil {
		return err
	}
	values, err := endSessionsColumns(endResetLink(map[string]any{"password_hash": hash}))
	if err != nil {
		return err
	}
	res := row.Model(&db.User{}).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// EndSessions ends every session the account holds, on every device, and
// changes nothing else: it draws the account a new session stamp, which
// every cookie issued before it does not carry (AuthMiddleware compares the
// two).  What a logout does -- the cookie the browser drops could have been
// copied, and the account's other devices end with it, which is the intent
// of "log out".
func (r *Repository) EndSessions(ctx context.Context, userID int64) error {
	values, err := endSessionsColumns(map[string]any{})
	if err != nil {
		return err
	}
	res := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// EnsureSessionStamp returns the stamp a session of u is issued under: u's
// own, or for an account from before migration 0056, which has none, one
// drawn and stored now.  u is the account as the caller read it, the row
// whose password hash the sign-in has just checked.
//
// The drawn stamp is stored only where the row still has none, and the row
// is then read back for the stamp it holds: of two sessions issued at once,
// the stamp stored first is the one both carry, and the other draw is
// dropped.  A stamp the row was given since the caller read it can also be
// the one that ended its sessions (a password change, a suspension), and a
// session issued under it would outlive that end; so the row read back must
// still have the password hash the caller checked and be enabled, or the
// answer is ErrSessionsEnded and no session is issued.  Call it before
// anything rewrites the hash on the caller's behalf (RehashPassword).
func (r *Repository) EnsureSessionStamp(ctx context.Context, u *User) (string, error) {
	if u.SessionStamp != "" {
		return u.SessionStamp, nil
	}
	stamp, err := newSessionStamp()
	if err != nil {
		return "", err
	}
	if err := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).
		Where("id = ? AND session_stamp = ?", u.ID, "").
		Update("session_stamp", stamp).Error; err != nil {
		return "", err
	}
	cur, err := r.GetByID(ctx, u.ID)
	if err != nil {
		return "", err
	}
	if cur.SessionStamp == "" || cur.PasswordHash != u.PasswordHash || cur.Disabled {
		return "", ErrSessionsEnded
	}
	u.SessionStamp = cur.SessionStamp
	return cur.SessionStamp, nil
}

// RehashPassword stores the SAME password under the current cost parameters
// (the transparent upgrade a successful login does, NeedsRehash).  Unlike
// SetPassword it leaves the session stamp alone: the password did not
// change, so the account's sessions elsewhere have no reason to end -- and
// the login that triggered it is about to issue a cookie under the stamp it
// just read.
func (r *Repository) RehashPassword(ctx context.Context, userID int64, plainPassword string) error {
	hash, err := HashPassword(plainPassword)
	if err != nil {
		return err
	}
	res := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).
		Update("password_hash", hash)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// guardedChange makes a change to userID that may take an enabled superadmin
// away -- a demotion, a suspension, a removal -- as one unit with the check
// that it is not the last: guard says, of the account as it is, whether the
// change would take one away, and change makes it.
//
// The check and the change used to be two steps (count the others, then
// write), and two such changes at the same moment each counted the other's
// account as the superadmin that would remain: with two superadmins, one
// request removing the first and one demoting the second both passed, and
// the install was left with nobody able to administer it.  Here every such
// change first takes a lock the others wait on, then reads and writes
// inside it.  On MariaDB the lock is on the rows of the enabled
// superadmins, which a change of this kind is about by definition.  SQLite
// has one writer at a time, and a transaction that starts by reading may
// find, when it comes to write, that another wrote in between; so it starts
// with a write that changes nothing, which takes its turn before it reads.
func (r *Repository) guardedChange(ctx context.Context, userID int64, guard func(role string, disabled bool) bool, change func(tx *gorm.DB) error) error {
	return r.DB.Gorm.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if r.DB.Driver == db.DriverMariaDB {
			var ids []int64
			if err := tx.Raw(`SELECT id FROM unmask_user WHERE role = ? AND disabled = 0 FOR UPDATE`, RoleSuperadmin).Scan(&ids).Error; err != nil {
				return err
			}
		} else if err := tx.Exec(`UPDATE unmask_user SET id = id WHERE id = ?`, userID).Error; err != nil {
			return err
		}
		var cur []struct {
			Role     string
			Disabled int
		}
		if err := tx.Raw(`SELECT role, disabled FROM unmask_user WHERE id = ?`, userID).Scan(&cur).Error; err != nil {
			return err
		}
		if len(cur) == 0 {
			return ErrNotFound
		}
		if guard(cur[0].Role, cur[0].Disabled != 0) {
			// The others that are enabled: a disabled superadmin cannot
			// administer anything, so it does not keep the guard satisfied.
			var n int64
			if err := tx.Raw(`SELECT COUNT(*) FROM unmask_user WHERE role = ? AND disabled = 0 AND id <> ?`, RoleSuperadmin, userID).Scan(&n).Error; err != nil {
				return err
			}
			if n == 0 {
				return ErrLastSuperadmin
			}
		}
		return change(tx)
	})
}

// SetRole: superadmin changes a role.  Prevent "demote the last superadmin."
func (r *Repository) SetRole(ctx context.Context, userID int64, newRole string) error {
	if !IsValidRole(newRole) {
		return fmt.Errorf("invalid role: %q", newRole)
	}
	return r.guardedChange(ctx, userID,
		func(role string, _ bool) bool { return role == RoleSuperadmin && newRole != RoleSuperadmin },
		func(tx *gorm.DB) error {
			return tx.Model(&db.User{}).Where("id = ?", userID).Update("role", newRole).Error
		})
}

// SetDisabled: suspend or restore an account.  Suspending the last enabled
// superadmin is refused — it would leave nobody able to administer the
// install (the same lock-out the delete / demote guards exist for).
func (r *Repository) SetDisabled(ctx context.Context, userID int64, disabled bool) error {
	return r.guardedChange(ctx, userID,
		func(role string, _ bool) bool { return disabled && role == RoleSuperadmin },
		func(tx *gorm.DB) error {
			values := map[string]any{"disabled": 0}
			if disabled {
				// Suspension also ends the account's sessions: the middleware
				// already turns a suspended account away on its next request, and
				// this keeps the cookies it held from coming back to life when the
				// account is re-enabled -- re-enabling means signing in again.
				// A link mailed to set its password ends as well.
				var err error
				if values, err = endSessionsColumns(endResetLink(map[string]any{"disabled": 1})); err != nil {
					return err
				}
			}
			return tx.Model(&db.User{}).Where("id = ?", userID).Updates(values).Error
		})
}

// Delete: remove the user.  The last superadmin cannot be removed.
func (r *Repository) Delete(ctx context.Context, userID int64) error {
	return r.guardedChange(ctx, userID,
		func(role string, _ bool) bool { return role == RoleSuperadmin },
		func(tx *gorm.DB) error {
			return tx.Where("id = ?", userID).Delete(&db.User{}).Error
		})
}

// TouchLastLogin: update last_login on successful authentication.
// best-effort (= login itself succeeds even if this fails).
func (r *Repository) TouchLastLogin(ctx context.Context, userID int64) {
	now := time.Now()
	if r.holdLogin(userID, now) {
		return
	}
	if err := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).
		Update("last_login", now).Error; errors.Is(err, db.ErrWritesHeld) {
		r.keepLogin(userID, now) // the hold went up between the check and the write
	}
}

// scanUser: scanner that handles both QueryRow / Rows.  Includes
// email/alert_opt_out/reset_*.
func scanUser(r interface {
	Scan(...any) error
}) (*User, error) {
	var u User
	var optOut, disabled, locked int64
	err := r.Scan(&u.ID, &u.Username, &u.PasswordHash, &u.Role, &u.Email, &optOut, &disabled, &locked, &u.ResetToken, &u.ResetTokenExpiresAt, &u.CreatedAt, &u.LastLogin, &u.UILang, &u.SessionGen, &u.SessionStamp)
	if err == sql.ErrNoRows {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	u.AlertOptOut = optOut != 0
	u.Disabled = disabled != 0
	u.PasswordLocked = locked != 0
	return &u, nil
}

// SetPasswordLocked: an administrator keeps the account from changing its
// own password (locked = true), or lets it again.  The flag is read where
// the account would change it -- the profile page and the forgot-password
// flow -- not here; SetPassword stays open to the users page and the CLI.
// Locking ends a link the account was mailed before (endResetLink); one an
// administrator sends to the locked account works.
func (r *Repository) SetPasswordLocked(ctx context.Context, userID int64, locked bool) error {
	values := map[string]any{"password_locked": 0}
	if locked {
		values = endResetLink(map[string]any{"password_locked": 1})
	}
	res := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).Updates(values)
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		// Also the no-op case (the value already held): confirm the row is
		// there, since GORM reports no rows for both.
		if _, err := r.GetByID(ctx, userID); err != nil {
			return err
		}
	}
	return nil
}

// profileColumns is an account's e-mail address ("" for none) and alert
// setting as an update of its row stores them.
func profileColumns(email string, alertOptOut bool) map[string]any {
	var emailVal any
	if email = strings.TrimSpace(email); email != "" {
		emailVal = email
	}
	optOut := 0
	if alertOptOut {
		optOut = 1
	}
	return map[string]any{"email": emailVal, "alert_opt_out": optOut}
}

// SetProfile: superadmin updates a user's email + alert_opt_out.  Also
// invoked when a user updates their own profile page.  Another address ends
// a link mailed to the one before (endResetLink).
//
// The account is read first, for that and to say when there is none: the
// number of rows the UPDATE reports does not.  MariaDB counts the rows it
// changed, SQLite those it matched, so on MariaDB a profile saved as it was
// is no row at all.
func (r *Repository) SetProfile(ctx context.Context, userID int64, email string, alertOptOut bool) error {
	cur, err := r.GetByID(ctx, userID)
	if err != nil {
		return err
	}
	values := profileColumns(email, alertOptOut)
	if otherAddress(cur.Email.String, email) {
		values = endResetLink(values)
	}
	return takenErr(r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).Updates(values).Error)
}

// AccountEdit is one save of the users page's edit form: every field it
// holds, as it is to be stored.
type AccountEdit struct {
	Role           string
	Email          string // "" for none
	AlertOptOut    bool
	PasswordLocked bool
	// NewPassword: "" keeps the password the account has.
	NewPassword string
}

// Update stores one save of the users page's edit form and returns what
// those fields held before (never a password).  All of it or nothing: the
// form has one button, and a role stored beside an address that was refused
// would leave an account changed by a save the page says has failed.  A new
// password ends the account's sessions, as SetPassword does, and a new
// password, another address or the lock ends a link mailed before.
// ErrLastSuperadmin when the role would leave nobody to administer the
// install, ErrEmailTaken for another account's address.
func (r *Repository) Update(ctx context.Context, userID int64, e AccountEdit) (was AccountEdit, err error) {
	if !IsValidRole(e.Role) {
		return was, fmt.Errorf("invalid role: %q", e.Role)
	}
	locked := 0
	if e.PasswordLocked {
		locked = 1
	}
	values := profileColumns(e.Email, e.AlertOptOut)
	values["role"], values["password_locked"] = e.Role, locked
	if e.NewPassword != "" {
		// Before the transaction: hashing is slow on purpose, and SQLite's
		// one writer would stand still for it.
		hash, err := HashPassword(e.NewPassword)
		if err != nil {
			return was, err
		}
		values["password_hash"] = hash
		if values, err = endSessionsColumns(values); err != nil {
			return was, err
		}
	}
	err = r.guardedChange(ctx, userID,
		func(role string, _ bool) bool { return role == RoleSuperadmin && e.Role != RoleSuperadmin },
		func(tx *gorm.DB) error {
			var row db.User
			if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&row, userID).Error; err != nil {
				return err
			}
			was = AccountEdit{Role: row.Role, AlertOptOut: row.AlertOptOut != 0, PasswordLocked: row.PasswordLocked != 0}
			if row.Email != nil {
				was.Email = *row.Email
			}
			// The lock only when this save sets it: an administrator can send
			// a link to an account that is locked already.
			if e.NewPassword != "" || otherAddress(was.Email, e.Email) || (e.PasswordLocked && !was.PasswordLocked) {
				values = endResetLink(values)
			}
			return takenErr(tx.Model(&db.User{}).Where("id = ?", userID).Updates(values).Error)
		})
	return was, err
}

// CreateWithProfile: create a new user including email + alert_opt_out, as
// one row or not at all.  The account used to be created first and its
// profile set after: an address another account already held failed the
// second step and left the first -- an account without the address, under a
// name the operator's next attempt was then told is taken.
func (r *Repository) CreateWithProfile(ctx context.Context, username, plainPassword, role, email string, alertOptOut bool) (*User, error) {
	hash, err := HashPassword(plainPassword)
	if err != nil {
		return nil, err
	}
	return r.createRow(ctx, username, hash, role, email, alertOptOut)
}

// resetTokenHash: what the reset_token column holds for a token -- its
// SHA-256, hex.  The token itself goes out in a mail and sits in the
// reader's browser history; until 0.1.53 the column held it in the clear,
// so a copy of the database (a backup, a read of the users table) carried
// every outstanding reset and setup link and could set those accounts'
// passwords.  The hash cannot be turned back into the token, and a guess
// has 256 bits to cover.  "" stays "" (= no token).
func resetTokenHash(token string) string {
	if token == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// IssueResetToken persists the hash of token (resetTokenHash) for the
// account, expiring after ttlSec.  Overwrites any existing token (= the
// previous reset's token becomes invalid).
func (r *Repository) IssueResetToken(ctx context.Context, userID int64, token string, ttlSec int64) error {
	expires := time.Now().Unix() + ttlSec
	res := r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).
		Updates(map[string]any{"reset_token": resetTokenHash(token), "reset_token_expires_at": expires})
	if res.Error != nil {
		return res.Error
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

// UserByResetLink: the account whose link carries token, as long as the link
// is good (the token's hash is an account's, unexpired).  Expired /
// mismatched token / user not found all return ErrNotFound.  It leaves the
// link as it is: SetPasswordByResetLink spends it.
func (r *Repository) UserByResetLink(ctx context.Context, token string) (*User, error) {
	if token == "" {
		return nil, ErrNotFound
	}
	row := r.DB.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, email, alert_opt_out, disabled, password_locked, reset_token, reset_token_expires_at, created_at, last_login, ui_lang, session_gen, session_stamp
		 FROM unmask_user WHERE reset_token = ?`, resetTokenHash(token))
	u, err := scanUser(row)
	if err != nil {
		return nil, err
	}
	if !u.HasResetLink(time.Now()) {
		// Expired.  Wipe the token and fail.
		_ = clearResetToken(ctx, r, u.ID)
		return nil, ErrNotFound
	}
	return u, nil
}

// SetPasswordByResetLink sets the password of the account userID, which holds
// the link carrying token (UserByResetLink), and spends the link: what
// SetPassword writes, in one statement that finds the row by the token too.
// So a link sets one password -- of two redeemed at the same moment the
// second finds no row, ErrNotFound -- and a write the database did not take
// leaves it good for the next try.  It used to be spent first, and the page
// that said "try again in a moment" had nothing left to try with.
func (r *Repository) SetPasswordByResetLink(ctx context.Context, userID int64, token, plainPassword string) error {
	if token == "" {
		return ErrNotFound
	}
	return r.setPassword(r.DB.Gorm.WithContext(ctx).Where("id = ? AND reset_token = ?", userID, resetTokenHash(token)), plainPassword)
}

// clearResetToken nulls out reset_token + reset_token_expires_at in one update.
func clearResetToken(ctx context.Context, r *Repository, userID int64) error {
	return r.DB.Gorm.WithContext(ctx).Model(&db.User{}).Where("id = ?", userID).
		Updates(map[string]any{"reset_token": nil, "reset_token_expires_at": nil}).Error
}

// GetByEmail: for forgot-password, look up by email instead of username.
// The case of the letters does not count, on either database: a phone's
// keyboard writes the first one large.  Two accounts can differ in nothing
// else on SQLite, so the address as it was typed comes first; the caller's mail
// goes to the address the account has, never to the one typed.  ErrNotFound
// when missing.
func (r *Repository) GetByEmail(ctx context.Context, email string) (*User, error) {
	email = strings.TrimSpace(email)
	if email == "" {
		return nil, ErrNotFound
	}
	row := r.DB.QueryRowContext(ctx,
		`SELECT id, username, password_hash, role, email, alert_opt_out, disabled, password_locked, reset_token, reset_token_expires_at, created_at, last_login, ui_lang, session_gen, session_stamp
		 FROM unmask_user WHERE LOWER(email) = LOWER(?) ORDER BY CASE WHEN email = ? THEN 0 ELSE 1 END, id LIMIT 1`, email, email)
	return scanUser(row)
}

// AlertRecipient is an account alert mail goes to: its address, and the
// language it last saw the admin in ("" before its first visit).
type AlertRecipient struct{ Email, Lang string }

// AlertRecipients: load the users that should receive alert mail
// (= email present + alert_opt_out=0 + role in superadmin/admin).
// Called from the notifier.  viewers do not receive notifications.
func (r *Repository) AlertRecipients(ctx context.Context) ([]AlertRecipient, error) {
	rows, err := r.DB.QueryContext(ctx,
		`SELECT email, ui_lang FROM unmask_user
		 WHERE email IS NOT NULL AND email <> '' AND alert_opt_out = 0 AND disabled = 0 AND role IN (?, ?)`,
		RoleSuperadmin, RoleAdmin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AlertRecipient
	for rows.Next() {
		var e sql.NullString
		var lang string
		if err := rows.Scan(&e, &lang); err != nil {
			return nil, err
		}
		if e.Valid && strings.TrimSpace(e.String) != "" {
			out = append(out, AlertRecipient{Email: e.String, Lang: lang})
		}
	}
	return out, rows.Err()
}

// UILangByEmail: the language the account with this address last saw the
// admin in -- "" when no account has the address, or it has not visited.
// For alert addresses the operator listed by hand (notifications.mail_to),
// which may or may not be someone's account.
func (r *Repository) UILangByEmail(ctx context.Context, email string) string {
	email = strings.TrimSpace(email)
	if r == nil || email == "" {
		return ""
	}
	var lang string
	if err := r.DB.QueryRowContext(ctx,
		`SELECT ui_lang FROM unmask_user WHERE LOWER(email) = LOWER(?) AND ui_lang <> '' ORDER BY id LIMIT 1`, email).Scan(&lang); err != nil {
		return ""
	}
	return lang
}

// SetUILang records the language the account sees the admin in.
func (r *Repository) SetUILang(ctx context.Context, userID int64, lang string) error {
	_, err := r.DB.ExecContext(ctx, `UPDATE unmask_user SET ui_lang = ? WHERE id = ?`, lang, userID)
	return err
}

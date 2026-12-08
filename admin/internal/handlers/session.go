// Session cookie for the admin dashboard.
//
// Format: "<user_id>.<role>.<exp_unix>.<remember>.<stamp>.<sig>"
//
//	user_id  = unmask_user.id (= int64)
//	role     = "superadmin" | "admin" | "viewer"
//	exp_unix = expiry, unix seconds
//	remember = "1" (= auto-login) / "0".  Decides refresh extension width.
//	stamp    = unmask_user.session_stamp at issue: 32 hex digits, random per
//	           account (user.User.SessionStamp).  AuthMiddleware refuses the
//	           cookie unless the account's row holds the same value: a
//	           password change, a suspension and a sign-out draw a new one,
//	           which is how a cookie with no server-side row gets revoked.
//	           Being random, it also tells this database's account from
//	           another database's account with the same id, which a daemon
//	           holding the same admin_secret would otherwise take the
//	           cookie for.  Until migration 0056 the field was the account's
//	           session generation, a count (unmask_user.session_gen); such a
//	           cookie fails verification (sessionKeyInfo), so the upgrade
//	           signs every operator out once.
//	sig      = HMAC-SHA256(sessionKey(admin_secret), "<user_id>.<role>.<exp>.<remember>.<stamp>") hex[:32]
//
// The key is derived from settings.Secret.AdminSecret (sessionKey), the
// daemon's own key, so rotating admin_secret invalidates all sessions;
// bv_secret, which every nginx node holds, signs nothing here (it did,
// through the derivation, until 0.1.54: see sessionKey).
// admin_token has been removed.  Since the user identifier is in the cookie,
// role changes and user deletion are reflected on the next access via DB lookup
// (= cookie content is a snapshot at issue time; acceptable for short-lived cookies).
package handlers

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/user"
)

const sessionCookieName = "unmask_admin_session"

// Session TTL (= 8 hours).  Brute-force resistance is the HMAC's job.
const sessionTTL = 8 * time.Hour

// Session TTL when "remember me" is checked (= 30 days).
const sessionTTLRemember = 30 * 24 * time.Hour

// SessionPayload: contents decoded from the cookie.
type SessionPayload struct {
	UserID   int64
	Role     string
	Exp      int64
	Remember bool
	// Stamp: the account's session stamp the cookie was issued under
	// (user.User.SessionStamp).
	Stamp string
}

// sessionNeedsRefresh: true when less than half the TTL remains.
// A throttle to slide the session forward without Set-Cookie on every request.
func sessionNeedsRefresh(pay *SessionPayload) bool {
	ttl := sessionTTL
	if pay.Remember {
		ttl = sessionTTLRemember
	}
	return time.Until(time.Unix(pay.Exp, 0)) < ttl/2
}

// adminCookiePath: the Path the admin's cookies (the session, the CSRF
// token) are scoped to -- the base path nginx proxies to the daemon
// ("/unmask"), no trailing slash; "/" when the daemon is reached on an
// origin of its own (base_path empty: a tunnel, a direct port), where no
// application shares the origin.  The admin UI shares its origin with the
// protected site, so a cookie on "/" (the path until 0.1.53) rode on every
// request to the site and reached the upstream application with it: the
// admin's session in the application's logs and in whatever it keeps of
// its request headers.  Under the base path every request is the daemon's
// own (nginx's `location ^~ /unmask/`), and by RFC 6265's path-match a
// cookie on "/unmask" goes to "/unmask" and "/unmask/...", not to
// "/unmask-shop".  Not "{base}/admin": the site-scoped preview routes the
// admin's test page and the settings previews use (/unmask/test/site/{site}/,
// /unmask/api/{site}/verify) read the session to honor the operator's pick
// of a site (testSiteOverride), and a cookie on the admin path would not
// reach them.  The cookie-name prefixes are deliberately not used: "__Host-"
// requires Path=/, the thing being avoided, and "__Secure-" requires HTTPS,
// which an admin reached as plain http over an SSH tunnel -- a real
// deployment -- is not.
func adminCookiePath(basePath string) string {
	if basePath == "" {
		return "/"
	}
	return basePath
}

// issueSessionCookie returns a Cookie carrying a fresh signed session for the user,
// on path (adminCookiePath).
// remember=true (= "remember me" on the login form) extends TTL to 30 days.
// stamp is the account's current session stamp (user.Repository's
// EnsureSessionStamp gives one to an account that has none); the cookie is
// good only while the account keeps it.
func issueSessionCookie(secret, path string, userID int64, role string, secure, remember bool, stamp string) *http.Cookie {
	ttl := sessionTTL
	rememberFlag := "0"
	if remember {
		ttl = sessionTTLRemember
		rememberFlag = "1"
	}
	exp := time.Now().Add(ttl)
	body := strconv.FormatInt(userID, 10) + "." + role + "." + strconv.FormatInt(exp.Unix(), 10) + "." + rememberFlag + "." + stamp
	value := body + "." + sessionSign(secret, body)
	return &http.Cookie{
		Name:     sessionCookieName,
		Value:    value,
		Path:     path,
		Expires:  exp,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// clearSessionCookie returns a Cookie expiring the session on path: a
// browser replaces a cookie only with one of the same name AND path.
func clearSessionCookie(path string, secure bool) *http.Cookie {
	return &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     path,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	}
}

// verifySessionCookie: verify signature + check expiry.
// Returns the payload on success, nil on failure.  The stamp is NOT
// compared here -- that takes the account's row, which AuthMiddleware reads
// (sessionAccount); a cookie without one, or with anything but the form of
// one, is refused here.
func verifySessionCookie(secret, value string) *SessionPayload {
	if secret == "" || value == "" {
		return nil
	}
	// rsplit "<userID>.<role>.<exp>.<remember>.<stamp>.<sig>" (= each field is assumed to contain no ".")
	idx := strings.LastIndexByte(value, '.')
	if idx <= 0 || idx >= len(value)-1 {
		return nil
	}
	body := value[:idx]
	sig := value[idx+1:]
	// 32 hex chars = the 128-bit signature sessionSign emits.  (This length
	// gate was left at 16 when AUTH-3 widened the signature, which rejected
	// every cookie and broke login; sign and verify must agree.)
	if len(sig) != 32 {
		return nil
	}
	expected := sessionSign(secret, body)
	if !hmac.Equal([]byte(expected), []byte(sig)) {
		return nil
	}
	parts := strings.Split(body, ".")
	if len(parts) != 5 {
		return nil
	}
	uid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || uid <= 0 {
		return nil
	}
	role := parts[1]
	if role == "" {
		return nil
	}
	exp, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil || exp <= 0 {
		return nil
	}
	if time.Now().Unix() > exp {
		return nil
	}
	// The stamp, in the form a drawn one has (user.IsSessionStamp).  Never
	// empty: an account from before migration 0056 holds "" until its
	// first session, and a cookie carrying "" must not pass for a session
	// of that account.
	stamp := parts[4]
	if !user.IsSessionStamp(stamp) {
		return nil
	}
	return &SessionPayload{UserID: uid, Role: role, Exp: exp, Remember: parts[3] == "1", Stamp: stamp}
}

// sessionKeyInfo labels the admin-session key among the keys derived from
// admin_secret; a key for another use takes another label.  v2 since the
// fifth field of the cookie became the session stamp: under v1 it was the
// session generation, so a cookie of that shape now fails at its signature,
// before anything reads a count where a stamp should be -- the same way on
// the paths that check no account.
const sessionKeyInfo = "unmask admin session v2"

// adminSecret is the key the admin's own signatures derive from: the
// session cookie (sessionKey), the CSRF tokens and the sign-in form's token
// (csrfKey) -- settings.Secret.AdminSecret, which the daemon alone holds
// (config.yml, or the sidecar settings.Load keeps beside the runtime state)
// and which no rendered nginx file carries.  Until 0.1.54 these derived
// from bv_secret, the key every nginx node holds in http.inc (0640, the
// nginx group): a derivation keeps the secret itself out of the signature,
// not the key out of the file, so whoever could read one node's http.inc --
// a process in the nginx group, a copy of /var/lib/unmask -- could compute
// the session key and sign a superadmin session for every node sharing that
// bv_secret.  Deriving from a key the edge never receives is what closes
// that; unmask doctor checks that the rendered files do not carry it.
func (h *Handler) adminSecret() string { return h.cfg().Secret.AdminSecret }

// sessionKey derives the session-signing key from admin_secret (HKDF-SHA256,
// RFC 5869) instead of signing with the secret itself.  The derivation is
// one way: the derived key signs sessions and nothing else, and holding it
// tells nothing about admin_secret or the CSRF key.  Derived on every call
// (three hashes) rather than cached, so a rotated admin_secret takes effect
// on the next request; a cookie signed under the key of a release before
// 0.1.54 (derived from bv_secret) fails verification once, like one from
// before the session stamp, and the operator signs in again.
func sessionKey(secret string) []byte {
	key, err := hkdf.Key(sha256.New, []byte(secret), nil, sessionKeyInfo, sha256.Size)
	if err != nil {
		// Only a length over 255 hashes fails, and this one is fixed; an
		// empty key still signs and verifies alike, so nobody is locked out.
		return nil
	}
	return key
}

func sessionSign(secret, body string) string {
	h := hmac.New(sha256.New, sessionKey(secret))
	h.Write([]byte(body))
	// 128-bit signature (32 hex chars).  Was 64-bit ([:16]); widened so a forged
	// session id resists offline brute force.  Both sign and verify route through
	// here, so any in-flight 64-bit cookie simply fails verification and the
	// operator re-logs in (acceptable pre-GA: single operator, no compat burden).
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// reissueSessionAfterPasswordChange hands the session that just changed
// userID's password a cookie under the account's new stamp.  SetPassword
// drew the account a new stamp, which ends every session the account holds
// -- the point of it -- but the one that made the change would otherwise be
// sent to the login page by its own save.  Only that session gets a new
// cookie (the request's session must be the account's); the others end.
// The CSRF token follows the session it is derived from (csrf.go), so its
// cookie is reissued with it, or the next save would be refused once.
func (h *Handler) reissueSessionAfterPasswordChange(w http.ResponseWriter, r *http.Request, userID int64) {
	pay := SessionFromContext(r)
	if pay == nil || pay.UserID != userID || h.UserRepo == nil {
		return
	}
	u, err := h.UserRepo.GetByID(r.Context(), userID)
	if err != nil {
		return
	}
	stamp, err := h.UserRepo.EnsureSessionStamp(r.Context(), u)
	if err != nil {
		return
	}
	secure := r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
	secret := h.adminSecret()
	path := adminCookiePath(h.cfg().Server.BasePath)
	sc := issueSessionCookie(secret, path, u.ID, u.Role, secure, pay.Remember, stamp)
	http.SetCookie(w, sc)
	http.SetCookie(w, issueCSRFCookie(csrfTokenFor(secret, sc.Value), path, secure, pay.Remember))
}

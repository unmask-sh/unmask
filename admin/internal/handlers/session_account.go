package handlers

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/user"
)

// sessionAccountTimeout bounds the account lookup every admin request makes
// (sessionAccount).  A primary-key read: anything near this long means the
// database is not answering.
const sessionAccountTimeout = 5 * time.Second

// sessionVerdict is what sessionAccount concluded about a session cookie whose
// signature already verified.
type sessionVerdict int

const (
	// sessionValid: the account exists, is enabled and still holds the
	// cookie's session stamp.  The payload now carries its current role.
	sessionValid sessionVerdict = iota
	// sessionRevoked: the account was deleted or suspended, or holds another
	// session stamp -- its sessions were ended (a password change or reset,
	// a sign-out), or the cookie was issued for an account of another
	// database that has the same id.  The cookie is dead and is cleared.
	sessionRevoked
	// sessionUnchecked: the database did not answer.  The cookie is neither
	// honoured nor cleared: this request is refused, and the next one asks
	// again, so a database blip signs nobody out and lets nothing through.
	sessionUnchecked
)

// sessionAccount re-checks a verified session cookie's account against the
// database.  It is the one check both gates make -- AuthMiddleware for every
// admin page, setupSuperadmin for the reconfigure wizard -- so the two cannot
// drift apart again: the wizard had its own copy, without the branch for a
// deleted account, and opened for the cookie of one.
//
// The lookup runs on a context detached from the request's cancellation and
// given a deadline of its own.  On the request's context, a client that hung
// up as soon as it had sent its request made the lookup fail, and a failed
// lookup used to keep the session -- so a cookie revoked by a deletion, a
// suspension, a demotion or a password change reached every handler that
// needs no database read of its own.  Now the lookup is not the client's to
// cancel, and a failure refuses the request (sessionUnchecked).
func (h *Handler) sessionAccount(r *http.Request, pay *SessionPayload) (sessionVerdict, *user.User) {
	if h.UserRepo == nil {
		return sessionValid, nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), sessionAccountTimeout)
	defer cancel()
	u, err := h.UserRepo.GetByID(ctx, pay.UserID)
	switch {
	case errors.Is(err, user.ErrNotFound):
		return sessionRevoked, nil
	case err != nil || u == nil:
		noteAccountUnread(fmt.Sprintf("the session of user %d", pay.UserID), err)
		return sessionUnchecked, nil
	case u.Disabled || !sessionStampMatches(u.SessionStamp, pay.Stamp):
		return sessionRevoked, u
	}
	pay.Role = u.Role
	return sessionValid, u
}

// sessionStampMatches: whether the stamp an account's row holds is the one
// a session cookie carries, compared in constant time.  An empty stamp
// matches nothing: the row of an account that has had no session since
// migration 0056 holds "", and verifySessionCookie refuses a cookie with
// none.
func sessionStampMatches(row, cookie string) bool {
	if row == "" || cookie == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(row), []byte(cookie)) == 1
}

// accountUnreadLogged holds the unix second of the last "cannot check ..."
// log line: one a minute is enough to say the database is down, where one
// per request would bury the journal.
var accountUnreadLogged atomic.Int64

// noteAccountUnread logs that an account could not be read; what: the check
// that needed it ("a sign-in").
func noteAccountUnread(what string, err error) {
	now := time.Now().Unix()
	last := accountUnreadLogged.Load()
	if now-last < 60 || !accountUnreadLogged.CompareAndSwap(last, now) {
		return
	}
	log.Printf("admin: cannot check %s against the database (%v); refusing the request until it answers", what, err)
}

// respondAccountUnread answers a sign-in, or a request for a reset link or
// with one, whose account the database could not be asked for: 503 with a
// short retry hint.  A wrong password, an unknown name and a spent link have
// answers of their own, and none of them would be true here.
func respondAccountUnread(w http.ResponseWriter, what string, err error) {
	noteAccountUnread(what, err)
	w.Header().Set("Retry-After", "5")
	http.Error(w, "the database did not answer; try again in a moment", http.StatusServiceUnavailable)
}

// respondSessionUnchecked answers a request whose session could not be checked
// (sessionUnchecked): 503 with a short retry hint, JSON for the admin API.
// The session cookie is left as it is.
func (h *Handler) respondSessionUnchecked(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Retry-After", "5")
	if strings.HasPrefix(r.URL.Path, h.cfg().Server.BasePath+"/admin/api/") {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": 0, "error": "database_unavailable"})
		return
	}
	http.Error(w, "the database did not answer, so the session could not be checked; try again in a moment", http.StatusServiceUnavailable)
}

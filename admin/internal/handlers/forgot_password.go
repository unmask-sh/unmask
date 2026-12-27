// Password reminder (= forgot-password / reset-password) handlers.
//
// Flow:
//  1. Enter email or username on /admin/forgot-password.
//  2. If the user exists, has an email, and the Mailer is enabled →
//     issue a token → write to DB → send mail.
//  3. Even when the user does not exist / has no email, the UI still
//     shows the same "we sent the mail" message (= enumeration protection).
//  4. Enter the new password at /admin/reset-password?token=...
//  5. If the token is valid and unexpired, update the password + consume the token.
//
// When SMTP is unconfigured (= h.Mailer.Enabled()=false), even visiting
// /admin/forgot-password announces "mail cannot be sent."  The link on the
// login page is also hidden.
package handlers

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

const (
	resetTokenTTLSec = 3600 // 1 hour
)

// AdminForgotPasswordGet: GET {base}/admin/forgot-password — render the form.
func (h *Handler) AdminForgotPasswordGet(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Lang":        i18n.Resolve(r),
		"BasePath":    h.cfg().Server.BasePath,
		"MailEnabled": h.Mailer != nil && h.Mailer.Enabled(),
		"Sent":        r.URL.Query().Get("sent") == "1",
		"Nonce":       CSPNonceFromRequest(r),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "forgot_password.html", data); err != nil {
		log.Printf("forgot password render: %v", err)
	}
}

// AdminForgotPasswordPost: POST {base}/admin/forgot-password — issue a token + send mail.
//
// Account-enumeration mitigation:
//   - User absent / no email / mail send failure all surface the same "sent" UI.
//   - We record the cause in the log but never leak it to the client.
func (h *Handler) AdminForgotPasswordPost(w http.ResponseWriter, r *http.Request) {
	base := h.cfg().Server.BasePath
	if h.UserRepo == nil || h.Mailer == nil || !h.Mailer.Enabled() {
		http.Error(w, "mail not configured", http.StatusServiceUnavailable)
		return
	}
	// The reset token is written to the database, which a schema update
	// holds.  Said so, rather than the usual "sent" page for a mail that
	// never goes out.
	if h.DB.WritesHeld() {
		h.respondWritesHeld(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	// Per-IP request cap.  For this endpoint the REQUEST is the cost -- every
	// accepted one sends mail and mints a reset token -- so unlike the login
	// lockout there is no failure to count: the cap is on requests, before the
	// user lookup even runs.
	ip := adminClientIP(r, *h.cfg())
	now := time.Now()
	t := h.throttle()
	if d := t.lockedFor(forgotKey(ip), now); d > 0 {
		tooManyLoginAttempts(w, d)
		return
	}
	if d := t.note(forgotKey(ip), now, t.forgotLimit, t.forgotWindow, t.forgotWindow); d > 0 {
		tooManyLoginAttempts(w, d)
		return
	}
	identifier := strings.TrimSpace(r.FormValue("identifier"))
	if identifier == "" {
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}

	// 1) Look up by username.  On miss, by email.  The address used to come
	//    first: it is a profile field its owner fills in unchecked, so an
	//    account that put another's user name there was the one found, and
	//    the account the name belongs to could not ask for its own link.
	ctx := r.Context()
	u, err := h.UserRepo.GetByUsername(ctx, identifier)
	if errors.Is(err, user.ErrNotFound) {
		u, err = h.UserRepo.GetByEmail(ctx, identifier)
	}
	if err != nil && !errors.Is(err, user.ErrNotFound) {
		// "Sent" would be untrue, and saying so gives no name away: the
		// answer is the same for every one.
		respondAccountUnread(w, "a request for a reset link", err)
		return
	}
	if err != nil {
		log.Printf("forgot password: identifier %q not found", identifier)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}
	if !u.Email.Valid || strings.TrimSpace(u.Email.String) == "" {
		log.Printf("forgot password: user %s has no email", u.Username)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}
	if u.Disabled {
		// Signing in is refused while the account is suspended, whatever the
		// password; the mail told its owner otherwise.
		log.Printf("forgot password: user %s is suspended", u.Username)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}
	if u.PasswordLocked {
		// An administrator keeps this account from changing its own
		// password (a login shared by a team): no link, the same answer as
		// for an unknown name, so the page tells nobody which it was.  A
		// setup link an administrator sends from the users page still works.
		log.Printf("forgot password: user %s may not change its own password", u.Username)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}

	// One link per account in resetLinkEvery, whoever asks and from wherever
	// (loginThrottle.resetLinkRecentlySent): the link already in the owner's
	// mailbox stays the valid one, and no second mail follows it.  The same
	// answer as every other branch, so the page still tells nobody whether
	// the name is an account.  Only while that link is good: used, or ended
	// by a change to the account, it is no reason to send none.
	if d := t.resetLinkRecentlySent(u.ID, now); d > 0 && u.HasResetLink(now) {
		log.Printf("forgot password: user %s was sent a link less than %s ago; that one stays valid and no other is issued for another %s",
			LogSafe(u.Username), t.resetEvery, d.Round(time.Second))
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}

	// 2) Issue the token (= 32-byte hex).
	tok, err := newResetToken()
	if err != nil {
		log.Printf("forgot password: token gen: %v", err)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}
	if err := h.UserRepo.IssueResetToken(ctx, u.ID, tok, resetTokenTTLSec); err != nil {
		log.Printf("forgot password: issue token: %v", err)
		http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
		return
	}
	t.noteResetLink(u.ID, now)

	// 3) Send mail, off the request: the send is an SMTP round trip
	//    (seconds against a slow relay), and until 0.1.53 it ran only for
	//    an account that exists -- the response time said which names were
	//    accounts, whatever the page said.  The mail carries the link, or
	//    the path alone when no host can be trusted to build it on
	//    (resetMail).
	to := u.Email.String
	subject, body := h.resetMail(r, mailLang(u, r), false, tok, u.Username)
	safe.Go("forgot-password mail", func() {
		if err := h.Mailer.Send(to, subject, body); err != nil {
			log.Printf("forgot password: mail send to %s: %v", to, err)
		}
	})

	// audit (= record both successes and failures for audit).
	h.UserRepo.Record(ctx, u.ID, u.Username, "forgot_password_request", u.Username, "")

	http.Redirect(w, r, base+"/admin/forgot-password?sent=1", http.StatusFound)
}

// AdminResetPasswordGet: GET {base}/admin/reset-password?token=... — render the form.
func (h *Handler) AdminResetPasswordGet(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	data := map[string]any{
		"Lang":     i18n.Resolve(r),
		"BasePath": h.cfg().Server.BasePath,
		"Token":    r.URL.Query().Get("token"),
		"Error":    r.URL.Query().Get("err"),
		"Nonce":    CSPNonceFromRequest(r),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := tmpl.ExecuteTemplate(w, "reset_password.html", data); err != nil {
		log.Printf("reset password render: %v", err)
	}
}

// AdminResetPasswordPost: POST {base}/admin/reset-password — validate the token + update the password.
func (h *Handler) AdminResetPasswordPost(w http.ResponseWriter, r *http.Request) {
	base := h.cfg().Server.BasePath
	if h.UserRepo == nil {
		http.Error(w, "user repo not configured", http.StatusInternalServerError)
		return
	}
	// The new password and the spent token are written to the database,
	// which a schema update holds: "invalid token" would be untrue, and the
	// token stays good for when the update has finished.
	if h.DB.WritesHeld() {
		h.respondWritesHeld(w, r)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	tok := strings.TrimSpace(r.FormValue("token"))
	// A token is 64 hex digits (newResetToken).  The redirects below carry
	// it back in their address: a field of another length is no token, and
	// is not repeated there.
	if len(tok) > 64 {
		tok = ""
	}
	pw := r.FormValue("password")
	pw2 := r.FormValue("password2")
	if tok == "" || pw == "" || pw2 == "" {
		http.Redirect(w, r, base+"/admin/reset-password?token="+tok+"&err=empty", http.StatusFound)
		return
	}
	if pw != pw2 {
		http.Redirect(w, r, base+"/admin/reset-password?token="+tok+"&err=mismatch", http.StatusFound)
		return
	}
	// Before the token is spent: a password the policy refuses leaves the
	// link good for the next try.  (The page asks the browser for eight
	// characters; nothing here did, and one too long was refused only after
	// the token was gone.)
	if err := user.ValidatePassword(pw); err != nil {
		http.Redirect(w, r, base+"/admin/reset-password?token="+tok+"&err=length", http.StatusFound)
		return
	}

	ctx := r.Context()
	u, err := h.UserRepo.UserByResetLink(ctx, tok)
	if err != nil && !errors.Is(err, user.ErrNotFound) {
		// The link is as good as it was: not spent, and not called invalid.
		respondAccountUnread(w, "a reset link", err)
		return
	}
	if err == nil {
		err = h.UserRepo.SetPasswordByResetLink(ctx, u.ID, tok, pw)
	}
	if errors.Is(err, user.ErrNotFound) {
		http.Redirect(w, r, base+"/admin/reset-password?token=&err=invalid", http.StatusFound)
		return
	}
	if err != nil {
		// Nothing was written, the link included: the form comes back with it.
		log.Printf("reset password set: %v", err)
		http.Redirect(w, r, base+"/admin/reset-password?token="+tok+"&err=set", http.StatusFound)
		return
	}

	h.UserRepo.Record(ctx, u.ID, u.Username, "password_reset_via_email", u.Username, "")
	log.Printf("password reset via email for user: %s", u.Username)

	http.Redirect(w, r, base+"/admin/login?reset=1", http.StatusFound)
}

// newResetToken: random 32-byte hex (= 64 chars).  url-safe.
func newResetToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// buildResetURL: the client-visible reset / setup link, or "" when there is
// no host it can safely be built on.  nginx.admin_public_url first (the
// address the operator says the admin is at, base path included); else the
// host resetLinkHost finds, with the scheme the request came in on.
func buildResetURL(r *http.Request, cfg settings.Settings, token string) string {
	if u := strings.TrimSpace(cfg.Nginx.AdminPublicURL); u != "" {
		return u + "/admin/reset-password?token=" + token
	}
	host := resetLinkHost(cfg)
	if host == "" {
		return ""
	}
	return resetLinkScheme(r, cfg) + "://" + host + resetLinkPath(cfg, token)
}

// resetLinkPath: the link's path alone, for a mail with no host to build the
// link on -- the whole path, base path included, so it takes the place of
// everything after the host name in the admin's address.
func resetLinkPath(cfg settings.Settings, token string) string {
	return cfg.Server.BasePath + "/admin/reset-password?token=" + token
}

// resetLinkHost is the host the reset link is built on when no public
// address is configured: the first entry of admin_allowed_hosts that names a
// host (literalHost), which the operator wrote.  "" when none does, and the
// mail then carries the path alone (resetLinkPath).
//
// Never the request's.  The mail goes to the account's own address, so a link
// built on a host the client named is a one-click leak of the token to that
// host: a visitor who sends "Host: attacker.example" (or X-Forwarded-Host) for
// the victim's username would have the victim deliver their own token.  An
// empty list trusted it until 0.1.53, and a list of patterns until 0.1.65: a
// pattern written wide admits every name under the domain, a customer's page
// among them, and the settings said all the while that the header is not used.
func resetLinkHost(cfg settings.Settings) string {
	for _, entry := range settings.EnabledValues(cfg.Nginx.AdminAllowedHosts, cfg.Nginx.AdminAllowedHostsDisabled) {
		if lit := literalHost(strings.TrimSpace(entry)); lit != "" {
			return lit
		}
	}
	return ""
}

// mailLang: the language a mail to u is written in -- the one the account
// last saw the admin in, else the request's.
func mailLang(u *user.User, r *http.Request) i18n.Lang {
	if u != nil && u.UILang != "" {
		return i18n.Lang(u.UILang)
	}
	return i18n.Resolve(r)
}

// resetMail: the subject and body of a password-reset (invite=false) or
// account-setup (invite=true) mail for token, in lang.  With a host to
// build the link on (buildResetURL) the mail carries the link; without one
// it carries the path and says what of the admin's address it replaces -- a
// mail with the path still lets the account in, a mail not sent does not.
func (h *Handler) resetMail(r *http.Request, lang i18n.Lang, invite bool, token, username string) (subject, body string) {
	cfg := h.snapshotSettings()
	kind := "reset"
	if invite {
		kind = "invite"
	}
	lines := []string{i18n.T(lang, "mail."+kind+".intro"), ""}
	if link := buildResetURL(r, cfg, token); link != "" {
		lines = append(lines, i18n.T(lang, "mail."+kind+".link"), link, "")
	} else {
		lines = append(lines, i18n.T(lang, "mail."+kind+".path"), resetLinkPath(cfg, token), "")
	}
	if !invite {
		lines = append(lines, i18n.T(lang, "mail.reset.ignore"))
	}
	lines = append(lines, i18n.Tf(lang, "mail.reset.username", username), "")
	return i18n.T(lang, "mail."+kind+".subject"), strings.Join(lines, "\n")
}

// literalHost is the host an allowlist entry names, "" for a pattern.  An
// exact: entry names its text, a subdomain: entry names the domain itself,
// and a bare entry that is a plain dotted name (plainHostRE, over_block.go)
// names that -- entries from before the mode markers existed are bare, and a
// name matches itself as a regex too.  A bare entry with any regex syntax in
// it names nothing.  Also what adminURL builds an alert's links from.
func literalHost(entry string) string {
	switch settings.PatternModeOf(entry) {
	case settings.ModeExact, settings.ModeContains, settings.ModeSubdomain:
		return strings.TrimSpace(settings.PatternText(entry))
	}
	if plainHostRE.MatchString(entry) {
		return entry
	}
	return ""
}

// resetLinkScheme: the scheme the link is built with, https wherever anything
// says so: a link downgraded to http would carry the token over the wire in
// the clear when the mail is opened.  Direct to the daemon, the connection
// itself says.  Behind a trusted proxy X-Forwarded-Proto does, but only for
// https: nginx hands on the one it was sent (http.inc, for a load balancer in
// front of it that ends the TLS), so where nginx ends the TLS an "http" there
// is what the client wrote.  The fingerprint is not: there is one of a TLS
// handshake alone.
func resetLinkScheme(r *http.Request, cfg settings.Settings) string {
	if r.TLS != nil {
		return "https"
	}
	if peerIsTrustedProxy(r.RemoteAddr, trustedProxyPeers(cfg)) || peerIsUnixSocket(r.RemoteAddr) {
		if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") ||
			handshakeJA4RE.MatchString(strings.TrimSpace(r.Header.Get("X-Client-JA4"))) {
			return "https"
		}
	}
	return "http"
}

// handshakeJA4RE: a fingerprint of a handshake, over TCP (t) or QUIC (q), and
// not a word that stands in its place where there is none (NOT_TRUSTED).
var handshakeJA4RE = regexp.MustCompile(`^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

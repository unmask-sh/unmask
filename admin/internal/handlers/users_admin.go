// users management tab: superadmin only.
//
// Row UI list + a "new user" form at the bottom + edit / reset / delete on each row.
// Everything is received by a single endpoint (= POST /admin/users/save) and dispatched by op:
//
//	op=create                 → create new with username + password + role
//	                            (send_invite=1: no password; a setup link is mailed instead)
//	op=set_role&id=<id>       → change role
//	op=reset_password&id=<id> → change password
//	op=send_setup_link&id=<id>→ mail a fresh password-setup link (invite resend / admin-side reset)
//	op=delete&id=<id>         → delete
//
// The schema is simple, so we do not "bulk-save the row UI"; each operation is one atomic POST.
package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// inviteTokenTTLSec: validity of a password-setup link sent by an admin
// (account invite / resend).  Deliberately longer than the self-service
// forgot-password hour — an invite is rarely opened the minute it is sent.
const inviteTokenTTLSec = 72 * 3600

// sendSetupLinkMail issues a fresh password-setup token for u (72h, replacing
// any previous token) and mails the setup link.  The mail carries only the
// link — never a password, not even a temporary one: the invitee's password
// exists nowhere until they choose it through the link.  With no host to
// build the link on, the path alone (resetMail), in the invitee's language
// or the inviting operator's.
func (h *Handler) sendSetupLinkMail(r *http.Request, u *user.User) error {
	if h.Mailer == nil || !h.Mailer.Enabled() {
		return errors.New("SMTP is not configured (Settings → Notifications)")
	}
	if !u.Email.Valid || strings.TrimSpace(u.Email.String) == "" {
		return errors.New("the user has no email address")
	}
	tok, err := newResetToken()
	if err != nil {
		return err
	}
	if err := h.UserRepo.IssueResetToken(r.Context(), u.ID, tok, inviteTokenTTLSec); err != nil {
		return err
	}
	// The forgot-password page leaves a link this new alone for a while
	// (loginThrottle.resetLinkRecentlySent): a request there, by anyone who
	// knows the name, would otherwise replace the invitation just sent.  An
	// administrator's own resend is not held up by it.
	h.throttle().noteResetLink(u.ID, time.Now())
	subject, body := h.resetMail(r, mailLang(u, r), true, tok, u.Username)
	return h.Mailer.Send(u.Email.String, subject, body)
}

// mailerEnabled: whether alert / setup mail can actually leave this install.
func (h *Handler) mailerEnabled() bool { return h.Mailer != nil && h.Mailer.Enabled() }

// AdminUsersIndex: GET /admin/users/ — user list + new-user form.
func (h *Handler) AdminUsersIndex(w http.ResponseWriter, r *http.Request) {
	if h.UserRepo == nil {
		http.Error(w, "user repo not configured", http.StatusInternalServerError)
		return
	}
	users, err := h.UserRepo.List(r.Context())
	if err != nil {
		http.Error(w, "list users: "+err.Error(), http.StatusInternalServerError)
		return
	}
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}
	pay := SessionFromContext(r)
	data := map[string]any{
		"Lang":     i18n.Resolve(r),
		"TZ":       resolveTZ(r),
		"BasePath": h.cfg().Server.BasePath,
		"Version":  h.Version,
		"Users":    users,
		"Saved":    r.URL.Query().Get("saved") != "",
		"LinkSent": r.URL.Query().Get("link_sent") != "",
		"Error":    readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"Me":       pay,
		// Gates the per-row "send setup link" button: without SMTP the mail
		// cannot leave, so the button would only manufacture an error flash.
		"MailerEnabled": h.mailerEnabled(),
		// Alert mail goes to the recipients the notification settings name,
		// where they do, and to no account.
		"MailToActive": len(h.snapshotSettings().Notifications.MailToResolved()) > 0,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "users.html", data); err != nil {
		log.Printf("users render: %v", err)
	}
}

// AdminUsersNew: GET /admin/users/new — new-user form on its own page.
// The inline form that used to sit at the bottom of the list page has been removed and moved here.
func (h *Handler) AdminUsersNew(w http.ResponseWriter, r *http.Request) {
	if h.UserRepo == nil {
		http.Error(w, "user repo not configured", http.StatusInternalServerError)
		return
	}
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}
	pay := SessionFromContext(r)
	data := map[string]any{
		"Lang":     i18n.Resolve(r),
		"TZ":       resolveTZ(r),
		"BasePath": h.cfg().Server.BasePath,
		"Version":  h.Version,
		"Error":    readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"Me":       pay,
		// Gates the "email a setup link" option on the create form.
		"MailerEnabled": h.mailerEnabled(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "users_new.html", data); err != nil {
		log.Printf("users_new render: %v", err)
	}
}

// AdminUsersEdit: GET /admin/users/{id}/edit — detail-edit page for a single user.
// The list page (= AdminUsersIndex) is read-only, so editing is consolidated here.
// role / profile / password reset / delete live as separate cards, one POST per action.
func (h *Handler) AdminUsersEdit(w http.ResponseWriter, r *http.Request) {
	if h.UserRepo == nil {
		http.Error(w, "user repo not configured", http.StatusInternalServerError)
		return
	}
	uid, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || uid <= 0 {
		http.Error(w, "invalid id", http.StatusBadRequest)
		return
	}
	target, err := h.UserRepo.GetByID(r.Context(), uid)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}
	pay := SessionFromContext(r)
	data := map[string]any{
		"Lang":     i18n.Resolve(r),
		"TZ":       resolveTZ(r),
		"BasePath": h.cfg().Server.BasePath,
		"Version":  h.Version,
		"User":     target,
		"Saved":    r.URL.Query().Get("saved") != "",
		"Error":    readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"Me":       pay,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "users_edit.html", data); err != nil {
		log.Printf("users_edit render: %v", err)
	}
}

// AdminUsersSave: POST /admin/users/save — dispatch by op parameter.
func (h *Handler) AdminUsersSave(w http.ResponseWriter, r *http.Request) {
	if h.UserRepo == nil {
		http.Error(w, "user repo not configured", http.StatusInternalServerError)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	base := h.cfg().Server.BasePath
	// Redirect target: the form's hidden "redirect" field can route back to
	// the detail page.  Values are restricted to be under base (= open
	// redirect prevention) + "?saved=1" appended as a query.
	redirTo := base + "/admin/users/"
	if asked := strings.TrimSpace(r.FormValue("redirect")); strings.HasPrefix(asked, base+"/admin/") && isLocalURL(asked) {
		redirTo = asked
	}
	redir := func(msg string) {
		dst := redirTo
		if msg == "" {
			sep := "?"
			if strings.Contains(dst, "?") {
				sep = "&"
			}
			dst += sep + "saved=1"
		} else {
			setFlash(w, r, base, "err", msg)
		}
		http.Redirect(w, r, dst, http.StatusFound)
	}

	pay := SessionFromContext(r)
	if pay == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	meUsername := ""
	if me, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
		meUsername = me.Username
	}

	op := r.FormValue("op")
	switch op {
	case "update":
		// Single-form save from the detail edit page: apply role / email /
		// alert_opt_out / (optional) password in one request.  Empty password
		// is skipped (= no change).
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		newRole := r.FormValue("role")
		if !user.IsValidRole(newRole) {
			redir("invalid role: " + newRole)
			return
		}
		email := strings.TrimSpace(r.FormValue("email"))
		alertOptOut := r.FormValue("alert_opt_out") == "1"
		passwordLocked := r.FormValue("password_locked") == "1"
		newPass := r.FormValue("password")
		// Before anything is written: a password the policy refuses must not
		// leave the role and the profile half applied.
		if newPass != "" {
			if err := user.ValidatePassword(newPass); err != nil {
				redir(err.Error())
				return
			}
		}

		current, err := h.UserRepo.GetByID(r.Context(), uid)
		if err != nil {
			redir("user not found")
			return
		}
		// One change, all of it or nothing, and one audit record of it.  The
		// "cannot demote the last superadmin" check is done inside.
		edit := user.AccountEdit{Role: newRole, Email: email, AlertOptOut: alertOptOut, PasswordLocked: passwordLocked, NewPassword: newPass}
		was, err := h.UserRepo.Update(r.Context(), uid, edit)
		if err != nil {
			redir(roleErrMsg(err))
			return
		}
		if newPass != "" {
			// The new password ended the account's sessions.  A superadmin
			// editing their own row keeps this one (no-op for anyone else's).
			h.reissueSessionAfterPasswordChange(w, r, uid)
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_update", current.Username, userUpdateDetail(was, edit))
		redir("")
		return

	case "create":
		username := strings.TrimSpace(r.FormValue("username"))
		password := r.FormValue("password")
		role := r.FormValue("role")
		sendInvite := r.FormValue("send_invite") == "1"
		if username == "" || (password == "" && !sendInvite) {
			redir("username and password are required")
			return
		}
		if !user.IsValidRole(role) {
			redir("invalid role: " + role)
			return
		}
		// A typed password meets the policy the wizard and the CLI hold a
		// new one to (the invite flow's own is random, and long).
		if password != "" {
			if err := user.ValidatePassword(password); err != nil {
				redir(err.Error())
				return
			}
		}
		email := strings.TrimSpace(r.FormValue("email"))
		alertOptOut := r.FormValue("alert_opt_out") == "1"
		passwordLocked := r.FormValue("password_locked") == "1"
		if sendInvite && email == "" {
			redir("an email address is required to send a setup link")
			return
		}
		if sendInvite && !h.mailerEnabled() {
			redir("SMTP is not configured, so a setup link cannot be mailed")
			return
		}
		if password == "" {
			// Invite flow: the account starts under a random password nobody
			// ever sees (generated and discarded), so sign-in only becomes
			// possible once the invitee sets their own through the mailed
			// link.  No password — temporary or otherwise — travels by mail.
			p, err := newResetToken()
			if err != nil {
				redir("create: " + err.Error())
				return
			}
			password = p
		}
		u, err := h.UserRepo.CreateWithProfile(r.Context(), username, password, role, email, alertOptOut)
		if err != nil {
			redir("create: " + err.Error())
			return
		}
		if passwordLocked {
			if err := h.UserRepo.SetPasswordLocked(r.Context(), u.ID, true); err != nil {
				// The account exists, so the audit log has it.
				h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_create", username,
					fmt.Sprintf(`{"role":%q,"email":%q,"password_locked":false,"invite_sent":false}`, role, email))
				redir("user created, but the password lock was not set: " + err.Error())
				return
			}
		}
		inviteSent := false
		if sendInvite {
			if err := h.sendSetupLinkMail(r, u); err != nil {
				// The account exists; say so rather than pretending the
				// invite went out.  The list page's resend button recovers.
				h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_create", username,
					fmt.Sprintf(`{"role":%q,"email":%q,"password_locked":%v,"invite_sent":false}`, role, email, passwordLocked))
				redir("user created, but sending the setup link failed: " + err.Error())
				return
			}
			inviteSent = true
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_create", username,
			fmt.Sprintf(`{"role":%q,"email":%q,"password_locked":%v,"invite_sent":%v}`, role, email, passwordLocked, inviteSent))
		log.Printf("user created: %d %s role=%s by=%s invite=%v", u.ID, u.Username, u.Role, meUsername, inviteSent)
		redir("")
		return

	case "set_disabled":
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		disabled := r.FormValue("disabled") == "1"
		if disabled && uid == pay.UserID {
			// Suspending yourself cuts your own session on this very
			// response's redirect — an operator does that by accident, not on
			// purpose.  Another superadmin can still suspend you.
			redir("you cannot disable your own account")
			return
		}
		if err := h.UserRepo.SetDisabled(r.Context(), uid, disabled); err != nil {
			redir(roleErrMsg(err))
			return
		}
		targetUsername := ""
		if u, err := h.UserRepo.GetByID(r.Context(), uid); err == nil {
			targetUsername = u.Username
		}
		action := "user_enable"
		if disabled {
			action = "user_disable"
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, action, targetUsername, "")
		redir("")
		return

	case "send_setup_link":
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		u, err := h.UserRepo.GetByID(r.Context(), uid)
		if err != nil {
			redir("user not found")
			return
		}
		if err := h.sendSetupLinkMail(r, u); err != nil {
			redir("setup link: " + err.Error())
			return
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_send_setup_link", u.Username, "")
		// Its own success marker (not saved=1): the operator did not save
		// anything — a mail left.
		http.Redirect(w, r, base+"/admin/users/?link_sent=1", http.StatusFound)
		return

	case "set_profile":
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		email := strings.TrimSpace(r.FormValue("email"))
		alertOptOut := r.FormValue("alert_opt_out") == "1"
		if err := h.UserRepo.SetProfile(r.Context(), uid, email, alertOptOut); err != nil {
			redir("set profile: " + err.Error())
			return
		}
		targetUsername := ""
		if u, err := h.UserRepo.GetByID(r.Context(), uid); err == nil {
			targetUsername = u.Username
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_set_profile", targetUsername, fmt.Sprintf(`{"email":%q,"alert_opt_out":%v}`, email, alertOptOut))
		redir("")
		return

	case "set_role":
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		newRole := r.FormValue("role")
		if !user.IsValidRole(newRole) {
			redir("invalid role: " + newRole)
			return
		}
		if err := h.UserRepo.SetRole(r.Context(), uid, newRole); err != nil {
			redir(roleErrMsg(err))
			return
		}
		// Resolve the target username for the audit record too.
		targetUsername := ""
		if u, err := h.UserRepo.GetByID(r.Context(), uid); err == nil {
			targetUsername = u.Username
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_set_role", targetUsername, fmt.Sprintf(`{"role":%q}`, newRole))
		redir("")
		return

	case "reset_password":
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		newPass := r.FormValue("password")
		if newPass == "" {
			redir("password is empty")
			return
		}
		if err := user.ValidatePassword(newPass); err != nil {
			redir(err.Error())
			return
		}
		if err := h.UserRepo.SetPassword(r.Context(), uid, newPass); err != nil {
			redir("reset: " + err.Error())
			return
		}
		// SetPassword ended the account's sessions; a superadmin resetting
		// their own password keeps this one (no-op for anyone else's).
		h.reissueSessionAfterPasswordChange(w, r, uid)
		targetUsername := ""
		if u, err := h.UserRepo.GetByID(r.Context(), uid); err == nil {
			targetUsername = u.Username
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_reset_password", targetUsername, "")
		redir("")
		return

	case "delete":
		// After delete the target user is gone, so we can't return to the
		// detail page.  Force the user back to the list.
		redirTo = base + "/admin/users/"
		uid, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
		if err != nil || uid <= 0 {
			redir("invalid id")
			return
		}
		// Cannot delete yourself (= the UI hides the button, but be defensive)
		if uid == pay.UserID {
			redir("cannot delete yourself")
			return
		}
		// target username (= for logging)
		targetUsername := ""
		if u, err := h.UserRepo.GetByID(r.Context(), uid); err == nil {
			targetUsername = u.Username
		}
		if err := h.UserRepo.Delete(r.Context(), uid); err != nil {
			redir(roleErrMsg(err))
			return
		}
		h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "user_delete", targetUsername, "")
		redir("")
		return

	default:
		redir("unknown op: " + op)
	}
}

// userUpdateDetail is the audit detail of one save of the edit page: the
// fields as saved, and under "before" what each one the save changed held.
// Of a password it says only that there is a new one.
func userUpdateDetail(was, now user.AccountEdit) string {
	before := map[string]any{}
	if was.Role != now.Role {
		before["role"] = was.Role
	}
	if was.Email != now.Email {
		before["email"] = was.Email
	}
	if was.AlertOptOut != now.AlertOptOut {
		before["alert_opt_out"] = was.AlertOptOut
	}
	if was.PasswordLocked != now.PasswordLocked {
		before["password_locked"] = was.PasswordLocked
	}
	b, _ := json.Marshal(struct {
		Role            string         `json:"role"`
		Email           string         `json:"email"`
		AlertOptOut     bool           `json:"alert_opt_out"`
		PasswordLocked  bool           `json:"password_locked"`
		PasswordChanged bool           `json:"password_changed"`
		Before          map[string]any `json:"before,omitempty"`
	}{now.Role, now.Email, now.AlertOptOut, now.PasswordLocked, now.NewPassword != "", before})
	return string(b)
}

// roleErrMsg: convert business errors like "the last superadmin" into a user-facing message.
func roleErrMsg(err error) string {
	if errors.Is(err, user.ErrLastSuperadmin) {
		return "cannot remove the last superadmin"
	}
	if errors.Is(err, user.ErrNotFound) {
		return "user not found"
	}
	return err.Error()
}

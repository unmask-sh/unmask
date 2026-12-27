package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// A viewer is sent no alert.  Its profile page offered the opt-out and called
// the address the alerts' destination, and the users page had the ✓ of an
// account alerts go to for it, and for a suspended one.
func TestViewerIsNotOfferedAlerts(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	ctx := context.Background()
	add := func(name, role string, optOut bool) *user.User {
		t.Helper()
		u, err := h.UserRepo.CreateWithProfile(ctx, name, "test-password-1", role, name+"@example.com", optOut)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	root := add("root", user.RoleSuperadmin, false)
	quiet := add("quiet", user.RoleAdmin, true)
	vera := add("vera", user.RoleViewer, true)
	gone := add("gone", user.RoleAdmin, false)
	if err := h.UserRepo.SetDisabled(ctx, gone.ID, true); err != nil {
		t.Fatal(err)
	}
	profile := func(u *user.User) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/profile/", nil)
		req.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminProfileIndex(rr, asUser(req, u.ID, u.Role))
		return rr.Body.String()
	}
	for _, u := range []*user.User{root, quiet, vera} {
		body, want := profile(u), u != vera
		if got := strings.Contains(body, `name="alert_opt_out"`); got != want {
			t.Errorf("%s: the opt-out is offered: %v", u.Username, got)
		}
		if got := strings.Contains(body, i18n.T(i18n.LangEN, "profile.profile_desc")); got != want {
			t.Errorf("%s: the address is called the alerts' destination: %v", u.Username, got)
		}
		if got := strings.Contains(body, "opt-out"); got != want {
			t.Errorf("%s: the page speaks of an opt-out: %v", u.Username, got)
		}
		if !strings.Contains(body, i18n.T(i18n.LangEN, "profile.desc_reset")) || strings.Contains(body, i18n.T(i18n.LangEN, "profile.desc_locked")) {
			t.Errorf("%s: the page does not say that a reset link goes to the address", u.Username)
		}
	}
	// A shared login is sent no reset link when somebody asks for one: only
	// an administrator's link goes to its address.
	shared := add("shared", user.RoleViewer, false)
	if err := h.UserRepo.SetPasswordLocked(ctx, shared.ID, true); err != nil {
		t.Fatal(err)
	}
	if body := profile(shared); strings.Contains(body, i18n.T(i18n.LangEN, "profile.desc_reset")) || !strings.Contains(body, i18n.T(i18n.LangEN, "profile.desc_locked")) {
		t.Error("a login with its password locked is told that a reset link goes to its address")
	}
	// Its save leaves the choice an administrator made for the account as it
	// is: the page has no box for it.
	if msg := saveMessage(postOwnProfile(h, vera, url.Values{"op": {"profile"}, "email": {"vera@example.com"}})); msg != "" {
		t.Fatalf("the viewer's save: %s", msg)
	}
	if u, err := h.UserRepo.GetByID(ctx, vera.ID); err != nil || !u.AlertOptOut {
		t.Errorf("a viewer's save changed the opt-out (%v)", err)
	}
	if msg := saveMessage(postOwnProfile(h, quiet, url.Values{"op": {"profile"}, "email": {"quiet@example.com"}})); msg != "" {
		t.Fatalf("the admin's save: %s", msg)
	}
	if u, err := h.UserRepo.GetByID(ctx, quiet.ID); err != nil || u.AlertOptOut {
		t.Errorf("an admin's save with the box cleared kept the opt-out (%v)", err)
	}

	// The marks of the user list; with recipients of their own in the
	// notification settings no account is mailed, and the page says so.
	marks := func(want map[string]bool, toList bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/users/", nil)
		rr := httptest.NewRecorder()
		h.AdminUsersIndex(rr, asUser(req, root.ID, root.Role))
		if got := strings.Contains(rr.Body.String(), `id="alerts-mail-to"`); got != toList {
			t.Errorf("the list says that alerts go to the recipients of the settings: %v", got)
		}
		for name, want := range want {
			_, row, found := strings.Cut(rr.Body.String(), ">"+name+"</strong>")
			row, _, _ = strings.Cut(row, "</tr>")
			if !found || strings.Contains(row, "✓") != want {
				t.Errorf("the list: %s has the alert mark: %v (found %v)", name, !want, found)
			}
		}
	}
	marks(map[string]bool{"root": true, "vera": false, "gone": false}, false)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Notifications.MailTo = "ops@example.com" })
	marks(map[string]bool{"root": false, "vera": false, "gone": false}, true)
	if strings.Contains(profile(root), i18n.T(i18n.LangEN, "profile.profile_desc")) {
		t.Error("alerts go to the recipients of the settings, and the profile says they go to the account's address")
	}
}

// TestProfileOptOutReflectsMailTo: the per-user alert opt-out only matters on
// the fallback path (alerts to admin users).  With notifications.mail_to set,
// that path is never taken -- so the profile keeps the checkbox EDITABLE (the
// stored value matters again the moment mail_to is emptied) and annotates why
// it is currently moot.  No setting may look effective while doing nothing.
func TestProfileOptOutReflectsMailTo(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	ctx := context.Background()
	u, err := h.UserRepo.CreateWithProfile(ctx, "opty", "test-password-opty", "superadmin", "opty@example.com", true /* opted out */)
	if err != nil {
		t.Fatal(err)
	}
	render := func() string {
		req := httptest.NewRequest(http.MethodGet, "/unmask/admin/profile/", nil)
		req = req.WithContext(context.WithValue(req.Context(), sessionCtxKey{},
			&SessionPayload{UserID: u.ID, Role: "superadmin"}))
		rr := httptest.NewRecorder()
		h.AdminProfileIndex(rr, req)
		if rr.Code != http.StatusOK {
			t.Fatalf("profile: want 200, got %d", rr.Code)
		}
		return rr.Body.String()
	}
	liveCheckbox := `<input type="checkbox" name="alert_opt_out" value="1" checked`

	// mail_to unset: a normal checkbox, no annotation.
	body := render()
	if !strings.Contains(body, liveCheckbox) {
		t.Error("without mail_to the opt-out must be a live checkbox")
	}
	if strings.Contains(body, "mail_to") {
		t.Error("without mail_to there is nothing to annotate")
	}

	// mail_to set: the checkbox stays live and editable; an annotation says
	// the setting is currently moot and why.
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Notifications.MailTo = "alerts@example.com" })
	body = render()
	if !strings.Contains(body, liveCheckbox) {
		t.Error("with mail_to set the opt-out must STAY editable")
	}
	if strings.Contains(body, `<input type="checkbox" disabled`) || strings.Contains(body, `type="hidden" name="alert_opt_out"`) {
		t.Error("with mail_to set the checkbox must not be disabled or shadowed by a hidden field")
	}
	if !strings.Contains(body, "mail_to") {
		t.Error("with mail_to set the annotation must say why the toggle is currently moot")
	}
}

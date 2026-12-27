package handlers

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// forgotFrom posts the forgot-password form from the given address.
func forgotFrom(t *testing.T, h *Handler, addr, identifier string) {
	t.Helper()
	form := url.Values{"identifier": {identifier}}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/forgot-password", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = addr
	rr := httptest.NewRecorder()
	h.AdminForgotPasswordPost(rr, req)
	if rr.Code != http.StatusFound || !strings.HasSuffix(rr.Header().Get("Location"), "/admin/forgot-password?sent=1") {
		t.Fatalf("forgot from %s: %d %q, want the page every request gets", addr, rr.Code, rr.Header().Get("Location"))
	}
}

// An account holds one reset link at a time, and every request for one used
// to replace it: whoever knew a user name or an address could keep the
// owner's link dead by asking again as each mail went out, from as many
// addresses as the per-address cap took, and fill the owner's mailbox on the
// way.  An account is now sent one link in resetLinkEvery, whoever asks.
func TestForgotPasswordLeavesARecentLinkAlone(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	u, err := h.UserRepo.CreateWithProfile(ctx, "erin", "test-password-erin", "admin", "erin@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	stored := func() string {
		t.Helper()
		again, err := h.UserRepo.GetByID(ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return again.ResetToken.String
	}
	hashOf := func(tok string) string { sum := sha256.Sum256([]byte(tok)); return hex.EncodeToString(sum[:]) }
	noMail := func(what string) {
		t.Helper()
		select {
		case m := <-stub.messages:
			t.Errorf("%s: a mail went out:\n%s", what, m)
		case <-time.After(400 * time.Millisecond):
		}
	}
	// windowOver moves the account's last link out of the window, as the
	// clock would.
	windowOver := func() {
		t.Helper()
		res, err := h.DB.Exec(`UPDATE unmask_login_throttle SET locked_until = ? WHERE k = ?`, time.Now().Unix()-1, resetLinkKey(u.ID))
		if err != nil {
			t.Fatal(err)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			t.Fatalf("%d rows hold the account's last link, want 1", n)
		}
	}

	// The owner asks, and is mailed a link.
	forgotFrom(t, h, "198.51.100.1:1000", "erin")
	m := resetPathRE.FindStringSubmatch(stub.waitMessage(t))
	if m == nil {
		t.Fatal("the first mail carries no reset path")
	}
	first := m[1]
	if stored() != hashOf(first) {
		t.Fatal("the account does not hold the mailed link")
	}

	// Somebody else asks for the same account, by its name and by its
	// address, from other addresses: the same page, no other link, no other
	// mail -- and the owner's link is still the account's.
	forgotFrom(t, h, "203.0.113.7:1000", "erin")
	forgotFrom(t, h, "203.0.113.8:1000", "erin@example.com")
	noMail("a second request inside the window")
	if stored() != hashOf(first) {
		t.Fatal("a second request replaced the link the owner was mailed")
	}

	// The window over, a request is answered again, and the new link takes
	// the old one's place (the account still holds one).
	windowOver()
	forgotFrom(t, h, "203.0.113.9:1000", "erin")
	m = resetPathRE.FindStringSubmatch(stub.waitMessage(t))
	if m == nil || m[1] == first {
		t.Fatalf("after the window: no new link in the mail (%v)", m)
	}
	second := m[1]
	if stored() != hashOf(second) {
		t.Fatal("after the window the account does not hold the new link")
	}
	if _, err := h.UserRepo.UserByResetLink(ctx, first); err == nil {
		t.Error("the replaced link still redeems")
	}

	// An administrator's setup link is the account's link too: sent, it is
	// left alone by the forgot page for the same time -- and the
	// administrator's own resend is not held up.
	windowOver()
	superadmin, err := h.UserRepo.Create(ctx, "root", "test-password-root", user.RoleSuperadmin)
	if err != nil {
		t.Fatal(err)
	}
	resend := func() string {
		t.Helper()
		form := url.Values{"op": {"send_setup_link"}, "id": {strconv.FormatInt(u.ID, 10)}}
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/users/save", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminUsersSave(rr, asUser(req, superadmin.ID, superadmin.Role))
		if rr.Code != http.StatusFound {
			t.Fatalf("resend: %d %s", rr.Code, rr.Body.String())
		}
		mm := resetPathRE.FindStringSubmatch(stub.waitMessage(t))
		if mm == nil {
			t.Fatal("the setup mail carries no path")
		}
		return mm[1]
	}
	invite := resend()
	forgotFrom(t, h, "203.0.113.10:1000", "erin")
	noMail("a forgot request right after an administrator's setup link")
	if stored() != hashOf(invite) {
		t.Fatal("a forgot request replaced the setup link an administrator had just sent")
	}
	if again := resend(); again == invite || stored() != hashOf(again) {
		t.Error("the administrator's own resend was held up")
	}

	// Another account is not held by this one's window.
	if _, err := h.UserRepo.CreateWithProfile(ctx, "frank", "test-password-frank", "admin", "frank@example.com", false); err != nil {
		t.Fatal(err)
	}
	forgotFrom(t, h, "203.0.113.11:1000", "frank")
	if mm := resetPathRE.FindStringSubmatch(stub.waitMessage(t)); mm == nil {
		t.Error("another account's request was not answered")
	}
}

// A link that was ended, or used, is no reason to send none: inside the
// window the page would say that the link already mailed stays valid.
func TestForgotPasswordReplacesAnEndedLink(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	u, err := h.UserRepo.CreateWithProfile(ctx, "erin", "test-password-erin", "admin", "erin@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	mailed := func(addr string) string {
		t.Helper()
		forgotFrom(t, h, addr, "erin")
		m := resetPathRE.FindStringSubmatch(stub.waitMessage(t))
		if m == nil {
			t.Fatal("the mail carries no reset path")
		}
		return m[1]
	}
	first := mailed("198.51.100.1:1000")
	if err := h.UserRepo.SetPassword(ctx, u.ID, "test-password-set-by-hand"); err != nil {
		t.Fatal(err)
	}
	second := mailed("198.51.100.2:1000") // the first ended with the password
	if second == first {
		t.Fatal("the same link again")
	}
	if err := h.UserRepo.SetPasswordByResetLink(ctx, u.ID, second, "test-password-by-the-link"); err != nil {
		t.Fatalf("the second link: %v", err)
	}
	mailed("198.51.100.3:1000") // the second was used
}

// A link mailed to set a password is good while the account is what it was
// when the mail went out.  An invitation sent to a mistyped address must not
// open the account once the address is corrected, nor a link in a mailbox
// somebody else reads once its owner has set another password.
func TestAMailedLinkEndsWithWhatItWasSentFor(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	if _, err := h.UserRepo.Create(ctx, "root", "test-password-root", user.RoleSuperadmin); err != nil {
		t.Fatal(err)
	}
	// An administrator's change on the users page, and the account's own on
	// its profile page: each says why it was refused, "" when it was not.
	admin := func(form url.Values) func(u *user.User) string {
		return func(u *user.User) string {
			form.Set("id", strconv.FormatInt(u.ID, 10))
			return saveMessage(postUsersSave(t, h, form))
		}
	}
	own := func(form url.Values) func(u *user.User) string {
		return func(u *user.User) string { return saveMessage(postOwnProfile(h, u, form)) }
	}
	for i, c := range []struct {
		name   string
		change func(u *user.User) string
		ends   bool
	}{
		{"an administrator set the password", admin(url.Values{"op": {"reset_password"}, "password": {"set-by-the-admin-1"}}), true},
		{"an administrator corrected the address", admin(url.Values{"op": {"update"}, "role": {"admin"}, "email": {"right-1@example.com"}}), true},
		{"the account was suspended and restored", func(u *user.User) string {
			if msg := admin(url.Values{"op": {"set_disabled"}, "disabled": {"1"}})(u); msg != "" {
				return msg
			}
			return admin(url.Values{"op": {"set_disabled"}, "disabled": {"0"}})(u)
		}, true},
		{"its owner changed the password", own(url.Values{"op": {"password"}, "current_password": {"test-password-first"}, "new_password": {"set-by-the-owner-1"}, "confirm_password": {"set-by-the-owner-1"}}), true},
		{"its owner changed the address", own(url.Values{"op": {"profile"}, "email": {"right-4@example.com"}, "email_current_password": {"test-password-first"}}), true},

		{"its owner turned the alerts off", own(url.Values{"op": {"profile"}, "email": {"mailed-5@example.com"}, "alert_opt_out": {"1"}}), false},
	} {
		n := strconv.Itoa(i)
		u, err := h.UserRepo.CreateWithProfile(ctx, "carol"+n, "test-password-first", "admin", "mailed-"+n+"@example.com", false)
		if err != nil {
			t.Fatal(err)
		}
		admin(url.Values{"op": {"send_setup_link"}})(u)
		m := resetPathRE.FindStringSubmatch(stub.waitMessage(t))
		if m == nil {
			t.Fatal("the mail carries no link")
		}
		if msg := c.change(u); msg != "" {
			t.Fatalf("%s: refused: %s", c.name, msg)
		}
		form := url.Values{"token": {m[1]}, "password": {"chosen-by-the-holder-1"}, "password2": {"chosen-by-the-holder-1"}}
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/reset-password", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminResetPasswordPost(rr, req)
		want := "/unmask/admin/login?reset=1"
		if c.ends {
			want = "/unmask/admin/reset-password?token=&err=invalid"
		}
		if loc := rr.Header().Get("Location"); loc != want {
			t.Errorf("%s: the link mailed before answers %q, want %q", c.name, loc, want)
		}
	}
}

// The page says "try again in a moment" when the new password could not be
// saved, and the link it was opened with still works then.  It had been spent
// before the save: every further try was told to enter a password.
func TestResetLinkIsGoodAfterASaveThatFailed(t *testing.T) {
	h, _ := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	u, err := h.UserRepo.CreateWithProfile(ctx, "erin", "test-password-erin", "admin", "erin@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	link := strings.Repeat("ab", 32)
	if err := h.UserRepo.IssueResetToken(ctx, u.ID, link, 3600); err != nil {
		t.Fatal(err)
	}
	post := func() string {
		form := url.Values{"token": {link}, "password": {"chosen-by-erin-1"}, "password2": {"chosen-by-erin-1"}}
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/reset-password", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminResetPasswordPost(rr, req)
		return rr.Header().Get("Location")
	}
	if _, err := h.DB.Exec(`CREATE TRIGGER refuse_pw BEFORE UPDATE OF password_hash ON unmask_user BEGIN SELECT RAISE(ABORT, 'refused by the test'); END`); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if loc, want := post(), "/unmask/admin/reset-password?token="+link+"&err=set"; loc != want {
			t.Errorf("a save that failed: to %q, want the form with the link (%q)", loc, want)
		}
	}
	if _, err := h.DB.Exec(`DROP TRIGGER refuse_pw`); err != nil {
		t.Fatal(err)
	}
	if loc := post(); loc != "/unmask/admin/login?reset=1" {
		t.Errorf("the next try: to %q, want the password set", loc)
	}
	if cur, err := h.UserRepo.GetByID(ctx, u.ID); err != nil || user.CheckPassword(cur.PasswordHash, "chosen-by-erin-1") != nil {
		t.Errorf("the password is not the one chosen (%v)", err)
	}
	if loc := post(); loc != "/unmask/admin/reset-password?token=&err=invalid" {
		t.Errorf("the link once it is used: to %q", loc)
	}
}

// With the accounts unreadable the forgot-password page sends nothing, and
// the reset page cannot tell a good link from an invalid one.  Both say that
// the database did not answer, for a name that is an account and for one that
// is not, and the link is good for the next try.
func TestResetLinkPagesTellADatabaseErrorFromAnUnknownAccount(t *testing.T) {
	h, stub := newInviteTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) { s.Server.BasePath = "/unmask" })
	ctx := context.Background()
	u, err := h.UserRepo.CreateWithProfile(ctx, "erin", "test-password-erin", "admin", "erin@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	forgotFrom(t, h, "198.51.100.1:1000", "erin")
	m := resetPathRE.FindStringSubmatch(stub.waitMessage(t))
	if m == nil {
		t.Fatal("the mail carries no reset path")
	}
	post := func(path string, form url.Values, fn http.HandlerFunc) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.RemoteAddr = "198.51.100.2:1000"
		rr := httptest.NewRecorder()
		fn(rr, req)
		return rr
	}
	redeem := func() *httptest.ResponseRecorder {
		return post("/unmask/admin/reset-password", url.Values{"token": {m[1]}, "password": {"chosen-by-erin-1"}, "password2": {"chosen-by-erin-1"}}, h.AdminResetPasswordPost)
	}

	readable := accountsUnreadable(t, h)
	for what, rr := range map[string]*httptest.ResponseRecorder{
		"a link asked for by a name that is an account": post("/unmask/admin/forgot-password", url.Values{"identifier": {"erin"}}, h.AdminForgotPasswordPost),
		"a link asked for by a name that is none":       post("/unmask/admin/forgot-password", url.Values{"identifier": {"nobody"}}, h.AdminForgotPasswordPost),
		"a good link": redeem(),
	} {
		if rr.Code != http.StatusServiceUnavailable || rr.Header().Get("Retry-After") == "" {
			t.Errorf("%s: %d to %q, want 503", what, rr.Code, rr.Header().Get("Location"))
		}
	}
	readable()
	if loc := redeem().Header().Get("Location"); loc != "/unmask/admin/login?reset=1" {
		t.Errorf("the link once the database answers: to %q, want the password set", loc)
	}
	if now, err := h.UserRepo.GetByID(ctx, u.ID); err != nil || user.CheckPassword(now.PasswordHash, "chosen-by-erin-1") != nil {
		t.Errorf("the password was not set (%v)", err)
	}
	// The opposite: a spent link and a name nobody has keep their answers.
	if loc := redeem().Header().Get("Location"); !strings.HasSuffix(loc, "err=invalid") {
		t.Errorf("the link a second time: to %q, want err=invalid", loc)
	}
	forgotFrom(t, h, "198.51.100.3:1000", "nobody")
}

// The page says how often a link is sent; the number is the code's.
func TestForgotPageNamesTheWindow(t *testing.T) {
	want := strconv.Itoa(int(resetLinkEvery / time.Minute))
	if newLoginThrottle().resetEvery != resetLinkEvery || resetLinkEvery < time.Minute {
		t.Fatalf("resetEvery = %s, resetLinkEvery = %s", newLoginThrottle().resetEvery, resetLinkEvery)
	}
	for _, lang := range []i18n.Lang{"en", "ja"} {
		text := i18n.T(lang, "forgot.sent")
		if !strings.Contains(text, want+" minutes") && !strings.Contains(text, want+" 分") {
			t.Errorf("forgot.sent (%s) does not name the %s minutes a link is sent once in: %q", lang, want, text)
		}
	}
}

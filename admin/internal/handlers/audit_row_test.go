package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// hungUp is r as a handler sees it once its client has gone: the browser left
// the page, and nginx closed the connection to the daemon after it.
func hungUp(r *http.Request) *http.Request {
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	return r.WithContext(ctx)
}

// A save does not look at the request's context and is made; its row in the
// audit log was written on that context, and was not.  Whoever closed the
// connection right after a save left no trace of the change, and the log had
// no line of it either.
func TestASaveIsAuditedAlthoughItsClientHungUp(t *testing.T) {
	h := auditedHandler(t)
	form := url.Values{"url": {"https://hooks.example.com/changed"}, "format": {"discord"}}
	req := asRole(httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=notifications", strings.NewReader(form.Encode())), user.RoleSuperadmin)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.AdminSettingsSave(httptest.NewRecorder(), hungUp(req))

	cur, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if cur.Notifications.URL != "https://hooks.example.com/changed" {
		t.Fatalf("the save was not made (%q)", cur.Notifications.URL)
	}
	if targets, _ := settingsSaveRows(t, h); len(targets) != 1 || targets[0] != "notifications" {
		t.Fatalf("the save is made and live; the audit log has %v of it, want one row of the notifications tab", targets)
	}
	var who string
	if err := h.DB.QueryRow(`SELECT username FROM unmask_user_audit WHERE action = 'settings_save'`).Scan(&who); err != nil || who == "" {
		t.Errorf("the row does not say who made the save (%v)", err)
	}
}

// A sign-out whose tab is closed as the button is pressed is one.
func TestSigningOutEndsTheSessionAlthoughItsTabIsClosed(t *testing.T) {
	h := sessionStampHandler(t)
	c, rr := signIn(h, "root", "test-password-root")
	if c == nil {
		t.Fatalf("no session (%d)", rr.Code)
	}
	if _, in := serveWithSession(h, c); !in {
		t.Fatal("the session is not good before the sign-out")
	}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/logout", nil)
	req.AddCookie(c)
	h.AdminLogout(httptest.NewRecorder(), hungUp(req))
	if _, in := serveWithSession(h, c); in {
		t.Error("the session is still good after the sign-out")
	}
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = 'logout' AND username = 'root'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the sign-out has %d row(s) in the audit log (%v), want 1", n, err)
	}
}

// A change is saved and in force before nginx's configuration is rendered,
// and the render can fail on its own.  The settings page writes its row
// first; the restore, the upgrade review and bot hunt's three rules returned
// on the failure ahead of theirs.
func TestAChangeIsAuditedAlthoughItsRenderFails(t *testing.T) {
	savedGroups := nginxconf.JA4VerdictGroups
	nginxconf.JA4VerdictGroups = append(append([]nginxconf.JA4VerdictGroup{}, savedGroups...), nginxconf.JA4VerdictGroup{
		ID: "test_future_verdict", Label: "synthetic future verdict", AddedIn: "v9.9.9",
		Rules: []nginxconf.JA4VerdictRule{{ID: 9001, Pattern: "t13dfuture_", Verdict: "test_future", Action: nginxconf.JA4ActionBot}},
	})
	t.Cleanup(func() { nginxconf.JA4VerdictGroups = savedGroups })
	for _, tc := range []struct {
		name, action string
		change       func(t *testing.T, h *Handler, uid int64)
		made         func(s *settings.Settings) bool
	}{
		{"the restore", "settings_save", func(t *testing.T, h *Handler, uid int64) {
			before := h.snapshotSettings()
			before.Notifications.SiteLabel = "restored"
			restore(h, uid, restoreRow(t, h, uid, before))
			// restoreRow's own row is not the restore's.
			if _, err := h.DB.Exec(`DELETE FROM unmask_user_audit WHERE target = 'notifications'`); err != nil {
				t.Fatal(err)
			}
		}, func(s *settings.Settings) bool { return s.Notifications.SiteLabel == "restored" }},
		{"bot hunt's User-Agent rule", "hunt_ua_blacklist", func(t *testing.T, h *Handler, uid int64) {
			err := h.appendUABlacklist(asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/hunt/action", nil), uid), "A15Bot", "a15", "", "auditor", uid)
			if err == nil || !strings.Contains(err.Error(), "the rule is saved") {
				t.Errorf("the page is told %v, want that the rule is saved and the render failed", err)
			}
		}, func(s *settings.Settings) bool { return len(s.Nginx.ChallengeTargets.Extra) == 1 }},
		{"bot hunt's network rule", "hunt_asn_rule", func(_ *testing.T, h *Handler, uid int64) {
			_ = h.appendASNRule(asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/hunt/action", nil), uid), 64500, "a15", "", "auditor", uid)
		}, func(s *settings.Settings) bool { return len(s.Nginx.Asn.Rules) == 1 }},
		{"bot hunt's fingerprint rule", "hunt_ja4_bot", func(_ *testing.T, h *Handler, uid int64) {
			_ = h.appendJA4Bot(asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/hunt/action", nil), uid), "t13d1516h2_8daaf6152771_02713d6af862", "a15", "auditor", uid)
		}, func(s *settings.Settings) bool { return len(s.Nginx.JA4Verdicts.Extra) == 1 }},
		{"the upgrade review", "upgrade_review_apply", func(_ *testing.T, h *Handler, uid int64) {
			h.AdminUpgradeReviewApply(httptest.NewRecorder(), asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/upgrade-review/apply?version=9.9.9", nil), uid))
		}, func(s *settings.Settings) bool { return s.Nginx.EnforcementReviewedVersion == "v9.9.9" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, cfgPath, uid := auditHandler(t)
			h.Version = "9.9.9"
			s := h.snapshotSettings()
			s.Nginx.OutputDir = filepath.Join(cfgPath, "nginx") // its parent is a file: nothing can be rendered into it
			s.Nginx.UpgradeReviewPolicy = settings.UpgradeReviewReview
			s.Nginx.EnforcementReviewedVersion = "v0.1.0"
			if err := settings.Save(s, cfgPath); err != nil {
				t.Fatal(err)
			}
			h.SetSettings(s)
			tc.change(t, h, uid)
			if !tc.made(h.cfg()) {
				t.Fatal("the change was not made")
			}
			var n int
			if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_user_audit WHERE action = ?`, tc.action).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("the change is made and in force; the audit log has %d row(s) of it, want 1", n)
			}
		})
	}
}

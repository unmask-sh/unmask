package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestSwitchingTheDatabaseReviewsNothing: the setup wizard stamps a fresh
// install as reviewed up to its own release, because nothing an update added
// is on it.  Run again on a running install -- another database, one more
// admin -- it stamped that one too: everything held for the operator's review
// came into force, and the overview had nothing left to say about it.
func TestSwitchingTheDatabaseReviewsNothing(t *testing.T) {
	h, uid := reconfHandler(t, true)
	h.Version = "0.9.9"
	seed, err := settings.LoadFromYAML("secret: {bv_secret: test-secret, admin_secret: " + reconfAdminSecret + "}\n" +
		"nginx: {upgrade_review_policy: review, enforcement_reviewed_version: v0.1.40}\n")
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(h.ConfigPath)
	seed.DB = h.cfg().DB
	seed.Nginx.OutputDir = dir
	seed.CommunityBans.MapDir = dir
	if err := settings.Save(seed, h.ConfigPath); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(seed)
	held := len(nginxconf.HeldEnforcementPresets(seed))
	if held == 0 {
		t.Fatal("nothing is held for review: the test shows nothing")
	}
	prev := scheduleReexecFn
	scheduleReexecFn = func() {}
	t.Cleanup(func() { scheduleReexecFn = prev; dropWizardState("sess:" + strconv.FormatInt(uid, 10)) })

	session := superadminCookie(t, h, uid)
	post := func(fn http.HandlerFunc, form url.Values) string {
		t.Helper()
		form.Set("_csrf", csrfTokenFor(reconfAdminSecret, session.Value))
		r := httptest.NewRequest(http.MethodPost, "/admin/setup/x", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(session)
		w := httptest.NewRecorder()
		fn(w, r)
		if w.Code != http.StatusFound {
			t.Fatalf("a step of the wizard: %d %s", w.Code, w.Body.String())
		}
		return w.Header().Get("Location")
	}
	post(h.AdminSetupSaveDB, url.Values{"driver": {"sqlite"}, "sqlite_path": {filepath.Join(dir, "new.sqlite")}})
	post(h.AdminSetupSaveUser, url.Values{
		"username": {"admin"}, "password": {"correct-horse-battery"}, "password_confirm": {"correct-horse-battery"},
	})
	if loc := post(h.AdminSetupInstall, url.Values{}); !strings.Contains(loc, "restart=1") {
		t.Fatalf("the database was not switched: %s", loc)
	}
	got, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(nginxconf.HeldEnforcementPresets(got)); n != held {
		t.Errorf("held for the operator's review: %d before the database was changed, %d after (reviewed %q, policy %q)",
			held, n, got.Nginx.EnforcementReviewedVersion, got.Nginx.UpgradeReviewPolicy)
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Applying from the banner advances enforcement_reviewed_version to this binary,
// so every held preset activates (nothing stays held afterward).
func TestUpgradeReviewApplyAdvancesReviewedVersion(t *testing.T) {
	saved := nginxconf.JA4VerdictGroups
	nginxconf.JA4VerdictGroups = append(append([]nginxconf.JA4VerdictGroup{}, saved...),
		nginxconf.JA4VerdictGroup{
			ID:      "test_future_verdict",
			Label:   "synthetic future verdict",
			AddedIn: "v9.9.9",
			Rules:   []nginxconf.JA4VerdictRule{{ID: 9001, Pattern: "t13dfuture_", Verdict: "test_future", Action: nginxconf.JA4ActionBot}},
		})
	t.Cleanup(func() { nginxconf.JA4VerdictGroups = saved })

	var base settings.Settings
	base.Server.BasePath = "/unmask"
	base.Nginx.OutputDir = t.TempDir() // keep the post-apply Render off the real FHS path
	base.Nginx.UpgradeReviewPolicy = settings.UpgradeReviewReview
	base.Nginx.EnforcementReviewedVersion = "v0.1.0" // older than the synthetic preset

	h := newTestHandler(t)
	h.Version = "9.9.9" // "v"+Version must parse, and equal the synthetic AddedIn
	cfgPath := filepath.Join(t.TempDir(), "config.yml")
	if err := settings.Save(base, cfgPath); err != nil {
		t.Fatal(err)
	}
	h.ConfigPath = cfgPath
	h.SetSettings(base)

	if len(nginxconf.HeldEnforcementPresets(base)) == 0 {
		t.Fatal("precondition: the synthetic preset should be held before apply")
	}

	apply := func(query string) settings.Settings {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/unmask/admin/upgrade-review/apply"+query, nil)
		req.AddCookie(issueSessionCookie(h.adminSecret(), "/unmask", 1, "superadmin", false, false, stampOf(t, h, 1)))
		rr := httptest.NewRecorder()
		h.AdminUpgradeReviewApply(rr, req)
		if rr.Code != http.StatusFound {
			t.Fatalf("apply status %d, want 302", rr.Code)
		}
		loaded, err := settings.Load(cfgPath)
		if err != nil {
			t.Fatal(err)
		}
		return loaded
	}
	// The button of a banner that the release before drew, with its list: from
	// before the form named one, and from after.
	for _, q := range []string{"", "?version=9.9.8"} {
		if got := apply(q).Nginx.EnforcementReviewedVersion; got != "v0.1.0" {
			t.Errorf("%q: a banner of another release counts as a review up to %s", q, got)
		}
	}
	loaded := apply("?version=9.9.9")
	if got := loaded.Nginx.EnforcementReviewedVersion; got != "v9.9.9" {
		t.Errorf("reviewed version on disk = %q, want v9.9.9", got)
	}
	if n := len(nginxconf.HeldEnforcementPresets(loaded)); n != 0 {
		t.Errorf("after apply: %d preset(s) still held on disk, want 0", n)
	}

	// The in-memory snapshot must be updated too, or the banner would persist and
	// the daemon's own matchers would keep holding until a restart.
	if got := h.cfg().Nginx.EnforcementReviewedVersion; got != "v9.9.9" {
		t.Errorf("in-memory reviewed version = %q, want v9.9.9 (SetSettings not called?)", got)
	}
	if n := len(nginxconf.HeldEnforcementPresets(*h.cfg())); n != 0 {
		t.Errorf("after apply: %d preset(s) still held in-memory, want 0", n)
	}
}

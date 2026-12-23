package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// saveTab saves a tab's own form with one change and returns where the page
// goes and the settings as they are then.
func saveTab(t *testing.T, h *Handler, tab, section string, change func(url.Values)) (string, settings.Settings) {
	t.Helper()
	code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section="+section, urlEncoded, tabForm(t, h, tab, section, change).Encode())
	to, _ := got["to"].(string)
	if code != http.StatusOK || !strings.Contains(to, "saved=1") {
		t.Fatalf("%s: %d %v", section, code, got)
	}
	s, err := settings.Load(h.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	return to, s
}

func untouched(url.Values) {}

// A protection an update added waits for the operator's review.  Its box is
// ticked on its tab, and only the overview page said that it is not in force.
func TestAProtectionHeldForReviewIsMarked(t *testing.T) {
	mark := `class="held-mark"`
	marks := func(reviewed string) map[string]int {
		h := networkTabHandler(t, func(s *settings.Settings) {
			s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, reviewed
		})
		out := map[string]int{}
		for _, tab := range []string{"rate-limit", "ua-filter", "ja4-verdicts", "honeypot"} {
			out[tab] = strings.Count(draftPage(t, h, tab, nil), mark)
		}
		return out
	}
	old := marks("v0.0.1")
	for tab, n := range old {
		if n == 0 {
			t.Errorf("%s: nothing was reviewed, and nothing has a mark", tab)
		}
	}
	// The reuse cap and the pass budget; the cap's own tier is not named
	// beside it.
	if old["rate-limit"] != 2 {
		t.Errorf("the rate limit tab has %d marks, want 2", old["rate-limit"])
	}
	for tab, n := range marks("v99.0.0") {
		if n != 0 {
			t.Errorf("%s: %d marks with everything reviewed", tab, n)
		}
	}
}

// The action picked for a preset stays when the preset is turned off.
func TestAPresetThatIsOffKeepsItsAction(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		s.Nginx.ChallengeTargets.DisabledPresets, s.Nginx.ChallengeTargets.PresetAction = []string{"empty"}, map[string]string{"empty": "deny"}
		s.Nginx.JA4Verdicts.DisabledPresets, s.Nginx.JA4Verdicts.PresetAction = []string{"tls12"}, map[string]string{"tls12": "deny"}
	})
	saveTab(t, h, "ua-filter", "ua-filter", untouched)
	_, s := saveTab(t, h, "ja4-verdicts", "ja4-verdicts", untouched)
	if a, b := s.Nginx.ChallengeTargets.PresetAction["empty"], s.Nginx.JA4Verdicts.PresetAction["tls12"]; a != "deny" || b != "deny" {
		t.Errorf("after a save that changed nothing the actions are %q and %q", a, b)
	}
}

// The performance tab: a save that changes nothing asks for no restart, and
// the custom card says what the figure in it comes to.
func TestPerformanceTabFigures(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) { s.DB.Driver = "sqlite" })
	if to, s := saveTab(t, h, "performance", "performance", untouched); strings.Contains(to, "restart=1") || s.DB.PerfProfile != "" {
		t.Errorf("a save that changed nothing: %s, the profile %q", to, s.DB.PerfProfile)
	}
	h = networkTabHandler(t, func(s *settings.Settings) {
		s.DB.Driver, s.DB.PerfProfile, s.DB.SQLiteCacheMB = "sqlite", settings.PerfProfileCustom, 64
	})
	v := h.retentionStats(context.Background(), time.UTC)
	for _, p := range v.MemProfiles {
		if p.ID == settings.PerfProfileCustom && p.TotalStr != v.MemTotalStr {
			t.Errorf("a cache of 64 MB: the custom card says %s, the line above the cards %s", p.TotalStr, v.MemTotalStr)
		}
	}
}

// The terms of the shared bans changed: agreeing to them is ticking the box.
// It was drawn ticked, and any save of the tab recorded the consent.
func TestNewTermsAreAcceptedByTickingTheBox(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) {
		c := &s.CommunityBans
		c.SubmitEnabled, c.TermsAcceptedAt, c.TermsAcceptedVersion = true, 1_700_000_000, settings.CurrentCommunityBansTermsVersion-1
	})
	_, s := saveTab(t, h, "community-bans", "community-bans", untouched)
	if c := s.CommunityBans; c.TermsAcceptedVersion != settings.CurrentCommunityBansTermsVersion-1 || c.TermsAcceptedAt != 1_700_000_000 || c.SubmitActive() {
		t.Errorf("a save of another field recorded the consent: version %d at %d", c.TermsAcceptedVersion, c.TermsAcceptedAt)
	}
	_, s = saveTab(t, h, "community-bans", "community-bans", func(f url.Values) { f.Set("report_enabled", "1") })
	if c := s.CommunityBans; !c.SubmitActive() || c.TermsAcceptedAt == 1_700_000_000 {
		t.Errorf("the box was ticked, and the consent is version %d at %d", c.TermsAcceptedVersion, c.TermsAcceptedAt)
	}
	// Agreed to: the box stays ticked from then on.
	if _, s = saveTab(t, h, "community-bans", "community-bans", untouched); !s.CommunityBans.SubmitActive() {
		t.Error("the next save took the consent back")
	}
}

// The audit log's page after a snapshot, which changes nothing, and after a
// restore, which may need more than it says it did.
func TestTheAuditLogSaysWhatWasDone(t *testing.T) {
	h, cfgPath, uid := auditHandler(t)
	page := func(query string) string {
		t.Helper()
		rr := httptest.NewRecorder()
		h.AdminAuditIndex(rr, asSuperadmin(httptest.NewRequest(http.MethodGet, "/unmask/admin/audit/?"+query, nil), uid))
		return rr.Body.String()
	}
	queryOf := func(rr *httptest.ResponseRecorder) string {
		u, err := url.Parse(rr.Header().Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		return u.RawQuery
	}
	restored, taken := i18n.T(i18n.LangEN, "audit.restored"), i18n.T(i18n.LangEN, "audit.snapshot_taken")

	req := asSuperadmin(httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/snapshot", strings.NewReader("name=before")), uid)
	req.Header.Set("Content-Type", urlEncoded)
	rr := httptest.NewRecorder()
	h.AdminSettingsSnapshot(rr, req)
	if body := page(queryOf(rr)); !strings.Contains(body, taken) || strings.Contains(body, restored) {
		t.Errorf("after a snapshot (%s) the page says that a state was restored", queryOf(rr))
	}

	// The state from before the database and the rate limit were changed.  The
	// place on the map is read as a value of its own each time: it was taken
	// for a change of what the daemon listens on.
	s := h.snapshotSettings()
	s.Server.MapLocation = &settings.MapLocation{Lat: 35.6, Lon: 139.7}
	h.SetSettings(s)
	id := restoreRow(t, h, uid, s)
	s.DB.MaxConns, s.RateLimit.Default.RequestsPerMin = 7, 7
	if err := settings.Save(s, cfgPath); err != nil {
		t.Fatal(err)
	}
	h.SetSettings(s)
	q := queryOf(restore(h, uid, id))
	if q != "reload=1&restart=1&saved=1" {
		t.Errorf("a restore of the database and the rate limit comes back with %q", q)
	}
	body := page(q)
	for _, want := range []string{restored, "nginx -s reload", i18n.T(i18n.LangEN, "audit.restored_restart")} {
		if !strings.Contains(body, want) {
			t.Errorf("after the restore the page lacks %q", want)
		}
	}
	// Once more: nothing changes any more.
	if q := queryOf(restore(h, uid, id)); q != "saved=1" {
		t.Errorf("a restore that changes nothing comes back with %q", q)
	}
}

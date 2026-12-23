package handlers

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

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

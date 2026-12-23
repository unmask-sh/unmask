package handlers

import (
	"net/http"
	"net/url"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Another operator's save lands while a settings page is being built, between
// the reading of its values and its answer (the sites, retention and ASN tabs
// count events for seconds there).  The page has the older values and says
// so: its save leaves the other one as it is.
func TestAPageBuiltDuringASaveIsTheOlderOne(t *testing.T) {
	h := networkTabHandler(t, func(s *settings.Settings) { s.EventsRetentionDays = 7 })
	settingsRenderHook = func() {
		if _, err := h.mutateSettings(func(s *settings.Settings) error { s.EventsRetentionDays = 30; return nil }); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(func() { settingsRenderHook = nil })
	form := tabForm(t, h, "retention", "retention", func(url.Values) {})
	settingsRenderHook = nil
	if form.Get("events_retention_days") != "7" {
		t.Fatalf("the page shows %q days", form.Get("events_retention_days"))
	}
	if code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=retention", urlEncoded, form.Encode()); code != http.StatusOK {
		t.Fatalf("the page's save: %d %v", code, got)
	}
	if s, err := settings.Load(h.ConfigPath); err != nil || s.EventsRetentionDays != 30 {
		t.Errorf("after the older page was saved unchanged, the other operator's 30 days are %d (%v)", s.EventsRetentionDays, err)
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Two sites whose names differ in a dot and a hyphen come out the same in the
// name of an nginx variable.  The list refused the second one for it; the
// render tells them apart now (hostVarNames), so both are taken.
func TestSitesOfOneShapeAreBothSaved(t *testing.T) {
	h := newTestHandler(t)
	s := h.snapshotSettings()
	s.Server.BasePath = "/unmask"
	s.Nginx.OutputDir = t.TempDir()
	s.Sites.Mode = settings.SiteModeDefined
	s.Sites.Defined = []string{"shop.example.com"}
	cfgPath := filepath.Join(t.TempDir(), "config.yml")
	if err := settings.Save(s, cfgPath); err != nil {
		t.Fatal(err)
	}
	h.ConfigPath = cfgPath
	h.SetSettings(s)

	form := url.Values{}
	form["site_mode"] = []string{"defined"}
	form["site_defined"] = []string{"shop.example.com", "shop-example.com"}
	form["site_defined_enabled"] = []string{"1", "1"}
	req := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=sites", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminSettingsSave(rr, req)
	// An error travels in the flash cookie, not the redirect URL.
	for _, c := range rr.Result().Cookies() {
		if c.Name == flashCookiePrefix+"err" && c.Value != "" {
			msg, _ := url.QueryUnescape(c.Value)
			t.Errorf("the save says %q", msg)
		}
	}
	saved, err := settings.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Sites.Defined; !slices.Contains(got, "shop.example.com") || !slices.Contains(got, "shop-example.com") || len(got) != 2 {
		t.Errorf("the list holds %v, want both", got)
	}
}

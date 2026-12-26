package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// 0 stands for unset in the file, and is a CAPTCHA everything passes: the
// field took it, and stored 0.5 without a word.
func TestACaptchaThresholdOfZeroIsRefused(t *testing.T) {
	h := networkTabHandler(t, func(*settings.Settings) {})
	for _, field := range []string{"builtin_score_threshold", "recaptcha_min_score"} {
		for _, v := range []string{"0", "1.5", "much"} {
			code, got, _ := inPagePost(t, h.AdminSettingsSave, "/unmask/admin/settings/save?section=captcha", urlEncoded,
				tabForm(t, h, "captcha", "captcha", func(f url.Values) { f.Set(field, v) }).Encode())
			if msg, _ := got["error"].(string); code != http.StatusUnprocessableEntity || !strings.Contains(msg, field) {
				t.Errorf("%s = %s: %d %v, want it refused by name", field, v, code, got)
			}
		}
	}
}

// An install that was set up under an earlier default has it in its file, and
// saves it again with the tab: the page names today's default beside the field,
// and says what a value below it lets pass.
func TestTheCaptchaTabNamesTheDefaultThreshold(t *testing.T) {
	for _, c := range []struct {
		stored float64
		field  string
		low    bool
	}{{0.5, "0.5", true}, {settings.DefaultBuiltinScoreThreshold, "0.8", false}, {0, "0.8", false}, {1, "1", false}} {
		h := networkTabHandler(t, func(*settings.Settings) {})
		h.updateSettingsInMemory(func(s *settings.Settings) {
			s.Challenge.Default.CaptchaProvider.BuiltinScoreThreshold = c.stored
		})
		page := settingsPage(t, h, "captcha", "")
		if got := tabForm(t, h, "captcha", "captcha", func(url.Values) {}).Get("builtin_score_threshold"); got != c.field {
			t.Errorf("stored %v: the field has %q, want %q", c.stored, got, c.field)
		}
		if !strings.Contains(page, "default 0.8") {
			t.Errorf("stored %v: the page does not name the default", c.stored)
		}
		if got := strings.Contains(page, `id="builtin-score-low"`); got != c.low {
			t.Errorf("stored %v: the note on a low value: %v, want %v", c.stored, got, c.low)
		}
	}
}

// The answer to a database's download may take longer than the server gives
// an answer by itself.
func TestADownloadsAnswerIsWaitedFor(t *testing.T) {
	h := newTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.IPGeo.MMDBPath = filepath.Join(t.TempDir(), "country.mmdb")
	})
	was := installDBIPLite
	t.Cleanup(func() { installDBIPLite = was })
	installDBIPLite = func(ipgeo.InstallOptions) (*ipgeo.InstallResult, error) { return nil, errors.New("no source answered") }
	rec := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	h.AdminIPGeoInstall(rec, httptest.NewRequest(http.MethodPost, "/unmask/admin/api/ipgeo/install?kind=country", nil))
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "no source answered") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if left := time.Until(rec.writeDeadline); left < 4*time.Minute {
		t.Errorf("the answer has %s, want room for every source", left)
	}
}

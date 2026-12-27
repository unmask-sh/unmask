package handlers

import (
	"runtime"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// The CAPTCHA tab warns of a lock-out only where the admin's own protection
// ends in a CAPTCHA: a proof of work in front of it locks nobody out.
func TestCaptchaTabWarnsOfTheAdminGate(t *testing.T) {
	h := vacuumHandler(t, 0)
	base := h.SnapshotSettings()
	for _, c := range []struct {
		name              string
		on                bool
		tabMode, ownMode  string
		wantWarnedOfAGate bool
	}{
		{"off", false, "", "", false},
		{"on, nothing chosen", true, "", "", true},
		{"on, the tab's default is the proof of work", true, nginxconf.ProtectedModePoW, "", false},
		{"on, proof of work of its own", true, nginxconf.ProtectedModeCaptcha, nginxconf.ProtectedModePoW, false},
		{"on, a CAPTCHA of its own", true, nginxconf.ProtectedModePoW, nginxconf.ProtectedModeCaptcha, true},
	} {
		s := base
		s.Nginx.ProtectedPaths = settings.ProtectedPathsConfig{DefaultMode: c.tabMode}
		if c.on {
			s.Nginx.ProtectedPaths.EnabledPresets = []string{"unmask"}
		}
		if c.ownMode != "" {
			s.Nginx.ProtectedPaths.PresetMode = map[string]string{"unmask": c.ownMode}
		}
		h.SetSettings(s)
		if got := strings.Contains(renderTab(t, h, "captcha", user.RoleSuperadmin, "en"), `class="captcha-admin-gate"`); got != c.wantWarnedOfAGate {
			t.Errorf("%s: warned %v, want %v", c.name, got, c.wantWarnedOfAGate)
		}
	}
}

// With the daily downloads switched off nothing comes by waiting: the two
// cards say so instead of "waiting for the first fetch".
func TestDownloadCardsSayTheyAreOff(t *testing.T) {
	h := vacuumHandler(t, 0)
	h.IPRangeSync = &nginxconf.Sync{}
	s := h.SnapshotSettings()
	for _, off := range []bool{false, true} {
		s.Nginx.SyncDisabled = off
		h.SetSettings(s)
		for _, lang := range []i18n.Lang{i18n.LangEN, i18n.LangJA} {
			for tab, keys := range map[string][2]string{
				"bypass-ips": {"settings.bypass.iprange_sync.never", "settings.bypass.iprange_sync.off"},
				"network":    {"settings.network.relay_none", "settings.network.relay_none_off"},
			} {
				body := renderTab(t, h, tab, user.RoleSuperadmin, string(lang))
				want, not := i18n.T(lang, keys[0]), i18n.T(lang, keys[1])
				if off {
					want, not = not, want
				}
				if !strings.Contains(body, want) || strings.Contains(body, not) {
					t.Errorf("%s (%s), downloads off %v: want %q", tab, lang, off, want)
				}
			}
		}
	}
}

// "auto (N)" is the pool a blank field gets, not the number of CPUs.
func TestPerformanceTabNamesTheAutomaticPool(t *testing.T) {
	h := vacuumHandler(t, 0)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(0))
	runtime.GOMAXPROCS(16)
	body := renderTab(t, h, "performance", user.RoleSuperadmin, "en")
	if !strings.Contains(body, `placeholder="auto (8)"`) || !strings.Contains(body, `data-cpus="16" data-auto-conns="8"`) {
		t.Error("16 CPUs: the blank field does not say that it comes to 8 connections")
	}
}

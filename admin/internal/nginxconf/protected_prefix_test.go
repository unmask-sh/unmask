package nginxconf

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// EffectiveProtectedPathRules is the set that is enforced: disabled rows and
// disabled presets are not in it.
func TestEffectiveProtectedPathRulesHonoursEnablement(t *testing.T) {
	var s settings.Settings
	s.Nginx.ProtectedPaths.EnabledPresets = []string{"unmask"}
	s.Nginx.ProtectedPaths.Paths = []settings.ProtectedPath{
		{Path: `^/checkout/`},
		{Path: `^/ignored/`, Disabled: true},
	}
	got := map[string]bool{}
	for _, r := range EffectiveProtectedPathRules(s) {
		got[r.Pattern] = true
	}
	if !got[`^/unmask/admin/`] {
		t.Error("the enabled unmask preset's pattern is missing")
	}
	if !got[`^/checkout/`] {
		t.Error("the enabled custom row is missing")
	}
	if got[`^/ignored/`] {
		t.Error("a disabled row leaked into the enforced set")
	}
	if got[`^/wp-admin/`] {
		t.Error("a disabled preset leaked into the enforced set")
	}
}

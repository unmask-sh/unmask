package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Monitor mode's $unmask_enforce map was volatile on every install, and
// nginx before 1.11.7 -- the supported range starts at 1.10.3 -- does not
// know the word: turning monitor mode on (a setup wizard choice) made such
// an nginx refuse the configuration.  Only a credential the daemon verifies
// changes the map's source within a request, so it is volatile with Web Bot
// Auth or Privacy Pass alone.
func TestMonitorEnforceVolatileOnlyWithCredentials(t *testing.T) {
	enforceMap := func(httpInc string) string {
		i := strings.Index(httpInc, `$unmask_enforce {`)
		if i < 0 {
			t.Fatal("no $unmask_enforce map")
		}
		j := strings.Index(httpInc[i:], "}")
		return httpInc[i : i+j]
	}
	plain, _, _ := renderIncs(t, func(s *settings.Settings) {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	})
	if m := enforceMap(plain); strings.Contains(m, "volatile") {
		t.Errorf("monitor mode without credentials is volatile:\n%s", m)
	}
	verified, _, _ := renderIncs(t, func(s *settings.Settings) {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
		withCredentials(s)
	})
	if m := enforceMap(verified); !strings.Contains(m, "volatile;") || !strings.Contains(verified, `map "$final_challenge_eff:$unmask_observe" $unmask_enforce {`) {
		t.Errorf("monitor mode with credentials is not volatile on the decision after them:\n%s", m)
	}
}

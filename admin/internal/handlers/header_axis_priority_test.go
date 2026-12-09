package handlers

import (
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestHeaderIntegrityDefaultsOn: the axis ships enabled.  Its catch population
// is measured as almost purely non-human and it is clamped to a challenge, so
// the out-of-the-box posture includes it rather than waiting for an operator to
// discover the checkbox.
func TestHeaderIntegrityDefaultsOn(t *testing.T) {
	// Load a path that cannot exist so the loader returns pure defaults
	// (ResolvePath falls back to /etc/unmask/config.yml for "").
	s, err := settings.Load(t.TempDir() + "/absent.yml")
	if err == nil {
		t.Fatal("expected a read error for the absent file")
	}
	if !s.Global.HeaderIntegrity {
		t.Error("header integrity must default to on")
	}
	// Clamped to a challenge -- never a hard block, whatever is stored.
	if got := s.Global.HeaderIntegrityResolvedAction(); got == settings.RateChallengeDeny {
		t.Errorf("resolved action = %q, must never be deny", got)
	}
}

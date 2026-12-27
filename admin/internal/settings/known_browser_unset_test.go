package settings

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Operating mode's two buckets are "not set" until somebody sets them, and
// a save of something else leaves them so: the page says that one that is not
// set follows the default from version to version.
func TestOperatingModeStaysUnsetAcrossASave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yml")
	if err := os.WriteFile(path, []byte("challenge:\n  default:\n    pow_difficulty: 17\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.Global.KnownBrowserAction != "" || s.Global.UnknownUAAction != "" {
		t.Errorf("a file that sets neither reads as %q and %q", s.Global.KnownBrowserAction, s.Global.UnknownUAAction)
	}
	if _, err := MutateOver(path, s, func(s *Settings) error { s.Challenge.Default.PowDifficulty = 18; return nil }); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "known_browser_action") || strings.Contains(string(b), "unknown_ua_action") {
		t.Errorf("a save of the PoW difficulty wrote the Operating mode into the file:\n%s", b)
	}
	// What an operator did set is kept.
	if _, err := MutateOver(path, s, func(s *Settings) error { s.Global.KnownBrowserAction = "pow_only"; return nil }); err != nil {
		t.Fatal(err)
	}
	if s, err = Load(path); err != nil || s.Global.KnownBrowserAction != "pow_only" {
		t.Errorf("pow_only set by hand reads as %q (%v)", s.Global.KnownBrowserAction, err)
	}
}

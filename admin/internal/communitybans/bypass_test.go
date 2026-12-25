package communitybans

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// 66.249.64.0/19 is Googlebot's real range, so the test doubles as a check on
// the exact accident the guard prevents.  (The matcher itself is covered in
// nginxconf/ipbypass_test.go; here we only exercise the entry filter.)
func TestExcludeBypassedEntries(t *testing.T) {
	var s settings.Settings
	s.Nginx.BypassIPs = []string{"66.249.64.0/19"}
	m := NewBypassMatcher(s)

	entries := []FeedEntry{
		{Match: MatchIPOnly, IP: "66.249.66.1"},      // crawler -> drop
		{Match: MatchIPJA4, IP: "1.2.3.4", JA4: "x"}, // keep
		{Match: MatchJA4, JA4: "ja4only"},            // no IP -> keep (map-only)
		{Match: MatchIPOnly, IP: "66.249.80.9"},      // crawler -> drop
	}
	kept, skipped := excludeBypassedEntries(entries, m)
	if skipped != 2 {
		t.Fatalf("skipped = %d, want 2", skipped)
	}
	if len(kept) != 2 {
		t.Fatalf("kept = %d, want 2", len(kept))
	}
	for _, e := range kept {
		if e.IP == "66.249.66.1" || e.IP == "66.249.80.9" {
			t.Errorf("crawler IP %s leaked into the enforced set", e.IP)
		}
	}
}

func TestExcludeBypassedEntriesNoConfig(t *testing.T) {
	// No bypass config -> matcher is empty and every entry is kept.
	m := NewBypassMatcher(settings.Settings{})
	entries := []FeedEntry{{Match: MatchIPOnly, IP: "1.2.3.4"}}
	kept, skipped := excludeBypassedEntries(entries, m)
	if skipped != 0 || len(kept) != 1 {
		t.Fatalf("no-bypass: kept=%d skipped=%d, want 1/0", len(kept), skipped)
	}
}

// A crawler's list that rests because the operator stopped one of its crawlers
// passes nobody, and is still no place for a feed's ban: the vendor's other
// crawlers come from it and pass.
func TestExcludeBypassedEntriesOfARestingList(t *testing.T) {
	var s settings.Settings
	s.Nginx.BypassIPEnabledPresets = []string{"claude"}
	s.Nginx.BypassIPs = []string{"203.0.113.9"}
	s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{"[cC]laude[bB]ot": classify.GroupModeBlack}
	if on := nginxconf.EffectiveBypassIPPresets(s.Nginx); slices.Contains(on, "claude") {
		t.Fatalf("ClaudeBot is stopped and its list passes: %v", on)
	}
	var ip string
	for _, p := range nginxconf.FlattenBypassPresets([]string{"claude"}) {
		if a, err := netip.ParsePrefix(p); err == nil {
			ip = a.Addr().String()
			break
		}
	}
	kept, skipped := excludeBypassedEntries([]FeedEntry{
		{Match: MatchIPOnly, IP: ip},
		{Match: MatchIPOnly, IP: "203.0.113.9"}, // the operator's own row
		{Match: MatchIPOnly, IP: "1.2.3.4"},
	}, NewBypassMatcher(s))
	if skipped != 2 || len(kept) != 1 || kept[0].IP != "1.2.3.4" {
		t.Errorf("kept %+v, skipped %d; want 1.2.3.4 alone kept", kept, skipped)
	}
}

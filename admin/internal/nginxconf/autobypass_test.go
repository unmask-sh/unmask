package nginxconf

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// pinDataAge makes the derivation see address data of a fixed age for the
// duration of one test.  The package's TestMain pins data with no date, on
// which nothing is derived; a test of the derivation gives it one.
func pinDataAge(t *testing.T, age time.Duration) {
	t.Helper()
	prev := snapshotDataAtFn
	snapshotDataAtFn = func() time.Time { return time.Now().Add(-age) }
	t.Cleanup(func() { snapshotDataAtFn = prev })
}

func nginxWithSearchBots(sb settings.SearchBotsConfig) settings.Nginx {
	var n settings.Nginx
	n.SearchBots = sb
	return n
}

// The headline case: an install whose saved preset list predates the claude
// preset, UA filter untouched.  ClaudeBot passes by name today, so the
// derivation enables the claude preset — the flip to address verification.
func TestAutoBypassDerivesFromUAPass(t *testing.T) {
	pinDataAge(t, time.Hour)
	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	auto := AutoBypassPresetIDs(n)
	pats, ok := auto["claude"]
	if !ok {
		t.Fatalf("claude preset not derived; got %v", auto)
	}
	found := false
	for _, p := range pats {
		if strings.Contains(p, "laude") {
			found = true
		}
	}
	if !found {
		t.Fatalf("claude preset justified by unexpected patterns: %v", pats)
	}
	if _, ok := auto["amazonbot"]; !ok {
		t.Fatalf("amazonbot preset not derived (its UA passes by default)")
	}
}

// A vendor the operator explicitly challenges must never gain an address
// bypass: bypass outranks the challenge axes, so deriving here would override
// an explicit block.
func TestAutoBypassRespectsBlocks(t *testing.T) {
	pinDataAge(t, time.Hour)

	// Set one by one: every Anthropic pattern to normal checks -> no claude
	// preset.
	n := nginxWithSearchBots(settings.SearchBotsConfig{
		UpstreamPatternMode: map[string]string{
			`[cC]laude[bB]ot`: "none", `Claude-User`: "none", `Claude-SearchBot`: "none", `Claude-Web`: "none", `anthropic-ai`: "none",
		},
	})
	if auto := AutoBypassPresetIDs(n); auto["claude"] != nil {
		t.Fatalf("claude derived despite every pattern set to none: %v", auto["claude"])
	}

	// One crawler stopped on its own inside a passing group is a mixed
	// signal: the preset would address-pass the stopped one too.
	n1 := nginxWithSearchBots(settings.SearchBotsConfig{
		UpstreamPatternMode: map[string]string{`Claude-User`: "black"},
	})
	if auto := AutoBypassPresetIDs(n1); auto["claude"] != nil {
		t.Fatalf("claude derived despite Claude-User set to black: %v", auto["claude"])
	}

	// Group mode black: ai-user / ai-training groups challenged -> none of
	// their vendors derive.
	n2 := nginxWithSearchBots(settings.SearchBotsConfig{
		UpstreamGroupMode: map[string]string{
			"ai-user": "black", "ai-training": "black", "search-engine": "black",
		},
	})
	auto2 := AutoBypassPresetIDs(n2)
	for _, id := range []string{"claude", "openai-gptbot", "google-common"} {
		if auto2[id] != nil {
			t.Fatalf("%s derived despite its group set to black: %v", id, auto2[id])
		}
	}
}

// Explicit rows and recorded opt-outs are both left alone.
func TestAutoBypassExplicitAndExcluded(t *testing.T) {
	pinDataAge(t, time.Hour)
	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	n.BypassIPEnabledPresets = []string{"claude"}
	n.BypassIPAutoExcluded = []string{"amazonbot"}
	auto := AutoBypassPresetIDs(n)
	if auto["claude"] != nil {
		t.Fatalf("explicitly enabled preset re-derived")
	}
	if auto["amazonbot"] != nil {
		t.Fatalf("opted-out preset derived anyway")
	}
	eff := EffectiveBypassIPPresets(n)
	effSet := map[string]bool{}
	for _, id := range eff {
		effSet[id] = true
	}
	if !effSet["claude"] {
		t.Fatalf("explicit preset missing from effective list: %v", eff)
	}
	if effSet["amazonbot"] {
		t.Fatalf("opted-out preset in effective list: %v", eff)
	}
}

// The kill switch stops the derivation cold, and so does address data with no
// date.  The age of dated data changes nothing: a list a month or a year old
// derives the same presets and holds the same names to them, as a preset the
// operator enabled always has.  Until 0.1.63 the rule stood down past 30
// days -- every impostor passed by the name again, and between the render
// that dropped the addresses and the nginx reload that brought the names
// back, the vendor's own crawler was challenged.
func TestAutoBypassGates(t *testing.T) {
	off := false
	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	n.BypassIPAutoFromUA = &off
	pinDataAge(t, time.Hour)
	if auto := AutoBypassPresetIDs(n); len(auto) != 0 {
		t.Fatalf("feature off but derived: %v", auto)
	}

	n2 := nginxWithSearchBots(settings.SearchBotsConfig{})
	pinDataAge(t, time.Hour)
	fresh := EffectiveBypassIPPresets(n2)
	freshHeld := RangeVerifiedUA(n2)
	if len(fresh) == 0 || !freshHeld[`[cC]laude[bB]ot`] {
		t.Fatalf("fresh data: nothing derived, or the name is not held to it (presets=%v)", fresh)
	}

	for _, days := range []int{31, 400} {
		pinDataAge(t, time.Duration(days)*24*time.Hour)
		if got := EffectiveBypassIPPresets(n2); strings.Join(got, ",") != strings.Join(fresh, ",") {
			t.Fatalf("data %d days old changed whose addresses pass:\n got %v\nwant %v", days, got, fresh)
		}
		if held := RangeVerifiedUA(n2); !reflect.DeepEqual(held, freshHeld) {
			t.Fatalf("data %d days old changed which names are held to the addresses:\n got %v\nwant %v", days, held, freshHeld)
		}
	}

	// Data with no date at all derives nothing.
	restore := SetSnapshotDataAtForTests(func() time.Time { return time.Time{} })
	defer restore()
	if auto := AutoBypassPresetIDs(n2); len(auto) != 0 {
		t.Fatalf("undated data but derived: %v", auto)
	}
	if held := RangeVerifiedUA(n2); len(held) != 0 {
		t.Fatalf("undated data but names are held to derived presets: %v", held)
	}
}

// The derived preset flips the vendor's UA rescue off (uarange resolution) —
// the whole point: name-pass becomes address-verification, one direction, no
// oscillation.
func TestAutoBypassFlipsUARescue(t *testing.T) {
	pinDataAge(t, time.Hour)
	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	uaOff := RangeVerifiedUA(n)
	if !uaOff[`[cC]laude[bB]ot`] {
		t.Fatalf("ClaudeBot UA rescue still on despite auto-derived claude preset")
	}
	// And the matcher actually carries the vendor's addresses.
	g := bypassIPGroupByID("claude")
	if g == nil || g.PrefixCount() == 0 {
		t.Fatal("claude group empty — embed missing?")
	}
	m := NewChallengeBypassMatcher(n)
	probe := strings.TrimSpace(g.Prefixes()[0])
	ip := probe
	if i := strings.Index(probe, "/"); i > 0 {
		ip = probe[:i]
	}
	if !m.Match(ip) {
		t.Fatalf("matcher does not carry auto-derived claude address %s", ip)
	}
}

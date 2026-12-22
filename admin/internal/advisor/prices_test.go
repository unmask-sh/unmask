package advisor

import (
	"math"
	"slices"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/aicatalog"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// useCatalog puts a test's own models in use: the built-in catalog follows
// the providers, and its figures are theirs to change.
func useCatalog(t *testing.T, models map[string]aicatalog.Model) {
	t.Helper()
	tb, err := aicatalog.Compile(aicatalog.Doc{SchemaVersion: aicatalog.SchemaVersion, GeneratedAt: "2026-12-22T00:00:00Z", Models: models})
	if err != nil {
		t.Fatal(err)
	}
	aicatalog.Set(tb)
	t.Cleanup(func() { aicatalog.Set(nil) })
}

func TestPriceLookup(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{
		"claude-opus-5": {Provider: "anthropic", In: 5, Out: 25},
		"gpt-5":         {Provider: "openai", In: 1.25, Out: 10},
		"gpt-5-mini":    {Provider: "openai", In: 0.25, Out: 2},
	})
	cases := []struct {
		model   string
		in, out float64
		ok      bool
	}{
		{"claude-opus-5", 5, 25, true},
		{"Claude-Opus-5-20260601", 5, 25, true},  // the dated id, in any case
		{"claude-opus-5-latest", 5, 25, true},    // the -latest alias
		{"gpt-5-mini-2025-08-07", 0.25, 2, true}, // date in the other form
		{"gpt-5-chat-latest", 1.25, 10, true},    // the version ChatGPT runs, at its model's price
		// A newer version and an unlisted variant are other models, with
		// prices of their own: none is shown rather than their neighbour's.
		{"claude-opus-5-77", 0, 0, false},
		{"claude-opus-5-77-20270101", 0, 0, false},
		{"gpt-5.77", 0, 0, false},
		{"gpt-5-turbo", 0, 0, false},
		{"gpt-5.77-chat-latest", 0, 0, false},
		{"llama3.2", 0, 0, false},    // a local model
		{"gpt-oss:20b", 0, 0, false}, // a local model with a gpt- prefix
		{"", 0, 0, false},
	}
	for _, c := range cases {
		p, ok := PriceFor(c.model)
		if ok != c.ok || p.In != c.in || p.Out != c.out {
			t.Errorf("%q: got %+v %v, want %v/%v %v", c.model, p, ok, c.in, c.out, c.ok)
		}
	}
}

// The built-in catalog knows every model this build falls back to, priced,
// and offers it in the picker.
func TestCatalogCoversTheDefaults(t *testing.T) {
	presets := ModelPresets()
	for _, p := range []string{"anthropic", "openai", "ollama"} {
		def := settings.AIAdvisorConfig{Provider: p}.ResolvedModel()
		if _, ok := PriceFor(def); ok != (p != "ollama") {
			t.Errorf("%s: %s priced %v", p, def, ok)
		}
		if _, _, known := EffortDefault(def); known != (p != "ollama") {
			t.Errorf("%s: the default effort of %s known %v", p, def, known)
		}
		found := false
		for _, m := range presets[p] {
			found = found || m.ID == def
			if m.Label == "" {
				t.Errorf("%s: %s has no label", p, m.ID)
			}
		}
		if !found {
			t.Errorf("%s: the picker does not offer %s: %v", p, def, presets[p])
		}
	}
	if len(presets["openai"]) < 8 || len(presets["anthropic"]) < 8 {
		t.Errorf("presets: %v", presets)
	}
}

// The pickers offer what the providers do, in the pickers' order and by the
// name a provider gives a model.  One that is only still priced is not
// offered.
func TestModelPresets(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{
		"claude-opus-7":   {Provider: "anthropic", Name: "Claude Opus 7", In: 4, Out: 20, Offered: true},
		"claude-opus-7-1": {Provider: "anthropic", Name: "Claude Opus 7.1", In: 4, Out: 20, Offered: true},
		"claude-fable-7":  {Provider: "anthropic", Name: "Claude Fable 7", In: 8, Out: 40, Offered: true},
		"claude-fable-6":  {Provider: "anthropic", Name: "Claude Fable 6", In: 8, Out: 40},
		"gpt-7":           {Provider: "openai", In: 1, Out: 5, Offered: true},
	})
	got := ModelPresets()
	for p, want := range map[string][]ModelInfo{
		"anthropic": {{"claude-fable-7", "Claude Fable 7"}, {"claude-opus-7-1", "Claude Opus 7.1"}, {"claude-opus-7", "Claude Opus 7"}},
		"openai":    {{"gpt-7", "gpt-7"}},
	} {
		if !slices.Equal(got[p], want) {
			t.Errorf("%s: %v, want %v", p, got[p], want)
		}
	}
}

func TestCostAndFormat(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{"claude-haiku-5-5": {Provider: "anthropic", In: 0.10, Out: 0.50}})
	// A haiku answer: 59,340 in at $0.10/M and 2,219 out at $0.50/M.
	usd, ok := Cost("claude-haiku-5-5", 59340, 2219)
	if !ok || usd < 0.00704 || usd > 0.00705 {
		t.Fatalf("haiku: %v %v", usd, ok)
	}
	if _, ok := Cost("e2e-model", 10, 10); ok {
		t.Error("an unknown model has a cost")
	}
	for _, c := range []struct {
		usd  float64
		want string
	}{
		{0.0070435, "$0.007"},
		{0.281, "$0.28"},
		{3.2149, "$3.21"},
		{0.1, "$0.10"},
		{0.0005, "$0.001"},
		{0.0004, "<$0.001"},
		{0, "<$0.001"},
	} {
		if got := FormatUSD(c.usd); got != c.want {
			t.Errorf("%v: %q, want %q", c.usd, got, c.want)
		}
	}
}

// The cost tells the prompt cache's tokens apart: a token read from it and
// one written to it at the model's own prices for that, the rest at the input
// rate.  Cost without the split is the same call at the full rate.
func TestCostOfPricesTheCache(t *testing.T) {
	useCatalog(t, map[string]aicatalog.Model{
		"claude-opus-5-5": {Provider: "anthropic", In: 4, Out: 20, CacheRead: 0.2, CacheWrite: 5},
		"gpt-5.5-pro":     {Provider: "openai", In: 30, Out: 180}, // no price of its own for the cache
	})
	u := Usage{Input: 1_000_000, Output: 100_000, CacheRead: 500_000, CacheWrite: 200_000}
	for model, want := range map[string]float64{
		"claude-opus-5-5": 0.3*4 + 0.5*0.2 + 0.2*5 + 0.1*20,
		"gpt-5.5-pro":     1*30 + 0.1*180,
	} {
		if usd, ok := CostOf(model, u); !ok || math.Abs(usd-want) > 1e-9 {
			t.Errorf("%s: %.6f %v, want %.6f", model, usd, ok, want)
		}
	}
	if full, _ := Cost("claude-opus-5-5", 1_000_000, 100_000); math.Abs(full-6) > 1e-9 {
		t.Errorf("Cost = %.6f, want 6", full)
	}
	// A cache larger than the input (a provider's miscount) is not a
	// negative charge.
	if usd, _ := CostOf("claude-opus-5-5", Usage{Input: 10, CacheRead: 20}); usd < 0 {
		t.Errorf("negative cost %v", usd)
	}
	if _, ok := CostOf("no-such-model", Usage{Input: 1}); ok {
		t.Error("an unknown model has a price")
	}
}

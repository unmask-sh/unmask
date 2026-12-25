package nginxconf

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// ownListCrawlers: crawlers whose vendor publishes a list for that crawler
// alone, with the UA filter's group each is in, the kind the statistics count
// it under, and the User-Agent the vendor documents.  CCBot and MistralAI-User
// passed on the name, from any address, until their lists were taken up; the
// other three were on no crawler list and met the challenge.
var ownListCrawlers = []struct{ pattern, id, group, kind, ua string }{
	{`Amzn-SearchBot`, "amzn-searchbot", "search-engine", "ai-crawler", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-SearchBot/0.1) Chrome/119.0.6045.214 Safari/537.36"},
	{`Amzn-User`, "amzn-user", "ai-user", "ai-user", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; Amzn-User/0.1) Chrome/119.0.6045.214 Safari/537.36"},
	{`MistralAI-User`, "mistralai-user", "ai-user", "ai-user", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-User/1.0; +https://docs.mistral.ai/robots)"},
	{`MistralAI-Index`, "mistralai-index", "search-engine", "ai-crawler", "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; MistralAI-Index/1.0; +https://docs.mistral.ai/robots)"},
	{`CCBot`, "ccbot", "ai-training", "ai-training", "CCBot/2.0 (https://commoncrawl.org/faq/)"},
}

// Each of them passes from its vendor's addresses and from nowhere else, on an
// install that saved its presets before the list existed: the list is derived
// from the name the UA filter passes (TestOAIAdsBotPassesFromOpenAIsAddresses
// follows one such name further).
func TestCrawlersWithAListOfTheirOwn(t *testing.T) {
	saved := []string{"google-common", "bing", "amazonbot"}
	before := func(s *settings.Settings) { s.Nginx.BypassIPEnabledPresets = append([]string(nil), saved...) }
	conf, runtime := renderGate(t, time.Hour, before)
	static, plain := block(t, conf, bypassGeo), block(t, conf, plainUAMap)

	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	n.BypassIPEnabledPresets = saved
	derived := AutoBypassPresetIDs(n)
	bypassed := NewChallengeBypassMatcher(n)
	groups := patternCategories()
	for _, c := range ownListCrawlers {
		if got := UARangePresets[c.pattern]; !slices.Equal(got, []string{c.id}) {
			t.Errorf("%s is backed by %q, want %q alone", c.pattern, got, c.id)
			continue
		}
		p, ok := loadedPrefix(t, c.id, false)
		if !ok {
			t.Errorf("the %s list loaded no IPv4 prefix", c.id)
			continue
		}
		inside := lastAddr(p).String()

		if got := groups[c.pattern]; got != c.group {
			t.Errorf("%s is in the group %q, want %q", c.pattern, got, c.group)
		}
		if name, kind := classify.LookupCrawler(c.ua); name != c.pattern || kind != c.kind {
			t.Errorf("LookupCrawler(%q) = %q, %q; want %q, %q", c.ua, name, kind, c.pattern, c.kind)
		}
		if !classify.IsSearchAI(c.ua) {
			t.Errorf("%q is not a crawler the list passes", c.ua)
		}
		if !slices.Equal(derived[c.id], []string{c.pattern}) {
			t.Errorf("%s: derived from %q, want from %q", c.id, derived[c.id], c.pattern)
		}
		if !RangeVerifiedUAMatch(n, c.ua) {
			t.Errorf("%q is not a name checked by address", c.ua)
		}
		if !bypassed.Match(inside) {
			t.Errorf("%s (inside %s of %s) is not bypassed", inside, p, c.id)
		}
		if pub, in := CrawlerVendorRange(c.pattern, inside); !pub || !in {
			t.Errorf("%s at %s: published=%v inRange=%v, want both", c.pattern, inside, pub, in)
		}
		if strings.Contains(plain, uaKey(c.pattern)) {
			t.Errorf("%s is on the plain UA list: it would pass from any address", c.pattern)
		}
		for _, pfx := range bypassIPGroupByID(c.id).Prefixes() {
			if !strings.Contains(static, "    "+pfx+" 1;") || !strings.Contains("\n"+runtime, "\n"+pfx+"\n") {
				t.Errorf("%s: %s is not in both bypass lists", c.id, pfx)
			}
		}
	}

	// The policy off: the name alone passes again, as before the lists.
	conf, _ = renderGate(t, time.Hour, func(s *settings.Settings) {
		before(s)
		s.Nginx.SearchBots.RequireRangeVerification = settings.BoolPtr(false)
	})
	for _, c := range ownListCrawlers {
		if !strings.Contains(block(t, conf, plainUAMap), uaKey(c.pattern)+" 1;") {
			t.Errorf("the policy off: %s is not on the plain UA list", c.pattern)
		}
	}
}

// A list of its own is what lets one crawler be stopped and its vendor's
// others pass: a list two names share is not derived once either of them does
// not pass.
func TestStoppingOneCrawlerLeavesItsVendorsOthers(t *testing.T) {
	pinDataAge(t, time.Hour)
	for _, c := range ownListCrawlers {
		for _, mode := range []string{classify.GroupModeNone, classify.GroupModeBlack} {
			n := nginxWithSearchBots(settings.SearchBotsConfig{UpstreamPatternMode: map[string]string{c.pattern: mode}})
			derived := AutoBypassPresetIDs(n)
			if derived[c.id] != nil {
				t.Errorf("%s set to %s: its addresses are bypassed all the same", c.pattern, mode)
			}
			for _, id := range []string{"amazonbot", "amzn-searchbot", "amzn-user", "mistralai-user", "mistralai-index", "ccbot"} {
				if id != c.id && derived[id] == nil {
					t.Errorf("%s set to %s: %s is no longer derived", c.pattern, mode, id)
				}
			}
		}
	}
}

// A fresh install has their lists on as well, by its UA filter and not by the
// list of presets the settings ship: a config.yml without that key, one written
// by hand or never saved in the admin, takes what they ship at the upgrade too.
// There a list new in the release passed the addresses of a crawler that was
// stopped by its name, or judged like anyone, the day before.
func TestCrawlersWithAListOfTheirOwnAreLeftToTheUAFilter(t *testing.T) {
	pinDataAge(t, time.Hour)
	load := func(yaml string) settings.Nginx {
		t.Helper()
		s, err := settings.LoadFromYAML(yaml)
		if err != nil {
			t.Fatal(err)
		}
		return s.Nginx
	}
	fresh := EffectiveBypassIPPresets(load(""))
	for _, c := range ownListCrawlers {
		if !slices.Contains(fresh, c.id) {
			t.Errorf("%s is not on for a fresh install", c.id)
		}
		for _, mode := range []string{classify.GroupModeNone, classify.GroupModeBlack} {
			n := load("nginx: {search_bots: {upstream_pattern_mode: {" + c.pattern + ": " + mode + "}}}\n")
			if slices.Contains(EffectiveBypassIPPresets(n), c.id) {
				t.Errorf("no list of presets in config.yml, %s set to %s: its addresses are bypassed all the same", c.pattern, mode)
			}
		}
	}

	// What the settings ship is what 0.1.63 shipped.
	shipped := []string{
		"google-common", "google-special", "google-user-triggered", "bing", "duckduckbot", "duckassistbot",
		"applebot", "amazonbot", "openai-gptbot", "openai-searchbot", "openai-chatgpt-user", "openai-adsbot",
		"perplexitybot", "perplexity-user", "claude", "chrome-prefetch-proxy",
	}
	if got := load("").BypassIPEnabledPresets; !slices.Equal(got, shipped) {
		t.Errorf("the presets on in the shipped settings are %v; a new one is left to the UA filter (settings.defaults)", got)
	}
}

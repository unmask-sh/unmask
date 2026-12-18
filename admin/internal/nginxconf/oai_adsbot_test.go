package nginxconf

import (
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// OAI-AdsBot reads the landing page of an ad submitted to ChatGPT; an ad's
// review fails where it cannot.  The upstream crawler list does not carry the
// name, so it comes from unmask's supplement, and it has to travel the road
// OpenAI's other three do: a name the UA filter passes by default, a list of
// addresses that ships, and -- on an install that saved its presets before
// this one existed -- the list derived from the name, so that the crawler
// passes from OpenAI's addresses and the name alone passes nowhere.
func TestOAIAdsBotPassesFromOpenAIsAddresses(t *testing.T) {
	const (
		// As OpenAI's bots page gives it, and as an install saw it arrive.
		documented = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OAI-AdsBot/1.0; +https://openai.com/adsbot"
		seen       = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36 (compatible; OAI-AdsBot/1.0; +https://openai.com/adsbot)"
	)
	g := bypassIPGroupByID("openai-adsbot")
	if g == nil || g.PrefixCount() == 0 {
		t.Fatal("the openai-adsbot list ships with no addresses")
	}
	p, ok := loadedPrefix(t, "openai-adsbot", false)
	if !ok {
		t.Fatal("the openai-adsbot list loaded no IPv4 prefix")
	}
	inside := lastAddr(p).String()

	// The name: one crawler, in the group AdsBot-Google is in, whichever of
	// the two forms it arrives in.
	name := classify.CrawlerNameFromPattern(`OAI-AdsBot`)
	for _, ua := range []string{documented, seen} {
		if got, tag := classify.LookupCrawler(ua); got != name || tag != "advertising" {
			t.Errorf("LookupCrawler(%q) = %q in %q, want %q in advertising", ua, got, tag, name)
		}
		if !classify.IsSearchAI(ua) {
			t.Errorf("%q is not a crawler the list passes", ua)
		}
	}
	// What the statistics call verified: the name from OpenAI's addresses.
	if pub, in := CrawlerVendorRange(name, inside); !pub || !in {
		t.Errorf("%s at %s: published=%v inRange=%v, want both", name, inside, pub, in)
	}
	if pub, in := CrawlerVendorRange(name, "192.0.2.1"); !pub || in {
		t.Errorf("%s at 192.0.2.1: published=%v inRange=%v, want published and out of range", name, pub, in)
	}

	// An install whose saved preset list predates this one.
	saved := []string{"google-common", "bing", "openai-gptbot", "openai-searchbot", "openai-chatgpt-user"}
	before := func(s *settings.Settings) { s.Nginx.BypassIPEnabledPresets = append([]string(nil), saved...) }

	pinFreshSnapshot(t, time.Hour)
	n := nginxWithSearchBots(settings.SearchBotsConfig{})
	n.BypassIPEnabledPresets = append([]string(nil), saved...)
	if _, ok := AutoBypassPresetIDs(n)["openai-adsbot"]; !ok {
		t.Fatalf("the list is not derived from the name the UA filter passes: %v", AutoBypassPresetIDs(n))
	}
	for _, ua := range []string{documented, seen, strings.ToLower(seen)} {
		if !RangeVerifiedUAMatch(n, ua) {
			t.Errorf("%q is not a name checked by address", ua)
		}
	}
	if !NewChallengeBypassMatcher(n).Match(inside) {
		t.Errorf("%s (inside %s) is not bypassed", inside, p)
	}

	// The render: the ranges where the module and nginx read them, and the
	// name off the list of names that pass from anywhere.
	conf, runtime := renderGate(t, time.Hour, before)
	for _, pfx := range g.Prefixes() {
		if !strings.Contains("\n"+runtime, "\n"+pfx+"\n") {
			t.Errorf("the run-time bypass list lacks %s", pfx)
		}
		if !strings.Contains(block(t, conf, bypassGeo), "    "+pfx+" 1;") {
			t.Errorf("the static bypass geo lacks %s", pfx)
		}
	}
	if strings.Contains(block(t, conf, plainUAMap), "OAI-AdsBot") {
		t.Error("the name is on the plain UA list: it would pass from any address")
	}

	// The operator who sets the advertising crawlers to the normal checks
	// gets no bypass for this one from the rule.
	conf, runtime = renderGate(t, time.Hour, func(s *settings.Settings) {
		before(s)
		s.Nginx.SearchBots.UpstreamGroupMode = map[string]string{"advertising": classify.GroupModeNone}
	})
	if strings.Contains(runtime, g.Prefixes()[0]) || strings.Contains(block(t, conf, plainUAMap), "OAI-AdsBot") {
		t.Error("the advertising group set to normal checks: the crawler is still passed, by address or by name")
	}

	// Address data past the ceiling: the name passes again -- the crawler is
	// not challenged for the install's old data -- and the addresses stay.
	// The module takes the address list from this render at once and nginx
	// takes the names at its next reload; until then it runs the names of
	// the render before, where this one is not among them.  A render that
	// dropped the addresses here had the crawler challenged, from OpenAI's
	// own addresses, for as long as that reload took to come.
	conf, runtime = renderGate(t, AutoBypassMaxSnapshotAge+time.Hour, before)
	if !strings.Contains(block(t, conf, plainUAMap), `"~*OAI-AdsBot" 1;`) {
		t.Error("stale address data: the name is not on the plain UA list")
	}
	for _, pfx := range g.Prefixes() {
		if !strings.Contains("\n"+runtime, "\n"+pfx+"\n") {
			t.Errorf("stale address data: the run-time bypass list lost %s, with the name still off the list nginx has loaded", pfx)
		}
		if !strings.Contains(block(t, conf, bypassGeo), "    "+pfx+" 1;") {
			t.Errorf("stale address data: the static bypass geo lost %s", pfx)
		}
	}
	n.BypassIPEnabledPresets = append([]string(nil), saved...)
	if !NewChallengeBypassMatcher(n).Match(inside) {
		t.Errorf("stale address data: the daemon no longer counts %s as bypassed, and nginx does", inside)
	}
	for _, ua := range []string{documented, seen} {
		if RangeVerifiedUAMatch(n, ua) {
			t.Errorf("stale address data: %q is still a name checked by address", ua)
		}
	}
}

// A fresh install has the list on from the start, like OpenAI's other three.
func TestOAIAdsBotIsOnForAFreshInstall(t *testing.T) {
	s, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	on := map[string]bool{}
	for _, id := range s.Nginx.BypassIPEnabledPresets {
		on[id] = true
	}
	for _, id := range []string{"openai-gptbot", "openai-searchbot", "openai-chatgpt-user", "openai-adsbot"} {
		if !on[id] {
			t.Errorf("%s is not in the fresh-install presets", id)
		}
	}
}

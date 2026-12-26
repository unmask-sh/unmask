package nginxconf

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// blackPatterns: the UA filter with the named crawlers set to Stop.
func blackPatterns(pats ...string) map[string]string {
	out := map[string]string{}
	for _, p := range pats {
		out[p] = classify.GroupModeBlack
	}
	return out
}

// The names that count as nobody's are ones the crawler list has, share a
// list with a search engine -- which is why they matter -- and are the only
// words of a robots.txt in it.
func TestRobotsTokens(t *testing.T) {
	cats := patternCategories()
	for tok := range robotsTokens {
		if _, ok := cats[tok]; !ok {
			t.Errorf("%s is not a pattern of crawler-user-agents.json", tok)
		}
		if len(UARangePresets[tok]) == 0 {
			t.Errorf("%s has no published list: nothing asks about it here", tok)
		}
	}
	for pat := range UARangePresets {
		if strings.HasSuffix(pat, "-Extended") != robotsTokens[pat] {
			t.Errorf("%s: a -Extended name is a word for robots.txt; is this one a crawler?", pat)
		}
	}
}

// BypassListStops says which lists stopped crawlers come from, which of them
// rest, and who still passes from the addresses of those.
func TestBypassListStops(t *testing.T) {
	pinDataAge(t, time.Hour)
	claudeBot := "[cC]laude[bB]ot"
	claudeRest := []string{"Claude-SearchBot", "Claude-User", "Claude-Web", "anthropic-ai"}
	shipped := shippedPresets(t)
	explicit := func(sb settings.SearchBotsConfig) settings.Nginx {
		return settings.Nginx{BypassIPEnabledPresets: shipped, SearchBots: sb}
	}
	cases := []struct {
		name string
		n    settings.Nginx
		want []ListStops
	}{
		{"nothing stopped", explicit(settings.SearchBotsConfig{}), nil},
		{"one crawler of a shared list", explicit(settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(claudeBot)}),
			[]ListStops{{ID: "claude", Stopped: []string{claudeBot}, Rests: true, Held: claudeRest}}},
		{"the same, the list derived", settings.Nginx{SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(claudeBot)}},
			[]ListStops{{ID: "claude", Stopped: []string{claudeBot}, Rests: true, Held: claudeRest, Auto: true}}},
		// The operator does not hold names to addresses: the others pass by
		// name, from anywhere.
		{"without the policy", explicit(settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(claudeBot), RequireRangeVerification: settings.BoolPtr(false)}),
			[]ListStops{{ID: "claude", Stopped: []string{claudeBot}, Rests: true}}},
		// A search engine's list does not rest for another of its crawlers.
		{"one of the search engine's", explicit(settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("BingPreview\\/")}),
			[]ListStops{{ID: "bing", Stopped: []string{"BingPreview\\/"}}}},
		// Nor any list for a stop row the operator wrote, or for a bundled
		// stop group.
		{"a stop row", settings.Nginx{BypassIPEnabledPresets: shipped, ChallengeTargets: settings.ChallengeTargetsConfig{Extra: []string{"bot"}}}, nil},
		// The operator's own pass row takes the name off the stop lists.
		{"stopped and passed by a row", explicit(settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("GPTBot"), Extra: []string{"gptbot"}}), nil},
		{"the same, the row switched off", explicit(settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("GPTBot"), Extra: []string{"gptbot"}, ExtraDisabled: []bool{true}}),
			[]ListStops{{ID: "openai-gptbot", Stopped: []string{"GPTBot"}, Rests: true}}},
		// A list that carries customers' requests, turned on by the operator.
		{"a gate's list", settings.Nginx{BypassIPEnabledPresets: []string{"uptimerobot"}, BypassIPAutoFromUA: settings.BoolPtr(false),
			SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("UptimeRobot")}},
			[]ListStops{{ID: "uptimerobot", Stopped: []string{"UptimeRobot"}, Rests: true}}},
	}
	for _, c := range cases {
		got := BypassListStops(c.n)
		if len(got) != len(c.want) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
			continue
		}
		for i := range got {
			g, w := got[i], c.want[i]
			if g.ID != w.ID || g.Rests != w.Rests || g.Auto != w.Auto || !slices.Equal(g.Stopped, w.Stopped) || !slices.Equal(g.Held, w.Held) {
				t.Errorf("%s: %+v, want %+v", c.name, g, w)
			}
		}
	}
}

// A crawler at normal checks passed from its vendor's addresses while the list
// was on (that setting is about the name), and still does when the list rests
// for another -- by name and address, whatever the policy says of names that
// pass.
func TestRestingListHoldsTheOneAtNormalChecks(t *testing.T) {
	for _, policy := range []bool{true, false} {
		conf, _ := renderGate(t, time.Hour, func(s *settings.Settings) {
			s.Nginx.BypassIPEnabledPresets = shippedPresets(t)
			s.Nginx.SearchBots.RequireRangeVerification = settings.BoolPtr(policy)
			s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{
				"[cC]laude[bB]ot": classify.GroupModeBlack, "Claude-User": classify.GroupModeNone,
			}
		})
		uas, plain := block(t, conf, gatedUAMap), block(t, conf, plainUAMap)
		if !strings.Contains(uas, uaKey("Claude-User")+` "claude";`) || strings.Contains(plain, uaKey("Claude-User")) {
			t.Errorf("policy %v: Claude-User at normal checks is not let through from its vendor's addresses:\n%s", policy, uas)
		}
		// One that passes by name follows the policy.
		if held := strings.Contains(uas, uaKey("Claude-SearchBot")); held != policy {
			t.Errorf("policy %v: Claude-SearchBot held to its addresses = %v", policy, held)
		}
		if named := strings.Contains(plain, uaKey("Claude-SearchBot")); named == policy {
			t.Errorf("policy %v: Claude-SearchBot on the plain list = %v", policy, named)
		}
	}
}

// What http.inc takes out of the pass by name: the stopped crawlers that come
// from an address a list passes all the same.
func TestStoppedCrawlerNets(t *testing.T) {
	pinDataAge(t, time.Hour)
	shipped := shippedPresets(t)
	lists := func(pats ...string) bypassLists {
		return bypassListsOf(settings.Nginx{BypassIPEnabledPresets: shipped, SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(pats...)}})
	}
	value := func(r *StoppedCrawlerRender, ip string) int {
		t.Helper()
		addr := netip.MustParseAddr(ip)
		best, v := -1, 0
		for _, n := range r.Nets {
			if p := netip.MustParsePrefix(n.Net); p.Contains(addr) && p.Bits() > best {
				best, v = p.Bits(), n.Value
			}
		}
		return v
	}

	if r := stoppedCrawlerRender(lists(), nil); r != nil {
		t.Errorf("nothing stopped: %+v", r)
	}
	// A list of its own rests, and nothing else has its addresses.
	if r := stoppedCrawlerRender(lists("[cC]laude[bB]ot"), nil); r != nil {
		t.Errorf("ClaudeBot stopped: %+v", r)
	}

	// A crawler of a search engine's lists: every address of them.
	ads := "AdsBot-Google([^-]|$)"
	r := stoppedCrawlerRender(lists(ads), nil)
	if r == nil || !slices.Equal(r.Patterns, []string{ads}) {
		t.Fatalf("AdsBot-Google stopped: %+v", r)
	}
	want := parsePrefixes(FlattenBypassPresets(UARangePresets[ads]))
	if len(r.Nets) != len(want) {
		t.Errorf("AdsBot-Google stopped: %d prefixes, its lists have %d", len(r.Nets), len(want))
	}
	for _, p := range want {
		if value(r, p.Addr().String()) != 1 {
			t.Errorf("AdsBot-Google stopped: %s of its lists is not in the block", p)
		}
	}

	// Two vendors' -- or one vendor's two -- lists with an address in common:
	// GPTBot's rests, OAI-SearchBot's passes some of the same addresses.
	r = stoppedCrawlerRender(lists("GPTBot"), nil)
	if r == nil || !slices.Equal(r.Patterns, []string{"GPTBot"}) {
		t.Fatalf("GPTBot stopped: %+v", r)
	}
	search := parsePrefixes(bypassIPGroupByID("openai-searchbot").Prefixes())
	for _, n := range r.Nets {
		p := netip.MustParsePrefix(n.Net)
		if n.Value != 1 || !slices.ContainsFunc(search, p.Overlaps) {
			t.Errorf("GPTBot stopped: %+v has nothing to do with OAI-SearchBot's list", n)
		}
	}
	// (Every one of OAI-SearchBot's own that GPTBot's list does not have
	// stays out: nobody publishes it as GPTBot's.)
	if len(r.Nets) >= len(bypassIPGroupByID("openai-gptbot").Prefixes()) {
		t.Errorf("GPTBot stopped: all %d of its prefixes are in the block", len(r.Nets))
	}

	// The operator's own rows pass whoever they pass: a published prefix
	// inside one is left out, and one inside a published prefix is a hole.
	first := want[0]
	wider := netip.PrefixFrom(first.Addr(), first.Bits()-2).Masked()
	hole := ""
	var holed netip.Prefix
	for _, p := range want {
		if p.Bits() < p.Addr().BitLen() && !wider.Overlaps(p) {
			holed, hole = p, p.Addr().Next().String()
			break
		}
	}
	if hole == "" {
		t.Fatalf("no prefix to put a hole in: %v", want)
	}
	r = stoppedCrawlerRender(lists(ads), []string{wider.String(), hole, "203.0.113.0/24", "not an address"})
	if got := value(r, first.Addr().String()); got != 0 {
		t.Errorf("%s is inside the operator's %s and is still taken out of the pass", first, wider)
	}
	if got := value(r, hole); got != 0 {
		t.Errorf("the operator's own %s inside %s is taken out of the pass", hole, holed)
	}
	if got := value(r, holed.Addr().String()); got != 1 {
		t.Errorf("%s beside the operator's %s is no longer taken out", holed.Addr(), hole)
	}
	if value(r, "203.0.113.5") != 0 || slices.ContainsFunc(r.Nets, func(n StoppedNet) bool { return n.Net == "203.0.113.0/24" }) {
		t.Errorf("a row of the operator's that touches no list is in the block: %+v", r.Nets)
	}
	// All of it inside the operator's rows: nothing to take out, no block.
	if r := stoppedCrawlerRender(lists(ads), []string{"0.0.0.0/0", "::/0"}); r != nil {
		t.Errorf("the operator passes every address: %+v is still taken out", r)
	}
}

// overlapping answers as a comparison of every pair does.
func TestOverlapping(t *testing.T) {
	ps := parsePrefixes([]string{"10.0.0.0/8", "192.0.2.0/24", "198.51.100.7", "2001:db8::/32", "::ffff:203.0.113.0/120", "203.0.113.0/24"})
	if len(ps) != 5 {
		t.Fatalf("parsePrefixes: %v, want the mapped block and its IPv4 form once", ps)
	}
	qs := parsePrefixes([]string{"10.1.2.3", "192.0.0.0/16", "198.51.100.8", "2001:db8:1::/48", "::/0"})
	var want []netip.Prefix
	for _, p := range ps {
		if slices.ContainsFunc(qs, p.Overlaps) {
			want = append(want, p)
		}
	}
	if got := overlapping(ps, qs); !slices.Equal(got, want) || len(want) != 3 {
		t.Errorf("overlapping = %v, want %v (three of them)", got, want)
	}
}

// The ranges the daemon's own bans keep off: the lists that rest and that a
// crawler still comes from, or a search engine's.  Not a list that stays on,
// which the allowlist has, nor one that is not configured.
func TestRestingListMatcher(t *testing.T) {
	pinDataAge(t, time.Hour)
	with := func(ids []string, pats ...string) settings.Nginx {
		return settings.Nginx{BypassIPEnabledPresets: ids, BypassIPAutoFromUA: settings.BoolPtr(false),
			SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(pats...)}}
	}
	at := func(id string) string {
		return parsePrefixes([]string{ownPrefix(t, id, shippedPresets(t)...)})[0].Addr().String()
	}
	const claudeBot, ads = "[cC]laude[bB]ot", "AdsBot-Google([^-]|$)"
	for _, c := range []struct {
		what string
		n    settings.Nginx
		ip   string
		want bool
	}{
		{"the list of a stopped crawler", with(shippedPresets(t), claudeBot), at("claude"), true},
		{"another list", with(shippedPresets(t), claudeBot), at("bing"), false},
		{"a list nobody else comes from", with(shippedPresets(t), "GPTBot"), at("openai-gptbot"), false},
		{"all of a list's crawlers stopped", with(shippedPresets(t), listCrawlers()["claude"]...), at("claude"), false},
		{"a search engine's list", with(shippedPresets(t), ads), at("google-common"), false},
		{"a search engine stopped", with(shippedPresets(t), listCrawlers()["applebot"]...), at("applebot"), true},
		{"the list is not turned on", with([]string{"bing"}, claudeBot), at("claude"), false},
		{"nothing stopped", with(shippedPresets(t)), at("claude"), false},
	} {
		if got := NewRestingListMatcher(c.n).Match(c.ip); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

// "Stop" was how to let in the genuine crawler alone, while its list was on.
// An install that reviews what an upgrade tightens keeps it so until it has
// reviewed this, and is told which crawlers it is about; every other, and one
// set up from this release on, has the genuine one stopped at once.
func TestStopWaitsForTheReview(t *testing.T) {
	pinDataAge(t, time.Hour)
	const bot, ads = "[cC]laude[bB]ot", "AdsBot-Google([^-]|$)"
	install := func(policy, reviewed string, set func(*settings.Nginx)) settings.Settings {
		s := settings.Settings{Nginx: settings.Nginx{BypassIPEnabledPresets: shippedPresets(t), UpgradeReviewPolicy: policy, EnforcementReviewedVersion: reviewed,
			SearchBots: settings.SearchBotsConfig{UpstreamGroupMode: map[string]string{searchEngineCategory: classify.GroupModeBlack}, UpstreamPatternMode: blackPatterns(bot, ads)}}}
		if set != nil {
			set(&s.Nginx)
		}
		return s
	}
	waits := func(s settings.Settings) (label string, n int) {
		for _, h := range HeldEnforcementPresets(s) {
			if h.ID == "stop_at_home" {
				label, n = h.Label, n+1
			}
		}
		return label, n
	}
	const review, apply = settings.UpgradeReviewReview, settings.UpgradeReviewApply

	held := install(review, "v0.1.63", nil)
	label, n := waits(held)
	if n != 1 || !strings.Contains(label, ": Googlebot, bingbot, DuckDuckBot, Applebot and ") {
		t.Errorf("held as %q (%d times); want the search engines first, and the others counted", label, n)
	}
	if names := StopsAwaitingReview(held.Nginx); !slices.Contains(names, "ClaudeBot") || !slices.Contains(names, "AdsBot-Google") {
		t.Errorf("waiting: %v", names)
	}
	stops, on := BypassListStops(held.Nginx), EffectiveBypassIPPresets(held.Nginx)
	if len(stops) != 0 || slices.ContainsFunc(shippedPresets(t), func(id string) bool { return !slices.Contains(on, id) }) {
		t.Errorf("held, and in force: %+v, the lists that pass %v", stops, on)
	}
	d, err := buildRenderData(held, "", "0.1.64")
	if err != nil || d.StoppedCrawlers != nil {
		t.Errorf("held, and rendered (%v): %+v", err, d.StoppedCrawlers)
	}

	for what, s := range map[string]settings.Settings{
		"reviewed":              install(review, "v0.1.64", nil),
		"no review asked for":   install(apply, "v0.1.63", nil),
		"no version on record":  install(review, "", nil),
		"set up under this one": install(review, "v0.1.64-rc4", nil),
	} {
		if _, n := waits(s); n != 0 || len(BypassListStops(s.Nginx)) == 0 {
			t.Errorf("%s: held %d times, stops %v", what, n, BypassListStops(s.Nginx))
		}
	}
	for what, s := range map[string]settings.Settings{
		"nothing stopped": install(review, "v0.1.63", func(n *settings.Nginx) { n.SearchBots = settings.SearchBotsConfig{} }),
		"one without a list of its vendor's": install(review, "v0.1.63", func(n *settings.Nginx) {
			n.SearchBots = settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("Bytespider")}
		}),
		"its list is off": install(review, "v0.1.63", func(n *settings.Nginx) {
			n.SearchBots = settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns(bot)}
			n.BypassIPEnabledPresets, n.BypassIPAutoExcluded = []string{"bing"}, []string{"claude"}
		}),
	} {
		if label, n := waits(s); n != 0 {
			t.Errorf("%s: there is nothing to review, and %q waits", what, label)
		}
	}
}

// What an operator sets on the page that says what it does waits for no
// review, unless something else did before.
func TestConsentBySave(t *testing.T) {
	pinDataAge(t, time.Hour)
	stop := func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamPatternMode = blackPatterns("GPTBot")
	}
	save := func(reviewed string, before, change func(*settings.Settings)) string {
		s := settings.Settings{Nginx: settings.Nginx{BypassIPEnabledPresets: shippedPresets(t), UpgradeReviewPolicy: settings.UpgradeReviewReview, EnforcementReviewedVersion: reviewed}}
		s.Nginx.Asn.CloudHerdDisabled = true // the one preset of v0.1.64, which would wait as well
		if before != nil {
			before(&s)
		}
		waiting := HeldEnforcementPresets(s)
		change(&s)
		ConsentBySave(waiting, &s, "0.1.65")
		return s.Nginx.EnforcementReviewedVersion
	}
	if got := save("v0.1.63", nil, stop); got != "v0.1.65" {
		t.Errorf("the first crawler stopped after the upgrade: reviewed up to %s, want v0.1.65", got)
	}
	if got := save("v0.1.63", stop, func(s *settings.Settings) { s.Nginx.SearchBots.UpstreamPatternMode["CCBot"] = classify.GroupModeBlack }); got != "v0.1.63" {
		t.Errorf("one was stopped before the upgrade: reviewed up to %s, and nobody has", got)
	}
	if got := save("v0.1.63", nil, func(*settings.Settings) {}); got != "v0.1.63" {
		t.Errorf("a save that stops nothing: reviewed up to %s", got)
	}
	if got := save("v0.1.50", nil, stop); got != "v0.1.50" {
		t.Errorf("other protections wait: reviewed up to %s, and nobody has", got)
	}
	// Presets that the save itself turned on are the release's, not the page's.
	s := settings.Settings{Nginx: settings.Nginx{UpgradeReviewPolicy: settings.UpgradeReviewReview, EnforcementReviewedVersion: "v0.1.50"}}
	if ConsentBySave(nil, &s, "0.1.65"); s.Nginx.EnforcementReviewedVersion != "v0.1.50" {
		t.Error("a save is taken for the review of presets")
	}
}

// StoppedInBypass answers as http.inc's maps do.
func TestStoppedInBypass(t *testing.T) {
	pinDataAge(t, time.Hour)
	const ads, search = "AdsBot-Google (+http://www.google.com/adsbot.html)", "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
	google := parsePrefixes([]string{ownPrefix(t, "google-common", shippedPresets(t)...)})[0].Addr().String()
	with := func(set func(*settings.Nginx)) settings.Nginx {
		n := settings.Nginx{BypassIPEnabledPresets: shippedPresets(t), SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: blackPatterns("AdsBot-Google([^-]|$)")}}
		if set != nil {
			set(&n)
		}
		return n
	}
	for _, c := range []struct {
		what, ua, ip string
		n            settings.Nginx
		want         bool
	}{
		{"the stopped crawler", ads, google, with(nil), true},
		{"another of the list", search, google, with(nil), false},
		{"its name from elsewhere", ads, "203.0.113.9", with(nil), false},
		{"nothing stopped", ads, google, settings.Nginx{BypassIPEnabledPresets: shippedPresets(t)}, false},
		{"an address the operator passes", ads, google, with(func(n *settings.Nginx) { n.BypassIPs = []string{google} }), false},
		{"the same, the row switched off", ads, google, with(func(n *settings.Nginx) { n.BypassIPs, n.BypassIPsDisabled = []string{google}, []bool{true} }), true},
		{"an address left out of the statistics", ads, google, with(func(n *settings.Nginx) { n.StatsExcludeIPs = []string{google} }), false},
		{"a pass row that names more than the name", ads, google, with(func(n *settings.Nginx) { n.SearchBots.Extra = []string{"google.com/adsbot"} }), false},
		{"no address", ads, "", with(nil), false},
	} {
		if got := StoppedInBypass(c.n, c.ua, c.ip); got != c.want {
			t.Errorf("%s: %v, want %v", c.what, got, c.want)
		}
	}
}

// Whose genuine crawler passes, and so whose name on a challenged request is a
// borrowed one: with its lists on and not stopped, or held to its addresses
// while its list rests.  The badges of the hunt and the dashboard read this.
func TestPassingFromHome(t *testing.T) {
	pinDataAge(t, time.Hour)
	const (
		claudeBot = "[cC]laude[bB]ot"
		ads       = "AdsBot-Google([^-]|$)"
		google    = `Googlebot\/`
	)
	with := func(modes map[string]string, set func(*settings.Nginx)) settings.Nginx {
		n := settings.Nginx{BypassIPEnabledPresets: shippedPresets(t), SearchBots: settings.SearchBotsConfig{UpstreamPatternMode: modes}}
		if set != nil {
			set(&n)
		}
		return n
	}
	bingOff := func(n *settings.Nginx) {
		n.BypassIPEnabledPresets = slices.DeleteFunc(n.BypassIPEnabledPresets, func(id string) bool { return id == "bing" })
		n.BypassIPAutoExcluded = []string{"bing"}
	}
	for _, c := range []struct {
		what      string
		n         settings.Nginx
		in, notIn []string
	}{
		{"nothing stopped", with(nil, nil), []string{claudeBot, "Claude-User", ads, google}, []string{"DatadogSynthetics"}},
		{"a crawler of a list that rests for it", with(blackPatterns(claudeBot), nil), []string{"Claude-User", google}, []string{claudeBot}},
		{"another of that list, at normal checks", with(map[string]string{claudeBot: classify.GroupModeBlack, "Claude-User": classify.GroupModeNone}, nil), []string{"Claude-User"}, []string{claudeBot}},
		{"a crawler of a search engine's list", with(blackPatterns(ads), nil), []string{google}, []string{ads}},
		{"at normal checks, the list on", with(map[string]string{google: classify.GroupModeNone}, nil), []string{google}, nil},
		{"the list off", with(nil, bingOff), []string{google}, []string{`bingbot`}},
	} {
		home := PassingFromHome(c.n)
		for _, pat := range c.in {
			if !home[pat] {
				t.Errorf("%s: %s passes from its vendor's addresses and is not named", c.what, pat)
			}
		}
		for _, pat := range c.notIn {
			if home[pat] {
				t.Errorf("%s: %s is named and does not pass from its vendor's addresses", c.what, pat)
			}
		}
	}
}

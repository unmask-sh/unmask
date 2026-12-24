package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A gate names an upstream pattern byte for byte, one the crawler list passes
// by default, and lists this build ships with addresses in them.  Its token
// ends the name of an nginx variable, so it holds nothing but what one may.
func TestUARangeGatesPinnedToUpstream(t *testing.T) {
	cats := patternCategories()
	if len(cats) == 0 {
		t.Fatal("the upstream crawler list is empty; embed broken?")
	}
	plain := regexp.MustCompile(`^[a-z0-9_]+$`)
	tokens := map[string]bool{}
	for _, g := range UARangeGates {
		cat, ok := cats[g.Pattern]
		if !ok {
			t.Errorf("gate pattern %q is not a crawler-user-agents.json pattern", g.Pattern)
			continue
		}
		if mode := classify.ResolveGroupMode(cat, nil); mode != classify.GroupModeWhite {
			t.Errorf("gate pattern %q is in category %q, whose default is %q: there is no name rescue to hold", g.Pattern, cat, mode)
		}
		if _, both := UARangePresets[g.Pattern]; both {
			t.Errorf("pattern %q is in UARangePresets as well: its addresses would pass on their own", g.Pattern)
		}
		if !plain.MatchString(g.Token) || tokens[g.Token] {
			t.Errorf("gate %q: token %q is not a unique run of [a-z0-9_]", g.Pattern, g.Token)
		}
		tokens[g.Token] = true
		if g.Vendor == "" || len(g.Groups) == 0 {
			t.Errorf("gate %q names no vendor or no list", g.Pattern)
		}
		for _, id := range g.Groups {
			grp := bypassIPGroupByID(id)
			switch {
			case grp == nil:
				t.Errorf("gate %q names the unknown list %q", g.Pattern, id)
			case grp.PrefixCount() == 0:
				t.Errorf("gate %q: the list %q ships with no addresses", g.Pattern, id)
			}
		}
		if uaGateRE[g.Pattern] == nil {
			t.Errorf("gate pattern %q does not compile", g.Pattern)
		}
	}
}

// What the gates, and the presets of the crawlers beside them, are built on:
// the lists this build ships, each with a date and with most of what its
// vendor publishes.  A refresh that lost half of one, or its IPv6 addresses,
// would have the vendor's own requests challenged.
func TestShippedListsHoldWhatTheirVendorsPublish(t *testing.T) {
	for _, c := range []struct {
		id    string
		least int // about half of what the vendor published when this was written
		v6    bool
	}{
		{"datadog-synthetics", 50, true},
		{"ahrefs", 40, false},
		{"uptimerobot", 100, true},
		{"pingdom", 110, true},
		{"google-agent", 10, true},
		{"amzn-searchbot", 250, false},
		{"amzn-user", 500, false},
		{"mistralai-user", 2, false},
		{"mistralai-index", 1, false},
		{"ccbot", 3, true},
	} {
		grp := bypassIPGroupByID(c.id)
		if grp == nil {
			t.Errorf("no %s list", c.id)
			continue
		}
		if n := grp.PrefixCount(); n < c.least {
			t.Errorf("%s: the shipped list has %d prefixes, want %d or more", c.id, n, c.least)
		}
		if grp.CreationTime().IsZero() {
			t.Errorf("%s: the shipped list carries no date", c.id)
		}
		if c.v6 && !slices.ContainsFunc(grp.Prefixes(), func(p string) bool { return strings.Contains(p, ":") }) {
			t.Errorf("%s: the shipped list has no IPv6 range; the vendor publishes some", c.id)
		}
	}
}

func gateNames(gates []UARangeGate) string {
	var out []string
	for _, g := range gates {
		out = append(out, g.Pattern)
	}
	return strings.Join(out, ",")
}

// A gate is in force while the standing policy is on, the UA filter passes
// the name, and the address data carries a date, whatever its age.  Out of
// force the name is any named bot's again.
func TestRangeGateInForce(t *testing.T) {
	pinDataAge(t, time.Hour)
	all := gateNames(UARangeGates)
	var n settings.Nginx
	if got := gateNames(RangeGatedUA(n)); got != all {
		t.Fatalf("default settings, fresh data: gates in force = %q, want %q", got, all)
	}
	policyOff := n
	policyOff.SearchBots.RequireRangeVerification = settings.BoolPtr(false)
	if got := gateNames(RangeGatedUA(policyOff)); got != "" {
		t.Errorf("the policy switched off: gates in force = %q, want none", got)
	}
	cats := patternCategories()
	for _, g := range UARangeGates {
		with := func(group, row string) settings.Nginx {
			var n settings.Nginx
			if group != "" {
				n.SearchBots.UpstreamGroupMode = map[string]string{cats[g.Pattern]: group}
			}
			if row != "" {
				n.SearchBots.UpstreamPatternMode = map[string]string{g.Pattern: row}
			}
			return n
		}
		for _, c := range []struct {
			what       string
			group, row string
			held       bool
		}{
			{"its group set to normal checks", classify.GroupModeNone, "", false},
			{"its group stopped", classify.GroupModeBlack, "", false},
			{"the name itself set to normal checks", "", classify.GroupModeNone, false},
			{"the name itself stopped", "", classify.GroupModeBlack, false},
			{"its group stopped and the name passed on its own", classify.GroupModeBlack, classify.GroupModeWhite, true},
		} {
			live := RangeGatedUA(with(c.group, c.row))
			if held := slices.ContainsFunc(live, func(l UARangeGate) bool { return l.Pattern == g.Pattern }); held != c.held {
				t.Errorf("%s, %s: held = %v, want %v", g.Pattern, c.what, held, c.held)
			}
			// The gates of the other groups are where they were.
			for _, o := range UARangeGates {
				if cats[o.Pattern] == cats[g.Pattern] {
					continue
				}
				if !slices.ContainsFunc(live, func(l UARangeGate) bool { return l.Pattern == o.Pattern }) {
					t.Errorf("%s, %s: %s is no longer held", g.Pattern, c.what, o.Pattern)
				}
			}
		}
	}

	// Old data does not take a gate out of force.  Until 0.1.63 it did
	// past 30 days, and the name passed from any address again.
	for _, days := range []int{31, 400} {
		pinDataAge(t, time.Duration(days)*24*time.Hour)
		if got := gateNames(RangeGatedUA(n)); got != all {
			t.Errorf("data %d days old: gates in force = %q, want %q", days, got, all)
		}
	}
	// Data with no date -- what the test suites pin -- puts none in force,
	// and leaves what is configured readable: doctor reads it for the lists
	// to watch.
	restore := SetSnapshotDataAtForTests(func() time.Time { return time.Time{} })
	defer restore()
	if got := gateNames(RangeGatedUA(n)); got != "" {
		t.Errorf("undated data: gates in force = %q, want none", got)
	}
	if got := gateNames(RangeGatesConfigured(n)); got != all {
		t.Errorf("RangeGatesConfigured on undated data = %q, want %q", got, all)
	}
}

// renderGate renders with the given data age and returns http.inc and the
// run-time bypass list.
func renderGate(t *testing.T, age time.Duration, mutate func(*settings.Settings)) (httpInc, bypass string) {
	t.Helper()
	pinDataAge(t, age)
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	s.Nginx.Honeypot.BanFilePath = filepath.Join(dir, "banned.txt")
	if mutate != nil {
		mutate(&s)
	}
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	// The run-time list is written where the ban file is; a render with
	// nothing to bypass may leave none.
	rt, _ := os.ReadFile(filepath.Join(dir, BypassRuntimeFile))
	return string(b), string(rt)
}

// block returns the text of the map or geo block that sets the variable.
func block(t *testing.T, conf, opener string) string {
	t.Helper()
	i := strings.Index(conf, opener)
	if i < 0 {
		t.Fatalf("the render has no block %q", opener)
	}
	j := strings.Index(conf[i:], "\n}")
	if j < 0 {
		t.Fatalf("block %q is not closed", opener)
	}
	return conf[i : i+j+2]
}

const (
	plainUAMap = "map $http_user_agent $unmask_search_bot_ua {"
	gatedUAMap = "map $http_user_agent $unmask_gated_ua {"
	gatedNames = "map $unmask_gated_ua $unmask_gated_name {"
	namedMap   = `map "$unmask_search_bot_ua$unmask_gated_name" $unmask_search_bot_named {`
	bypassGeo  = "geo $unmask_bypass_ip_static {"
)

// gatedGeo opens the geo block of one gate's addresses.
func gatedGeo(token string) string {
	return "geo $remote_addr $unmask_gated_net_" + token + " {"
}

// uaKey is a crawler-list pattern as a User-Agent map of the render spells it.
func uaKey(pattern string) string { return `"~*` + classify.MatchExpr(pattern) + `"` }

// In force, a name leaves the plain list for its gate: the UA map names the
// vendor, the vendor's geo block says whether the client is on its list, and
// the map after them reads the one by the other.  $is_search_bot reads the
// plain list and the gates together.
func TestRangeGateRender(t *testing.T) {
	conf, _ := renderGate(t, time.Hour, nil)

	plain, uas, names := block(t, conf, plainUAMap), block(t, conf, gatedUAMap), block(t, conf, gatedNames)
	if strings.Contains(names, "~") || !strings.Contains(names, "default 0;") {
		t.Errorf("the gates' name map (exact keys only):\n%s", names)
	}
	for _, g := range UARangeGates {
		if strings.Contains(plain, uaKey(g.Pattern)) {
			t.Errorf("%s is still on the plain UA list: it would pass from any address", g.Pattern)
		}
		if want := uaKey(g.Pattern) + ` "` + g.Token + `";`; !strings.Contains(uas, want) {
			t.Errorf("the gates' UA map lacks %s:\n%s", want, uas)
		}
		if want := `"` + g.Token + `" $unmask_gated_net_` + g.Token + ";"; !strings.Contains(names, want) {
			t.Errorf("the gates' name map lacks %s:\n%s", want, names)
		}
		geo := block(t, conf, gatedGeo(g.Token))
		if !strings.Contains(geo, "default 0;") {
			t.Errorf("%s: the gate's geo block has no default:\n%.300s", g.Pattern, geo)
		}
		want := 0
		for _, id := range g.Groups {
			for _, p := range bypassIPGroupByID(id).Prefixes() {
				want++
				if n := strings.Count(geo, "\n    "+p+" 1;"); n != 1 {
					t.Errorf("%s: the gate's geo block has %d line(s) for %s, want 1", g.Pattern, n, p)
				}
			}
		}
		if n := strings.Count(geo, " 1;"); n != want {
			t.Errorf("%s: the gate's geo block has %d prefixes, its lists %d", g.Pattern, n, want)
		}
	}
	if got := block(t, conf, namedMap); !strings.Contains(got, `"10"`) || !strings.Contains(got, `"01"`) || !strings.Contains(got, `"11"`) {
		t.Errorf("the combined name map:\n%s", got)
	}
	re := regexp.MustCompile(`(?m)^map "([^"]*)" \$is_search_bot \{$`)
	m := re.FindAllStringSubmatch(conf, -1)
	if len(m) != 1 {
		t.Fatalf("%d $is_search_bot maps, want 1", len(m))
	}
	if key := m[0][1]; !strings.HasPrefix(key, "$unmask_search_bot_named") || strings.Contains(key, "$unmask_search_bot_ua") {
		t.Errorf("$is_search_bot is keyed on %q: it does not read the held names", key)
	}

	// Another crawler the list passes by name is where it was.
	if !strings.Contains(plain, `"~*StatusCake" 1;`) {
		t.Error("StatusCake left the plain UA list")
	}

	// Year-old address data renders the same gates, block for block.
	old, _ := renderGate(t, 400*24*time.Hour, nil)
	openers := []string{plainUAMap, gatedUAMap, gatedNames, namedMap}
	for _, g := range UARangeGates {
		openers = append(openers, gatedGeo(g.Token))
	}
	for _, opener := range openers {
		if block(t, old, opener) != block(t, conf, opener) {
			t.Errorf("year-old address data renders another %q", opener)
		}
	}

	// The operator's own row for a name is theirs: it stays on the plain
	// list, and the name passes from any address again -- the way back for
	// an install whose tests come from addresses it cannot list.
	own := []string{"DatadogSynthetics", "AhrefsBot", "UptimeRobot", "Pingdom", "Google-Agent"}
	conf, _ = renderGate(t, time.Hour, func(s *settings.Settings) { s.Nginx.SearchBots.Extra = own })
	plain = block(t, conf, plainUAMap)
	for _, name := range own {
		if !strings.Contains(plain, `"~*`+name+`" 1;`) {
			t.Errorf("the operator's own row for %s is not on the plain UA list", name)
		}
	}
}

// A name set to normal checks takes its gate out of the render, and leaves
// the others'.
func TestRangeGateRenderOfOneNameLess(t *testing.T) {
	conf, _ := renderGate(t, time.Hour, func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{"UptimeRobot": classify.GroupModeNone}
	})
	if strings.Contains(conf, "UptimeRobot") || strings.Contains(conf, "$unmask_gated_net_uptimerobot") {
		t.Error("UptimeRobot set to normal checks is still in the render: nothing should pass it")
	}
	if !strings.Contains(block(t, conf, gatedNames), `"pingdom" $unmask_gated_net_pingdom;`) {
		t.Error("UptimeRobot set to normal checks: Pingdom's gate is gone with it")
	}
}

// Out of force -- the policy off -- the render is the one from before the
// gates: the names on the plain list, none of the gates' blocks.
func TestRangeGateRenderOutOfForce(t *testing.T) {
	conf, _ := renderGate(t, time.Hour, func(s *settings.Settings) {
		s.Nginx.SearchBots.RequireRangeVerification = settings.BoolPtr(false)
	})
	for _, g := range UARangeGates {
		if !strings.Contains(block(t, conf, plainUAMap), uaKey(g.Pattern)+" 1;") {
			t.Errorf("the policy off: %s is not on the plain UA list", g.Pattern)
		}
	}
	for _, v := range []string{"$unmask_gated_ua", "$unmask_gated_net", "$unmask_gated_name", "$unmask_search_bot_named"} {
		if strings.Contains(conf, v) {
			t.Errorf("the policy off: the render names %s", v)
		}
	}
}

// The gates bypass nothing.  A vendor's addresses reach neither bypass list
// unless the operator enables the list as a preset, which no setting does for
// them: not the defaults, not the rule that derives presets from the UA
// filter.
func TestRangeGateIsNoBypass(t *testing.T) {
	def, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	shipped := def.Nginx.BypassIPEnabledPresets
	if len(shipped) < 10 {
		t.Fatalf("the default preset list has %d ids", len(shipped))
	}
	pinDataAge(t, time.Hour)
	var n settings.Nginx
	n.BypassIPEnabledPresets = shipped
	effective := EffectiveBypassIPPresets(n)
	others := map[string]bool{} // the prefixes a list that is on holds
	for _, p := range FlattenBypassPresets(effective) {
		others[p] = true
	}
	probes := map[string]string{} // list id -> a prefix that is on no list that is on
	for _, g := range UARangeGates {
		for _, id := range g.Groups {
			if slices.Contains(shipped, id) {
				t.Errorf("the default preset list bypasses %s's addresses", g.Vendor)
			}
			if slices.Contains(effective, id) {
				t.Errorf("the effective preset list bypasses %s's addresses", g.Vendor)
			}
			if AutoBypassCandidateIDs()[id] {
				t.Errorf("%s is a candidate of the auto-from-UA rule", id)
			}
			for _, p := range bypassIPGroupByID(id).Prefixes() {
				if !others[p] {
					probes[id] = p
				}
			}
			if probes[id] == "" {
				t.Errorf("%s: every prefix is on a list that is on as well", id)
			}
		}
	}
	if t.Failed() {
		return
	}
	withDefaults := func(s *settings.Settings) {
		s.Nginx.BypassIPEnabledPresets = append([]string(nil), shipped...)
	}
	conf, rt := renderGate(t, time.Hour, withDefaults)
	static := block(t, conf, bypassGeo)
	for _, g := range UARangeGates {
		for _, id := range g.Groups {
			probe := probes[id]
			if strings.Contains(static, "    "+probe+" ") || strings.Contains("\n"+rt, "\n"+probe+"\n") {
				t.Errorf("default settings: %s (%s) is in a bypass list", probe, id)
			}
			if !strings.Contains(block(t, conf, gatedGeo(g.Token)), "    "+probe+" 1;") {
				t.Errorf("default settings: %s (%s) is not in its gate's geo block", probe, id)
			}
		}
	}

	// The operator who wants all a vendor sends may enable its list: then
	// the addresses are bypassed, by their choice, and the gate stays.
	conf, rt = renderGate(t, time.Hour, func(s *settings.Settings) {
		withDefaults(s)
		for id := range probes {
			s.Nginx.BypassIPEnabledPresets = append(s.Nginx.BypassIPEnabledPresets, id)
		}
	})
	static = block(t, conf, bypassGeo)
	for _, g := range UARangeGates {
		for _, id := range g.Groups {
			probe := probes[id]
			if !strings.Contains(static, "    "+probe+" 1;") || !strings.Contains("\n"+rt, "\n"+probe+"\n") {
				t.Errorf("%s enabled as a preset: %s is not in both bypass lists", id, probe)
			}
			if !strings.Contains(block(t, conf, gatedGeo(g.Token)), "    "+probe+" 1;") {
				t.Errorf("%s enabled as a preset: the gate is gone", id)
			}
		}
	}
}

// RangeGateOffAddress: the name from outside its vendor's addresses.
func TestRangeGateOffAddress(t *testing.T) {
	pinDataAge(t, time.Hour)
	var n settings.Nginx
	grp := bypassIPGroupByID("datadog-synthetics")
	var in4, in6 string
	for _, p := range grp.Prefixes() {
		addr := p
		if i := strings.IndexByte(p, '/'); i >= 0 {
			addr = p[:i]
		}
		if strings.Contains(addr, ":") {
			in6 = addr + "1"
		} else if in4 == "" {
			in4 = addr
		}
	}
	const chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
	dd := chrome + " DatadogSynthetics"
	for _, c := range []struct {
		ua, ip string
		holds  bool
		off    bool
	}{
		{dd, in4, true, false},
		{dd, in6, true, false},
		{dd, "::ffff:" + in4, true, false},
		{dd, "203.0.113.9", true, true},
		{dd, "2001:db8::1", true, true},
		{dd, "", true, true},
		{dd, "not-an-address", true, true},
		// nginx's map is case-insensitive ("~*"); so is this.
		{chrome + " datadogsynthetics", "203.0.113.9", true, true},
		{chrome, "203.0.113.9", false, false},
		{"Mozilla/5.0 (compatible; StatusCake)", "203.0.113.9", false, false},
		// An address is good for its own vendor's name and no other.
		{"Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)", in4, true, true},
		// An API test's default name is not the held one.
		{"Datadog/Synthetics", "203.0.113.9", false, false},
	} {
		if got := RangeGateHolds(n, c.ua); got != c.holds {
			t.Errorf("RangeGateHolds(%q) = %v, want %v", c.ua, got, c.holds)
		}
		if got := RangeGateOffAddress(n, c.ua, c.ip); got != c.off {
			t.Errorf("RangeGateOffAddress(%q, %q) = %v, want %v", c.ua, c.ip, got, c.off)
		}
	}
	// Year-old data holds the name as fresh data does.
	pinDataAge(t, 400*24*time.Hour)
	if !RangeGateHolds(n, dd) || !RangeGateOffAddress(n, dd, "203.0.113.9") || RangeGateOffAddress(n, dd, in4) {
		t.Error("year-old data: the name is no longer held to its vendor's addresses")
	}
	// Out of force nothing is held, so nothing is off its address.
	off := false
	n.SearchBots.RequireRangeVerification = &off
	if RangeGateHolds(n, dd) || RangeGateOffAddress(n, dd, "203.0.113.9") {
		t.Error("the policy off: the name is still held")
	}
}

// The names as their vendors document them, each from an address on its own
// list, from one next door to nothing, and from another vendor's.
func TestRangeGatesHoldTheirVendorsNames(t *testing.T) {
	pinDataAge(t, time.Hour)
	var n settings.Nginx
	first := map[string]string{}
	for _, g := range UARangeGates {
		p, ok := loadedPrefix(t, g.Groups[0], false)
		if !ok {
			t.Fatalf("%s loaded no IPv4 prefix", g.Groups[0])
		}
		first[g.Token] = lastAddr(p).String()
	}
	for _, c := range []struct{ token, ua, name, tag string }{
		{"datadog", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 DatadogSynthetics", "DatadogSynthetics", "monitoring"},
		{"ahrefs", "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)", "Ahrefs", "seo"},
		{"ahrefs", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 (compatible; AhrefsSiteAudit/6.1; +http://ahrefs.com/robot/site-audit)", "Ahrefs", "seo"},
		{"uptimerobot", "Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)", "UptimeRobot", "monitoring"},
		{"pingdom", "Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)", "Pingdom", "monitoring"},
		{"google_agent", "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X Build/MMB29P) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Mobile Safari/537.36 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)", "Google-Agent", "ai-user"},
	} {
		if name, tag := classify.LookupCrawler(c.ua); name != c.name || tag != c.tag {
			t.Errorf("LookupCrawler(%q) = %q in %q, want %q in %q", c.ua, name, tag, c.name, c.tag)
		}
		if !classify.IsSearchAI(c.ua) {
			t.Errorf("%q is not a name the list passes", c.ua)
		}
		for token, ip := range first {
			on := token == c.token
			if !RangeGateHolds(n, c.ua) || RangeGateOffAddress(n, c.ua, ip) == on {
				t.Errorf("%q from %s (%s's): held=%v off=%v", c.ua, ip, token, RangeGateHolds(n, c.ua), RangeGateOffAddress(n, c.ua, ip))
			}
			// The statistics count the vendor's own the same way.
			if pub, in := CrawlerVendorRange(c.name, ip); !pub || in != on {
				t.Errorf("%s at %s (%s's): published=%v inRange=%v, want published and %v", c.name, ip, token, pub, in, on)
			}
		}
		// The address is no bypass: only the name with it passes, and as far
		// as a name does.
		if NewChallengeBypassMatcher(n).Match(first[c.token]) {
			t.Errorf("%s: %s is bypassed", c.name, first[c.token])
		}
	}
}

// pullList puts a copy of a list in dir as a pull writes it, dated now: the
// shipped prefixes and the extra ones after them.
func pullList(t *testing.T, dir, id string, extra ...string) {
	t.Helper()
	grp := bypassIPGroupByID(id)
	if grp == nil {
		t.Fatalf("no %s list", id)
	}
	var b strings.Builder
	b.WriteString(`{"creationTime":"` + time.Now().UTC().Format(time.RFC3339) + `","prefixes":[`)
	for i, p := range append(grp.Prefixes(), extra...) {
		if i > 0 {
			b.WriteByte(',')
		}
		key := "ipv4Prefix"
		if strings.Contains(p, ":") {
			key = "ipv6Prefix"
		}
		b.WriteString(`{"` + key + `":"` + p + `"}`)
	}
	b.WriteString("]}")
	if err := os.WriteFile(filepath.Join(dir, filepath.Base(grp.File)), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

// loadLists has the pulled copies in dir read in place of the shipped lists
// for the rest of the test.
func loadLists(t *testing.T, dir string) {
	t.Helper()
	SetOverrideDir(dir)
	t.Cleanup(func() {
		SetOverrideDir("")
		Reload()
	})
}

// An address two vendors list counts for the name of either.  One geo block
// for all the gates gave it to the list with the narrower prefix, and the
// other vendor's requests from it would have been challenged.
func TestRangeGateOfAnAddressTwoVendorsList(t *testing.T) {
	dir := t.TempDir()
	pullList(t, dir, "uptimerobot", "192.0.2.16/29")
	pullList(t, dir, "pingdom", "192.0.2.18", "192.0.2.16/29")
	loadLists(t, dir)

	conf, _ := renderGate(t, time.Hour, nil)
	for token, prefixes := range map[string][]string{
		"uptimerobot": {"192.0.2.16/29"},
		"pingdom":     {"192.0.2.16/29", "192.0.2.18"},
		"ahrefs":      nil,
	} {
		geo := block(t, conf, gatedGeo(token))
		for _, p := range prefixes {
			if !strings.Contains(geo, "\n    "+p+" 1;\n") {
				t.Errorf("the %s gate lacks %s", token, p)
			}
		}
		if prefixes == nil && strings.Contains(geo, "192.0.2.") {
			t.Errorf("the %s gate has another vendor's address", token)
		}
	}
	// The daemon reads it the same way.
	pinDataAge(t, time.Hour)
	var n settings.Nginx
	for ua, off := range map[string]bool{
		"Mozilla/5.0+(compatible; UptimeRobot/2.0; http://www.uptimerobot.com/)": false,
		"Pingdom.com_bot_version_1.4_(http://www.pingdom.com/)":                  false,
		"Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)":     true,
	} {
		if got := RangeGateOffAddress(n, ua, "192.0.2.18"); got != off {
			t.Errorf("RangeGateOffAddress(%q, 192.0.2.18) = %v, want %v", ua, got, off)
		}
	}
}

// A change to a held name's list is a change nginx has to load: the gate's
// geo block is rendered, where a bypass range is read by the module at run
// time (TestBypassOnlyChangeNeedsNoReload).  The render id moves, the reload
// marker is raised, and the record behind the notice names the block.
func TestRangeGateListChangeNeedsAReload(t *testing.T) {
	pinDataAge(t, time.Hour)
	s, outDir, _ := bypassRenderSettings(t)
	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	id0, _ := RenderIDOnDisk(outDir)
	if id0 == "" {
		t.Fatal("no render id on disk")
	}
	_ = os.Remove(filepath.Join(outDir, ReloadNeededMarker))

	// The vendor adds a range: a pulled copy, dated after the snapshot, of
	// the shipped list and one documentation block more.
	dir := t.TempDir()
	pullList(t, dir, "datadog-synthetics", "192.0.2.16/29")
	loadLists(t, dir)

	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(outDir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(block(t, string(conf), gatedGeo("datadog")), "\n    192.0.2.16/29 1;") {
		t.Fatal("the render's gate lacks the range the vendor added")
	}
	if id, _ := RenderIDOnDisk(outDir); id == id0 {
		t.Errorf("a change to a held name's list kept the render id %s: nginx would go on with the old list unnoticed", id0)
	}
	if _, err := os.Stat(filepath.Join(outDir, ReloadNeededMarker)); err != nil {
		t.Errorf("a change nginx has to load left no reload marker")
	}
	rec, ok := ReadRenderRecord(outDir)
	if !ok {
		t.Fatal("no render record")
	}
	named := false
	for _, c := range rec.Changes {
		named = named || strings.Contains(c.Block, "$unmask_gated_net_datadog")
	}
	if !named {
		t.Errorf("the record behind the reload notice does not name the gate's addresses: %+v", rec.Changes)
	}
}

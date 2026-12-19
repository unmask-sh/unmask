package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A gate names an upstream pattern byte for byte, one the crawler list passes
// by default, and lists this build ships with addresses in them.  Its token
// and its lists' ids go into a quoted nginx map key as they are, so they hold
// nothing a key could be broken with.
func TestUARangeGatesPinnedToUpstream(t *testing.T) {
	cats := patternCategories()
	if len(cats) == 0 {
		t.Fatal("the upstream crawler list is empty; embed broken?")
	}
	plain := regexp.MustCompile(`^[a-z0-9-]+$`)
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
			t.Errorf("gate %q: token %q is not a unique run of [a-z0-9-]", g.Pattern, g.Token)
		}
		tokens[g.Token] = true
		if g.Vendor == "" || len(g.Groups) == 0 {
			t.Errorf("gate %q names no vendor or no list", g.Pattern)
		}
		for _, id := range g.Groups {
			grp := bypassIPGroupByID(id)
			switch {
			case !plain.MatchString(id):
				t.Errorf("gate %q: list id %q is not a run of [a-z0-9-]", g.Pattern, id)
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

// What the Datadog gate is built on: the list this build ships.
func TestDatadogSyntheticsSnapshot(t *testing.T) {
	grp := bypassIPGroupByID("datadog-synthetics")
	if grp == nil {
		t.Fatal("no datadog-synthetics list")
	}
	if n := grp.PrefixCount(); n < 50 {
		t.Errorf("the shipped list has %d prefixes; the vendor's has over a hundred", n)
	}
	if grp.CreationTime().IsZero() {
		t.Error("the shipped list carries no date")
	}
	var v6 bool
	for _, p := range grp.Prefixes() {
		if strings.Contains(p, ":") {
			v6 = true
		}
	}
	if !v6 {
		t.Error("the shipped list has no IPv6 range; the vendor publishes one")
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
	var n settings.Nginx
	if got := gateNames(RangeGatedUA(n)); got != "DatadogSynthetics" {
		t.Fatalf("default settings, fresh data: gates in force = %q, want DatadogSynthetics", got)
	}
	cat := patternCategories()["DatadogSynthetics"]

	off := false
	policyOff := n
	policyOff.SearchBots.RequireRangeVerification = &off
	groupNormal := n
	groupNormal.SearchBots.UpstreamGroupMode = map[string]string{cat: classify.GroupModeNone}
	groupStopped := n
	groupStopped.SearchBots.UpstreamGroupMode = map[string]string{cat: classify.GroupModeBlack}
	rowNormal := n
	rowNormal.SearchBots.UpstreamPatternMode = map[string]string{"DatadogSynthetics": classify.GroupModeNone}
	for name, c := range map[string]settings.Nginx{
		"the policy switched off":                 policyOff,
		"its group set to normal checks":          groupNormal,
		"its group stopped":                       groupStopped,
		"the name itself set to normal checks":    rowNormal,
		"(control) another row's setting changed": {},
	} {
		got := gateNames(RangeGatedUA(c))
		want := ""
		if strings.HasPrefix(name, "(control)") {
			want = "DatadogSynthetics"
		}
		if got != want {
			t.Errorf("%s: gates in force = %q, want %q", name, got, want)
		}
	}
	// A group stopped, the name passed on its own: held.
	rowPassed := groupStopped
	rowPassed.SearchBots.UpstreamPatternMode = map[string]string{"DatadogSynthetics": classify.GroupModeWhite}
	if got := gateNames(RangeGatedUA(rowPassed)); got != "DatadogSynthetics" {
		t.Errorf("the group stopped and the name passed on its own: gates in force = %q", got)
	}

	// Old data does not take the gate out of force.  Until 0.1.63 it did
	// past 30 days, and the name passed from any address again.
	for _, days := range []int{31, 400} {
		pinDataAge(t, time.Duration(days)*24*time.Hour)
		if got := gateNames(RangeGatedUA(n)); got != "DatadogSynthetics" {
			t.Errorf("data %d days old: gates in force = %q, want DatadogSynthetics", days, got)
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
	if got := gateNames(RangeGatesConfigured(n)); got != "DatadogSynthetics" {
		t.Errorf("RangeGatesConfigured on undated data = %q, want DatadogSynthetics", got)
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
	gatedGeo   = "geo $remote_addr $unmask_gated_net {"
	gatedPair  = `map "$unmask_gated_ua:$unmask_gated_net" $unmask_gated_name {`
	namedMap   = `map "$unmask_search_bot_ua$unmask_gated_name" $unmask_search_bot_named {`
	bypassGeo  = "geo $unmask_bypass_ip_static {"
)

// In force, the name leaves the plain list for the pair map: the UA names
// the vendor, the geo block names the list the client is on, and only that
// pair is the name.  $is_search_bot reads the two together.
func TestRangeGateRender(t *testing.T) {
	conf, _ := renderGate(t, time.Hour, nil)

	if strings.Contains(block(t, conf, plainUAMap), "DatadogSynthetics") {
		t.Error("the held name is still on the plain UA list: it would pass from any address")
	}
	if got := block(t, conf, gatedUAMap); !strings.Contains(got, `"~*DatadogSynthetics" "datadog";`) {
		t.Errorf("the gate's UA map:\n%s", got)
	}
	geo := block(t, conf, gatedGeo)
	grp := bypassIPGroupByID("datadog-synthetics")
	for _, p := range grp.Prefixes() {
		if n := strings.Count(geo, "    "+p+` "datadog-synthetics";`); n != 1 {
			t.Errorf("the gate's geo block has %d line(s) for %s, want 1", n, p)
		}
	}
	if !strings.Contains(geo, `default "";`) {
		t.Errorf("the gate's geo block has no empty default:\n%.300s", geo)
	}
	if got := block(t, conf, gatedPair); !strings.Contains(got, "default 0;") || !strings.Contains(got, `"datadog:datadog-synthetics" 1;`) || strings.Contains(got, "~") {
		t.Errorf("the pair map (exact keys only):\n%s", got)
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
	if !strings.Contains(block(t, conf, plainUAMap), `"~*UptimeRobot" 1;`) {
		t.Error("UptimeRobot left the plain UA list")
	}

	// Year-old address data renders the same gate, block for block.
	old, _ := renderGate(t, 400*24*time.Hour, nil)
	for _, opener := range []string{plainUAMap, gatedUAMap, gatedGeo, gatedPair, namedMap} {
		if block(t, old, opener) != block(t, conf, opener) {
			t.Errorf("year-old address data renders another %q", opener)
		}
	}

	// The operator's own row for the name is theirs: it stays on the plain
	// list, and the name passes from any address again -- the way back for
	// an install whose tests come from addresses it cannot list.
	conf, _ = renderGate(t, time.Hour, func(s *settings.Settings) {
		s.Nginx.SearchBots.Extra = []string{"DatadogSynthetics"}
	})
	if !strings.Contains(block(t, conf, plainUAMap), "DatadogSynthetics") {
		t.Error("the operator's own row for the name is not on the plain UA list")
	}
}

// Out of force -- the policy off -- the render is the one from before the
// gate: the name on the plain list, none of the gate's blocks.
func TestRangeGateRenderOutOfForce(t *testing.T) {
	off := false
	conf, _ := renderGate(t, time.Hour, func(s *settings.Settings) { s.Nginx.SearchBots.RequireRangeVerification = &off })
	if !strings.Contains(block(t, conf, plainUAMap), `"~*DatadogSynthetics" 1;`) {
		t.Error("the policy off: the name is not on the plain UA list")
	}
	for _, v := range []string{"$unmask_gated_ua", "$unmask_gated_net", "$unmask_gated_name", "$unmask_search_bot_named"} {
		if strings.Contains(conf, v) {
			t.Errorf("the policy off: the render names %s", v)
		}
	}

	// The name set to normal checks is on neither list: nothing passes it.
	conf, _ = renderGate(t, time.Hour, func(s *settings.Settings) {
		s.Nginx.SearchBots.UpstreamPatternMode = map[string]string{"DatadogSynthetics": classify.GroupModeNone}
	})
	if strings.Contains(conf, "DatadogSynthetics") {
		t.Error("the name set to normal checks is still in the render")
	}
}

// The gate bypasses nothing.  The vendor's addresses reach neither bypass
// list unless the operator enables the list as a preset, which no setting
// does for them: not the defaults, not the rule that derives presets from the
// UA filter.
func TestRangeGateIsNoBypass(t *testing.T) {
	grp := bypassIPGroupByID("datadog-synthetics")
	probe := ""
	for _, p := range grp.Prefixes() {
		if strings.Contains(p, ":") {
			probe = p // the vendor's one IPv6 range: no other list holds it
		}
	}
	if probe == "" {
		t.Fatal("no IPv6 range to look for")
	}
	def, err := settings.LoadFromYAML("")
	if err != nil {
		t.Fatal(err)
	}
	shipped := def.Nginx.BypassIPEnabledPresets
	if len(shipped) < 10 {
		t.Fatalf("the default preset list has %d ids", len(shipped))
	}
	withDefaults := func(s *settings.Settings) {
		s.Nginx.BypassIPEnabledPresets = append([]string(nil), shipped...)
	}
	for _, id := range shipped {
		if id == "datadog-synthetics" {
			t.Fatal("the default preset list bypasses the vendor's addresses")
		}
	}
	pinDataAge(t, time.Hour)
	var n settings.Nginx
	n.BypassIPEnabledPresets = shipped
	for _, id := range EffectiveBypassIPPresets(n) {
		if id == "datadog-synthetics" {
			t.Fatal("the effective preset list bypasses the vendor's addresses")
		}
	}
	if AutoBypassCandidateIDs()["datadog-synthetics"] {
		t.Error("the list is a candidate of the auto-from-UA rule")
	}

	conf, rt := renderGate(t, time.Hour, withDefaults)
	if strings.Contains(block(t, conf, bypassGeo), probe) || strings.Contains(rt, probe) {
		t.Errorf("default settings: %s is in a bypass list", probe)
	}
	if !strings.Contains(block(t, conf, gatedGeo), probe) {
		t.Errorf("default settings: %s is not in the gate's geo block", probe)
	}

	// The operator who monitors with the vendor may enable the list: then
	// the addresses are bypassed, by their choice, and the gate stays.
	conf, rt = renderGate(t, time.Hour, func(s *settings.Settings) {
		withDefaults(s)
		s.Nginx.BypassIPEnabledPresets = append(s.Nginx.BypassIPEnabledPresets, "datadog-synthetics")
	})
	if !strings.Contains(block(t, conf, bypassGeo), probe) && !strings.Contains(rt, probe) {
		t.Errorf("the list enabled as a preset: %s is in no bypass list", probe)
	}
	if !strings.Contains(block(t, conf, gatedGeo), probe) {
		t.Error("the list enabled as a preset: the gate is gone")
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
		{"Mozilla/5.0 (compatible; UptimeRobot/2.0)", "203.0.113.9", false, false},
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
	grp := bypassIPGroupByID("datadog-synthetics")
	if grp == nil {
		t.Fatal("no datadog-synthetics list")
	}
	var b strings.Builder
	b.WriteString(`{"creationTime":"` + time.Now().UTC().Format(time.RFC3339) + `","prefixes":[`)
	for _, p := range append(grp.Prefixes(), "192.0.2.16/29") {
		key := "ipv4Prefix"
		if strings.Contains(p, ":") {
			key = "ipv6Prefix"
		}
		b.WriteString(`{"` + key + `":"` + p + `"},`)
	}
	body := strings.TrimSuffix(b.String(), ",") + "]}"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "datadog-synthetics.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	SetOverrideDir(dir)
	t.Cleanup(func() {
		SetOverrideDir("")
		Reload()
	})

	if err := Render(s, outDir, "test"); err != nil {
		t.Fatal(err)
	}
	conf, err := os.ReadFile(filepath.Join(outDir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(conf), "\n    192.0.2.16/29 \"datadog-synthetics\";\n") {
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
		named = named || strings.Contains(c.Block, "$unmask_gated_net")
	}
	if !named {
		t.Errorf("the record behind the reload notice does not name the gate's addresses: %+v", rec.Changes)
	}
}

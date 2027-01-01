package nginxconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// renderIncs renders every include into a scratch dir and returns http.inc,
// server.inc and protect.inc: monitor mode touches all three.
func renderIncs(t *testing.T, mutate func(*settings.Settings)) (httpInc, serverInc, protectInc string) {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	if mutate != nil {
		mutate(&s)
	}
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	return read("http.inc"), read("server.inc"), read("protect.inc")
}

// TestMonitorModeRenderOff: with nobody in monitor mode the configuration is
// its usual self -- none of the mode's maps, no ob= in the log line, the gate
// reads the challenge decision directly and every zone counts against its own
// key.  Zero rendered diff on upgrade for an install that never uses the mode.
func TestMonitorModeRenderOff(t *testing.T) {
	httpInc, serverInc, protectInc := renderIncs(t, nil)
	for _, absent := range []string{"$unmask_observe", "$unmask_enforce", " ob=", "$unmask_rlk_"} {
		for name, text := range map[string]string{"http.inc": httpInc, "server.inc": serverInc, "protect.inc": protectInc} {
			if strings.Contains(text, absent) {
				t.Errorf("monitor mode off: %s must not contain %q", name, absent)
			}
		}
	}
	if !strings.Contains(protectInc, `set $unmask_gate "${final_challenge}:${unmask_failopen}";`) {
		t.Error("monitor mode off: the gate should read $final_challenge directly")
	}
	if !strings.Contains(httpInc, "map $uri $unmask_ban_action_effective {") {
		t.Error("monitor mode off: the ban dispatch should key on the URI alone")
	}
}

// TestMonitorModeRenderOn: with the default record in monitor mode, nginx
// itself lets every judged request through and says so in the log.  This is
// what replaced the daemon-side redirect that looped: nginx judges by the
// cookie alone, so a mode that hands out no cookie has to live in nginx.
func TestMonitorModeRenderOn(t *testing.T) {
	httpInc, _, protectInc := renderIncs(t, func(s *settings.Settings) {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	})
	for _, want := range []string{
		// the switch, 1 for every host
		"map $host $unmask_observe {\n    default 1;\n}",
		// the gate's decision: the challenge decision minus watched sites
		`map "$final_challenge:$unmask_observe" $unmask_enforce {`,
		// the log says the judgement was recorded, not enforced
		` cr=$unmask_cr_id ob=$unmask_observe rv=`,
		// a watched site enforces no ban ...
		"map $unmask_observe $unmask_ban_action_here {\n    default $unmask_ban_action;\n    \"1\"     \"\";\n}",
		"map $unmask_observe $unmask_banned_here {\n    default $unmask_banned;\n    \"1\"     $unmask_banned_watched;\n}",
		// ... and is not counted toward any rate zone: the key maps lead with it
		`map "$unmask_observe:$bv_any_valid:$unmask_uncounted:$is_bypass_path" $rate_limit_key {`,
		`map "$unmask_observe:$unmask_uncounted:$is_bypass_path" $rate_limit_key_deny {`,
	} {
		if !strings.Contains(httpInc, want) {
			t.Errorf("monitor mode on: http.inc missing %q", want)
		}
	}
	if !strings.Contains(protectInc, `set $unmask_gate "${unmask_enforce}:${unmask_failopen}";`) {
		t.Error("monitor mode on: protect.inc's gate should read $unmask_enforce")
	}
	// The zones themselves keep the key variables they have with the mode off.
	// nginx refuses to reload a zone whose key variable changed ("uses the X
	// key while previously it used Y"), which would have made every toggle a
	// restart -- seen on the e2e stack the first time round.
	offInc, _, _ := renderIncs(t, nil)
	if got, want := zoneLines(httpInc), zoneLines(offInc); got != want {
		t.Errorf("monitor mode changes the zone declarations (reload would be refused):\n on: %s\noff: %s", got, want)
	}
	if strings.Contains(httpInc, "$unmask_rlk_") {
		t.Error("monitor mode on: a zone was re-keyed through a wrapper variable")
	}
}

// A ban and a deny rule stop a client whatever pass it holds, so on a watched
// site the judgement alone ($final_challenge) leaves them out of what going
// live would stop.  server.inc marks the request where their rewrites would
// have answered it, and the log's fc= takes the mark first.  What a real
// nginx makes of it is TestNginxLogsWhatUnmaskStopped's.
func TestMonitorModeMarksWhatABanAndADenyRuleWouldStop(t *testing.T) {
	denies := func(s *settings.Settings) {
		s.Nginx.ChallengeTargets.Extra = []string{"contains:Bytespider"}
		s.Nginx.ChallengeTargets.ExtraAction = []string{settings.RateChallengeDeny}
	}
	httpInc, serverInc, _ := renderIncs(t, func(s *settings.Settings) {
		denies(s)
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
	})
	for _, v := range []string{"$unmask_banned_effective", "$unmask_deny_now"} {
		enforced := strings.Index(serverInc, "if ("+v+` = "1") {`)
		marked := strings.Index(serverInc, "if ("+v+" = \"watch\") {\n    set $unmask_watched \"w\";\n}")
		if enforced < 0 || marked < enforced {
			t.Errorf("server.inc does not mark a request %s would have stopped, after the rewrite of the sites that enforce it", v)
		}
	}
	src, rows := renderedMap(t, httpInc, "$unmask_fc_log")
	if src != `"$unmask_watched$unmask_gated:$unmask_answered"` || len(rows) < 2 || rows[1] != (mapRow{`"~^w"`, "1"}) {
		t.Errorf("fc= does not take the mark: source %s, rows %v", src, rows)
	}
	httpInc, serverInc, _ = renderIncs(t, denies)
	for _, absent := range []string{"$unmask_watched", "$unmask_banned_watched", " watch;", `"watch"`} {
		if strings.Contains(httpInc+serverInc, absent) {
			t.Errorf("a configuration with no site in monitor mode has %s all the same", absent)
		}
	}
}

// In monitor mode nobody is stopped, so no zone may count a watched site's
// visitor: whatever its key is called, the key's map leads with
// $unmask_observe and is "" there, or takes nothing but keys that do.  The
// check went by names that begin with $rate_limit_key, and the budget of the
// crawlers known by their name alone, $unmask_named_rate_key, answered 429 and
// a CAPTCHA on sites that were only being watched.
func TestMonitorModeCountsNobodyInAnyZone(t *testing.T) {
	throttle := 30
	base := func(s *settings.Settings) {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
		s.RateLimit.Zones = []settings.RateZone{
			{Name: "login", PathPatterns: []string{`^/login`}, RequestsPerMin: 10, Burst: 5},
			{Name: "export", PathPatterns: []string{`^/export`}, RequestsPerMin: 10, Burst: 5, Key: "ja4", ChallengeMode: settings.RateChallengeDeny},
			{Name: "all", RequestsPerMin: 1000, Burst: 5, Key: "ja4"},
			{Name: "login", Site: "shop.example.com", PathPatterns: []string{`^/login`}, RequestsPerMin: 10, Burst: 5},
			{Name: "all", Site: "shop.example.com", RequestsPerMin: 1000, Burst: 5},
		}
		s.RateLimit.JA4Limit.Enabled = true
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.CustomRuleMonitor, RatePerMin: throttle,
			Conditions: []settings.CustomCondition{{Kind: settings.CustomCondUA, Values: []string{"curl"}}}}}
	}
	// The default zone, the three of the reuse cap, the crawlers' own, the JA4
	// row, the five named ones and the rule's: with fewer, a kind of zone is
	// missing from this test.
	t.Run("every kind of zone", func(t *testing.T) { checkNoZoneCountsWatched(t, base, 12) })
	t.Run("a throttled country", func(t *testing.T) {
		mmdb := testutil.CountryDB(t, "203.0.113.0/24", "BR")
		checkNoZoneCountsWatched(t, func(s *settings.Settings) {
			base(s)
			s.IPGeo.MMDBPath = mmdb
			s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "BR", Action: settings.GeoActionDeny, RatePerMin: &throttle, Enabled: true}}
		}, 13)
	})
	t.Run("a throttled network", func(t *testing.T) {
		mmdb := testutil.ASNDB(t, testutil.ASNet{Prefix: "203.0.113.0/24", ASN: 64500, Org: "Example Cloud"})
		checkNoZoneCountsWatched(t, func(s *settings.Settings) {
			base(s)
			s.IPGeo.MMDBASNPath = mmdb
			s.Nginx.Asn.Rules = []settings.AsnRule{{ASN: 64500, Action: settings.GeoActionDeny, RatePerMin: &throttle, Enabled: true}}
		}, 13)
	})
}

func checkNoZoneCountsWatched(t *testing.T, mutate func(*settings.Settings), atLeast int) {
	t.Helper()
	httpInc, _, _ := renderIncs(t, mutate)
	// watched: what the key can be on a watched site, `""` for nothing.
	var watched func(key string, depth int) string
	watched = func(key string, depth int) string {
		src, rows := renderedMap(t, httpInc, key)
		if strings.HasPrefix(src, `"$unmask_observe:`) {
			value := "?"
			for _, r := range rows {
				if r.pattern == `"~^1:"` {
					return r.value
				}
				if r.pattern == "default" {
					value = r.value
				}
			}
			return value
		}
		for _, r := range rows {
			if r.value == `""` {
				continue
			}
			if depth == 0 || !strings.HasPrefix(r.value, "$") || !strings.Contains(httpInc, " "+r.value+" {\n") {
				return r.value
			}
			if v := watched(r.value, depth-1); v != `""` {
				return v
			}
		}
		return `""`
	}
	zones := 0
	for _, line := range strings.Split(httpInc, "\n") {
		if !strings.HasPrefix(line, "limit_req_zone ") {
			continue
		}
		zones++
		if key := strings.Fields(line)[1]; watched(key, 3) != `""` {
			t.Errorf("a watched site's visitor is counted as %s: %s", watched(key, 3), line)
		}
	}
	if zones < atLeast {
		t.Errorf("%d zones rendered, want %d at least", zones, atLeast)
	}
}

// zoneLines returns the limit_req_zone declarations of a render, in order.
func zoneLines(inc string) string {
	var out []string
	for _, line := range strings.Split(inc, "\n") {
		if strings.HasPrefix(line, "limit_req_zone ") {
			out = append(out, line)
		}
	}
	return strings.Join(out, " | ")
}

// TestMonitorModeRenderPerSite: a site row overrides the default both ways,
// keyed the way $host arrives, and a disabled override resolves to the default.
func TestMonitorModeRenderPerSite(t *testing.T) {
	httpInc, _, _ := renderIncs(t, func(s *settings.Settings) {
		s.Challenge.Sites = map[string]settings.ChallengeValues{
			"watched.example.com":  {ObserveOnly: settings.BoolPtr(true)},
			"same.example.com":     {ObserveOnly: settings.BoolPtr(false)},
			"disabled.example.com": {ObserveOnly: settings.BoolPtr(true), Disabled: true},
		}
	})
	want := "map $host $unmask_observe {\n    default 0;\n    \"watched.example.com\" 1;\n}"
	if !strings.Contains(httpInc, want) {
		t.Errorf("per-site: want\n%s\nin http.inc", want)
	}
	for _, absent := range []string{`"same.example.com"`, `"disabled.example.com"`} {
		if strings.Contains(httpInc, absent) {
			t.Errorf("per-site: %s answers like the default and must not be listed", absent)
		}
	}

	// The other way round: the default watches, one site enforces.
	httpInc, _, _ = renderIncs(t, func(s *settings.Settings) {
		s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
		s.Challenge.Sites = map[string]settings.ChallengeValues{
			"live.example.com": {ObserveOnly: settings.BoolPtr(false)},
		}
	})
	want = "map $host $unmask_observe {\n    default 1;\n    \"live.example.com\" 0;\n}"
	if !strings.Contains(httpInc, want) {
		t.Errorf("per-site (default on): want\n%s\nin http.inc", want)
	}
}

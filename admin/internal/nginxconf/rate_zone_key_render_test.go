package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

func renderHTTPWithZones(t *testing.T, rl settings.RateLimitConfig) string {
	t.Helper()
	return renderHTTPInc(t, func(s *settings.Settings) {
		s.Secret.BVSecret = "test-secret"
		s.RateLimit = rl
	})
}

// A zone with its own key kind gets a dedicated $rate_limit_key_<sfx> map and
// counts against it; zones on the global kind keep the plain map, and a
// config with no overrides emits no variant maps at all (byte-compatible with
// pre-per-zone-key renders).
func TestRenderPerZoneKeyVariants(t *testing.T) {
	base := settings.RateLimitConfig{
		Default: settings.RateLimitValues{Name: "unmask_rate", RequestsPerMin: 60, Burst: 20},
	}

	t.Run("no overrides -> no variant maps", func(t *testing.T) {
		rl := base
		rl.Zones = []settings.RateZone{{Name: "api", PathPatterns: []string{"/api/"}, RequestsPerMin: 30, Burst: 5}}
		conf := renderHTTPWithZones(t, rl)
		if strings.Contains(conf, "$rate_limit_key_ja4") || strings.Contains(conf, "$rate_limit_key_ipja4") {
			t.Error("a config with no per-zone keys must not emit variant maps")
		}
	})

	t.Run("all-paths ja4 zone counts against the ja4 variant", func(t *testing.T) {
		rl := base
		rl.Zones = []settings.RateZone{{Name: "ja4_flood", Key: "ja4", RequestsPerMin: 600, Burst: 100}}
		conf := renderHTTPWithZones(t, rl)
		if !strings.Contains(conf, "$rate_limit_key_ja4 {") {
			t.Error("ja4 variant map missing")
		}
		if !strings.Contains(conf, "limit_req_zone $rl_ja4_flood_key zone=ja4_flood:11m rate=600r/m;") ||
			!strings.Contains(conf, "map \"\" $rl_ja4_flood_key {\n    default $rate_limit_key_ja4;\n}") {
			t.Error("the ja4 zone does not count by the variant key")
		}
		// The variant carries the JA4 expression and the same exemptions.
		i := strings.Index(conf, "$rate_limit_key_ja4 {")
		seg := conf[i : i+300]
		if !strings.Contains(seg, "default     $effective_ja4;") {
			t.Errorf("ja4 variant should count $effective_ja4:\n%s", seg)
		}
		// The default zone stays on the plain map with the global (ip) expr.
		if !strings.Contains(conf, "limit_req_zone $rate_limit_key zone=unmask_rate:10m rate=60r/m;") {
			t.Error("default zone left the plain key")
		}
	})

	t.Run("deny path zone with ja4 key uses the deny variant", func(t *testing.T) {
		rl := base
		rl.Zones = []settings.RateZone{{
			Name: "cap", Key: "ja4", PathPatterns: []string{"/api/"},
			RequestsPerMin: 300, Burst: 10, ChallengeMode: settings.RateChallengeDeny,
		}}
		conf := renderHTTPWithZones(t, rl)
		if !strings.Contains(conf, "$rate_limit_key_deny_ja4 {") {
			t.Error("deny ja4 variant map missing")
		}
		// The path-conditional key feeds the deny variant in.
		if !strings.Contains(conf, `"1" $rate_limit_key_deny_ja4;`) {
			t.Error("path zone's conditional key does not reference the deny ja4 variant")
		}
		// The deny variant must NOT carry the _bv exemption (4-field map is
		// the challenge one; deny maps key on 3 fields).
		i := strings.Index(conf, "$rate_limit_key_deny_ja4 {")
		head := conf[strings.LastIndex(conf[:i], "map "):i]
		if strings.Contains(head, "$bv_any_valid") {
			t.Error("deny variant must not exempt _bv holders")
		}
		// Only the deny variant is emitted -- the challenge-side ja4 map has
		// no consumer in this config.
		if strings.Contains(conf, "$rate_limit_key_ja4 {") {
			t.Error("unused challenge-side ja4 variant emitted")
		}
	})

	t.Run("ip pin on a ja4 global gets an ip variant", func(t *testing.T) {
		rl := base
		rl.Key = "ja4"
		rl.Zones = []settings.RateZone{{Name: "per_ip", Key: "ip", RequestsPerMin: 60, Burst: 10}}
		conf := renderHTTPWithZones(t, rl)
		if !strings.Contains(conf, "limit_req_zone $rl_per_ip_key zone=per_ip:11m rate=60r/m;") ||
			!strings.Contains(conf, "map \"\" $rl_per_ip_key {\n    default $rate_limit_key_ip;\n}") {
			t.Error("ip-pinned zone should use the ip variant when the global is ja4")
		}
		i := strings.Index(conf, "$rate_limit_key_ip {")
		if i < 0 {
			t.Fatal("ip variant map missing")
		}
		if !strings.Contains(conf[i:i+300], "default     $unmask_client_net;") {
			t.Error("ip variant should count $unmask_client_net")
		}
	})
}

var zoneDeclRE = regexp.MustCompile(`(?m)^limit_req_zone (\S+) zone=([A-Za-z0-9_]+):(\S+) `)

// nginx refuses to reload a zone whose key variable changed, and the whole
// configuration with it: `nginx -t` passes, `nginx -s reload` exits 0, and
// nginx goes on with the old configuration until it is restarted.  So whatever
// a zone counts, on whichever paths and by whichever mode, its key variable
// and its size stay what they were.  A named zone's variable went by all of
// that: picking another count key for it, or giving it its first path, was
// such a change.
func TestAZoneKeepsItsKeyVariable(t *testing.T) {
	type config struct {
		global, kind, mode string
		paths              []string
		observe            bool
	}
	var configs []config
	for _, paths := range [][]string{nil, {"^/api/"}} {
		for _, kind := range []string{"", "ip", "ja4", "ip+ja4"} {
			for _, mode := range []string{"", settings.RateChallengeDeny} {
				configs = append(configs, config{kind: kind, mode: mode, paths: paths})
			}
			configs = append(configs, config{kind: kind, paths: paths, observe: true})
		}
		for _, global := range []string{"ja4", "ip+ja4"} {
			configs = append(configs, config{global: global, paths: paths}, config{global: global, kind: "ip", paths: paths})
		}
	}
	seen := map[string]string{} // zone name -> key variable and size
	first := map[string]config{}
	for _, c := range configs {
		conf := renderHTTPInc(t, func(s *settings.Settings) {
			zone := settings.RateZone{Name: "api", Key: c.kind, PathPatterns: c.paths, ChallengeMode: c.mode, RequestsPerMin: 30, Burst: 5}
			upper, site := zone, zone
			upper.Name, site.Site = "API", "shop.example.com"
			s.RateLimit.Key = c.global
			s.RateLimit.Zones = []settings.RateZone{zone, upper, site}
			if c.global != "ja4" {
				s.RateLimit.JA4Limit = settings.AxisLimitConfig{Enabled: true}
			}
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(c.observe)
		})
		byKey := map[string]string{}
		for _, m := range zoneDeclRE.FindAllStringSubmatch(conf, -1) {
			key, name, size := m[1], m[2], m[3]
			if was, ok := seen[name]; ok && was != key+" "+size {
				t.Fatalf("zone %s is %s:%s with %+v, and was %s with %+v", name, key, size, c, was, first[name])
			} else if !ok {
				seen[name], first[name] = key+" "+size, c
			}
			// nginx reads a variable's name without regard to case.
			if other, ok := byKey[strings.ToLower(key)]; ok {
				t.Fatalf("the zones %s and %s count by one variable, %s", other, name, key)
			}
			byKey[strings.ToLower(key)] = name
		}
		if len(byKey) < 7 {
			t.Fatalf("%d zones rendered with %+v: %v", len(byKey), c, byKey)
		}
	}
}

// TestUnmasksOwnZonesAreTakenNames: nginx refuses a second zone of a name, so
// the page has to refuse each one unmask renders by itself.
func TestUnmasksOwnZonesAreTakenNames(t *testing.T) {
	throttle, on := 30, settings.AxisLimitConfig{Enabled: true}
	own := map[string]bool{}
	for _, primary := range []string{"ip", "ja4", "ip+ja4"} {
		conf := renderHTTPInc(t, func(s *settings.Settings) {
			s.RateLimit.Key = primary
			s.RateLimit.IPLimit, s.RateLimit.JA4Limit, s.RateLimit.IPJA4Limit = on, on, on
			s.RateLimit.Zones = []settings.RateZone{{Name: "login", PathPatterns: []string{"^/login"}, RequestsPerMin: 10, Burst: 5}}
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.CustomRuleMonitor, RatePerMin: throttle,
				Conditions: []settings.CustomCondition{{Kind: settings.CustomCondUA, Values: []string{"curl"}}}}}
		})
		for _, m := range zoneDeclRE.FindAllStringSubmatch(conf, -1) {
			if name := m[2]; name != "login" && name != "unmask_rate" {
				own[name] = true
			}
		}
	}
	for name := range own {
		if !settings.RateZoneNameTaken(name) {
			t.Errorf("a named zone may be called %s, and nginx then refuses the configuration", name)
		}
	}
	// The two rows beside the primary one (the IP row, where it is on, is the
	// primary: unmask_rate), the three of the reuse cap, the crawlers' own and
	// the rule's.  With fewer, a kind of zone is missing from this test.
	if len(own) < 7 {
		t.Errorf("only %d zones of unmask's own rendered: %v", len(own), own)
	}
}

// TestNginxReloadsAZoneThatCountsSomethingElse has a real nginx reload a named
// zone through every change that used to stop it, and through the upgrade from
// a render that named the variable by what the zone counted.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxReloadsAZoneThatCountsSomethingElse(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const (
		byAddress = "rate_limit: {zones: [{name: api, requests_per_min: 60, burst: 10}]}\n"
		byJA4     = "rate_limit: {zones: [{name: api, requests_per_min: 60, burst: 10, key: ja4}]}\n"
		byBoth    = "rate_limit: {zones: [{name: api, requests_per_min: 60, burst: 10, key: ip+ja4}]}\n"
		onPaths   = "rate_limit: {zones: [{name: api, requests_per_min: 60, burst: 10, path_patterns: ['^/api/']}]}\n"

		client = "\x7f\x00\x00\x01" // 127.0.0.1 as $unmask_client_net has it
	)
	// The zone's key, as nginx made it of the request: what it counts by.
	ask, dir := startNginxToReload(t, bin, mod, byAddress, "$rl_api_key")
	httpInc := filepath.Join(dir, "http.inc")
	// nginx answers on its port a moment before it writes the file.
	pid := 0
	for deadline := time.Now().Add(nginxUpWait); pid == 0; time.Sleep(20 * time.Millisecond) {
		raw, _ := os.ReadFile(filepath.Join(dir, "nginx.pid"))
		pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		if pid == 0 && time.Now().After(deadline) {
			t.Fatal("nginx wrote no pid")
		}
	}
	errorLog := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "error.log"))
		return string(b)
	}
	render := func(yaml string) {
		t.Helper()
		s, err := settings.LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\nnginx_log:\n  enabled: false\ncommunity_bans:\n  subscribe_mode: \"off\"\n" + yaml)
		if err != nil {
			t.Fatal(err)
		}
		s.Nginx.OutputDir, s.Nginx.ConfPath = dir, filepath.Join(dir, "nginx.conf")
		if err := Render(s, dir, "test"); err != nil {
			t.Fatal(err)
		}
	}
	// reload has nginx read the files again and returns what it logged: up
	// to the refusal, or to the end of the worker that had the files before.
	reload := func() string {
		t.Helper()
		was := errorLog()
		if err := syscall.Kill(pid, syscall.SIGHUP); err != nil {
			t.Fatal(err)
		}
		for deadline := time.Now().Add(nginxUpWait); ; time.Sleep(20 * time.Millisecond) {
			said := strings.TrimPrefix(errorLog(), was)
			if strings.Contains(said, "[emerg]") || strings.Contains(said, "exited with code 0") {
				return said
			}
			if time.Now().After(deadline) {
				t.Fatalf("nginx did not finish the reload:\n%s", said)
			}
		}
	}
	expect := func(step, prefix string) {
		t.Helper()
		if said := reload(); strings.Contains(said, "[emerg]") {
			t.Fatalf("%s: nginx refused the reload:\n%s", step, said)
		}
		if got := ask(true, nil); !strings.HasPrefix(got, prefix) || (prefix == "") != (got == "") {
			t.Fatalf("%s: the zone counts by %q, want %q...", step, got, prefix)
		}
	}

	if got := ask(true, nil); got != client {
		t.Fatalf("the zone counts by %q at first", got)
	}
	render(byJA4)
	expect("another count key", "t13")
	render(byBoth)
	expect("a count key of two", client+"t13")
	render(onPaths)
	expect("the first path", "")
	render(byAddress)
	expect("no path and the first count key again", client)

	// The render of 0.1.63 had the zone on the shared variable, at 10m.
	decl := "limit_req_zone $rl_api_key zone=api:11m "
	was := func(size string) {
		t.Helper()
		b, err := os.ReadFile(httpInc)
		if err != nil || !strings.Contains(string(b), decl) {
			t.Fatalf("http.inc does not declare the zone as %q (%v)", decl, err)
		}
		if err := os.WriteFile(httpInc, []byte(strings.Replace(string(b), decl, "limit_req_zone $rate_limit_key zone=api:"+size+" ", 1)), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	was("10m")
	expect("back to the release before", client)
	render(byJA4)
	expect("the upgrade", "t13")

	// And it is the size that lets it through: at the same one nginx refuses.
	was("11m")
	if said := reload(); !strings.Contains(said, "while previously it used the") {
		t.Errorf("nginx took another key variable for a zone of the same size; the size is not needed:\n%s", said)
	}
}

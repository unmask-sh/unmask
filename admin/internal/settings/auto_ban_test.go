package settings

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// An install that set nothing writes no auto_ban key, and reads as every
// rule off.
func TestAutoBanIsOffAndUnwrittenByDefault(t *testing.T) {
	var s Settings
	if s.AutoBan.Probe4xx.Running() || s.AutoBan.Probe4xx.Bans() {
		t.Fatal("the probe rule runs on settings nobody touched")
	}
	out, err := yaml.Marshal(struct {
		AutoBan AutoBanConfig `yaml:"auto_ban,omitempty"`
	}{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "auto_ban") {
		t.Errorf("untouched settings write an auto_ban key:\n%s", out)
	}
	got, err := LoadFromYAML("secret:\n  bv_secret: \"0123456789abcdef0123456789abcdef\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got.AutoBan != (AutoBanConfig{}) {
		t.Errorf("a config.yml without the key reads as %+v", got.AutoBan)
	}
}

// The section round-trips, and its unset numbers resolve to the seeds.
func TestAutoBanProbeRoundTripsAndResolves(t *testing.T) {
	got, err := LoadFromYAML(`secret:
  bv_secret: "0123456789abcdef0123456789abcdef"
auto_ban:
  probe_4xx:
    mode: observe
    key: ip
    paths: 25
    count_named_crawlers: true
`)
	if err != nil {
		t.Fatal(err)
	}
	p := got.AutoBan.Probe4xx
	if p.Mode != AutoBanObserve || p.Key != AutoBanKeyIP || p.Paths != 25 || !p.CountNamedCrawlers || !p.Running() || p.Bans() {
		t.Fatalf("read as %+v", p)
	}
	if p.ResolvedPaths() != 25 || p.ResolvedWindowMinutes() != AutoBanProbeSeedWindow ||
		p.ResolvedBanMinutes() != AutoBanSeedBanMinutes || p.ResolvedAction() != RateChallengeDeny {
		t.Errorf("resolved: paths %d, window %d, ban %d min, action %s",
			p.ResolvedPaths(), p.ResolvedWindowMinutes(), p.ResolvedBanMinutes(), p.ResolvedAction())
	}
	out, err := yaml.Marshal(got.AutoBan)
	if err != nil {
		t.Fatal(err)
	}
	want := "probe_4xx:\n    mode: observe\n    key: ip\n    paths: 25\n    count_named_crawlers: true\n"
	if string(out) != want {
		t.Errorf("written as:\n%s\nwant:\n%s", out, want)
	}
	// A hand-written value out of range resolves to the seed, and Check
	// says what is wrong with it.
	for _, c := range []struct {
		cfg  AutoBanProbe4xxConfig
		says string
	}{
		{AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{Mode: "on"}}, "mode"},
		{AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{Action: "pow_only"}}, "action"},
		{AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{Key: "ja4"}}, "key"},
		{AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{Key: "ip_ja4"}}, "key"},
		{AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{BanMinutes: AutoBanMaxBanMinutes + 1}}, "ban_minutes"},
		{AutoBanProbe4xxConfig{Paths: 1}, "paths"},
		{AutoBanProbe4xxConfig{Paths: AutoBanProbeMaxPaths + 1}, "paths"},
		{AutoBanProbe4xxConfig{WindowMinutes: AutoBanProbeMaxWindow + 1}, "window_minutes"},
	} {
		err := c.cfg.Check()
		if err == nil || !strings.Contains(err.Error(), "auto_ban.probe_4xx."+c.says) {
			t.Errorf("%+v: Check says %v, want it to name %s", c.cfg, err, c.says)
		}
		if c.cfg.ResolvedPaths() < AutoBanProbeMinPaths || c.cfg.ResolvedPaths() > AutoBanProbeMaxPaths ||
			c.cfg.ResolvedWindowMinutes() < 1 || c.cfg.ResolvedWindowMinutes() > AutoBanProbeMaxWindow ||
			c.cfg.ResolvedBanMinutes() < 1 || c.cfg.ResolvedBanMinutes() > AutoBanMaxBanMinutes {
			t.Errorf("%+v resolves out of range: %d paths, %d minutes, a ban of %d minutes",
				c.cfg, c.cfg.ResolvedPaths(), c.cfg.ResolvedWindowMinutes(), c.cfg.ResolvedBanMinutes())
		}
		if c.cfg.Running() {
			t.Errorf("%+v: a mode that is no mode runs the rule", c.cfg)
		}
		if k := c.cfg.ResolvedKey(); k != AutoBanKeyIPAndJA4 && c.cfg.Key != AutoBanKeyIP {
			t.Errorf("%+v: resolves to the key %q", c.cfg, k)
		}
	}
	// The key: the default is the address and the fingerprint together and
	// is written as nothing; the address alone is the one other value.
	for key, want := range map[string]string{"": AutoBanKeyIPAndJA4, AutoBanKeyIPAndJA4: AutoBanKeyIPAndJA4, AutoBanKeyIP: AutoBanKeyIP} {
		r := AutoBanRule{Key: key}
		if got := r.ResolvedKey(); got != want || r.Check("probe_4xx") != nil {
			t.Errorf("key %q: resolves to %q (want %q), Check says %v", key, got, want, r.Check("probe_4xx"))
		}
	}
	if err := (AutoBanProbe4xxConfig{AutoBanRule: AutoBanRule{Mode: AutoBanBan, Action: RateChallengeCaptchaOnly, BanMinutes: 60}, Paths: 20, WindowMinutes: 10}).Check(); err != nil {
		t.Errorf("a valid section: %v", err)
	}
}

// The rules that count to a number within a window: a section round-trips,
// its unset numbers resolve to the rule's own seeds, an untouched rule
// writes nothing, and a hand-written value out of range is named by Check
// and resolves to the seed.
func TestAutoBanCountRulesRoundTripAndResolve(t *testing.T) {
	got, err := LoadFromYAML(`secret:
  bv_secret: "0123456789abcdef0123456789abcdef"
auto_ban:
  probe_api:
    mode: ban
    action: captcha_only
    count: 15
  pass_rate:
    mode: observe
    key: ip
    window_minutes: 20
`)
	if err != nil {
		t.Fatal(err)
	}
	api, rate, none := got.AutoBan.ProbeAPI, got.AutoBan.PassRate, got.AutoBan.PassNoPage
	if !api.Bans() || api.Action != RateChallengeCaptchaOnly || api.ResolvedCount(AutoBanProbeAPIBounds) != 15 ||
		api.ResolvedWindowMinutes(AutoBanProbeAPIBounds) != AutoBanProbeAPIBounds.SeedWindow {
		t.Errorf("probe_api read as %+v", api)
	}
	if !rate.Running() || rate.Bans() || rate.Key != AutoBanKeyIP || rate.ResolvedCount(AutoBanPassRateBounds) != AutoBanPassRateBounds.SeedCount ||
		rate.ResolvedWindowMinutes(AutoBanPassRateBounds) != 20 {
		t.Errorf("pass_rate read as %+v", rate)
	}
	if none != (AutoBanCountConfig{}) || none.Running() {
		t.Errorf("pass_no_page, which the file does not name, read as %+v", none)
	}
	out, err := yaml.Marshal(got.AutoBan)
	if err != nil {
		t.Fatal(err)
	}
	want := "probe_api:\n    mode: ban\n    action: captcha_only\n    count: 15\npass_rate:\n    mode: observe\n    key: ip\n    window_minutes: 20\n"
	if string(out) != want {
		t.Errorf("written as:\n%s\nwant:\n%s", out, want)
	}
	if err := got.AutoBan.Check(); err != nil {
		t.Errorf("a valid auto_ban: %v", err)
	}

	for name, b := range map[string]AutoBanCountBounds{
		"probe_api": AutoBanProbeAPIBounds, "pass_no_page": AutoBanPassNoPageBounds, "pass_rate": AutoBanPassRateBounds,
	} {
		if b.SeedCount < b.MinCount || b.SeedCount > b.MaxCount || b.SeedWindow < 1 || b.SeedWindow > b.MaxWindow {
			t.Errorf("%s: the seeds %+v are outside the rule's own bounds", name, b)
		}
		for _, c := range []struct {
			cfg  AutoBanCountConfig
			says string
		}{
			{AutoBanCountConfig{Count: b.MinCount - 1}, "count"},
			{AutoBanCountConfig{Count: b.MaxCount + 1}, "count"},
			{AutoBanCountConfig{Count: -3}, "count"},
			{AutoBanCountConfig{WindowMinutes: b.MaxWindow + 1}, "window_minutes"},
			{AutoBanCountConfig{WindowMinutes: -1}, "window_minutes"},
			{AutoBanCountConfig{AutoBanRule: AutoBanRule{Mode: "on"}}, "mode"},
			{AutoBanCountConfig{AutoBanRule: AutoBanRule{Key: "ja4"}}, "key"},
		} {
			err := c.cfg.Check(name, b)
			if err == nil || !strings.Contains(err.Error(), "auto_ban."+name+"."+c.says) {
				t.Errorf("%s %+v: Check says %v, want it to name %s", name, c.cfg, err, c.says)
			}
			if n := c.cfg.ResolvedCount(b); n < b.MinCount || n > b.MaxCount {
				t.Errorf("%s %+v resolves to a count of %d", name, c.cfg, n)
			}
			if n := c.cfg.ResolvedWindowMinutes(b); n < 1 || n > b.MaxWindow {
				t.Errorf("%s %+v resolves to a window of %d minutes", name, c.cfg, n)
			}
		}
		if err := (AutoBanCountConfig{Count: b.MinCount, WindowMinutes: b.MaxWindow}).Check(name, b); err != nil {
			t.Errorf("%s at its bounds: %v", name, err)
		}
	}
	// The whole section's check names the rule a bad value is in.
	bad := AutoBanConfig{PassNoPage: AutoBanCountConfig{Count: 1}}
	if err := bad.Check(); err == nil || !strings.Contains(err.Error(), "auto_ban.pass_no_page.count") {
		t.Errorf("Check of the section says %v", err)
	}
}

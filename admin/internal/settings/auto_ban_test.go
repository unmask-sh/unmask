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

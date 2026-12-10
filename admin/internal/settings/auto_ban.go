package settings

import "fmt"

// AutoBanConfig: the bans the daemon places by itself on what it reads in
// the access log (admin/internal/autoban).  One section per rule.  A rule
// carries the settings every rule has -- whether it runs, what it takes a
// client to be, what a ban of its does and for how long (AutoBanRule) -- and
// its own beside them, so a rule added later is a section added here and
// nothing moved.
//
// Every rule is off until its mode says otherwise: an install that sets
// nothing bans nobody this way.
type AutoBanConfig struct {
	// Probe4xx: a client working through paths the site answers 4xx for.
	Probe4xx AutoBanProbe4xxConfig `yaml:"probe_4xx,omitempty"`
	// ProbeAPI: a client calling the challenge page's own endpoints the way
	// no page of it does (AutoBanProbeAPIBounds).
	ProbeAPI AutoBanCountConfig `yaml:"probe_api,omitempty"`
	// PassNoPage: a client whose proof-of-work passes arrive with no sign of
	// the challenge page behind them (AutoBanPassNoPageBounds).
	PassNoPage AutoBanCountConfig `yaml:"pass_no_page,omitempty"`
	// PassRate: a client that passes the challenge again and again inside a
	// short time (AutoBanPassRateBounds).
	PassRate AutoBanCountConfig `yaml:"pass_rate,omitempty"`
}

// IsZero lets yaml.v3 honour omitempty: an install that set nothing writes
// no auto_ban key.
func (c AutoBanConfig) IsZero() bool { return c == AutoBanConfig{} }

// The modes of a rule.
const (
	// AutoBanOff: the rule does not run -- nothing is counted.
	AutoBanOff = ""
	// AutoBanObserve: the rule counts and says what it would have banned
	// (BAN > Auto ban); it bans nobody.  The step before AutoBanBan: an
	// operator reads who it names on their own traffic first.
	AutoBanObserve = "observe"
	// AutoBanBan: the rule bans.
	AutoBanBan = "ban"
)

// What a rule takes a client to be: what it counts by, and what its ban goes
// on.  Spelled as the rate limit's keys are (RateLimitKey*).  There is no
// fingerprint-alone key: one browser build is one fingerprint, and a ban
// placed by itself on a fingerprint would take everyone who runs that build.
const (
	// AutoBanKeyIPAndJA4: an address and its TLS fingerprint together -- the
	// default, stored as "".  Two different browsers or tools behind one
	// address are two clients, so a scanner on a carrier's or an office's
	// shared address is banned and the people beside it are not.  (Two
	// people on the same browser build there share a fingerprint, and are
	// one client still.)
	AutoBanKeyIPAndJA4 = RateLimitKeyIPAndJA4
	// AutoBanKeyIP: the address alone.  Everything from the address is
	// counted together and the address is banned whole: a client that shows
	// a new fingerprint with every request is counted, and so is everyone
	// who shares the address.
	AutoBanKeyIP = RateLimitKeyIP
)

// AutoBanRule: what every automatic-ban rule is set by.
type AutoBanRule struct {
	Mode string `yaml:"mode,omitempty"` // AutoBanOff (default) | AutoBanObserve | AutoBanBan
	// Key: what a client is -- AutoBanKeyIPAndJA4 (the default, stored as
	// "") or AutoBanKeyIP.  An IPv6 client is taken by its /64 under either.
	Key string `yaml:"key,omitempty"`
	// Action: what the ban answers with -- deny (the default, stored as "")
	// or captcha_only.  A ban holds for its whole time whichever it is: a
	// banned client that solves the CAPTCHA is shown it again (the ban list
	// is read ahead of the pass cookie), so the choice is what the client
	// is shown, not whether it gets through.
	Action string `yaml:"action,omitempty"`
	// BanMinutes: how long the ban lasts.  0 -> AutoBanSeedBanMinutes.
	BanMinutes int `yaml:"ban_minutes,omitempty"`
}

// The seeds and bounds of AutoBanRule.
const (
	AutoBanSeedBanMinutes = 10
	AutoBanMaxBanMinutes  = 30 * 24 * 60
)

// Running: the rule counts (it observes or it bans).
func (c AutoBanRule) Running() bool { return c.Mode == AutoBanObserve || c.Mode == AutoBanBan }

// Bans: the rule places bans.
func (c AutoBanRule) Bans() bool { return c.Mode == AutoBanBan }

// ResolvedBanMinutes: the stored value, or the seed when unset or out of
// range.
func (c AutoBanRule) ResolvedBanMinutes() int {
	if c.BanMinutes <= 0 || c.BanMinutes > AutoBanMaxBanMinutes {
		return AutoBanSeedBanMinutes
	}
	return c.BanMinutes
}

// ResolvedKey: AutoBanKeyIP when set so, else AutoBanKeyIPAndJA4.
func (c AutoBanRule) ResolvedKey() string {
	if c.Key == AutoBanKeyIP {
		return AutoBanKeyIP
	}
	return AutoBanKeyIPAndJA4
}

// ResolvedAction: captcha_only when set so, else deny.
func (c AutoBanRule) ResolvedAction() string {
	if c.Action == RateChallengeCaptchaOnly {
		return RateChallengeCaptchaOnly
	}
	return RateChallengeDeny
}

// IsValidAutoBanMode / IsValidAutoBanKey / IsValidAutoBanAction: what the
// fields accept.
func IsValidAutoBanMode(m string) bool {
	return m == AutoBanOff || m == AutoBanObserve || m == AutoBanBan
}

func IsValidAutoBanKey(k string) bool {
	return k == "" || k == AutoBanKeyIPAndJA4 || k == AutoBanKeyIP
}

func IsValidAutoBanAction(a string) bool {
	return a == "" || a == RateChallengeDeny || a == RateChallengeCaptchaOnly
}

// Check says what is wrong with the settings every rule has, nil for
// nothing: a hand-edited config.yml is read as leniently as the rest (a value
// out of range resolves to the seed), and this is what the admin's form and
// `unmask doctor` say of it.
func (c AutoBanRule) Check(name string) error {
	if !IsValidAutoBanMode(c.Mode) {
		return fmt.Errorf("auto_ban.%s.mode must be observe or ban, or left out (got %q)", name, c.Mode)
	}
	if !IsValidAutoBanKey(c.Key) {
		return fmt.Errorf("auto_ban.%s.key must be %s or %s (got %q)", name, AutoBanKeyIPAndJA4, AutoBanKeyIP, c.Key)
	}
	if !IsValidAutoBanAction(c.Action) {
		return fmt.Errorf("auto_ban.%s.action must be deny or captcha_only (got %q)", name, c.Action)
	}
	if c.BanMinutes < 0 || c.BanMinutes > AutoBanMaxBanMinutes {
		return fmt.Errorf("auto_ban.%s.ban_minutes must be 1-%d (got %d)", name, AutoBanMaxBanMinutes, c.BanMinutes)
	}
	return nil
}

// AutoBanProbe4xxConfig: the rule for a client that works through a list of
// paths.  It counts, per client, the different paths the site answered 4xx
// for inside a window, and names the client when they reach Paths.
//
// What is counted is a request the site itself answered: one unmask
// answered -- the challenge, a ban, a rate limit -- is not, so a client
// without a pass, which is shown the challenge on every gated path, collects
// nothing there.  The clients this reaches are the ones that got through: a
// pass holder, a location with no gate, a path the site's own configuration
// answers ahead of the gate.  What a client is, is the rule's Key.
// Different paths, not answers: a page that asks one address again and again
// and is refused each time is one path.  And not what a browser says it
// asked for -- for a page (its images, styles, scripts and fonts, a link
// followed from it, a frame it loads) or for its user (a typed address, a
// bookmark, a link opened from a mail or chat app): nobody gets a visitor
// banned by what they put on a page or send them in a link -- nor the few
// files every client asks any site for (autoban.Probe4xx has the reasons and
// the lists).
type AutoBanProbe4xxConfig struct {
	AutoBanRule `yaml:",inline"`
	// Paths: how many different paths.  0 -> AutoBanProbeSeedPaths.
	Paths int `yaml:"paths,omitempty"`
	// WindowMinutes: inside how many minutes.  0 -> AutoBanProbeSeedWindow.
	WindowMinutes int `yaml:"window_minutes,omitempty"`
	// CountNamedCrawlers: count the clients passed on a crawler's name alone
	// too (no published range to check the name against).  Left out by
	// default: a real crawler asks for pages that are gone after a site is
	// reorganised, and a search engine banned for it, over and over while it
	// works through the old addresses, is the ranking accident a crawler is
	// exempted from the honeypot's ban to avoid.  On, the rule also names a
	// scanner that wears a crawler's name -- which is most of what passes on
	// a name and asks for paths that are not there.
	CountNamedCrawlers bool `yaml:"count_named_crawlers,omitempty"`
}

// The seeds and bounds of AutoBanProbe4xxConfig.
const (
	AutoBanProbeSeedPaths  = 10
	AutoBanProbeMinPaths   = 3
	AutoBanProbeMaxPaths   = 500
	AutoBanProbeSeedWindow = 5
	AutoBanProbeMaxWindow  = 60
)

// ResolvedPaths / ResolvedWindowMinutes: the stored value, or the seed when
// unset or out of range.
func (c AutoBanProbe4xxConfig) ResolvedPaths() int {
	if c.Paths < AutoBanProbeMinPaths || c.Paths > AutoBanProbeMaxPaths {
		return AutoBanProbeSeedPaths
	}
	return c.Paths
}

func (c AutoBanProbe4xxConfig) ResolvedWindowMinutes() int {
	if c.WindowMinutes < 1 || c.WindowMinutes > AutoBanProbeMaxWindow {
		return AutoBanProbeSeedWindow
	}
	return c.WindowMinutes
}

// Check is AutoBanRule.Check with the rule's own two numbers.
func (c AutoBanProbe4xxConfig) Check() error {
	if err := c.AutoBanRule.Check("probe_4xx"); err != nil {
		return err
	}
	if c.Paths != 0 && (c.Paths < AutoBanProbeMinPaths || c.Paths > AutoBanProbeMaxPaths) {
		return fmt.Errorf("auto_ban.probe_4xx.paths must be %d-%d (got %d)", AutoBanProbeMinPaths, AutoBanProbeMaxPaths, c.Paths)
	}
	if c.WindowMinutes != 0 && (c.WindowMinutes < 1 || c.WindowMinutes > AutoBanProbeMaxWindow) {
		return fmt.Errorf("auto_ban.probe_4xx.window_minutes must be 1-%d (got %d)", AutoBanProbeMaxWindow, c.WindowMinutes)
	}
	return nil
}

// AutoBanCountConfig: a rule that names a client once it has counted Count
// of one thing inside WindowMinutes.  What the thing is, is the rule's: a
// call to the challenge page's endpoints that no page sends (probe_api), a
// proof-of-work pass with no sign of its page (pass_no_page), a pass of any
// kind (pass_rate).  The rules of this shape are fed by the daemon itself,
// from what it answers and what it is shown, rather than by the access log
// alone (autoban.Counter has what each counts and why).
type AutoBanCountConfig struct {
	AutoBanRule `yaml:",inline"`
	// Count: how many.  0 -> the rule's seed.
	Count int `yaml:"count,omitempty"`
	// WindowMinutes: inside how many minutes.  0 -> the rule's seed.
	WindowMinutes int `yaml:"window_minutes,omitempty"`
}

// AutoBanCountBounds: the seeds and bounds of one rule of that shape.
type AutoBanCountBounds struct {
	SeedCount, MinCount, MaxCount int
	SeedWindow, MaxWindow         int
}

// The seeds and bounds of the rules set by an AutoBanCountConfig.
//
// probe_api: ten calls in five minutes, the probe rule's own numbers.  A
// page that works sends none of what is counted; one left open past its
// tokens' fifteen minutes sends one.
//
// pass_no_page: five in ten minutes.  A browser's pass comes with its page's
// report or with a call only a page's script sends, so a person has none of
// these to their name; the number is low because the count has nearly
// nothing innocent in it.
//
// pass_rate: thirty in thirty minutes.  One person solves once per site and
// pass lifetime, so the number is one for the people behind a shared
// address who happen to arrive together -- and a large office arriving on a
// Monday morning can reach it, which is why the rule observes first.
var (
	AutoBanProbeAPIBounds   = AutoBanCountBounds{SeedCount: 10, MinCount: 3, MaxCount: 500, SeedWindow: 5, MaxWindow: 60}
	AutoBanPassNoPageBounds = AutoBanCountBounds{SeedCount: 5, MinCount: 2, MaxCount: 500, SeedWindow: 10, MaxWindow: 60}
	AutoBanPassRateBounds   = AutoBanCountBounds{SeedCount: 30, MinCount: 3, MaxCount: 500, SeedWindow: 30, MaxWindow: 60}
)

// ResolvedCount / ResolvedWindowMinutes: the stored value, or the rule's
// seed when unset or out of range.
func (c AutoBanCountConfig) ResolvedCount(b AutoBanCountBounds) int {
	if c.Count < b.MinCount || c.Count > b.MaxCount {
		return b.SeedCount
	}
	return c.Count
}

func (c AutoBanCountConfig) ResolvedWindowMinutes(b AutoBanCountBounds) int {
	if c.WindowMinutes < 1 || c.WindowMinutes > b.MaxWindow {
		return b.SeedWindow
	}
	return c.WindowMinutes
}

// Check is AutoBanRule.Check with the rule's two numbers, for the rule named
// name (its section under auto_ban) with the bounds b.
func (c AutoBanCountConfig) Check(name string, b AutoBanCountBounds) error {
	if err := c.AutoBanRule.Check(name); err != nil {
		return err
	}
	if c.Count != 0 && (c.Count < b.MinCount || c.Count > b.MaxCount) {
		return fmt.Errorf("auto_ban.%s.count must be %d-%d (got %d)", name, b.MinCount, b.MaxCount, c.Count)
	}
	if c.WindowMinutes != 0 && (c.WindowMinutes < 1 || c.WindowMinutes > b.MaxWindow) {
		return fmt.Errorf("auto_ban.%s.window_minutes must be 1-%d (got %d)", name, b.MaxWindow, c.WindowMinutes)
	}
	return nil
}

// Check says what is wrong with any rule's section, nil for nothing: what
// `unmask doctor` reports of a hand-edited config.yml.
func (c AutoBanConfig) Check() error {
	if err := c.Probe4xx.Check(); err != nil {
		return err
	}
	if err := c.ProbeAPI.Check("probe_api", AutoBanProbeAPIBounds); err != nil {
		return err
	}
	if err := c.PassNoPage.Check("pass_no_page", AutoBanPassNoPageBounds); err != nil {
		return err
	}
	return c.PassRate.Check("pass_rate", AutoBanPassRateBounds)
}

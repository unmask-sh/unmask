package nginxconf

import (
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A trap was the one rule with a CAPTCHA behind it that a proof-of-work pass
// opened: $unmask_needs_captcha_grade read every other axis and not the trap.
// A client that had solved one proof of work, and said in two headers that a
// browser sent the request (which is not banned for a trip:
// nginxlog.TripBannable), had the site's answer to every request a trap is
// there to catch.

// The folded key of the sources that need no key of their own.
const gradeFoldKey = `map "$unmask_ua_needs_captcha$unmask_cr_captcha$unmask_global_captcha$unmask_hp_captcha" $unmask_ua_captcha_eff {`

// Every other source of the grade that a new install has, put to rest.
func trapsAlone(s *settings.Settings) {
	postureNoPresets(s)
	s.Global.KnownBrowserAction = settings.RateChallengePoWOnly
	s.Global.UnknownUAAction = settings.RateChallengePoWOnly
	s.Nginx.JA4Verdicts.DefaultAction = settings.RateChallengePoWOnly
	s.Nginx.ChallengeTargets.DefaultAction = settings.RateChallengePoWOnly
	s.CommunityBans.Action = settings.RateChallengePoWOnly
	// No source of the grade, but one of what the daemon is told of it.
	s.Global.UATLSConsistencyDisabled = true
}

func TestATrapThatEndsInACaptchaAsksForTheGrade(t *testing.T) {
	for name, c := range map[string]struct {
		set  func(*settings.Settings)
		want string // the row of $unmask_hp_captcha; "" where it is a constant 0
	}{
		// The one trap that is on from the start, on the action it starts with.
		"a new install":        {func(*settings.Settings) {}, "1"},
		"the tab on a CAPTCHA": {func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = settings.RateChallengeCaptchaOnly }, "1"},
		"the tab on the proof of work": {func(s *settings.Settings) {
			s.Nginx.Honeypot.DefaultAction = settings.RateChallengePoWOnly
		}, ""},
		// What a trap that names nothing inherits, as the settings page says.
		"the rate limit's default on the proof of work": {func(s *settings.Settings) {
			s.RateLimit.Default.ChallengeMode = settings.RateChallengePoWOnly
		}, ""},
		"every trap refuses": {func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = settings.RateChallengeDeny }, ""},
		"no trap": {func(s *settings.Settings) {
			for _, g := range HoneypotPresetGroups {
				s.Nginx.Honeypot.DisabledPresets = append(s.Nginx.Honeypot.DisabledPresets, g.ID)
			}
		}, ""},
		"one row on a CAPTCHA": {func(s *settings.Settings) {
			s.Nginx.Honeypot.DefaultAction = settings.RateChallengePoWOnly
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/hard", Action: settings.RateChallengeCaptchaOnly}}
		}, "$unmask_hp_captcha_global"},
		"one row on a CAPTCHA, of one site": {func(s *settings.Settings) {
			s.Nginx.Honeypot.DefaultAction = settings.RateChallengePoWOnly
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/hard", Action: settings.RateChallengeCaptchaOnly, Site: "shop.example"}}
		}, "$unmask_hp_captcha_rule"},
		// A refusal goes ahead of the pass, so the other rules decide the shape.
		"one row refuses, the rest on a CAPTCHA": {func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/hard", Action: settings.RateChallengeDeny}}
		}, "1"},
	} {
		t.Run(name, func(t *testing.T) {
			httpInc, serverInc, _ := renderIncs(t, func(s *settings.Settings) { trapsAlone(s); c.set(s) })
			armed := strings.Contains(httpInc, `map "$unmask_needs_captcha_grade:$bv_kind" $bv_pass_ok`)
			if c.want == "" {
				if armed || strings.Contains(httpInc, "$unmask_hp_captcha") {
					t.Error("a grade is asked for where no trap ends in a CAPTCHA")
				}
				return
			}
			if !armed || !strings.Contains(httpInc, gradeFoldKey) || !strings.Contains(httpInc, `map "$bv_pass_ok:$is_search_bot:`) {
				t.Error("the trap does not reach the grade")
			}
			if !strings.Contains(serverInc, "X-Unmask-Needs-Captcha $unmask_needs_captcha_grade;") {
				t.Error("the daemon is not told of the grade: a page that ended in no CAPTCHA would come back for ever")
			}
			source, rows := renderedMap(t, httpInc, "$unmask_hp_captcha")
			// A protected path's own mode is the one that applies there.
			if source != `"$serve_bot_challenge:$protected_mode"` || len(rows) != 2 || rows[0].value != "0" || rows[1] != (mapRow{`"1:"`, c.want}) {
				t.Errorf("$unmask_hp_captcha reads %s %v, want a trip alone at %s", source, rows, c.want)
			}
			if listed := strings.Contains(httpInc, "$unmask_hp_captcha_"); listed != (c.want != "1") {
				t.Errorf("the patterns listed a second time: %v", listed)
			}
		})
	}
}

// Where another rule asks for the grade and no trap does, the fold keeps its
// shape and the trap's digit is a constant.
func TestATrapOnTheProofOfWorkAddsNothingToTheGrade(t *testing.T) {
	inc := renderHTTPInc(t, func(s *settings.Settings) {
		s.Nginx.Honeypot.DefaultAction = settings.RateChallengePoWOnly
		s.Nginx.ProtectedPaths.Paths = []settings.ProtectedPath{{Path: `^/vault/`, Mode: ProtectedModeCaptcha}}
	})
	for _, want := range []string{gradeFoldKey, `map "" $unmask_hp_captcha { default 0; }`} {
		if !strings.Contains(inc, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(inc, "$unmask_hp_captcha_") {
		t.Error("a trap on the proof of work lists its patterns")
	}
}

// A deny that waits for the review of the upgrade is served as what stood
// before it, a proof of work: asking for a CAPTCHA pass there would refuse the
// one its page hands out.
func TestATrapThatWaitsForTheReviewAsksForNothing(t *testing.T) {
	var s settings.Settings
	trapsAlone(&s)
	s.Nginx.Honeypot.DefaultAction = settings.RateChallengeDeny
	s.Nginx.UpgradeReviewPolicy = settings.UpgradeReviewReview
	s.Nginx.EnforcementReviewedVersion = "v0.1.63"
	d, err := buildRenderData(s, t.TempDir(), "t")
	if err != nil {
		t.Fatal(err)
	}
	if d.HoneypotDenyActive || d.HoneypotCaptchaActive || d.GradeCheckedPass {
		t.Errorf("deny %v, CAPTCHA %v, grade %v before the review, want none", d.HoneypotDenyActive, d.HoneypotCaptchaActive, d.GradeCheckedPass)
	}
}

// TestTheGateAsksForTheGradeTheDaemonServes holds the rows nginx decides by
// against ResolveHoneypotRule, whose chain is the page a trip gets: a pass is
// refused at a trap where that page ends in a CAPTCHA, and nowhere else.
// Refused at one whose page ends in a proof of work, the visitor would solve it
// again and again.
func TestTheGateAsksForTheGradeTheDaemonServes(t *testing.T) {
	var s settings.Settings
	s.Nginx.Honeypot = settings.HoneypotConfig{
		DefaultAction:   settings.RateChallengePoWOnly,
		DisabledPresets: []string{"cgi-tomcat"}, // a pattern Go cannot read (a look-ahead)
		EnabledPresets:  []string{},
		PresetAction:    map[string]string{"wordpress": settings.RateChallengePoWThenCaptcha, "secrets": settings.RateChallengeDeny},
		URLs: []settings.HoneypotURL{
			{Path: "/zz-first"},
			{Path: "/zz-first/hard", Action: settings.RateChallengeCaptchaOnly},
			{Path: "/aa", Action: settings.RateChallengePoWThenCaptcha},
			{Path: "/aa/soft", Action: settings.RateChallengePoWOnly},
			{Path: "/aa/shut", Action: settings.RateChallengeDeny},
			{Path: "contains:needle", Action: settings.RateChallengeCaptchaOnly},
			{Path: "/shop", Action: settings.RateChallengeCaptchaOnly, Site: "shop.example"},
			{Path: "/shop/soft", Site: "shop.example"},
			{Path: "/news", Site: "news.example"},
			{Path: "/news/hard", Action: settings.RateChallengeCaptchaOnly},
			{Path: "/off", Action: settings.RateChallengeCaptchaOnly, Disabled: true},
			// One pattern in two rows, and one that a preset has too.
			{Path: "/twice"},
			{Path: "/twice", Action: settings.RateChallengeCaptchaOnly},
			{Path: "/again", Action: settings.RateChallengeCaptchaOnly},
			{Path: "/again"},
			{Path: `/phpmyadmin`, Action: settings.RateChallengeCaptchaOnly},
			{Path: "/last"},
		},
	}
	httpInc, _, _ := renderIncs(t, func(to *settings.Settings) { to.Nginx.Honeypot = s.Nginx.Honeypot })
	_, dispatch := renderedMap(t, httpInc, "$unmask_hp_captcha_rule")
	mapOf := map[string]string{}
	for _, r := range dispatch {
		mapOf[strings.Trim(r.pattern, `"`)] = r.value
	}
	if len(mapOf) != 2 || mapOf["shop.example"] == "" {
		t.Errorf("the hosts with a map of their own: %v, want shop.example alone", mapOf)
	}
	// (Not renderedMap: a shipped pattern has a ";" of its own.)
	row := regexp.MustCompile(`(?m)^    "~\*(.*)" (.*);$`)
	asks := func(host, uri string) bool {
		variable := mapOf[host]
		if variable == "" {
			variable = mapOf["default"]
		}
		_, rows, _ := strings.Cut(httpInc, "map $request_uri "+variable+" {\n    default 0;\n")
		rows, _, _ = strings.Cut(rows, "\n}")
		for _, m := range row.FindAllStringSubmatch(rows, -1) {
			if m[2] != "1" {
				t.Fatalf("a rule that ends in no CAPTCHA in the map: %s", m[0])
			}
			if regexp.MustCompile("(?i)" + strings.ReplaceAll(m[1], `\\`, `\`)).MatchString(uri) {
				return true
			}
		}
		return false
	}
	saw := map[bool]int{}
	for _, host := range []string{"example.org", "shop.example", "news.example"} {
		for _, uri := range []string{
			"/", "/wp-login.php", "/.env", "/.env?x=/wp-login.php", "/.git/config", "/zz-first", "/zz-first/hard", "/x/ZZ-FIRST/hard", "/aa", "/aa/soft",
			"/aa/shut", "/x?q=needle", "/shop", "/shop/soft", "/news", "/news/hard", "/off", "/last", "/last/needle", "/last/aa", "/twice", "/again", "/phpmyadmin/",
			"/item?id=1+union+select+1", "/item?id=1+union+select+needle",
		} {
			m, matched := ResolveHoneypotRule(uri, host, s)
			chain := EffectiveHoneypotChain(m.Action, s)
			if matched && chain == settings.RateChallengeDeny {
				continue // refused ahead of the pass, whatever else it matches
			}
			want := matched && actionEndsInCaptcha(chain)
			if got := asks(host, uri); got != want {
				t.Errorf("%s%s: nginx asks for a CAPTCHA pass: %v, the daemon's rule %+v: %v", host, uri, got, m, want)
			}
			saw[want]++
		}
	}
	if saw[true] < 10 || saw[false] < 10 {
		t.Errorf("the table says little: %v", saw)
	}
}

package nginxconf

import (
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// Neither the Operating mode, a trap nor the stale-browser tier denies: the
// gate asks for no refusal, and the daemon is told of none (a header a client
// sent does not get through either).
func TestNoGateDenyRendersNoRefusal(t *testing.T) {
	httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
		s.Global.KnownBrowserAction = settings.RateChallengePoWOnly
		s.Global.UnknownUAAction = "pass"
		s.Global.StaleBrowserChallenge = true
		// A rule the hard deny acts on is none of the gate's.
		s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true}}
	})
	for name, conf := range map[string]string{"http.inc": httpInc, "server.inc": serverInc, "protect.inc": protectInc} {
		for _, v := range []string{"$unmask_refus", "$unmask_hp_deny", "$unmask_posture_", "$unmask_stale_deny", "$unmask_watched_next"} {
			if strings.Contains(conf, v) {
				t.Errorf("%s names %s with nothing to refuse at the gate", name, v)
			}
		}
	}
	if !strings.Contains(serverInc, `proxy_set_header   X-Unmask-Refusal "";`) {
		t.Error("server.inc lets a client's own X-Unmask-Refusal through to the daemon")
	}
}

// Each of the three refuses at the gate and only there: server.inc runs for the
// locations a site keeps without one as well.
func TestAGateDenyRefusesAtTheGate(t *testing.T) {
	for name, set := range map[string]func(*settings.Settings){
		"a known browser's bucket": func(s *settings.Settings) { s.Global.KnownBrowserAction = settings.RateChallengeDeny },
		"an unknown UA's bucket":   func(s *settings.Settings) { s.Global.UnknownUAAction = settings.RateChallengeDeny },
		"a trap preset": func(s *settings.Settings) {
			s.Nginx.Honeypot.PresetAction = map[string]string{"wordpress": settings.RateChallengeDeny}
		},
		"a trap row": func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap", Action: settings.RateChallengeDeny}}
		},
		"the traps' default": func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = settings.RateChallengeDeny },
		// What a trap that names nothing inherits, as the settings page says.
		"the rate limit's default, for a trap": func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = settings.RateChallengeDeny },
		"the stale-browser tier": func(s *settings.Settings) {
			s.Global.StaleBrowserChallenge = true
			s.Global.StaleBrowserAction = settings.RateChallengeDeny
		},
	} {
		for _, mode := range []string{"never", "always"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
					set(s)
					s.Nginx.RateComposeMode = mode
				})
				gate, body := withoutComments(protectInc), withoutComments(serverInc)
				// What server.inc says of the refusal, for every location: its
				// name to the daemon.
				said := strings.Count(body, "X-Unmask-Refusal $unmask_refused_said;")
				const out = "rewrite ^ /unmask/_deny$unmask_path? last;"
				// The module takes the request out, which it does not do to a
				// subrequest: protect.inc notes the refusal and shuts the gate,
				// and server.inc sends what was noted on.
				noted := strings.Index(gate, "set $unmask_refused_noted $unmask_refused;")
				shut := strings.Index(gate, `set $unmask_gate "${unmask_gate_shut}:${unmask_failopen}";`)
				if noted < 0 || shut < noted || strings.Contains(gate, "if ($unmask_refus") {
					t.Fatalf("protect.inc does not refuse:\n%s", gate)
				}
				_, onward, _ := strings.Cut(body, "if ($unmask_refused_onward) {")
				onward, _, _ = strings.Cut(onward, "}")
				if !strings.Contains(onward, out) || !strings.Contains(onward, "set $unmask_compose 0;") {
					t.Errorf("server.inc does not send a refused request on:\n%s", onward)
				}
				said++
				// It knows the request by what protect.inc noted, on the way
				// to the challenge's address: by a map that is read again, or
				// where nginx has none by two lines of its own.
				if mode == "always" {
					if source, _ := renderedMap(t, httpInc, "$unmask_refused_onward"); !strings.Contains(source, "$unmask_refused_noted") {
						t.Errorf("$unmask_refused_onward reads %s, want what protect.inc noted", source)
					}
				} else {
					said += 3
					if !strings.Contains(body, "set $unmask_refused_onward \"\";\nif ($uri = \"/unmask/challenge/\") {\n    set $unmask_refused_onward $unmask_refused_noted;\n}\nif ($unmask_refused_onward) {") {
						t.Error("server.inc does not take up what protect.inc noted")
					}
				}
				// Over a limit as well, where limit_req itself takes the
				// request to the rate page.
				said++
				if rate := locationBlock(t, body, "location @unmask_rate_challenge {"); !strings.Contains(rate, "if ($unmask_refused_noted) {\n        set $unmask_compose 0;\n        set $unmask_co_armed \"\";\n        "+out) {
					t.Errorf("a refused request over a limit is not refused:\n%s", rate)
				}
				if strings.Count(body, "$unmask_refus") != said {
					t.Error("server.inc, which runs for every location, asks for the refusal")
				}
				if !strings.Contains(serverInc, "proxy_set_header   X-Unmask-Refusal $unmask_refused_said;") {
					t.Error("server.inc does not tell the daemon what the gate said")
				}
				// The exemptions are asked before the rules, and in no key of
				// the rules': a bypassed request pays for none of them.
				if source, rows := renderedMap(t, httpInc, "$unmask_refusal_raw"); source != `"$is_bypass_ip:$is_bypass_path"` || len(rows) != 2 || rows[1] != (mapRow{`"0:0"`, "$unmask_refusal_rule"}) {
					t.Errorf("$unmask_refusal_raw reads %s %v", source, rows)
				}
				if source, rows := renderedMap(t, httpInc, "$unmask_refusal"); source != "$uri" || len(rows) != 2 || rows[1] != (mapRow{`"~^/unmask/"`, `""`}) {
					t.Errorf("$unmask_refusal reads %s %v: unmask's own pages must not be refused", source, rows)
				}
			})
		}
	}
}

// A fingerprint whose tab names no action follows the rate limit's default.  A
// deny there is for whoever goes over a limit: it must not refuse a bot's
// fingerprint for the whole server, where an API's clients have one, and so
// have crawlers that pass on their name.  The daemon refuses in the challenge's
// place (serveChain).
func TestAnInheritedDenyRefusesNoFingerprintEverywhere(t *testing.T) {
	bot := settings.JA4VerdictExtraRule{Pattern: "t13d1516h2_aaaaaaaaaaaa_", Verdict: "bot_mine", Action: JA4ActionBot}
	for _, c := range []struct {
		tab  string
		want bool
	}{{"", false}, {settings.RateChallengeCaptchaOnly, false}, {settings.RateChallengeDeny, true}} {
		httpInc, serverInc, _ := renderIncs(t, func(s *settings.Settings) {
			s.RateLimit.Default.ChallengeMode = settings.RateChallengeDeny
			s.Nginx.JA4Verdicts.DefaultAction = c.tab
			s.Nginx.JA4Verdicts.Extra = []settings.JA4VerdictExtraRule{bot}
		})
		i := strings.Index(httpInc, "map $effective_ja4 $unmask_ja4_deny {")
		if got := i >= 0 && strings.Contains(httpInc[i:i+strings.Index(httpInc[i:], "\n}")], bot.Pattern); got != c.want {
			t.Errorf("tab default %q: the fingerprint denied: %v, want %v", c.tab, got, c.want)
		}
		if c.want && !strings.Contains(serverInc, "if ($unmask_deny_now = \"1\")") {
			t.Errorf("tab default %q: server.inc does not deny", c.tab)
		}
	}
}

// TestTheGateDeniesATrapAsTheDaemonResolvesIt holds the rows nginx decides by
// against ResolveHoneypotRule, which names the trap for the ban and the page:
// the strongest of the rules a URL matches, whatever their order and the site.
func TestTheGateDeniesATrapAsTheDaemonResolvesIt(t *testing.T) {
	var s settings.Settings
	s.Nginx.Honeypot = settings.HoneypotConfig{
		DefaultAction:   settings.RateChallengeCaptchaOnly,
		DisabledPresets: []string{"cgi-tomcat"}, // a pattern Go cannot read (a look-ahead)
		EnabledPresets:  []string{},
		PresetAction:    map[string]string{"wordpress": settings.RateChallengeDeny, "secrets": settings.RateChallengePoWOnly},
		URLs: []settings.HoneypotURL{
			{Path: "/zz-first"},
			{Path: "/zz-first/hard", Action: settings.RateChallengeDeny},
			{Path: "/aa", Action: settings.RateChallengeDeny},
			{Path: "/aa/soft", Action: settings.RateChallengePoWOnly},
			{Path: "contains:needle", Action: settings.RateChallengeDeny},
			{Path: "/shop", Action: settings.RateChallengeDeny, Site: "shop.example"},
			{Path: "/shop/soft", Site: "shop.example"},
			{Path: "/news", Site: "news.example"},
			{Path: "/news/hard", Action: settings.RateChallengeDeny},
			{Path: "/off", Action: settings.RateChallengeDeny, Disabled: true},
			// One pattern in two rows, and one that a preset has too.
			{Path: "/twice", Action: settings.RateChallengePoWOnly},
			{Path: "/twice", Action: settings.RateChallengeDeny},
			{Path: `/phpmyadmin`, Action: settings.RateChallengeDeny},
			{Path: "/last"},
		},
	}
	httpInc, _, _ := renderIncs(t, func(to *settings.Settings) { to.Nginx.Honeypot = s.Nginx.Honeypot })
	_, dispatch := renderedMap(t, httpInc, "$unmask_hp_deny_rule")
	mapOf := map[string]string{}
	for _, r := range dispatch {
		mapOf[strings.Trim(r.pattern, `"`)] = r.value
	}
	if len(mapOf) != 2 || mapOf["shop.example"] == "" {
		t.Errorf("the hosts with a deny map of their own: %v, want shop.example alone", mapOf)
	}
	// (Not renderedMap: a shipped pattern has a ";" of its own.)
	row := regexp.MustCompile(`(?m)^    "~\*(.*)" (.*);$`)
	denies := func(host, uri string) bool {
		variable := mapOf[host]
		if variable == "" {
			variable = mapOf["default"]
		}
		_, rows, _ := strings.Cut(httpInc, "map $request_uri "+variable+" {\n    default 0;\n")
		rows, _, _ = strings.Cut(rows, "\n}")
		for _, m := range row.FindAllStringSubmatch(rows, -1) {
			if m[2] != "1" {
				t.Fatalf("a rule that does not deny in the deny map: %s", m[0])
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
			"/", "/wp-login.php", "/.env", "/.env?x=/wp-login.php", "/.git/config", "/zz-first/hard", "/x/ZZ-FIRST/hard", "/aa/soft",
			"/x?q=needle", "/shop", "/shop/soft", "/news", "/news/hard", "/off", "/last", "/last/needle", "/last/aa", "/twice", "/phpmyadmin/",
		} {
			m, matched := ResolveHoneypotRule(uri, host, s)
			want := matched && EffectiveHoneypotChain(m.Action, s) == settings.RateChallengeDeny
			if got := denies(host, uri); got != want {
				t.Errorf("%s%s: nginx denies: %v, the daemon's rule %+v: %v", host, uri, got, m, want)
			}
			saw[want]++
		}
	}
	if saw[true] < 10 || saw[false] < 10 {
		t.Errorf("the table says little: %v", saw)
	}
}

// Every trap denies: no pattern is asked a second time.
func TestEveryTrapDeniesWithoutASecondList(t *testing.T) {
	httpInc, _, _ := renderIncs(t, func(s *settings.Settings) {
		s.Nginx.Honeypot.DefaultAction = settings.RateChallengeDeny
		s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/shop", Site: "shop.example"}}
	})
	if _, rows := renderedMap(t, httpInc, "$unmask_hp_deny"); len(rows) != 2 || rows[1] != (mapRow{`"1:"`, "1"}) {
		t.Errorf("$unmask_hp_deny: %v", rows)
	}
	if strings.Contains(httpInc, "$unmask_hp_deny_") {
		t.Error("the patterns are listed a second time")
	}
}

// A signature the daemon has verified (Web Bot Auth) clears a refusal as it
// does a challenge.  Nothing there may be read once and kept: the answer comes
// in the middle of the request.
func TestAVerifiedAgentIsNotRefused(t *testing.T) {
	for _, monitor := range []bool{false, true} {
		httpInc, _, _ := renderIncs(t, func(s *settings.Settings) {
			s.Global.UnknownUAAction = settings.RateChallengeDeny
			withCredentials(s)
			s.Nginx.PrivacyPass.Enabled = false
			if monitor {
				s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
			}
		})
		observe := "0"
		if monitor {
			observe = "$unmask_observe"
		}
		source, rows := renderedMap(t, httpInc, "$unmask_refused")
		if want := `"` + observe + `:$unmask_signed_verified"`; source != want || len(rows) != 2 || rows[1] != (mapRow{`"0:0"`, "$unmask_refusal"}) {
			t.Errorf("$unmask_refused reads %s %v, want %s", source, rows, want)
		}
		for _, v := range []string{"$unmask_refused", "$unmask_watched_next"} {
			i := strings.Index(httpInc, " "+v+" {")
			if v == "$unmask_watched_next" && !monitor {
				if i >= 0 {
					t.Errorf("%s with no site in monitor mode", v)
				}
				continue
			}
			if i < 0 || !strings.HasPrefix(strings.TrimSpace(httpInc[i+len(v)+4:]), "volatile;") {
				t.Errorf("%s is kept from before the daemon's answer", v)
			}
		}
	}
}

package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestServerIncForwardsTheGatesCaptchaGrade: when any source can ask for a
// CAPTCHA-grade pass, server.inc hands the daemon the gate's own answer, so
// the page it serves can mint what the gate will ask for.  The case that
// needed it: a country default that ends in a CAPTCHA.  The geo block lists
// only the ranges of the countries a rule names and gives every other address
// the default -- an address the country database does not place included --
// while the daemon, which resolved no country for such an address, asked for
// nothing.  With no source live the header is cleared, so a client's own
// value never reaches the daemon either way.
func TestServerIncForwardsTheGatesCaptchaGrade(t *testing.T) {
	httpInc, serverInc, _ := renderIncs(t, func(s *settings.Settings) {
		withDatabases(t, s)
		s.Nginx.Geo = settings.GeoConfig{
			DefaultAction: settings.RateChallengeCaptchaOnly,
			Rules:         []settings.GeoRule{{Country: "JP", Action: settings.GeoActionSkip, Enabled: true}},
		}
	})
	for _, want := range []string{
		"geo $remote_addr $unmask_country {\n    default \"\";",
		"map $unmask_country $unmask_geo_action {\n    default \"captcha_only\";",
		"$unmask_needs_captcha_grade {",
	} {
		if !strings.Contains(httpInc, want) {
			t.Errorf("a country default ending in a CAPTCHA: http.inc lacks %q", want)
		}
	}
	// Together with what the tiers that judge the browser ask for: the UA-TLS
	// check is on from the start.
	if !strings.Contains(serverInc, "proxy_set_header   X-Unmask-Needs-Captcha $unmask_gate_captcha;") {
		t.Error("a country default ending in a CAPTCHA: server.inc does not hand the gate's requirement to the daemon")
	}
	if source, _ := renderedMap(t, httpInc, "$unmask_gate_captcha"); !strings.HasPrefix(source, `"$unmask_needs_captcha_grade:`) {
		t.Errorf("a country default ending in a CAPTCHA: what the daemon is told is made of %s", source)
	}

	// No source live.  The stock UA and JA4 lists already end in a CAPTCHA,
	// so the data is built and the flag taken down by hand rather than
	// through a dozen settings.
	var s settings.Settings
	s.Global.UATLSConsistencyDisabled = true
	d, err := buildRenderData(s, t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	d.GradeCheckedPass = false
	httpOff, err := renderToString("templates/http.conf.tmpl", d)
	if err != nil {
		t.Fatal(err)
	}
	serverOff, err := renderToString("templates/server.inc.tmpl", d)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(httpOff, "$unmask_needs_captcha_grade {") {
		t.Fatal("precondition: with no CAPTCHA-grade source http.inc still defines the grade map")
	}
	if !strings.Contains(serverOff, `proxy_set_header   X-Unmask-Needs-Captcha "";`) {
		t.Error("no CAPTCHA-grade source: server.inc does not clear X-Unmask-Needs-Captcha")
	}
	if strings.Contains(serverOff, "$unmask_needs_captcha_grade") || strings.Contains(serverOff, "$unmask_gate_captcha") {
		t.Error("no CAPTCHA-grade source: server.inc names a variable http.inc does not define")
	}
}

// TestTheGatesWordTakesInTheTiersThatAskForACaptcha: a tier that judges the
// browser asks for its CAPTCHA in a key of its own, and what the daemon is told
// takes in the tiers that do, those alone, and whichever rules ask besides.
func TestTheGatesWordTakesInTheTiersThatAskForACaptcha(t *testing.T) {
	const pow, captcha = settings.RateChallengePoWOnly, settings.RateChallengeCaptchaOnly
	tiers := func(stale, header, uaTLS string) func(*settings.Settings) {
		return func(s *settings.Settings) {
			s.Global.StaleBrowserChallenge, s.Global.StaleBrowserAction = stale != "", stale
			s.Global.HeaderIntegrity, s.Global.HeaderIntegrityAction = header != "", header
			s.Global.UATLSConsistencyDisabled, s.Global.UATLSConsistencyAction = uaTLS == "", uaTLS
		}
	}
	const rules, none = `"$unmask_needs_captcha_grade`, `"0`
	for name, c := range map[string]struct {
		stale, header, uaTLS string
		alone                bool   // no rule asks for a CAPTCHA
		want                 string // the map's key without the exemptions; "" is no map
	}{
		"a new install's":             {"", settings.RateChallengePoWThenCaptcha, captcha, false, rules + `|$unmask_header_mismatch$unmask_ua_tls_mismatch"`},
		"all three":                   {captcha, captcha, captcha, false, rules + `|$unmask_stale_browser$unmask_header_mismatch$unmask_ua_tls_mismatch"`},
		"one, two on a proof of work": {pow, pow, captcha, false, rules + `|$unmask_ua_tls_mismatch"`},
		"the stale tier alone":        {captcha, "", "", false, rules + `|$unmask_stale_browser"`},
		"all on the proof of work":    {pow, pow, pow, false, ""},
		"none":                        {"", "", "", false, ""},
		"a tier that refuses":         {settings.RateChallengeDeny, "", "", false, ""},
		"a tier and no rule":          {captcha, "", "", true, none + `|$unmask_stale_browser"`},
		"neither":                     {"", pow, "", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			httpInc, serverInc, _ := renderIncs(t, func(s *settings.Settings) {
				if c.alone {
					trapsAlone(s)
					s.Nginx.Honeypot.DefaultAction = pow
				}
				tiers(c.stale, c.header, c.uaTLS)(s)
			})
			if asked := strings.Contains(httpInc, "$unmask_needs_captcha_grade {"); asked == c.alone {
				t.Fatalf("precondition: a rule asks for a CAPTCHA: %v", asked)
			}
			told := "$unmask_gate_captcha"
			switch {
			case c.want == "" && c.alone:
				told = `""`
			case c.want == "":
				told = "$unmask_needs_captcha_grade"
			}
			// In every location that goes to the daemon.
			want, lines := "proxy_set_header   X-Unmask-Needs-Captcha "+told+";", strings.Count(serverInc, "   X-Unmask-Needs-Captcha ")
			if said := strings.Count(serverInc, want); said == 0 || said != lines {
				t.Errorf("server.inc says %q in %d of %d places", want, said, lines)
			}
			if strings.Contains(httpInc, "$unmask_gate_captcha {") != (c.want != "") {
				t.Fatalf("the map is there: %v, want %v", c.want == "", c.want != "")
			}
			if c.want == "" {
				return
			}
			source, _ := renderedMap(t, httpInc, "$unmask_gate_captcha")
			if want := strings.Replace(c.want, "|", ":$is_search_bot:$is_bypass_ip:$is_bypass_path:", 1); source != want {
				t.Errorf("what the daemon is told is made of\n%s, want\n%s", source, want)
			}
		})
	}
}

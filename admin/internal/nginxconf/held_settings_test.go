package nginxconf

import (
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// awaitingReview: an install that reviews what an upgrade tightens, upgraded
// from 0.1.63, which every preset it has was reviewed with.
func awaitingReview(s *settings.Settings) {
	s.Nginx.UpgradeReviewPolicy, s.Nginx.EnforcementReviewedVersion = settings.UpgradeReviewReview, "v0.1.63"
}

func heldByID(s settings.Settings, id string) *HeldPreset {
	held := HeldEnforcementPresets(s)
	if i := slices.IndexFunc(held, func(h HeldPreset) bool { return h.ID == id }); i >= 0 {
		return &held[i]
	}
	return nil
}

// "deny" on these tabs led to the proof of work.  An install that reviews what
// an upgrade tightens keeps it so until it has reviewed this, and is told which
// tabs it is about; on every other the gate refuses from the first reload.
func TestDenyWaitsForTheReview(t *testing.T) {
	const deny = settings.RateChallengeDeny
	verdict := settings.JA4VerdictExtraRule{Pattern: "t13d9999h2_", Verdict: "bot_mine", Action: "bot"}
	quiet := func(s *settings.Settings) { // no trap and no verdict on
		for _, g := range HoneypotPresetGroups {
			s.Nginx.Honeypot.DisabledPresets = append(s.Nginx.Honeypot.DisabledPresets, g.ID)
		}
		for _, g := range JA4VerdictGroups {
			s.Nginx.JA4Verdicts.DisabledPresets = append(s.Nginx.JA4Verdicts.DisabledPresets, g.ID)
		}
	}
	for _, c := range []struct {
		what string
		set  func(*settings.Settings)
		tabs string // it waits on
		gate bool   // nginx refuses it at its gate once it does not wait
	}{
		{"nothing denies", func(*settings.Settings) {}, "", false},
		{"known browsers", func(s *settings.Settings) { s.Global.KnownBrowserAction = deny }, "global", true},
		{"other User-Agents", func(s *settings.Settings) { s.Global.UnknownUAAction = deny }, "global", true},
		{"old browsers", func(s *settings.Settings) { s.Global.StaleBrowserChallenge, s.Global.StaleBrowserAction = true, deny }, "ua-filter", true},
		{"old browsers, the check off", func(s *settings.Settings) { s.Global.StaleBrowserAction = deny }, "", false},
		{"a trap", func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap", Action: deny}}
		}, "honeypot", true},
		{"a trap that is off", func(s *settings.Settings) {
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap", Action: deny, Disabled: true}}
		}, "", false},
		{"a trap preset", func(s *settings.Settings) {
			s.Nginx.Honeypot.DisabledPresets, s.Nginx.Honeypot.PresetAction = nil, map[string]string{"wordpress": deny}
		}, "honeypot", true},
		{"the traps' default, with none on", func(s *settings.Settings) { s.Nginx.Honeypot.DefaultAction = deny }, "", false},
		{"the rate limit's default, with none on", func(s *settings.Settings) { s.RateLimit.Default.ChallengeMode = deny }, "", false},
		{"... a trap and a verdict that inherit it", func(s *settings.Settings) {
			s.RateLimit.Default.ChallengeMode = deny
			s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap"}}
			s.Nginx.JA4Verdicts.Extra = []settings.JA4VerdictExtraRule{verdict}
		}, "honeypot ja4-verdicts", true},
		{"... a verdict alone", func(s *settings.Settings) {
			s.RateLimit.Default.ChallengeMode = deny
			s.Nginx.JA4Verdicts.Extra = []settings.JA4VerdictExtraRule{verdict}
		}, "ja4-verdicts", false}, // the daemon refuses, in the challenge's place
		{"a verdict's own deny, which refused before", func(s *settings.Settings) {
			s.Nginx.JA4Verdicts.DefaultAction, s.Nginx.JA4Verdicts.Extra = deny, []settings.JA4VerdictExtraRule{verdict}
		}, "", false},
	} {
		set := func(s *settings.Settings) { quiet(s); c.set(s) }
		waiting := settings.Settings{}
		set(&waiting)
		awaitingReview(&waiting)
		if got := strings.Join(DenyWaiting(waiting), " "); got != c.tabs {
			t.Errorf("%s: waits on %q, want %q", c.what, got, c.tabs)
		}
		h := heldByID(waiting, "deny_refuses")
		if (h != nil) != (c.tabs != "") || h != nil && (!h.Own || strings.Join(h.Names, " ") != c.tabs || !strings.Contains(h.Label, ": ")) {
			t.Errorf("%s: held as %+v", c.what, h)
		}
		gate := func(more func(*settings.Settings)) bool {
			httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
				set(s)
				if more != nil {
					more(s)
				}
			})
			return strings.Contains(httpInc+serverInc+protectInc, "$unmask_refus")
		}
		if gate(awaitingReview) {
			t.Errorf("%s: rendered before the review", c.what)
		}
		for how, more := range map[string]func(*settings.Settings){
			"no review asked for": nil,
			"reviewed": func(s *settings.Settings) {
				awaitingReview(s)
				s.Nginx.EnforcementReviewedVersion = "v0.1.64"
			},
		} {
			var s settings.Settings
			if set(&s); more != nil {
				more(&s)
			}
			if names := DenyWaiting(s); names != nil || heldByID(s, "deny_refuses") != nil {
				t.Errorf("%s, %s: still waits on %v", c.what, how, names)
			}
			if got := gate(more); got != c.gate {
				t.Errorf("%s, %s: a refusal at the gate: %v, want %v", c.what, how, got, c.gate)
			}
		}
	}
}

// A gateway's list of hostnames held at the TLS handshake alone.  On :80 it
// waits for the review like the others, and the include is the one a gateway
// for any hostname has but for the comment the container's log is told by.
func TestTheGatewaysListWaitsForTheReview(t *testing.T) {
	list := settings.GatewayHostnames{Mode: settings.GatewayHostsCustom, Names: "example.test *.shop.example"}
	const (
		line  = "\n# Waits for the upgrade review: example.test *.shop.example\n"
		lists = "\n# Answers for: "
	)
	include := func(g settings.GatewayConfig, set ...func(*settings.Settings)) (string, settings.Settings) {
		t.Helper()
		out := t.TempDir()
		s, err := settings.LoadFromYAML("")
		if err != nil {
			t.Fatal(err)
		}
		s.Nginx.OutputDir, s.Gateway = out, g
		for _, f := range set {
			f(&s)
		}
		return strings.ReplaceAll(gatewayFiles(t, s, out)["gateway-server.inc"], out, "DIR"), s
	}
	for _, listen := range [][]string{{"http"}, {"http", "https"}} {
		g := settings.GatewayConfig{Listen: listen, Certificates: []settings.GatewayCertificate{{Mode: settings.GatewayTLSFiles, Domains: "example.test", CertPath: "/c.pem", KeyPath: "/k.pem"}}}
		anyHost, s := include(g, awaitingReview)
		if GatewayListWaits(s) || heldByID(s, "gateway_hostnames") != nil || strings.Contains(anyHost, "# Waits") {
			t.Errorf("%v: any hostname is answered, and something waits:\n%s", listen, anyHost)
		}
		g.Hostnames = list
		inc, s := include(g, awaitingReview)
		h := heldByID(s, "gateway_hostnames")
		if !GatewayListWaits(s) || h == nil || !h.Own || strings.Join(h.Names, " ") != list.Names || !strings.Contains(h.Label, "example.test, *.shop.example") {
			t.Errorf("%v: a list from before the upgrade is held as %+v", listen, h)
		}
		if !strings.Contains(inc, line) || strings.Contains(inc, "return 421") || strings.Contains(inc, lists) || strings.Contains(inc, "if (") {
			t.Errorf("%v: before the review the include is\n%s", listen, inc)
		}
		inc, s = include(g, awaitingReview, func(s *settings.Settings) { s.Nginx.EnforcementReviewedVersion = "v0.1.64" })
		if GatewayListWaits(s) || heldByID(s, "gateway_hostnames") != nil || strings.Contains(inc, "# Waits") || !strings.Contains(inc, "return 421") || !strings.Contains(inc, lists) {
			t.Errorf("%v: reviewed, the include is\n%s", listen, inc)
		}
	}
	var none settings.Settings
	if awaitingReview(&none); GatewayListWaits(none) {
		t.Error("an install without a gateway waits for its list")
	}

	// On 443 alone the handshake holds the list, as before: nothing waits (with
	// the release's one new preset off), and a setting made on the page after the
	// upgrade has nothing to wait behind.
	noPreset := func(s *settings.Settings) { s.Nginx.Asn.CloudHerdDisabled = true }
	_, s := include(settings.GatewayConfig{Listen: []string{"https"}, Hostnames: list, Certificates: []settings.GatewayCertificate{{Mode: settings.GatewayTLSFiles, Domains: "example.test", CertPath: "/c.pem", KeyPath: "/k.pem"}}}, awaitingReview, noPreset)
	if held := HeldEnforcementPresets(s); GatewayListWaits(s) || len(held) != 0 {
		t.Errorf("a gateway without :80 waits for %+v", held)
	}
	s.Global.UnknownUAAction = settings.RateChallengeDeny
	if ConsentBySave(nil, &s, "0.1.64"); DenyWaits(s.Nginx) {
		t.Error(`"deny" set on the page after the upgrade waits`)
	}
}

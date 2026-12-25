package nginxconf

import (
	"os"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// An AS number that a custom rule names is that rule's own business.  It used
// to be put into the networks the ASN filter reads, where an exact number
// outranks an organisation's name: the filter's row for the organisation then
// found the network under a key it has no answer for, and the default action
// took its place.  A rule that only watched one of a cloud's networks lifted
// the denial of that cloud, and in an allow list it shut the network out.

// asnNets: two networks of one organisation, one of a provider in the
// catalog, and one of neither.  Loopback addresses, which a test can send
// from.
func asnNets(t *testing.T) string {
	t.Helper()
	return testutil.ASNDB(t,
		testutil.ASNet{Prefix: "127.1.0.0/16", ASN: 64500, Org: "Example Cloud"},
		testutil.ASNet{Prefix: "127.2.0.0/16", ASN: 64501, Org: "Example Cloud"},
		testutil.ASNet{Prefix: "127.3.0.0/16", ASN: 16509, Org: "Amazon.com, Inc."},
		testutil.ASNet{Prefix: "127.4.0.0/16", ASN: 64510, Org: "Another Network"},
	)
}

const watchTwoNumbers = "  custom_rules:\n    - {id: crwatch, enabled: true, action: monitor, conditions: [{kind: asn, values: ['64500', '16509']}]}\n"

func TestACustomRulesNetworksAreItsOwn(t *testing.T) {
	db := asnNets(t)
	render := func(mutate func(*settings.Settings)) string {
		return renderHTTPInc(t, func(s *settings.Settings) {
			s.IPGeo.MMDBASNPath = db
			s.Nginx.Asn.Rules = []settings.AsnRule{{Org: "Example Cloud", Action: settings.GeoActionDeny, Enabled: true}}
			if mutate != nil {
				mutate(s)
			}
		})
	}
	filterOf := func(inc string) string {
		_, body, ok := strings.Cut(inc, "geo $remote_addr $unmask_asn {")
		if !ok {
			t.Fatal("no block defines $unmask_asn")
		}
		body, _, _ = strings.Cut(body, "\n}")
		return body
	}
	plain := render(nil)
	if strings.Contains(plain, "$unmask_cr_asn") {
		t.Error("the variable of the custom rules' networks is rendered with no rule that asks for a network")
	}
	with := render(func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.CustomRuleMonitor,
			Conditions: []settings.CustomCondition{{Kind: settings.CustomCondASN, Values: []string{"64500", "16509"}}}}}
	})
	if got, want := filterOf(with), filterOf(plain); got != want {
		t.Errorf("a custom rule changed the ASN filter's networks from\n%s\nto\n%s", want, got)
	}
	for _, want := range []string{"geo $remote_addr $unmask_cr_asn {", "map $unmask_cr_asn $unmask_cr_1_c1 {"} {
		if !strings.Contains(with, want) {
			t.Errorf("http.inc lacks %q", want)
		}
	}
	// A rule that is switched off asks for nothing.
	off := render(func(s *settings.Settings) {
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Action: settings.CustomRuleMonitor,
			Conditions: []settings.CustomCondition{{Kind: settings.CustomCondASN, Values: []string{"64500"}}}}}
	})
	if strings.Contains(off, "$unmask_cr_asn") {
		t.Error("a rule that is off has its networks rendered")
	}
	// Without a database there is nothing to walk, and the rule still loads.
	none := render(func(s *settings.Settings) {
		s.IPGeo.MMDBASNPath = ""
		s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: true, Action: settings.CustomRuleMonitor,
			Conditions: []settings.CustomCondition{{Kind: settings.CustomCondASN, Values: []string{"64500"}}}}}
	})
	if !strings.Contains(none, "geo $remote_addr $unmask_cr_asn {\n    default \"\";\n") {
		t.Error("without an ASN database the condition reads a variable that nothing defines")
	}
}

// TestNginxKeepsTheASNFilterApartFromACustomRule asks a real nginx what the
// filter answers for each network, with a rule beside it that names two of
// them.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxKeepsTheASNFilterApartFromACustomRule(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	const example, sibling, amazon, other = "127.1.0.1", "127.2.0.1", "127.3.0.1", "127.4.0.1"
	for _, c := range []struct {
		what, asn string
		answer    string
		want      map[string]string
	}{
		{
			"an organisation's row and a provider of the catalog",
			"{rules: [{org: 'example cloud', action: deny, enabled: true}], providers: [{id: amazon, action: captcha_only, enabled: true}]}",
			"$unmask_asn_action:$unmask_cr_id",
			map[string]string{example: "deny:crwatch", sibling: "deny:", amazon: "captcha_only:crwatch", other: "skip:"},
		}, {
			"an allow list",
			"{default_action: deny, rules: [{org: 'example cloud', action: skip, enabled: true}], providers: [{id: amazon, action: skip, enabled: true}]}",
			"$unmask_asn_action:$unmask_cr_id",
			map[string]string{example: "skip:crwatch", sibling: "skip:", amazon: "skip:crwatch", other: "deny:"},
		}, {
			"an organisation's rate",
			"{default_action: pow_only, rules: [{org: 'example cloud', action: deny, rate_per_min: 30, enabled: true}]}",
			"$unmask_asn_action:$unmask_cr_id:$asnrate_0_key",
			map[string]string{example: "skip:crwatch:64500", sibling: "skip::64501", amazon: "pow_only:crwatch:", other: "pow_only::"},
		}, {
			"no row of the filter's at all",
			"{default_action: deny}",
			"$unmask_asn_action:$unmask_cr_id",
			map[string]string{example: "deny:crwatch", sibling: "deny:", amazon: "deny:crwatch", other: "deny:"},
		},
	} {
		t.Run(c.what, func(t *testing.T) {
			ask, _ := startNginxWith(t, bin, mod, "ipgeo: {mmdb_asn_path: "+asnNets(t)+"}\nnginx:\n  asn: "+c.asn+"\n"+watchTwoNumbers,
				c.answer, "    set_real_ip_from 127.0.0.1;\n    real_ip_header X-From;\n")
			for from, want := range c.want {
				if got := ask(false, map[string]string{"X-From": from}); got != want {
					t.Errorf("a visitor from %s: %q, want %q", from, got, want)
				}
			}
		})
	}
}

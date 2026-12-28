package nginxconf

import (
	"os"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/testutil"
)

// A condition on the hosting company holds for every network of the company, by
// the catalog the ASN tab's presets go by, and for nobody else's.

func hostingNets(t *testing.T) string {
	t.Helper()
	return testutil.ASNDB(t,
		testutil.ASNet{Prefix: "127.1.0.0/16", ASN: 16509, Org: "Amazon.com, Inc."},
		testutil.ASNet{Prefix: "127.2.0.0/16", ASN: 7684, Org: "SAKURA Internet Inc."},
		testutil.ASNet{Prefix: "127.3.0.0/16", ASN: 9371, Org: "SAKURA Internet Inc."},
		// One the catalog knows by its number alone, one by its name alone.
		testutil.ASNet{Prefix: "127.4.0.0/16", ASN: 8100, Org: "Splice Internet"},
		testutil.ASNet{Prefix: "127.5.0.0/16", ASN: 64500, Org: "Hetzner Online GmbH"},
		testutil.ASNet{Prefix: "127.6.0.0/16", ASN: 64501, Org: "Example Access Provider"},
	)
}

func TestTheNetworksOfAHostingCompany(t *testing.T) {
	db := hostingNets(t)
	render := func(db string, enabled bool, values ...string) string {
		return renderHTTPInc(t, func(s *settings.Settings) {
			s.IPGeo.MMDBASNPath = db
			s.Nginx.CustomRules = []settings.CustomRule{{ID: "cr1", Enabled: enabled, Action: settings.GeoActionCaptchaOnly,
				Conditions: []settings.CustomCondition{{Kind: settings.CustomCondHosting, Values: values}}}}
		})
	}
	block := func(inc, head string) string {
		_, body, ok := strings.Cut(inc, head+" {\n")
		if !ok {
			t.Fatalf("http.inc has no %s", head)
		}
		body, _, _ = strings.Cut(body, "\n}")
		return body
	}
	const networks, condition = "geo $remote_addr $unmask_cr_hosting", "map $unmask_cr_hosting $unmask_cr_1_c1"

	inc := render(db, true, "sakura", "AWS")
	for head, want := range map[string]string{
		networks:  "    default \"\";\n    127.1.0.0/16 \"amazon\";\n    127.2.0.0/16 \"sakura\";\n    127.3.0.0/16 \"sakura\";",
		condition: "    default 0;\n    \"amazon\" 1;\n    \"sakura\" 1;",
	} {
		if got := block(inc, head); got != want {
			t.Errorf("%s is\n%s\nwant\n%s", head, got, want)
		}
	}
	if strings.Contains(inc, "$unmask_cr_asn") {
		t.Error("the variable of the AS numbers is rendered with no rule that names one")
	}

	inc = render(db, true, settings.CustomHostingAny)
	if got, want := block(inc, condition), len(settings.HostingProviders)+1; strings.Count(got, "\n")+1 != want {
		t.Errorf("every company: the condition is\n%s\nwant %d lines", got, want)
	}
	if got := block(inc, networks); strings.Contains(got, "127.6.") || strings.Count(got, "/16") != 5 {
		t.Errorf("every company: the networks are\n%s", got)
	}

	if inc := render(db, false, "sakura"); strings.Contains(inc, "$unmask_cr_hosting") {
		t.Error("a rule that is off has its networks rendered")
	}
	// Without a database the variable is there, for the condition that reads it.
	if got := block(render("", true, "sakura"), networks); got != "    default \"\";" {
		t.Errorf("without a database the networks are\n%s", got)
	}
}

// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxKnowsAHostingCompanysNetworks(t *testing.T) {
	bin, mod := os.Getenv("UNMASK_TEST_NGINX"), os.Getenv("UNMASK_TEST_NGINX_MODULE")
	if bin == "" || mod == "" {
		t.Skip("UNMASK_TEST_NGINX / UNMASK_TEST_NGINX_MODULE are not set")
	}
	db := hostingNets(t)
	const amazon, sakura, sakuraToo, byNumber, byName, reader = "127.1.0.1", "127.2.0.1", "127.3.0.1", "127.4.0.1", "127.5.0.1", "127.6.0.1"
	for _, c := range []struct {
		what, rules string
		want        map[string]string
	}{
		{
			"one company", "    - {id: crsakura, enabled: true, action: captcha_only, conditions: [{kind: hosting, values: [sakura]}]}\n",
			map[string]string{amazon: "", sakura: "crsakura", sakuraToo: "crsakura", byNumber: "", byName: "", reader: ""},
		}, {
			"every company", "    - {id: crany, enabled: true, action: captcha_only, conditions: [{kind: hosting, values: [any]}]}\n",
			map[string]string{amazon: "crany", sakura: "crany", sakuraToo: "crany", byNumber: "crany", byName: "crany", reader: ""},
		}, {
			// A company, one of its networks by number, and the ASN filter's
			// own row for it: each goes by its own.
			"beside a number", "    - {id: crnumber, enabled: true, action: pow_only, conditions: [{kind: asn, values: ['9371', '64501']}]}\n" +
				"    - {id: crsakura, enabled: true, action: captcha_only, conditions: [{kind: hosting, values: [sakura]}]}\n" +
				"  asn: {providers: [{id: sakura, action: deny, enabled: true}]}\n",
			map[string]string{amazon: "", sakura: "crsakura", sakuraToo: "crnumber", reader: "crnumber"},
		}, {
			// One company under three names is one key of the map.
			"one company, three names", "    - {id: crtwice, enabled: true, action: captcha_only, conditions: [{kind: hosting, values: [sakura, Sakura, SAKURA internet]}]}\n",
			map[string]string{amazon: "", sakura: "crtwice", reader: ""},
		},
	} {
		t.Run(c.what, func(t *testing.T) {
			ask, _ := startNginxWith(t, bin, mod, "ipgeo: {mmdb_asn_path: "+db+"}\nnginx:\n  custom_rules:\n"+c.rules,
				"$unmask_cr_id", "    set_real_ip_from 127.0.0.1;\n    real_ip_header X-From;\n")
			for from, want := range c.want {
				if got := ask(false, map[string]string{"X-From": from}); got != want {
					t.Errorf("a visitor from %s meets the rule %q, want %q", from, got, want)
				}
			}
		})
	}
}

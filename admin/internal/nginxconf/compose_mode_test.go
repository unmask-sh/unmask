package nginxconf

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestNginxVersionGate pins the 1.17.6 boundary -- compose needs BOTH
// limit_req_dry_run (1.17.1) AND the r->main->limit_req_status field the module
// reads (1.17.6), so the higher one gates it (matches the module's
// `#if (nginx_version >= 1017006)`).
func TestNginxVersionGate(t *testing.T) {
	cases := []struct {
		out       string
		supported bool
		version   string
		ok        bool
	}{
		{"nginx version: nginx/1.17.6", true, "1.17.6", true},  // first supported
		{"nginx version: nginx/1.17.5", false, "1.17.5", true}, // dry_run exists, status field does not
		{"nginx version: nginx/1.17.1", false, "1.17.1", true}, // dry_run directive only
		{"nginx version: nginx/1.17.0", false, "1.17.0", true},
		{"nginx version: nginx/1.16.1", false, "1.16.1", true},
		{"nginx version: nginx/1.10.3", false, "1.10.3", true}, // CentOS 6 / RHEL 6
		{"nginx version: nginx/1.18.0", true, "1.18.0", true},
		{"nginx version: nginx/1.30.0", true, "1.30.0", true},
		{"nginx version: nginx/1.30.0-1.el9.custom.ngx", true, "1.30.0", true}, // custom-build suffix
		{"not an nginx banner", false, "", false},
	}
	for _, c := range cases {
		sup, ver, ok := parseNginxDryRun(c.out)
		if sup != c.supported || ver != c.version || ok != c.ok {
			t.Errorf("parseNginxDryRun(%q) = (%v,%q,%v); want (%v,%q,%v)",
				c.out, sup, ver, ok, c.supported, c.version, c.ok)
		}
	}
}

// TestComposeCapableResolution: the RateComposeMode override wins; "" / "auto"
// follow the cached startup probe (default false → classic, safe everywhere).
func TestComposeCapableResolution(t *testing.T) {
	orig := DryRunSupported()
	t.Cleanup(func() { SetDryRunSupported(orig) })

	mk := func(mode string) settings.Settings {
		var s settings.Settings
		s.Nginx.RateComposeMode = mode
		return s
	}
	if !ComposeCapable(mk("always")) {
		t.Error(`RateComposeMode "always" must resolve compose`)
	}
	if ComposeCapable(mk("never")) {
		t.Error(`RateComposeMode "never" must resolve classic`)
	}
	SetDryRunSupported(false)
	if ComposeCapable(mk("")) || ComposeCapable(mk("auto")) {
		t.Error("auto with probe=false must be classic (safe default)")
	}
	SetDryRunSupported(true)
	if !ComposeCapable(mk("")) || !ComposeCapable(mk("auto")) {
		t.Error("auto with probe=true must be compose")
	}
}

// Who takes a request over a limit out differs by nginx: the module, by what a
// dry run of limit_req counted, or limit_req itself with an error_page for its
// 429.  limit_req_dry_run fails `nginx -t` before nginx 1.17.1, and would take
// the whole configuration down there on the next reload.  The challenge is the
// module's in both, with nothing left of the rewrite that sent a request there
// ahead of the site's own rules and of its limits.
func TestTheFlowsDifferInTheLimitAlone(t *testing.T) {
	const dry, reject = "\nlimit_req_dry_run on;\n", "\nlimit_req_status 429;\nerror_page 429 = @unmask_rate_challenge;\n"
	for mode, line := range map[string]string{"always": dry, "never": reject} {
		for _, zones := range [][]settings.RateZone{challengeZones(), denyZones()} {
			protect := renderRate(t, zones, mode, "protect.inc")
			for _, l := range []string{dry, reject} {
				if got := strings.Contains(protect, l); got != (l == line) {
					t.Errorf("rate_compose_mode %s: protect.inc has %q: %v", mode, l, got)
				}
			}
			if !strings.Contains(protect, "\nset $unmask_compose 1;\n") {
				t.Errorf("rate_compose_mode %s: protect.inc does not call the module's gate", mode)
			}
			if strings.Contains(withoutComments(protect), "rewrite ") {
				t.Errorf("rate_compose_mode %s: protect.inc rewrites the request itself", mode)
			}
		}
	}
}

// TestNormalizeComposeMode: canonicalization + the known/unknown split that
// drives the unrecognized-value warning.
func TestNormalizeComposeMode(t *testing.T) {
	known := map[string]string{
		"":         "auto",
		"auto":     "auto",
		"  AUTO  ": "auto",
		"Always":   "always",
		"NEVER":    "never",
	}
	for in, want := range known {
		if got, ok := normalizeComposeMode(in); got != want || !ok {
			t.Errorf("normalizeComposeMode(%q) = (%q,%v); want (%q,true)", in, got, ok, want)
		}
	}
	for _, in := range []string{"classic", "compose", "on", "1", "yes"} {
		if got, ok := normalizeComposeMode(in); ok || got != "auto" {
			t.Errorf("normalizeComposeMode(%q) = (%q,%v); want (\"auto\",false)", in, got, ok)
		}
	}
}

// TestDiagnoseComposeMode: a value nobody knows is flagged whatever nginx is
// there, and "always" on an nginx that cannot do it -- one that refuses the
// configuration, and one that loads it and limits nothing.  Anything else is
// nothing to report.
func TestDiagnoseComposeMode(t *testing.T) {
	for _, c := range []struct {
		mode, nginx string
		level       ComposeDiagLevel
		says        string
	}{
		{"bogus", "", ComposeDiagWarn, "unrecognized"},
		{"bogus", "1.30.9", ComposeDiagWarn, "unrecognized"},
		{"always", "1.16.1", ComposeDiagError, "fails `nginx -t`"},
		{"always", "1.17.5", ComposeDiagError, "enforces NOTHING"},
		{"always", "1.17.6", ComposeDiagOK, ""},
		{"always", "", ComposeDiagOK, ""},
		{"never", "1.30.9", ComposeDiagOK, ""},
		{"auto", "1.10.3", ComposeDiagOK, ""},
		{"", "", ComposeDiagOK, ""},
	} {
		var s settings.Settings
		s.Nginx.RateComposeMode = c.mode
		s.RateLimit.Zones = denyZones()
		code, _ := nginxVersionCode(c.nginx)
		d := DiagnoseComposeMode(s, c.nginx, c.nginx != "", code >= composeMinNginxCode)
		if d.Level != c.level || (c.says == "") != (d.Message == "") || !strings.Contains(d.Message, c.says) {
			t.Errorf("rate_compose_mode %q, nginx %q: level %v, %q", c.mode, c.nginx, d.Level, d.Message)
		}
	}
}

package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// renderRate renders the nginx snippets for a config whose only rate-limit
// zones are `zones` and whose Nginx.RateComposeMode is `mode` ("always" →
// compose: limit_req in dry-run, and the module acts on what it counted;
// "never" → classic: limit_req rejects, with an error_page for its 429),
// returning the requested file's content.  Compose vs classic is decided by
// nginx capability (RateComposeMode / the startup probe), so tests pin the mode
// explicitly -- a unit test never probes the host nginx.
func renderRate(t *testing.T, zones []settings.RateZone, mode, file string) string {
	t.Helper()
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	s.Nginx.RateComposeMode = mode
	s.RateLimit.Zones = zones
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return string(b)
}

func denyZones() []settings.RateZone {
	return []settings.RateZone{{
		Name: "deny_z", RequestsPerMin: 5, Burst: 2,
		PathPatterns: []string{"/deny/"}, ChallengeMode: settings.RateChallengeDeny,
	}}
}

func challengeZones() []settings.RateZone {
	return []settings.RateZone{{
		Name: "chal_z", RequestsPerMin: 5, Burst: 2,
		PathPatterns: []string{"/chal/"}, ChallengeMode: settings.RateChallengeCaptchaOnly,
	}}
}

// TestFailOpenRecovery: what @unmask_daemon_down replays is what a gate has
// stopped.  The module's handler sends a request to unmask's addresses by an
// internal redirect, which starts over at the top of the server block, so
// protect.inc keeps the first protected pass's $uri and $args in variables
// nothing resets, and http.inc hands them out by $unmask_co_armed.  This guards
// every moving part of that, the security gate included.
func TestFailOpenRecovery(t *testing.T) {
	for _, mode := range []string{"always", "never"} {
		httpInc := renderRate(t, denyZones(), mode, "http.inc")
		server := renderRate(t, denyZones(), mode, "server.inc")
		protect := renderRate(t, denyZones(), mode, "protect.inc")

		// SECURITY: the address is given out ONLY by $unmask_co_armed, which
		// holds a "1" once protect.inc has run on a protected URI.  A
		// server-scope ban rewrite ends the phase before protect.inc's lines
		// (or takes the "1" back, where they stand above), and a direct
		// /unmask/_rl hit is machinery, so neither arms it and a banned client
		// can't smuggle a crafted ?_orig=/wherever past the "bans hold during
		// an outage" contract.
		//
		// The args and the path are the $args and the $uri of the pass: the
		// _orig arg has '&' ';' '+' percent-encoded for the daemon, nginx never
		// decodes them, and the replay got "q=1%26x=y" for "q=1&x=y"; the path
		// of $request_uri is raw, a rewrite does not decode it, and
		// "/%E3%81%82" was replayed as a file of that literal name.
		volatile := map[string]string{"always": "    volatile;\n", "never": ""}[mode] // "never": an nginx nobody asked
		for _, want := range []string{
			"map $remote_addr $unmask_co_armed {\n    default \"\";\n}",
			"map $remote_addr $unmask_co_path {\n    default \"\";\n}",
			"map $remote_addr $unmask_co_args {\n    default \"\";\n}",
			"map $unmask_co_armed $unmask_orig_path {\n    default \"\";\n    \"~1\" $unmask_co_path;\n}",
			"map $unmask_co_armed $unmask_orig_args {\n    default \"\";\n    \"~1\" $unmask_co_args;\n}",
			"map \"$unmask_co_path:$unmask_compose\" $unmask_co_path_next {\n" + volatile + "    \":1\"    $uri;\n    default $unmask_co_path;\n}",
			"map \"$unmask_co_path:$unmask_compose\" $unmask_co_args_next {\n" + volatile + "    \":1\"    $args;\n    default $unmask_co_args;\n}",
		} {
			if !strings.Contains(stripTrailingComments(httpInc), want) {
				t.Errorf("rate_compose_mode %s: http.inc lacks %q", mode, want)
			}
		}
		if strings.Contains(server+protect, "set $unmask_orig_") {
			t.Errorf("rate_compose_mode %s: the address is given out past $unmask_co_armed", mode)
		}

		// Appended after the machinery bypass, so a pass into /unmask/ adds a
		// "0": with protect.inc at SERVER scope the redirect pass runs it
		// again, and keying the recovery on $unmask_compose itself (cleared
		// by that bypass) answered every outage request with a 503.
		bypass := strings.Index(protect, "    set $unmask_compose 0;\n}")
		arm := strings.Index(protect, `set $unmask_co_armed "${unmask_co_armed}${unmask_compose}";`)
		if bypass < 0 || arm < bypass {
			t.Errorf("rate_compose_mode %s: protect.inc must append $unmask_compose to $unmask_co_armed after the machinery bypass (bypass=%d arm=%d)", mode, bypass, arm)
		}
		// No `if` on the flag: inside a location an `if` that matches swaps
		// in its own configuration and drops the location's try_files, and
		// this one would match every protected request.
		if strings.Contains(protect, "if ($unmask_compose") {
			t.Errorf("rate_compose_mode %s: protect.inc must not branch on $unmask_compose: a matching `if` in a location drops its try_files", mode)
		}
		// The original is kept after the bypass too (a pass into /unmask/
		// keeps what the protected pass kept), the args before the path:
		// both maps tell the first pass by the path being still empty.
		args := strings.Index(protect, "set $unmask_co_args $unmask_co_args_next;")
		path := strings.Index(protect, "set $unmask_co_path $unmask_co_path_next;")
		if args < bypass || path < args {
			t.Errorf("rate_compose_mode %s: protect.inc must keep the args, then the path, after the machinery bypass (bypass=%d args=%d path=%d)", mode, bypass, args, path)
		}
	}
}

// stripTrailingComments takes the "   # ..." off the ends of lines.
func stripTrailingComments(conf string) string {
	return regexp.MustCompile(`(?m);[ \t]+#.*$`).ReplaceAllString(conf, ";")
}

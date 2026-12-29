package nginxconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// renderRate renders the nginx snippets for a config whose only rate-limit
// zones are `zones` and whose Nginx.RateComposeMode is `mode` ("always" →
// compose: limit_req dry-run + the plugin's ACCESS composition; "never" →
// classic: error_page-429 + REWRITE-phase rewrite), returning the requested
// file's content.  Compose vs classic is decided by nginx capability
// (RateComposeMode / the startup probe), NOT by whether a deny zone exists, so
// tests pin the mode explicitly -- a unit test never probes the host nginx.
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

// renderDefaultDeny renders with the GLOBAL default rate zone in "deny" mode and
// the given compose `mode`.  A deny default is one of the deny configurations
// whose classic-mode fallback the warning path covers; in compose (mode
// "always") it exercises the deny-wins-over-challenge composition.
func renderDefaultDeny(t *testing.T, mode, file string) string {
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
	s.RateLimit.Default.ChallengeMode = settings.RateChallengeDeny
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return string(b)
}

// TestComposeFromGlobalDenyDefault: a deny DEFAULT zone (no path-zones) must
// also flip the render into compose mode -- guards render.go's second
// ComposeMode trigger, which the path-zone tests above don't reach.
func TestComposeFromGlobalDenyDefault(t *testing.T) {
	httpInc := renderDefaultDeny(t, "always", "http.inc")
	protect := renderDefaultDeny(t, "always", "protect.inc")
	if !strings.Contains(httpInc, "map $unmask_co_armed $unmask_orig_arg_path {") {
		t.Error("a deny DEFAULT zone must render the compose-gated recovery maps")
	}
	if !strings.Contains(protect, "set $unmask_compose 1;") {
		t.Error("a deny DEFAULT zone must put protect.inc into compose mode")
	}
}

// TestComposeFailOpenRecovery: when a deny zone exists the render emits compose
// mode.  Its fail-open replay can't reuse the classic save: the ACCESS-phase
// internal_redirect restarts the phase engine and re-runs server.inc's
// SERVER_REWRITE reset of $unmask_orig_path (the classic `rewrite ... last`
// jumps to FIND_CONFIG and skips it).  So protect.inc keeps the first
// protected pass's $uri and $args in variables nothing resets, and
// @unmask_daemon_down reads them through http.inc maps gated on
// $unmask_co_armed.  This guards every moving part of that recovery,
// including the security gate.
func TestComposeFailOpenRecovery(t *testing.T) {
	httpInc := renderRate(t, denyZones(), "always", "http.inc")
	server := renderRate(t, denyZones(), "always", "server.inc")
	protect := renderRate(t, denyZones(), "always", "protect.inc")

	t.Run("http_inc_recovery_maps", func(t *testing.T) {
		for _, want := range []string{
			"map $unmask_co_armed $unmask_orig_arg_path {",
			"map $unmask_co_armed $unmask_orig_arg_args {",
			"map \"$unmask_co_path:$unmask_compose\" $unmask_co_path_next {\n    volatile;\n    \":1\"    $uri;",
			"map \"$unmask_co_path:$unmask_compose\" $unmask_co_args_next {\n    volatile;\n    \":1\"    $args;",
		} {
			if !strings.Contains(httpInc, want) {
				t.Errorf("http.inc (compose) missing recovery map %q", want)
			}
		}
	})

	t.Run("recovery_is_compose_gated", func(t *testing.T) {
		// SECURITY: the original request URI and the rate route's $uri are
		// exposed to the recovery ONLY through $unmask_co_armed, which holds a
		// "1" once protect.inc's
		// compose branch has run on a protected URI.  A server-scope ban
		// rewrite ends the phase before protect.inc's lines, and a direct
		// /unmask/_rl hit is machinery, so neither arms it and a banned
		// client can't smuggle a crafted ?_orig=/wherever past the "bans hold
		// during an outage" contract.
		for _, want := range []string{
			"map $remote_addr $unmask_co_armed {\n    default \"\";\n}",
			"map $unmask_co_armed $unmask_orig_arg_path {\n    default \"\";\n    \"~1\" $unmask_co_path;",
			"map $unmask_co_armed $unmask_orig_arg_args {\n    default \"\";\n    \"~1\" $unmask_co_args;",
		} {
			if !strings.Contains(httpInc, want) {
				t.Errorf("http.inc (compose) missing the $unmask_co_armed gate %q", want)
			}
		}
		// The split maps must key off the GATED variable, never $request_uri
		// / $uri directly -- otherwise the gate is bypassable.
		if strings.Contains(httpInc, "map $request_uri $unmask_orig_arg_path") {
			t.Error("recovery path map keys on $request_uri directly -- the compose gate is bypassed")
		}
		// And not on the _orig arg: there '&' ';' '+' are percent-encoded for
		// the daemon, nginx never decodes them, and the replay got "q=1%26x=y"
		// for "q=1&x=y".
		if strings.Contains(httpInc, "$arg__orig") {
			t.Error("the recovery reads the _orig arg, whose query is percent-encoded")
		}
		// And not on the path of $request_uri: that one is raw, a rewrite
		// does not decode it, and "/%E3%81%82" was replayed as a file of
		// that literal name.
		if strings.Contains(httpInc, "\"~1\" $request_uri") {
			t.Error("the recovery replays the raw path of $request_uri")
		}
	})

	t.Run("server_inc_recovery_blocks", func(t *testing.T) {
		for _, want := range []string{
			"set $unmask_orig_path $unmask_orig_arg_path;",
			"set $unmask_orig_args $unmask_orig_arg_args;",
		} {
			if !strings.Contains(server, want) {
				t.Errorf("server.inc (compose) missing recovery assignment %q", want)
			}
		}
		// Nothing else saves an original here, so @unmask_daemon_down takes
		// it without asking: an `if` that matches would cost it the
		// try_files it ends in.
		if block := locationBlock(t, server, "location @unmask_daemon_down {"); strings.Contains(block, `if ($unmask_orig_path = "") {`) {
			t.Error("@unmask_daemon_down (compose) reads the original in an `if`, which drops its try_files")
		}
	})

	t.Run("protect_inc_compose_branch", func(t *testing.T) {
		for _, want := range []string{
			"limit_req_dry_run on;",
			"set $unmask_compose 1;",
		} {
			if !strings.Contains(protect, want) {
				t.Errorf("protect.inc (compose) missing %q", want)
			}
		}
		// The dead REWRITE-phase save (cleared by SERVER_REWRITE before the
		// replay) must be gone, and the classic 429 gate must not appear.
		if strings.Contains(protect, "set $unmask_orig_path $uri;") {
			t.Error("protect.inc (compose) still saves $unmask_orig_path -- the save is cleared before the replay, so it must be dropped")
		}
		if strings.Contains(protect, "error_page 429") {
			t.Error("protect.inc (compose) must not arm the classic error_page-429 gate")
		}
	})

	t.Run("protect_inc_arms_the_recovery", func(t *testing.T) {
		// Appended after the machinery bypass, so a pass into /unmask/ adds a
		// "0": with protect.inc at SERVER scope the redirect pass runs it
		// again, and keying the recovery on $unmask_compose itself (cleared
		// by that bypass) answered every outage request with a 503.
		bypass := strings.Index(protect, "    set $unmask_compose 0;\n}")
		arm := strings.Index(protect, `set $unmask_co_armed "${unmask_co_armed}${unmask_compose}";`)
		if bypass < 0 || arm < 0 || arm < bypass {
			t.Errorf("protect.inc (compose) must append $unmask_compose to $unmask_co_armed after the machinery bypass (bypass=%d arm=%d)", bypass, arm)
		}
		// No `if` on the flag: inside a location an `if` that matches swaps
		// in its own configuration and drops the location's try_files, and
		// this one would match every protected request.
		if strings.Contains(protect, "if ($unmask_compose") {
			t.Error("protect.inc (compose) must not branch on $unmask_compose: a matching `if` in a location drops its try_files")
		}
		// The original is kept after the bypass too (a pass into /unmask/
		// keeps what the protected pass kept), the args before the path:
		// both maps tell the first pass by the path being still empty.
		args := strings.Index(protect, "set $unmask_co_args $unmask_co_args_next;")
		path := strings.Index(protect, "set $unmask_co_path $unmask_co_path_next;")
		if args < 0 || path < 0 || args < bypass || path < args {
			t.Errorf("protect.inc (compose) must keep the args, then the path, after the machinery bypass (bypass=%d args=%d path=%d)", bypass, args, path)
		}
	})
}

// TestClassicConfigUnaffected: a config with NO deny zone keeps the classic
// flow byte-for-byte -- none of the compose recovery machinery is emitted, and
// protect.inc keeps its REWRITE-phase challenge gate (which saves the original
// and survives via `rewrite ... last`).
func TestClassicConfigUnaffected(t *testing.T) {
	httpInc := renderRate(t, challengeZones(), "never", "http.inc")
	server := renderRate(t, challengeZones(), "never", "server.inc")
	protect := renderRate(t, challengeZones(), "never", "protect.inc")

	t.Run("no_compose_recovery", func(t *testing.T) {
		for _, bad := range []string{"$unmask_co_orig", "$unmask_rl_orig", "$unmask_orig_arg_path", "$unmask_co_path", "$unmask_co_args"} {
			if strings.Contains(httpInc, bad) {
				t.Errorf("http.inc (classic) must not emit compose var %q", bad)
			}
			if strings.Contains(server, bad) {
				t.Errorf("server.inc (classic) must not emit compose var %q", bad)
			}
		}
		if strings.Contains(protect, "set $unmask_compose 1;") {
			t.Error("protect.inc (classic) must not set $unmask_compose")
		}
		if strings.Contains(protect, "limit_req_dry_run on;") {
			t.Error("protect.inc (classic) must not run limit_req in dry-run")
		}
	})

	t.Run("classic_gate_present", func(t *testing.T) {
		for _, want := range []string{
			`if ($unmask_gate = "1:") {`,
			"set $unmask_orig_path $uri;",
			"error_page 429 = @unmask_rate_challenge;",
		} {
			if !strings.Contains(protect, want) {
				t.Errorf("protect.inc (classic) missing gate piece %q", want)
			}
		}
	})
}

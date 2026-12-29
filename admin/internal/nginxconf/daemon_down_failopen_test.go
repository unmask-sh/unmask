package nginxconf

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestDaemonDownFailOpenRendered: native mode must fail open automatically
// when the admin daemon is unreachable — the rendered config replays the
// visitor's original request instead of surfacing the proxy's 502, with no
// operator-supplied named location required.  Guards the moving parts:
// the variable scaffolding, the error_page hooks on every daemon proxy
// location, the replay named location, and the gate suppression that keeps
// the replay from looping back into the dead proxy.  (What a site's visitors
// get by it is TestNginxServesTheSiteItselfWhileTheDaemonIsDown's to say.)
func TestDaemonDownFailOpenRendered(t *testing.T) {
	httpInc, server, protect := renderIncs(t, nil)

	t.Run("server_inc_scaffolding", func(t *testing.T) {
		for _, want := range []string{
			`set $unmask_orig_path "";`,
			`set $unmask_orig_args "";`,
		} {
			if !strings.Contains(server, want) {
				t.Errorf("server.inc missing init %q", want)
			}
		}
		// What only server.inc sets has its empty default in http.inc as
		// well: a request can meet a gate before server.inc's lines, and a
		// map of http.inc that names a variable nobody defines has nginx
		// refuse the configuration where no server block includes server.inc.
		for _, name := range []string{"$unmask_orig_path", "$unmask_orig_args", "$unmask_round_path", "$unmask_round_args", "$unmask_rejoin"} {
			if !strings.Contains(httpInc, "map $remote_addr "+name+" {\n    default \"\";\n}") {
				t.Errorf("http.inc must give %s its empty default as a map", name)
			}
		}
	})

	t.Run("no_pattern_ahead_of_the_site", func(t *testing.T) {
		// A pattern takes a site's "server_name ~^(.+)\\.example$" its $1,
		// and what stands at server.inc's top is there for every request.
		top := server[strings.Index(server, "set $unmask_round "):strings.Index(server, "if ($unmask_first_path")]
		for _, line := range strings.Split(withoutComments(top), "\n") {
			if strings.Contains(line, "~") {
				t.Errorf("a pattern at the top of server.inc: %s", strings.TrimSpace(line))
			}
		}
	})

	t.Run("failopen_mark_survives_internal_redirects", func(t *testing.T) {
		// nginx runs the server rewrite phase again on every internal
		// redirect.  A reset there wiped the mark as soon as the replayed
		// page went on to its index file or a try_files URI fallback: that
		// pass was gated again, sent back to the dead daemon, and the second
		// 502 surfaced raw.  The only set is the "1"; the empty default is a
		// map, which a set overrides for the rest of the request.
		if n := directives(server, "set $unmask_failopen"); n != 1 || !strings.Contains(server, `set $unmask_failopen "1";`) {
			t.Errorf("server.inc must set $unmask_failopen once, to \"1\" in @unmask_daemon_down (found %d sets)", n)
		}
		if !strings.Contains(httpInc, "map $remote_addr $unmask_failopen {\n    default \"\";\n}") {
			t.Error("http.inc must give $unmask_failopen its empty default as a map")
		}
	})

	t.Run("daemon_proxy_hooks", func(t *testing.T) {
		// The admin location and the machinery catch-all: both fail open,
		// on the two answers nginx gives for an upstream it cannot reach.
		if got := strings.Count(server, "error_page 502 504 = @unmask_daemon_down;"); got != 2 {
			t.Errorf("the admin and /unmask/ proxies must hook 502/504 into @unmask_daemon_down, found %d", got)
		}
		// 503 is not one of them: nginx answers it for a limit_req or
		// limit_conn of the site's own, which a location inherits from the
		// server -- and on this list it replayed the page, unchallenged, to a
		// client over the site's limit (the classic flow rewrites into
		// /unmask/ ahead of the phase that counts).
		for _, line := range strings.Split(server, "\n") {
			if strings.Contains(line, "= @unmask_daemon_down;") && strings.Contains(line, "503") {
				t.Errorf("a 503 is taken for a daemon that is down: %s", strings.TrimSpace(line))
			}
		}
		// ...for nginx's own 502/504 only.  A 5xx the daemon sends is its
		// answer: intercepted, the webhook test's 502 + JSON reached the
		// settings page as the fail-open 503's text.  Both hooks carry the
		// off (written out, so a vhost-level "on" is not inherited); the ban
		// location keeps its own "on", checked below.
		for _, loc := range []string{"location ^~ /unmask/admin/ {", "location ^~ /unmask/ {"} {
			block := locationBlock(t, server, loc)
			if !strings.Contains(block, "proxy_intercept_errors off;") || strings.Contains(block, "proxy_intercept_errors on;") {
				t.Errorf("%s must pass the daemon's own 5xx through (proxy_intercept_errors off)", loc)
			}
			// What is replayed takes its body along, and the site's own error
			// pages still work for it: nginx follows one error_page for a
			// request, unless the location it leaves says otherwise.
			for _, want := range []string{"proxy_request_buffering on;", "recursive_error_pages on;"} {
				if !strings.Contains(block, want) {
					t.Errorf("%s lacks %q", loc, want)
				}
			}
		}
	})

	t.Run("ban_location_fails_closed", func(t *testing.T) {
		// nginx keeps the FIRST error_page written for a status code, so the
		// ban page's fail-closed hook only works if no fail-open hook precedes
		// it in the same block.  Until 0.1.44 the proxy template emitted the
		// fail-open hook first, and a banned client that arrived during a
		// daemon restart got @unmask_daemon_down's 503 (nothing to replay)
		// instead of the 403 -- the one 5xx the restart-race e2e kept finding.
		start := strings.Index(server, "location ^~ /unmask/_ban {")
		if start < 0 {
			t.Fatal("server.inc has no /unmask/_ban location")
		}
		end := strings.Index(server[start:], "\n}")
		if end < 0 {
			t.Fatal("/unmask/_ban location does not close")
		}
		block := server[start : start+end]
		if !strings.Contains(block, "error_page 502 503 504 = @unmask_ban_deny_down;") || !strings.Contains(block, "proxy_intercept_errors on;") {
			t.Error("/unmask/_ban must intercept 502/503/504 into @unmask_ban_deny_down")
		}
		if strings.Contains(block, "= @unmask_daemon_down;") {
			t.Error("/unmask/_ban must not carry the fail-open hook: written first, it would shadow the fail-closed one")
		}
		if !strings.Contains(server, "location @unmask_ban_deny_down {\n    return 403;") {
			t.Error("@unmask_ban_deny_down must answer a bare 403")
		}
	})

	t.Run("replay_location", func(t *testing.T) {
		for _, want := range []string{
			"location @unmask_daemon_down {",
			`set $unmask_failopen "1";`,
			// replay is allowed only for originals outside /unmask/ — an
			// /unmask/* original would re-enter the dead proxy.
			`if ($unmask_orig_path !~ "^/(?!unmask(/|$))") {`,
			"return 503 ",
		} {
			if !strings.Contains(server, want) {
				t.Errorf("server.inc missing replay piece %q", want)
			}
		}
		// Back to the top of the server block, by an internal redirect: a
		// `rewrite ... last` goes to a location, past the site's own rules.
		block := withoutComments(locationBlock(t, server, "location @unmask_daemon_down {"))
		if strings.Contains(block, "rewrite ") {
			t.Errorf("@unmask_daemon_down rewrites, past the server block's rules:\n%s", block)
		}
		if !strings.HasSuffix(strings.TrimSpace(block), "try_files /__unmask_rejoin__ $unmask_round_path?$unmask_round_args;") {
			t.Errorf("@unmask_daemon_down does not end in the way back to the server block:\n%s", block)
		}
		// nginx puts the settings of an `if` that matches in the location's
		// place, and the try_files would be gone: such an `if` has to answer.
		for _, part := range strings.Split(block, "    if (")[1:] {
			if body, _, _ := strings.Cut(part, "    }"); !strings.Contains(body, "return ") {
				t.Errorf("an `if` in @unmask_daemon_down goes on to the try_files: if (%s", body)
			}
		}
	})

	t.Run("replay_only_for_a_daemon_nginx_could_not_reach", func(t *testing.T) {
		// nginx answers 502 for a daemon it reached as well: one whose
		// response header did not fit proxy_buffer_size, one that closed
		// the connection before its answer was whole.  Replayed like a
		// daemon that is down, those sent the request to the site
		// unchallenged -- and a client could have the first at will, by
		// sending a value the daemon's answer repeats.  The block's first
		// directive sorts them, by what the host nginx can tell: only the
		// attempt it reads as never answered goes on to the mark and the
		// replay.  (What nginx puts in the variables for each kind of
		// failure is TestNginxFailsOpenOnlyForADaemonItCouldNotReach's to
		// say, against a real nginx.)
		for _, c := range []struct {
			nginx, mode, test string
		}{
			{"1.30.7", "", `if ($upstream_connect_time !~ "(^|[ ,:])-$") {`},
			{"1.15.7", "", `if ($upstream_connect_time !~ "(^|[ ,:])-$") {`},
			// Before 1.15.7 the connect time reads a number for an attempt
			// that never connected: the test would call every daemon reached.
			{"1.15.6", "", `if ($upstream_bytes_received !~ "(^|[ ,:])0$") {`},
			{"1.14.1", "", `if ($upstream_bytes_received !~ "(^|[ ,:])0$") {`},
			{"1.11.4", "", `if ($upstream_bytes_received !~ "(^|[ ,:])0$") {`},
			// Before 1.11.4 there is no such variable: a line naming it
			// would stop nginx from loading the file.
			{"1.11.3", "", ""},
			{"1.10.3", "", ""},
			// No nginx found to ask: what every nginx reads -- unless the
			// operator said it runs the compose flow, which 1.17.6 brought.
			{"", "", ""},
			{"", "always", `if ($upstream_connect_time !~ "(^|[ ,:])-$") {`},
			// The version read wins over the word: an old nginx told to
			// compose is a misconfiguration doctor reports, not a reason to
			// write a test it cannot make.
			{"1.14.1", "always", `if ($upstream_bytes_received !~ "(^|[ ,:])0$") {`},
			{"1.30.7", "never", `if ($upstream_connect_time !~ "(^|[ ,:])-$") {`},
		} {
			server := renderForNginx(t, c.nginx, c.mode, "server.inc")
			block := locationBlock(t, server, "location @unmask_daemon_down {")
			for _, v := range []string{"$upstream_connect_time", "$upstream_bytes_received"} {
				if c.test == "" || !strings.Contains(c.test, v) {
					if n := directives(block, "if ("+v); n != 0 {
						t.Errorf("nginx %q mode %q: @unmask_daemon_down reads %s, which this nginx cannot go by", c.nginx, c.mode, v)
					}
				}
			}
			mark := strings.Index(block, `set $unmask_failopen "1";`)
			if mark < 0 {
				t.Fatalf("nginx %q mode %q: @unmask_daemon_down sets no fail-open mark:\n%s", c.nginx, c.mode, block)
			}
			if c.test == "" {
				if strings.Contains(block, "return 502 ") {
					t.Errorf("nginx %q mode %q: a 502 with no test ahead of it", c.nginx, c.mode)
				}
				continue
			}
			at := strings.Index(block, c.test)
			if at < 0 {
				t.Errorf("nginx %q mode %q: @unmask_daemon_down lacks %q:\n%s", c.nginx, c.mode, c.test, block)
				continue
			}
			if at > mark {
				t.Errorf("nginx %q mode %q: the fail-open mark is set before the test for a daemon that was reached", c.nginx, c.mode)
			}
			// Nothing but comments ahead of it: a directive placed there
			// would run for a daemon that answered, too.
			for _, line := range strings.Split(block[:at], "\n")[1:] {
				if l := strings.TrimSpace(line); l != "" && !strings.HasPrefix(l, "#") {
					t.Errorf("nginx %q mode %q: a directive ahead of the test: %q", c.nginx, c.mode, l)
				}
			}
			if !strings.HasPrefix(strings.TrimSpace(block[at+len(c.test):]), "return 502 ") {
				t.Errorf("nginx %q mode %q: a daemon that was reached must be answered 502, with nothing replayed", c.nginx, c.mode)
			}
		}
	})

	t.Run("rate_challenge_loop_guard", func(t *testing.T) {
		// A replayed request can hit limit_req again; the named location must
		// answer 429 instead of rewriting back into the dead daemon.
		if !strings.Contains(server, `if ($unmask_failopen = "1") {`) {
			t.Error("@unmask_rate_challenge must short-circuit replayed requests")
		}
		if !strings.Contains(server, "return 429 ") {
			t.Error("@unmask_rate_challenge replay branch must answer a plain 429")
		}
	})

	t.Run("gate_saves_orig_and_suppresses_replay", func(t *testing.T) {
		for _, want := range []string{
			`set $unmask_gate "${final_challenge}:${unmask_failopen}";`,
			`if ($unmask_gate = "1:") {`,
			"set $unmask_orig_path $uri;",
			"set $unmask_orig_args $args;",
		} {
			if !strings.Contains(protect, want) {
				t.Errorf("protect.inc missing gate piece %q", want)
			}
		}
	})
}

// renderForNginx renders file as a process does that read nginxVer off the
// host nginx at startup ("" = found none) under nginx.rate_compose_mode mode.
func renderForNginx(t *testing.T, nginxVer, mode, file string) string {
	t.Helper()
	was := nginxCode.Load()
	t.Cleanup(func() { nginxCode.Store(was) })
	nginxCode.Store(0)
	SetNginxVersion(nginxVer)
	dir := t.TempDir()
	conf := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(conf, []byte("http {\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var s settings.Settings
	s.Nginx.OutputDir = dir
	s.Nginx.ConfPath = conf
	s.Nginx.RateComposeMode = mode
	if err := Render(s, dir, "test"); err != nil {
		t.Fatalf("Render: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		t.Fatalf("read %s: %v", file, err)
	}
	return string(b)
}

// locationBlock returns the rendered block that opens with marker (a whole
// "location ... {" line) up to its closing brace at the start of a line, or
// fails the test if the block is absent.
func locationBlock(t *testing.T, conf, marker string) string {
	t.Helper()
	start := strings.Index(conf, marker)
	if start < 0 {
		t.Fatalf("rendered server.inc has no %q block", marker)
	}
	rest := conf[start:]
	end := strings.Index(rest, "\n}")
	if end < 0 {
		t.Fatalf("%q block is not closed", marker)
	}
	return rest[:end]
}

// What doctor says of the fail-open names the nginx it was read from where
// that nginx is the reason for less than the full test, and the two
// versions that would give more.
func TestDescribeDaemonDownTest(t *testing.T) {
	was := nginxCode.Load()
	t.Cleanup(func() { nginxCode.Store(was) })
	var s settings.Settings
	for _, c := range []struct {
		nginx string
		want  []string
	}{
		{"1.30.7", []string{"only when nginx could not connect to the daemon"}},
		{"1.14.1", []string{"nginx 1.14.1:", "when the daemon sent nothing back", "1.15.7 or later"}},
		{"1.10.3", []string{"nginx 1.10.3:", "every 502 and 504", "1.11.4 or later", "1.15.7 or later"}},
		{"", []string{"no nginx found to ask its version:", "every 502 and 504"}},
	} {
		nginxCode.Store(0)
		SetNginxVersion(c.nginx)
		got := DescribeDaemonDownTest(s, c.nginx)
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("nginx %q: %q lacks %q", c.nginx, got, w)
			}
		}
	}
	// A string that is no version records nothing: the test stays the one
	// every nginx reads.
	nginxCode.Store(0)
	SetNginxVersion("nginx/unknown")
	if got := DaemonDownTest(s); got != DaemonDownByStatus {
		t.Errorf("an unreadable version resolved to %q", got)
	}
}

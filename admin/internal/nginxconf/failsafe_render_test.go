package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// moduleDirectives are the directives only the module understands: an http.inc
// naming one of them while the module is not loaded is an nginx that does not
// start ("unknown directive").
var moduleDirectives = []string{
	"unmask_bv_secret", "unmask_bv_pow_valid_seconds", "unmask_bv_captcha_valid_seconds",
	"unmask_bv_pow_difficulty", "unmask_ban_file",
}

// moduleVariables are the variables only the module computes that the
// templates read.  Without the module nothing defines them, and a map keyed
// on one is an nginx that does not start ("unknown variable").
var moduleVariables = []string{
	"client_ja4", "unmask_bv_kind", "unmask_bv_id", "unmask_module_id", "unmask_banned", "unmask_ban_action", "unmask_has_signed_agent",
	"unmask_client_net", "unmask_bv_pow_valid", "unmask_bv_captcha_valid",
}

// The module gives nginx its variables, and a site may name any of them: in a
// log_format, a map or a server block of its own.  Without the module each has
// to be there all the same.  A name nothing defines is an nginx that does not
// start, over a line of the operator's, once the fail-safe has taken the module
// out -- and nginx says it without naming a file of unmask's.  Read from the C
// source, so that a variable added there is asked for here.
func TestEveryVariableOfTheModuleIsDefinedWithoutIt(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "nginx-module", "src", "ngx_http_unmask_module.c"))
	if err != nil {
		t.Skipf("no module source beside this tree: %v", err)
	}
	_, table, ok := strings.Cut(string(src), "static ngx_http_variable_t ngx_http_unmask_vars[] = {")
	table, _, ok2 := strings.Cut(table, "ngx_http_null_variable")
	if !ok || !ok2 {
		t.Fatal("the module's table of variables is not where this test looks for it")
	}
	var names []string
	for _, m := range regexp.MustCompile(`\{ ngx_string\("([a-z0-9_]+)"\)`).FindAllStringSubmatch(table, -1) {
		names = append(names, m[1])
	}
	if len(names) < 15 {
		t.Fatalf("read %d variables from the module's table: %v", len(names), names)
	}
	defines := func(conf, name string) bool {
		return regexp.MustCompile(`(?m)^(map|geo)\s[^{]*\$` + name + `\s*\{`).MatchString(conf)
	}
	_, degraded := renderFiles(t, true, withLogAndBans)
	inertDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(inertDir, FailsafeMarker), []byte("native wiring stripped by place-module fail-safe\nreason: test\ninert: nginx does not read unmask's http directory\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	renderInto(t, inertDir, "test", withLogAndBans)
	inert, err := os.ReadFile(filepath.Join(inertDir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		if !defines(degraded["http.inc"], name) {
			t.Errorf("the configuration without the module does not define $%s", name)
		}
		if !defines(string(inert), name) {
			t.Errorf("the inert configuration does not define $%s", name)
		}
	}
}

// renderFiles renders s into a scratch dir -- carrying the fail-safe marker
// when degraded -- and returns the dir and the rendered files by name.
func renderFiles(t *testing.T, degraded bool, mutate func(*settings.Settings)) (string, map[string]string) {
	t.Helper()
	dir := t.TempDir()
	if degraded {
		if err := os.WriteFile(filepath.Join(dir, FailsafeMarker),
			[]byte("native wiring stripped by place-module fail-safe\nreason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	renderInto(t, dir, "test", mutate)
	files := map[string]string{}
	for _, name := range []string{"http.inc", "server.inc", "protect.inc", "upstream.conf", "forward-auth-lbtrust.conf"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		files[name] = string(b)
	}
	return dir, files
}

// withLogAndBans: the common native install -- the access log feeding the
// daemon, a ban list -- so the directives and lines a degraded render must
// keep or drop are all there to be checked.
func withLogAndBans(s *settings.Settings) {
	s.NginxLog.Enabled = true
	s.NginxLog.SocketPath = "/run/unmask/log.sock"
	s.Nginx.Honeypot.BanFilePath = settings.DefaultBanFilePath
}

// The fail-safe marker in the output dir means the module is not loaded.
// The render then leaves out everything only the module can act on, keeps
// what gets the operator to the admin UI, and says so at the top of every
// file.  Without this a host whose vhost includes server.inc (as the README
// says to) could not start nginx at all after the fail-safe stripped http.inc:
// server.inc's access_log names the log format http.inc declares.
func TestDegradedRenderLeavesTheModuleOut(t *testing.T) {
	_, deg := renderFiles(t, true, withLogAndBans)
	_, full := renderFiles(t, false, withLogAndBans)

	t.Run("http_inc", func(t *testing.T) {
		inc := deg["http.inc"]
		for _, d := range moduleDirectives {
			if n := directives(inc, d); n != 0 {
				t.Errorf("degraded http.inc carries the module directive %s (%d)", d, n)
			}
		}
		for _, v := range moduleVariables {
			if !strings.Contains(inc, "map \"\" $"+v+" ") {
				t.Errorf("degraded http.inc does not define $%s as an empty map", v)
			}
		}
		if !strings.Contains(inc, "NATIVE FAIL-SAFE ACTIVE") || !strings.Contains(inc, "unmask doctor") {
			t.Error("degraded http.inc has no banner naming the fail-safe and `unmask doctor`")
		}
		// What every install needs from http.inc stays: the log format
		// server.inc's access_log names, and the maps the proxy headers read.
		for _, want := range []string{"log_format unmask_minimal ", "map $unmask_lb_ja4_or_sentinel $effective_ja4 {", " rv="} {
			if !strings.Contains(inc, want) {
				t.Errorf("degraded http.inc lost %q", want)
			}
		}
	})

	t.Run("full_render_unchanged", func(t *testing.T) {
		inc := full["http.inc"]
		for _, d := range moduleDirectives {
			if n := directives(inc, d); n != 1 {
				t.Errorf("full http.inc: %s appears %d times, want 1", d, n)
			}
		}
		// The module defines these; a map of the same name beside it would
		// be a duplicate-variable error at load.
		for _, v := range moduleVariables {
			if strings.Contains(inc, "map \"\" $"+v+" ") {
				t.Errorf("full http.inc defines the module's $%s as a map", v)
			}
		}
		for _, f := range []string{"http.inc", "server.inc", "protect.inc"} {
			if strings.Contains(full[f], "FAIL-SAFE") {
				t.Errorf("full %s mentions the fail-safe", f)
			}
		}
	})

	t.Run("protect_inc_inert", func(t *testing.T) {
		inc := deg["protect.inc"]
		for _, bad := range []string{"limit_req", "$unmask_gate", "rewrite ^ /unmask/challenge/", "error_page 429", "set $unmask_gated"} {
			if strings.Contains(inc, bad) {
				t.Errorf("degraded protect.inc still carries %q", bad)
			}
		}
		if !strings.Contains(inc, "NATIVE FAIL-SAFE ACTIVE") {
			t.Error("degraded protect.inc has no banner")
		}
		// The full render has the gate and the rate limit.
		if !strings.Contains(full["protect.inc"], "limit_req zone=") || !strings.Contains(full["protect.inc"], "$unmask_gate") {
			t.Error("the full protect.inc lost its rate limit or gate")
		}
	})

	t.Run("server_inc_keeps_the_admin_reachable", func(t *testing.T) {
		inc := deg["server.inc"]
		for _, want := range []string{
			"location ^~ /unmask/admin/ {",
			"location ^~ /unmask/ {",
			"proxy_pass         http://unmask_daemon;",
			`proxy_set_header   X-Unmask-Conn-Peer "";`,
			`proxy_set_header   X-Unmask-Site    "";`,
			"access_log syslog:server=unix:/run/unmask/log.sock unmask_minimal if=$unmask_log_keep;",
			"NATIVE FAIL-SAFE ACTIVE",
		} {
			if !strings.Contains(inc, want) {
				t.Errorf("degraded server.inc lost %q", want)
			}
		}
		for _, bad := range []string{
			`if ($unmask_ban_action_effective = "deny")`,
			`if ($unmask_banned_effective = "1")`,
			`if ($unmask_deny_now = "1")`,
			`if ($unmask_signed_gate = "1")`,
			`if ($unmask_pat_gate = "1")`,
		} {
			if strings.Contains(inc, bad) {
				t.Errorf("degraded server.inc still enforces: %q", bad)
			}
		}
		for _, want := range []string{`if ($unmask_ban_action_effective = "deny")`, `if ($unmask_banned_effective = "1")`} {
			if !strings.Contains(full["server.inc"], want) {
				t.Errorf("the full server.inc lost %q", want)
			}
		}
	})

	t.Run("its_own_render_id", func(t *testing.T) {
		// The switch into or out of the degraded render is a change nginx
		// must load: the id changes with it, so the reload notice and the
		// marker both fire.
		ids := map[string]string{}
		for _, f := range []string{"http.inc"} {
			ids["deg"] = renderIDRE.FindStringSubmatch(deg[f])[1]
			ids["full"] = renderIDRE.FindStringSubmatch(full[f])[1]
		}
		if ids["deg"] == "" || ids["deg"] == ids["full"] {
			t.Errorf("degraded render id %q vs full %q: want two ids", ids["deg"], ids["full"])
		}
	})
}

// The undefined-variable guard, applied to the DEGRADED output: every
// $unmask_* and $client_ja4 the rendered files read must be defined by a
// map, set or geo in those same files -- there is no module to define any.
// The static guard (undefined_vars_test.go) allows what the module source
// registers; here nothing is allowed.  Run over the configurations that wire
// the most variables, since each feature adds maps that read others.
func TestDegradedRenderDefinesEveryVariable(t *testing.T) {
	useRe := regexp.MustCompile(`\$\{?(unmask_[a-z0-9_]+|client_ja4)\b`)
	defRe := regexp.MustCompile(`(?:map\b[^{]*\$|set\s+\$|geo\b[^{]*\$)(unmask_[a-z0-9_]+|client_ja4)\b`)

	variants := map[string]func(*settings.Settings){
		"default":        nil,
		"native_install": withLogAndBans,
		"monitor_mode": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
		},
		"signed_agents": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Nginx.AdvancedEnabled = true
			s.Nginx.WebBotAuth.Enabled = true
			s.Nginx.PrivacyPass.Enabled = true
		},
		"deny_rules_and_redirect": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Nginx.HTTPSRedirect = true
			s.Nginx.ChallengeTargets.Extra = []string{"contains:Bytespider"}
			s.Nginx.ChallengeTargets.ExtraAction = []string{settings.RateChallengeDeny}
			withDatabases(t, s)
			s.Nginx.Geo.Rules = []settings.GeoRule{{Country: "CN", Action: settings.RateChallengeDeny, Enabled: true}}
		},
		"header_tiers_and_lb": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Global.HeaderIntegrity = true
			s.Global.StaleBrowserChallenge = true
			s.Global.CurrentChromeMajor = 150
			s.Global.StaleBrowserLag = 11
			s.Nginx.TrustedLBPresets = []string{"gcp"}
		},
		"community_bans": func(s *settings.Settings) {
			withLogAndBans(s)
			s.CommunityBans.SubscribeMode = settings.SubscribeFetchApply
			s.CommunityBans.Action = settings.RateChallengeDeny
		},
		// The compose flow, which every nginx from 1.17.6 renders: its
		// recovery maps read $unmask_compose, the module's own variable.
		// No variant rendered it, a degraded http.inc read the variable
		// with nothing to define it, and nginx refused the configuration
		// the fail-safe exists to leave standing.
		"compose": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Nginx.RateComposeMode = "always"
		},
		// Address data as an install that syncs has it (freshData below):
		// the names held to their vendors' addresses are drawn as their
		// gates (uagate.go), geo blocks and three maps that read one
		// another and that $is_search_bot then reads.  On the data every
		// other variant renders with, none of them is drawn.
		"held_names": withLogAndBans,
		"held_names_compose": func(s *settings.Settings) {
			withLogAndBans(s)
			s.Nginx.RateComposeMode = "always"
		},
	}
	// freshData: the variants rendered on address data an hour old, where
	// the package's tests otherwise date it too old to verify by.
	freshData := map[string]bool{"held_names": true, "held_names_compose": true}
	names := make([]string, 0, len(variants))
	for n := range variants {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			if freshData[name] {
				pinDataAge(t, time.Hour)
			}
			_, files := renderFiles(t, true, variants[name])
			if freshData[name] && !strings.Contains(files["http.inc"], "\n"+gatedGeo("datadog")+"\n") {
				t.Fatal("the variant draws no held name's gate")
			}
			used, defined := map[string]bool{}, map[string]bool{}
			for _, body := range files {
				body = withoutComments(body)
				for _, m := range useRe.FindAllStringSubmatch(body, -1) {
					used[m[1]] = true
				}
				for _, m := range defRe.FindAllStringSubmatch(body, -1) {
					defined[m[1]] = true
				}
			}
			var undef []string
			for v := range used {
				if !defined[v] {
					undef = append(undef, "$"+v)
				}
			}
			sort.Strings(undef)
			if len(undef) > 0 {
				t.Errorf("the degraded render reads variables nothing defines (the module is not loaded): %v", undef)
			}
		})
	}
}

// withoutComments drops what nginx does not read: comment lines, and a
// comment after a directive.  The rendered files explain themselves at
// length, naming variables other branches define.
func withoutComments(body string) string {
	var out []string
	for _, ln := range strings.Split(body, "\n") {
		t := strings.TrimSpace(ln)
		if strings.HasPrefix(t, "#") {
			continue
		}
		if i := strings.Index(ln, " #"); i >= 0 {
			ln = ln[:i]
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// A render that changed a file leaves the reload marker naming its id, for
// whatever applies reloads; a render that changed nothing leaves the marker
// as it was; and the marker goes only for the id it names, so a verdict
// about an older render cannot clear a newer one's.
func TestReloadNeededMarker(t *testing.T) {
	dir := t.TempDir()
	renderInto(t, dir, "test", withLogAndBans)
	id1, _ := RenderIDOnDisk(dir)
	if got, ok := ReloadNeeded(dir); !ok || got != id1 {
		t.Fatalf("after the first render: marker=%q ok=%v, want %q", got, ok, id1)
	}

	// The same configuration again: nothing changed, the marker stays.
	renderInto(t, dir, "another-build", withLogAndBans)
	if got, ok := ReloadNeeded(dir); !ok || got != id1 {
		t.Fatalf("after a no-op render: marker=%q ok=%v, want %q kept", got, ok, id1)
	}

	// Cleared for another id: stays.  For its own: goes.
	if ClearReloadNeeded(dir, "000000000000") {
		t.Error("the marker was cleared for an id it does not name")
	}
	if !ClearReloadNeeded(dir, id1) {
		t.Error("the marker was not cleared for its own id")
	}
	if _, ok := ReloadNeeded(dir); ok {
		t.Error("the marker is still there after it was cleared")
	}
	if ClearReloadNeeded(dir, id1) {
		t.Error("a second clear reported a marker that was already gone")
	}

	// A change: the marker is back with the new id.
	renderInto(t, dir, "test", func(s *settings.Settings) {
		withLogAndBans(s)
		s.Nginx.HTTPSRedirect = true
	})
	id2, _ := RenderIDOnDisk(dir)
	if got, ok := ReloadNeeded(dir); !ok || got != id2 || id2 == id1 {
		t.Fatalf("after a change: marker=%q ok=%v, want the new id %q (old %q)", got, ok, id2, id1)
	}

	// The fail-safe takes the module out.  Its render has an id of its own,
	// and is not one to ask a reload for: the nginx that is running has the
	// module still and would lose it.  The marker of the earlier render,
	// which is not on disk any more, goes with that.
	if err := os.WriteFile(filepath.Join(dir, FailsafeMarker), []byte("reason: test\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	redirect := func(s *settings.Settings) {
		withLogAndBans(s)
		s.Nginx.HTTPSRedirect = true
	}
	renderInto(t, dir, "test", redirect)
	if id3, _ := RenderIDOnDisk(dir); id3 == id2 {
		t.Fatalf("the render under the fail-safe has the full one's id %q", id2)
	}
	if got, ok := ReloadNeeded(dir); ok {
		t.Errorf("under the fail-safe a reload is asked for (%q)", got)
	}
	if active, reason, since := FailsafeState(dir); !active || reason != "test" || since.IsZero() {
		t.Errorf("FailsafeState: active=%v reason=%q since=%v", active, reason, since)
	}
	// A setting saved meanwhile changes the render, and asks for none either.
	renderInto(t, dir, "test", withLogAndBans)
	if got, ok := ReloadNeeded(dir); ok {
		t.Errorf("a change under the fail-safe asks for a reload (%q)", got)
	}
	// The module is back: the full render waits for its reload again.
	if err := os.Remove(filepath.Join(dir, FailsafeMarker)); err != nil {
		t.Fatal(err)
	}
	renderInto(t, dir, "test", redirect)
	if got, ok := ReloadNeeded(dir); !ok || got != id2 {
		t.Errorf("after the fail-safe: marker=%q ok=%v, want the full render's %q", got, ok, id2)
	}
	if FailsafeActive("") || FailsafeActive(filepath.Join(dir, "nowhere")) {
		t.Error("FailsafeActive reports a marker where there is none")
	}

	// An install whose access log does not reach the daemon gets no
	// marker: nothing could ever clear it.
	quiet := t.TempDir()
	renderInto(t, quiet, "test", nil)
	if _, ok := ReloadNeeded(quiet); ok {
		t.Error("a render with no access log to the daemon left a reload marker")
	}
}

// place-module.sh writes the marker to the package's render dir without
// reading config.yml, so an install that renders into another dir
// (nginx.output_dir) is told through that path: a marker there, and none in
// the output dir, is the degraded render too -- and the full one again once
// it goes.
func TestFailsafeMarkerInThePackageDirCountsToo(t *testing.T) {
	pkgDir := t.TempDir()
	prev := FailsafePackageDir
	FailsafePackageDir = pkgDir
	t.Cleanup(func() { FailsafePackageDir = prev })

	dir := t.TempDir()
	marker := filepath.Join(pkgDir, FailsafeMarker)
	if err := os.WriteFile(marker, []byte("reason: no bundled module for host nginx 1.99.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if active, reason, _ := FailsafeState(dir); !active || reason != "no bundled module for host nginx 1.99.0" {
		t.Fatalf("FailsafeState(%s) with the marker in the package dir: active=%v reason=%q", dir, active, reason)
	}
	renderInto(t, dir, "test", withLogAndBans)
	inc, err := os.ReadFile(filepath.Join(dir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(inc), "NATIVE FAIL-SAFE ACTIVE") || directives(string(inc), "unmask_bv_secret") != 0 {
		t.Error("a marker in the package dir alone did not make the render degraded")
	}

	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if FailsafeActive(dir) {
		t.Fatal("FailsafeActive still reports the removed marker")
	}
	renderInto(t, dir, "test", withLogAndBans)
	inc, err = os.ReadFile(filepath.Join(dir, "http.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(inc), "NATIVE FAIL-SAFE ACTIVE") || directives(string(inc), "unmask_bv_secret") != 1 {
		t.Error("the full render did not come back once the marker went")
	}
}

// The marker's `inert:` line says nginx does not read http.inc either: the
// nginx.conf of an nginx built from source lost the include lines (a panel
// wrote the file anew), and the panel tests the result before it starts
// nginx.  Everything server.inc names is defined in http.inc, so a single
// directive left in it is an nginx that does not start, and every site on
// the host is down.  Rendered inert, server.inc and protect.inc carry
// nothing nginx reads -- and the full files come back with the marker gone.
func TestInertRenderLeavesNothingForNginxToRead(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, FailsafeMarker)
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(marker, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}

	write("native wiring stripped by place-module fail-safe\nreason: the nginx binary changed\ninert: nginx does not read unmask's http directory\n")
	if !FailsafeInert(dir) || !FailsafeActive(dir) {
		t.Fatalf("a marker with an inert line: FailsafeInert=%v FailsafeActive=%v, want both", FailsafeInert(dir), FailsafeActive(dir))
	}
	if _, reason, _ := FailsafeState(dir); reason != "the nginx binary changed" {
		t.Errorf("the reason beside the inert line reads %q", reason)
	}
	if why := FailsafeInertWhy(dir); why != "nginx does not read unmask's http directory" {
		t.Errorf("the inert line gives %q as the cause", why)
	}
	renderInto(t, dir, "test", withLogAndBans)
	for _, name := range []string{"server.inc", "protect.inc"} {
		body := read(name)
		if left := strings.TrimSpace(withoutComments(body)); left != "" {
			t.Errorf("inert %s still carries something nginx reads:\n%s", name, left)
		}
	}
	if !strings.Contains(read("server.inc"), "unmask: INERT") {
		t.Error("inert server.inc does not say so at its top")
	}
	// When nginx does read http.inc (the http line is there and the module
	// line is not), it must load without the module.
	inc := read("http.inc")
	for _, d := range moduleDirectives {
		if n := directives(inc, d); n != 0 {
			t.Errorf("http.inc beside an inert server.inc carries the module directive %s (%d)", d, n)
		}
	}

	// A marker without the line is the degraded render, as before: the
	// access log and the /unmask/ proxy stay.
	write("native wiring stripped by place-module fail-safe\nreason: no bundled module for host nginx 1.99.0\n")
	if FailsafeInert(dir) {
		t.Fatal("a marker without an inert line counts as inert")
	}
	renderInto(t, dir, "test", withLogAndBans)
	if s := read("server.inc"); directives(s, "access_log") == 0 || !strings.Contains(s, "location ^~ /unmask/") {
		t.Error("the degraded server.inc lost its access log or its /unmask/ location")
	}

	// And with no marker, the full files.
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	if FailsafeInert(dir) {
		t.Fatal("FailsafeInert still reports the removed marker")
	}
	renderInto(t, dir, "test", withLogAndBans)
	if s := read("server.inc"); strings.Contains(s, "unmask: INERT") || directives(s, "access_log") == 0 {
		t.Error("the full server.inc did not come back once the marker was gone")
	}
	if s := read("protect.inc"); directives(s, "limit_req") == 0 {
		t.Error("the full protect.inc did not come back once the marker was gone")
	}
}

// The marker counts from the package dir too (place-module reads no
// config.yml), and so does its inert line.
func TestInertLineInThePackageDirCountsToo(t *testing.T) {
	pkgDir := t.TempDir()
	prev := FailsafePackageDir
	FailsafePackageDir = pkgDir
	t.Cleanup(func() { FailsafePackageDir = prev })

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(pkgDir, FailsafeMarker), []byte("reason: nginx is not installed\ninert: yes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if !FailsafeInert(dir) {
		t.Fatal("an inert line in the package dir's marker did not count for another output dir")
	}
	renderInto(t, dir, "test", withLogAndBans)
	b, err := os.ReadFile(filepath.Join(dir, "server.inc"))
	if err != nil {
		t.Fatal(err)
	}
	if left := strings.TrimSpace(withoutComments(string(b))); left != "" {
		t.Errorf("server.inc is not inert with the marker in the package dir:\n%s", left)
	}
}

// The marker's `building:` line: the module is out for the test of a build,
// not because it failed.  Taken at its word for as long as place-module waits
// for a build, and from the package's dir as well as from the render's own.
func TestFailsafeBuilding(t *testing.T) {
	building := "native wiring stripped by place-module fail-safe\nreason: an nginx is being built\ninert: x\nbuilding: /opt/nginx/src\n"
	put := func(dir, body string, age time.Duration) {
		t.Helper()
		p := filepath.Join(dir, FailsafeMarker)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(-age)
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name, body string
		age        time.Duration
		src        string
		building   bool
	}{
		{"a build", building, time.Minute, "/opt/nginx/src", true},
		{"a build of an hour", building, time.Hour, "/opt/nginx/src", true},
		{"a marker nobody took away", building, 91 * time.Minute, "", false},
		{"the fail-safe's own marker", "reason: no bundled module\ninert: x\n", time.Minute, "", false},
		{"a line that names nothing", "reason: x\nbuilding:\n", time.Minute, "", false},
	} {
		dir := t.TempDir()
		put(dir, c.body, c.age)
		if src, ok := FailsafeBuilding(dir); src != c.src || ok != c.building {
			t.Errorf("%s: got %q %v, want %q %v", c.name, src, ok, c.src, c.building)
		}
		if !FailsafeActive(dir) {
			t.Errorf("%s: the marker no longer makes the render leave the module out", c.name)
		}
	}
	dir := t.TempDir()
	if _, ok := FailsafeBuilding(dir); ok {
		t.Error("no marker: a build")
	}
	old := FailsafePackageDir
	t.Cleanup(func() { FailsafePackageDir = old })
	FailsafePackageDir = t.TempDir()
	put(FailsafePackageDir, building, time.Minute)
	if src, ok := FailsafeBuilding(dir); !ok || src != "/opt/nginx/src" {
		t.Errorf("the marker in the package's dir: got %q %v", src, ok)
	}
}

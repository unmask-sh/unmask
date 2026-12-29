package nginxconf

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// withCredentials turns Web Bot Auth and Privacy Pass on, in the flow that has
// them.
func withCredentials(s *settings.Settings) {
	s.Nginx.RateComposeMode = "always"
	s.Nginx.AdvancedEnabled = true
	s.Nginx.WebBotAuth.Enabled = true
	s.Nginx.PrivacyPass.Enabled = true
}

// credentialWords are what a render has with one of the two features on, and
// no other.
var credentialWords = []string{
	"unmask_vouched", "unmask_round_", "unmask_rejoin", "unmask_credential", "X-Unmask-Credential",
	"unmask_has_pat", "unmask_verified", "unmask_signed_verified", "final_challenge_eff",
}

// Off is off: with either feature off by itself or by the advanced switch, on
// an nginx whose gate is a rewrite (CredentialsOff), and with the module not
// loaded, nothing about a credential is rendered.  A request that carries one
// is a request like any other.
func TestNothingAboutACredentialWhereNobodyIsAsked(t *testing.T) {
	for name, c := range map[string]struct {
		nginx    string
		degraded bool
		mutate   func(*settings.Settings)
	}{
		"both off":                          {nginx: "1.30.9", mutate: func(s *settings.Settings) { s.Nginx.AdvancedEnabled = true }},
		"the advanced features off":         {nginx: "1.30.9", mutate: func(s *settings.Settings) { s.Nginx.AdvancedEnabled = false }},
		"an nginx before 1.17.6":            {nginx: "1.17.5", mutate: func(s *settings.Settings) { s.Nginx.RateComposeMode = "auto" }},
		"rate_compose_mode never":           {nginx: "1.30.9", mutate: func(s *settings.Settings) { s.Nginx.RateComposeMode = "never" }},
		"no nginx to ask":                   {mutate: func(s *settings.Settings) { s.Nginx.RateComposeMode = "" }},
		"the module not loaded":             {nginx: "1.30.9", degraded: true},
		"the module not loaded, everything": {nginx: "1.30.9", degraded: true, mutate: everyGateDeny},
	} {
		t.Run(name, func(t *testing.T) {
			asNginx(t, c.nginx)
			_, files := renderFiles(t, c.degraded, func(s *settings.Settings) {
				withCredentials(s)
				if name == "both off" {
					s.Nginx.WebBotAuth.Enabled, s.Nginx.PrivacyPass.Enabled = false, false
				}
				if c.mutate != nil {
					c.mutate(s)
				}
			})
			for file, body := range files {
				body = withoutComments(body)
				for _, word := range credentialWords {
					if strings.Contains(body, word) {
						t.Errorf("%s names %s", file, word)
					}
				}
			}
			if gate := `set $unmask_gate "${final_challenge}:${unmask_failopen}";`; !c.degraded && !strings.Contains(files["protect.inc"], gate) {
				t.Errorf("protect.inc lacks %q", gate)
			}
		})
	}
}

// What nginx asks the daemon to verify: of the kinds that are turned on, what
// the request carries; where a gate has sent it, and nowhere else.
func TestWhatTheDaemonIsAskedToVerify(t *testing.T) {
	const signed, token = "$unmask_has_signed_agent", "$unmask_has_pat"
	for _, c := range []struct {
		wba, pp, refuses bool
		held             string
	}{
		{wba: true, held: signed + ":0"},
		{pp: true, held: "0:" + token},
		{wba: true, pp: true, held: signed + ":" + token},
		{wba: true, pp: true, refuses: true, held: signed + ":" + token},
		{pp: true, refuses: true, held: "0:" + token},
	} {
		httpInc, serverInc, protectInc := renderIncs(t, func(s *settings.Settings) {
			withCredentials(s)
			s.Nginx.WebBotAuth.Enabled, s.Nginx.PrivacyPass.Enabled = c.wba, c.pp
			if c.refuses {
				s.Global.UnknownUAAction = settings.RateChallengeDeny
			}
		})
		source, rows := renderedMap(t, httpInc, "$unmask_credential_held")
		if want := []mapRow{{"default", `""`}, {`"1:0"`, "signed"}, {`"0:1"`, "token"}, {`"1:1"`, `"signed,token"`}}; source != `"`+c.held+`"` || !slices.Equal(rows, want) {
			t.Errorf("%+v: what a request carries is %s %v", c, source, rows)
		}
		if has := strings.Contains(httpInc, " "+token+" {"); has != c.pp {
			t.Errorf("%+v: nginx looks for a token: %v", c, has)
		}
		if has := strings.Contains(httpInc, "$unmask_signed_verified"); has != c.wba {
			t.Errorf("%+v: a verified signature is told from a token: %v", c, has)
		}

		// A gate has seen the request ("1" in $unmask_co_armed), or refused it by
		// name; the daemon has not vouched for it yet.
		due := []mapRow{{"default", `""`}, {`"~^:0*1[01]*:/unmask/challenge/\z"`, "$unmask_credential_held"}}
		if c.refuses && c.wba {
			due = append(due, mapRow{`"~^:[01]*:/unmask/_deny/"`, "$unmask_credential_lifts"})
			// A token stands for a pass, which a refusal does not ask about.
			if source, rows := renderedMap(t, httpInc, "$unmask_credential_lifts"); source != `"`+signed+`:$unmask_refused_noted"` || !slices.Equal(rows, []mapRow{{"default", `""`}, {`"~^1:."`, "signed"}}) {
				t.Errorf("%+v: a refusal is lifted by %s %v", c, source, rows)
			}
		}
		if source, rows := renderedMap(t, httpInc, "$unmask_credential_due"); source != `"$unmask_vouched:$unmask_co_armed:$uri"` || !slices.Equal(rows, due) {
			t.Errorf("%+v: it is asked by %s %v, want %v", c, source, rows, due)
		}
		if source, rows := renderedMap(t, httpInc, "$unmask_credential"); source != "$unmask_round_path" || !slices.Equal(rows, []mapRow{{"default", "$unmask_credential_due"}, {`""`, `""`}}) {
			t.Errorf("%+v: with no way back to the site it is asked by %s %v", c, source, rows)
		}

		for location, want := range map[string]string{
			"location ^~ /unmask/ {":       "$unmask_credential",
			"location ^~ /unmask/admin/ {": `""`,
			"location ^~ /unmask/_ban {":   `""`,
			"location @unmask_big_body {":  `""`,
		} {
			block := strings.Join(strings.Fields(withoutComments(locationBlock(t, serverInc, location))), " ")
			if header := "proxy_set_header X-Unmask-Credential " + want + ";"; strings.Count(block, header) != 1 || strings.Count(block, "X-Unmask-Credential") != 1 {
				t.Errorf("%+v: %s does not say %q, once", c, location, header)
			}
		}
		if gate := "final_challenge_eff"; !strings.Contains(protectInc, gate) && !strings.Contains(httpInc, "$"+gate+`" $unmask_gate_shut {`) {
			t.Errorf("%+v: the gate does not go by $%s", c, gate)
		}
	}
}

// Nothing is read into the header itself: a request with a made-up signature
// or token takes the way of any other until the daemon has said something, and
// what it says is the only thing that vouches.
func TestOnlyTheDaemonVouches(t *testing.T) {
	_, files := renderFiles(t, false, func(s *settings.Settings) {
		everyGateDeny(s)
		withCredentials(s)
	})
	server := withoutComments(files["server.inc"])
	for location, kind := range map[string]string{"location @unmask_vouched_signed {": "signed", "location @unmask_vouched_token {": "token"} {
		if block := locationBlock(t, server, location); !strings.Contains(block, "set $unmask_vouched "+kind+";") {
			t.Errorf("%s does not say %s", location, kind)
		}
		// nginx is sent there by the daemon's answer and by nothing else.
		name := strings.Fields(location)[1]
		for file, body := range files {
			want := 0
			if file == "server.inc" {
				want = 1
			}
			if n := strings.Count(withoutComments(body), name); n != want {
				t.Errorf("%s names %s %d times, want %d", file, name, n, want)
			}
		}
	}
	for file, body := range files {
		want := 0
		if file == "server.inc" {
			want = 2
		}
		if n := strings.Count(withoutComments(body), "set $unmask_vouched "); n != want {
			t.Errorf("%s vouches in %d places, want %d", file, n, want)
		}
	}
	// No `if` and no rewrite goes by what a request carries.
	for _, header := range []string{"$unmask_has_signed_agent", "$unmask_has_pat", "$http_signature", "$http_authorization", "$unmask_credential_held"} {
		for _, file := range []string{"server.inc", "protect.inc"} {
			if strings.Contains(withoutComments(files[file]), header) {
				t.Errorf("%s reads %s", file, header)
			}
		}
	}
}

// The way back is kept ahead of everything else server.inc does with a request,
// so that all of it is done again on the way back: what stops a request there
// (the redirect to HTTPS, a ban, a rule that denies) stops one the daemon has
// vouched for as well.
func TestTheRoundIsKeptAheadOfTheRestOfServerInc(t *testing.T) {
	_, files := renderFiles(t, false, func(s *settings.Settings) {
		withLogAndBans(s)
		withCredentials(s)
		s.Nginx.HTTPSRedirect = true
		s.Nginx.ChallengeTargets.Extra = []string{"contains:Bytespider"}
		s.Nginx.ChallengeTargets.ExtraAction = []string{settings.RateChallengeDeny}
	})
	server := withoutComments(files["server.inc"])
	server = server[:strings.Index(server, "location ")] // all of the server block's own
	last := -1
	for _, word := range []string{
		"if ($unmask_rejoining) {", "if ($unmask_round_starts) {", `set $unmask_orig_path "";`, `if ($unmask_first_path = "") {`,
		"return 301 https://", `if ($unmask_ban_action_effective = "deny") {`, `if ($unmask_banned_effective = "1") {`, `if ($unmask_deny_now = "1") {`,
	} {
		at := strings.Index(server, word)
		if at <= last {
			t.Errorf("%q is at %d, after %d", word, at, last)
		}
		last = at
	}
	for _, word := range []string{"set ", "if ", "rewrite ", "return "} {
		if at := strings.Index(server, word); at < strings.Index(server, "if ($unmask_rejoining) {") {
			t.Errorf("a %sstands ahead of the way back", word)
		}
	}
}

// http.inc stands by itself.  An operator who takes server.inc out of every
// server block -- to turn unmask off, say -- leaves http.inc in the http block,
// and nginx refuses the whole configuration over one variable that only
// server.inc sets.  So what http.inc reads, http.inc or the module defines.
func TestHttpIncStandsWithoutServerInc(t *testing.T) {
	use := regexp.MustCompile(`\$\{?(unmask_[a-z0-9_]+)`)
	def := regexp.MustCompile(`(?m)^[ \t]*(?:map|geo)\b[^{]*\$(unmask_[a-z0-9_]+)\s*\{`)
	// A regex key's own named groups are defined where they match.
	group := regexp.MustCompile(`\?<(unmask_[a-z0-9_]+)>`)
	for name, mutate := range map[string]func(*settings.Settings){
		"as installed": withLogAndBans,
		"credentials":  withCredentials,
		"everything": func(s *settings.Settings) {
			withLogAndBans(s)
			everyPresetOn(s)
			everyGateDeny(s)
			withCredentials(s)
		},
		"everything, watched": func(s *settings.Settings) {
			withLogAndBans(s)
			everyPresetOn(s)
			everyGateDeny(s)
			withCredentials(s)
			s.Challenge.Default.ObserveOnly = settings.BoolPtr(true)
		},
		"everything, in the classic flow": func(s *settings.Settings) {
			withLogAndBans(s)
			everyPresetOn(s)
			everyGateDeny(s)
			withCredentials(s)
			s.Nginx.RateComposeMode = "never"
		},
	} {
		httpInc, _, _ := renderIncs(t, mutate)
		body := withoutComments(httpInc)
		defined := map[string]bool{"unmask_compose": true} // the module's, like those below
		for _, v := range moduleVariables {
			defined[v] = true
		}
		for _, re := range []*regexp.Regexp{def, group} {
			for _, m := range re.FindAllStringSubmatch(body, -1) {
				defined[m[1]] = true
			}
		}
		missing := map[string]bool{}
		for _, m := range use.FindAllStringSubmatch(body, -1) {
			if !defined[m[1]] {
				missing[m[1]] = true
			}
		}
		for v := range missing {
			t.Errorf("%s: http.inc reads $%s, which only server.inc or protect.inc can set", name, v)
		}
	}
}

// Every location that asks the daemon tells it the fingerprint the module
// computed, and what a client itself says of either goes no further.
func TestEveryDaemonLocationOverwritesTheFingerprint(t *testing.T) {
	asks := 0
	for _, block := range strings.Split(withoutComments(renderServerInc(t, withCredentials)), "\n}") {
		block = strings.Join(strings.Fields(block), " ")
		if !strings.Contains(block, "proxy_pass http://unmask_daemon") {
			continue
		}
		asks++
		for _, header := range []string{"X-Client-JA4 $effective_ja4;", `X-Unmask-Conn-Peer "";`} {
			if !strings.Contains(block, "proxy_set_header "+header) {
				t.Errorf("a location asks the daemon without %q:\n%s", header, block)
			}
		}
	}
	if asks != 4 {
		t.Errorf("%d locations ask the daemon, want the admin's, the ban's, the catch-all and the one for large uploads", asks)
	}
}

// nginx builds without auth_request (it has to be asked for) refuse a file that
// names it.
func TestNoAuthRequestForACredential(t *testing.T) {
	was := withAuthRequest
	t.Cleanup(func() { withAuthRequest = was })
	for _, has := range []bool{true, false} {
		withAuthRequest = func() bool { return has }
		server := withoutComments(renderServerInc(t, withCredentials))
		if !has && strings.Contains(server, "auth_request") {
			t.Error("a file for an nginx without auth_request names it")
		}
		// In one that has it, the site's own sign-on is asked in the location
		// the request goes to, not on the way there: its question runs through
		// the server block, with the variables of the request it is for.
		for _, location := range []string{"@unmask_vouched_signed", "@unmask_vouched_token", "@unmask_rejoin"} {
			if off := strings.Contains(locationBlock(t, server, "location "+location+" {"), "auth_request off;"); off != has {
				t.Errorf("auth_request in nginx: %v; %s turns it off: %v", has, location, off)
			}
		}
	}
}

// An operator's own file that includes the rendered ones keeps working with
// the two features turned on and off again: the files are the same five.
func TestCredentialsNeedNoFileOfTheirOwn(t *testing.T) {
	names := func(dir string) []string {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range entries {
			out = append(out, filepath.Base(e.Name()))
		}
		return out
	}
	off, _ := renderFiles(t, false, nil)
	on, _ := renderFiles(t, false, withCredentials)
	if a, b := names(off), names(on); !slices.Equal(a, b) {
		t.Errorf("%v with the two features off, %v with them on", a, b)
	}
}

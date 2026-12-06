package repocheck

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// The forward-auth handlers take "which visitor is this about" from the
// X-Original-* headers: the proxy sets them on its subrequest, and the daemon
// believes them.  A location that proxies a visitor's request to the daemon
// with the visitor's own headers hands the daemon the visitor's claims
// instead -- another address to judge (and to ban, on a honeypot path),
// another URL, another site.  So every such location in the nginx
// configurations we ship overwrites the four the handlers act on with nginx's
// own values.  The packaged configuration always did; the copy-paste snippet's
// catch-all forwarded them as sent.

// faLocation is one top-level `location` block of an nginx configuration file.
type faLocation struct {
	spec string // "^~ /unmask/", "= /_unmask/check", "@unmask_challenge"
	body string // directives, comments stripped
}

var faLocationRE = regexp.MustCompile(`(?m)^location\s+([^{]+?)\s*\{`)

// faLocations lifts the top-level location blocks out of an nginx file.
// Comment lines go first, so a commented-out example block is not a block.
func faLocations(t *testing.T, rel string) []faLocation {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	path := filepath.Join(filepath.Dir(self), "..", "..", "..", rel)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	var kept []string
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		kept = append(kept, line)
	}
	src := strings.Join(kept, "\n")
	var out []faLocation
	for _, m := range faLocationRE.FindAllStringSubmatchIndex(src, -1) {
		depth, end := 1, -1
		for i := m[1]; i < len(src); i++ {
			switch src[i] {
			case '{':
				depth++
			case '}':
				depth--
			}
			if depth == 0 {
				end = i
				break
			}
		}
		if end < 0 {
			t.Fatalf("%s: location %q is not closed", rel, src[m[2]:m[3]])
		}
		out = append(out, faLocation{spec: strings.Join(strings.Fields(src[m[2]:m[3]]), " "), body: src[m[1]:end]})
	}
	if len(out) == 0 {
		t.Fatalf("%s: no location blocks found", rel)
	}
	return out
}

// faHeadersActedOn: what the handlers behind these locations read as the
// visitor's (auth_check.go, force_entry.go, handlers.go).
var faHeadersActedOn = []string{"X-Original-Host", "X-Original-URI", "X-Original-IP", "X-Original-UA"}

// faNoOriginalHeaders: locations whose handlers read none of them -- files,
// the probes, and the ban page (which shows the address and User-Agent nginx
// itself reports).
var faNoOriginalHeaders = map[string]bool{
	"^~ /unmask/static/": true,
	"= /unmask/metrics":  true,
	"= /unmask/healthz":  true,
	"= /unmask/readyz":   true,
	"@unmask_blocked":    true,
}

func TestForwardAuthConfsOverwriteOriginalHeaders(t *testing.T) {
	for _, rel := range []string{
		"snippets/nginx-forward-auth.conf",
		"rpm/conf/forward-auth/server.inc",
	} {
		proxied := 0
		for _, loc := range faLocations(t, rel) {
			if !strings.Contains(loc.body, "proxy_pass ") {
				continue
			}
			proxied++
			if faNoOriginalHeaders[loc.spec] {
				continue
			}
			var missing []string
			for _, h := range faHeadersActedOn {
				if !regexp.MustCompile(`(?m)^\s*proxy_set_header\s+` + regexp.QuoteMeta(h) + `\s+\S`).MatchString(loc.body) {
					missing = append(missing, h)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				t.Errorf("%s: location %s proxies to the daemon without overwriting %s: a visitor's own value reaches the forward-auth handlers",
					rel, loc.spec, strings.Join(missing, ", "))
			}
		}
		if proxied < 3 {
			t.Errorf("%s: only %d proxying locations found; the parser lost the file's shape", rel, proxied)
		}
	}
}

// The decision endpoint itself is kept from visitors by name, in every nginx
// configuration we ship, and the subrequest that does reach it is internal.
func TestForwardAuthConfsBlockTheDecisionEndpoint(t *testing.T) {
	for _, rel := range []string{
		"snippets/nginx-forward-auth.conf",
		"rpm/conf/forward-auth/server.inc",
	} {
		var blocked, internal bool
		for _, loc := range faLocations(t, rel) {
			switch loc.spec {
			case "= /unmask/api/check":
				blocked = strings.Contains(loc.body, "return 404")
			case "= /_unmask/check":
				internal = regexp.MustCompile(`(?m)^\s*internal\s*;`).MatchString(loc.body)
			}
		}
		if !blocked {
			t.Errorf("%s: no `location = /unmask/api/check { return 404; }`", rel)
		}
		if !internal {
			t.Errorf("%s: /_unmask/check is not marked internal", rel)
		}
	}
}

// The daemon also reads headers that only the nginx module's rendered
// server.inc sets, and takes them as nginx's word: the key a pass is bound
// to, the custom rule that decided the request and its chain, what the gate
// asks for, how the request got through, a fingerprint.  On the forward-auth
// path nothing sets them, and a proxy forwards what the client sent unless it
// is told otherwise -- so a client there named them: a pass bound to an
// address of its choosing (X-Unmask-Bind-Key), a challenge of its choosing
// in place of the one a rule asked for (X-Unmask-Rule-Action), a fingerprint
// of its choosing for the decision to judge it by (X-Original-JA4).  The
// bind key was cleared in the two snippets when it was introduced and
// nowhere else; the rest never were.  Every configuration we ship clears
// each of them wherever it hands a visitor's request to the daemon.
var faHeadersModuleOnly = []string{
	"X-Unmask-Bind-Key",
	"X-Unmask-Rule",
	"X-Unmask-Rule-Action",
	"X-Unmask-Rule-Rate-Action",
	"X-Unmask-Needs-Captcha",
	"X-Unmask-Named-Rescue",
	"X-Unmask-Local-Port",
	"X-Unmask-Pow-Difficulty",
	"X-UA-TLS-Mismatch",
	"X-Header-Mismatch",
	// Nothing we ship sends this one: the decision endpoint reads it as a
	// second name for X-Client-JA4, past the gate the configurations put on
	// that header.
	"X-Original-JA4",
}

// faNoVisitorHeaders: locations whose handlers read no header of the
// visitor's request at all -- files and the probes.
var faNoVisitorHeaders = map[string]bool{
	"^~ /unmask/static/": true,
	"= /unmask/metrics":  true,
	"= /unmask/healthz":  true,
	"= /unmask/readyz":   true,
}

func TestForwardAuthConfsDropModuleOnlyHeaders(t *testing.T) {
	for _, rel := range []string{
		"snippets/nginx-forward-auth.conf",
		"rpm/conf/forward-auth/server.inc",
	} {
		checked := 0
		for _, loc := range faLocations(t, rel) {
			if !strings.Contains(loc.body, "proxy_pass ") || faNoVisitorHeaders[loc.spec] {
				continue
			}
			checked++
			var missing []string
			for _, h := range faHeadersModuleOnly {
				if !regexp.MustCompile(`(?m)^\s*proxy_set_header\s+` + regexp.QuoteMeta(h) + `\s+""\s*;`).MatchString(loc.body) {
					missing = append(missing, h)
				}
			}
			if len(missing) > 0 {
				sort.Strings(missing)
				t.Errorf("%s: location %s hands a visitor's request to the daemon without clearing %s: the daemon takes the client's own value for nginx's",
					rel, loc.spec, strings.Join(missing, ", "))
			}
		}
		if checked < 3 {
			t.Errorf("%s: only %d locations checked; the parser lost the file's shape", rel, checked)
		}
	}

	// Apache: one ProxyPass for everything under /unmask/, and RequestHeader
	// lines beside it.  (The decision endpoint is asked by the Lua hook, which
	// builds its own request and forwards none of the client's headers.)
	apache := faFile(t, "snippets/apache-forward-auth.conf")
	for _, h := range faHeadersModuleOnly {
		if !regexp.MustCompile(`(?m)^RequestHeader\s+unset\s+` + regexp.QuoteMeta(h) + `\s*$`).MatchString(apache) {
			t.Errorf("snippets/apache-forward-auth.conf: no `RequestHeader unset %s`: the passthrough hands the daemon the client's own value", h)
		}
	}
}

// The nginx snippet serves the challenge page from two locations: the
// catch-all, for the page's own URL, and @unmask_challenge, for the 401 of a
// protected page.  The handler is the same, so what the first takes out of
// the client's hands the second does too -- it carried the four X-Original-*
// headers and nothing else.
func TestForwardAuthSnippetChallengeLocationsAgree(t *testing.T) {
	const rel = "snippets/nginx-forward-auth.conf"
	set := map[string]map[string]bool{}
	for _, loc := range faLocations(t, rel) {
		names := map[string]bool{}
		for _, m := range regexp.MustCompile(`(?m)^\s*proxy_set_header\s+([A-Za-z0-9-]+)\s`).FindAllStringSubmatch(loc.body, -1) {
			names[m[1]] = true
		}
		set[loc.spec] = names
	}
	catchAll, named := set["^~ /unmask/"], set["@unmask_challenge"]
	if len(catchAll) == 0 || len(named) == 0 {
		t.Fatalf("%s: the catch-all or @unmask_challenge was not found", rel)
	}
	var missing []string
	for h := range catchAll {
		// What the catch-all adds for the routes only it serves: the admin
		// UI's own view of the client.
		if strings.HasPrefix(h, "X-Forwarded-") {
			continue
		}
		if !named[h] {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		sort.Strings(missing)
		t.Errorf("%s: @unmask_challenge leaves %s to the client; the catch-all, which serves the same page, does not", rel, strings.Join(missing, ", "))
	}
}

// What tells the lists above that the module's configuration has grown a
// header: every header the rendered server.inc sets on its way to the daemon
// is named in this file, with what the forward-auth configurations do about
// it.  A header added to the template and to no list fails here, and the one
// adding it decides whether a visitor on the forward-auth path may supply it.
func TestForwardAuthHeaderListsCoverTheModulesConfig(t *testing.T) {
	known := map[string]string{
		// The request itself: the client's to send, or nginx's own business.
		"Host": "transport", "Connection": "transport", "Content-Length": "transport",
		// The client's credential, which the handler verifies by signature.
		"Authorization": "credential", "Signature": "credential", "Signature-Agent": "credential", "Signature-Input": "credential",
		// The visitor's address: every shipped location sets X-Real-IP, the
		// name the handlers read first.
		"X-Real-IP": "address",
		// The admin UI's view of the client: X-Forwarded-Host is set where
		// the admin UI is served; the scheme and port only describe the
		// sender's own request.
		"X-Forwarded-Host": "admin", "X-Forwarded-Proto": "admin", "X-Forwarded-Port": "admin",
		// Read by the decision endpoint alone, and set where it is asked.
		"X-Original-Method": "decision",
		// The verdict set: cleared beside each use with the reason written
		// there, and worked out again by the decision endpoint.  X-Client-JA4
		// is the one a front may supply, behind the trusted-LB gate.
		"X-Banned": "verdict", "X-Honeypot-Hit": "verdict", "X-Protected-Mode": "verdict",
		"X-JA4-Verdict": "verdict", "X-JA4-Action": "verdict", "X-Unmask-Site": "verdict",
		"X-Unmask-Conn-Peer": "verdict", "X-Client-JA4": "verdict",
	}
	for _, h := range faHeadersActedOn {
		known[h] = "acted on"
	}
	for _, h := range faHeadersModuleOnly {
		known[h] = "module only"
	}
	tmpl := faFile(t, "admin/internal/nginxconf/templates/server.inc.tmpl")
	seen := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)^\s*proxy_set_header\s+([A-Za-z0-9-]+)\s`).FindAllStringSubmatch(tmpl, -1) {
		seen[m[1]] = true
	}
	if len(seen) < 20 {
		t.Fatalf("only %d proxy_set_header names found in the module's server.inc; the template has moved", len(seen))
	}
	var unknown []string
	for h := range seen {
		if known[h] == "" {
			unknown = append(unknown, h)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		t.Errorf("the module's server.inc sets %s toward the daemon and this file names no forward-auth answer for it: if the daemon believes it, add it to faHeadersModuleOnly and clear it in the three shipped configurations",
			strings.Join(unknown, ", "))
	}
	// Each module-only header is one the module's configuration does set
	// (X-Original-JA4 aside, which nothing sets): a name retired there is
	// retired here.
	for _, h := range faHeadersModuleOnly {
		if h != "X-Original-JA4" && !seen[h] {
			t.Errorf("faHeadersModuleOnly names %s, which the module's server.inc no longer sets", h)
		}
	}
}

// faFile reads a file of the repository, by its path from the root.
func faFile(t *testing.T, rel string) string {
	t.Helper()
	_, self, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(self), "..", "..", "..", rel))
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(raw)
}

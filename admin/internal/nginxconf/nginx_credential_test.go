package nginxconf

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// madeUpQuestion is what a client writes itself where nginx asks the daemon
// about a credential.
const madeUpQuestion = "X-Unmask-Credential: signed,token\r\n"

// credentialWait is how long one answer may take.
const credentialWait = 10 * time.Second

// caseHeader numbers a request, for what the daemon and the site were asked
// for because of it.
const caseHeader = "X-Case"

// askedFor is what a server was asked for, by the number of the request.
type askedFor struct {
	mu   sync.Mutex
	said map[string][]string
}

func (a *askedFor) add(r *http.Request, line string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.said == nil {
		a.said = map[string][]string{}
	}
	a.said[r.Header.Get(caseHeader)] = append(a.said[r.Header.Get(caseHeader)], line)
}

func (a *askedFor) take(n string) []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	said := a.said[n]
	delete(a.said, n)
	return said
}

// vouchingDaemon stands in for the admin daemon.  It refuses a visitor the way
// a challenge does, says by its answer which of its pages was asked for, and
// where nginx asks it to, vouches for a credential that says "good" -- if it
// vouches at all, which the daemon does not on a host whose nginx is given
// nothing of the two features (CredentialsOff).
type vouchingDaemon struct {
	*httptest.Server
	asked askedFor
}

func newVouchingDaemon(t *testing.T, vouches bool) *vouchingDaemon {
	t.Helper()
	d := &vouchingDaemon{}
	d.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		line := fmt.Sprintf("%s %s for %s", r.Method, r.URL.Path, r.Header.Get("X-Original-URI"))
		if vouches && vouch(w, r) {
			d.asked.add(r, line+", vouched")
			return
		}
		d.asked.add(r, line)
		w.WriteHeader(http.StatusForbidden)
		_, _ = fmt.Fprintf(w, "DAEMON %s %q\n", r.Method, r.URL.Path)
	}))
	t.Cleanup(d.Close)
	return d
}

func (d *vouchingDaemon) port() int { return d.Listener.Addr().(*net.TCPAddr).Port }

// newSeenSite is the site behind nginx: it answers with what it was asked for,
// and writes that down.  /sso is its single sign-on.
func newSeenSite(t *testing.T) (address string, seen *askedFor) {
	t.Helper()
	seen = &askedFor{}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		// The path in its short form: nginx passes the address on as it was
		// sent only to the location the request came to first, and in that
		// form after any redirect within.
		line := fmt.Sprintf("%s %q %q, %d bytes", r.Method, path.Clean(r.URL.Path), r.URL.RawQuery, n)
		seen.add(r, line)
		if r.URL.Path == "/sso" {
			if c, err := r.Cookie("sso"); err != nil || c.Value != "1" {
				w.WriteHeader(http.StatusUnauthorized)
			}
			return
		}
		_, _ = fmt.Fprintf(w, "SITE %s\n", line)
	}))
	t.Cleanup(s.Close)
	return s.Listener.Addr().String(), seen
}

// credentialSites: the ways a site's own configuration can stand around
// unmask's two lines.  SERVER is server.inc's line, GATE protect.inc's -- in the
// server block, in every location, or in neither -- and every other line is the
// site's.  missing is its error_page for a 404, where that is not a page of its
// own (/missing).
var credentialSites = []struct{ name, server, missing string }{
	{"no rule of its own", "SERVER GATE", ""},
	{"rules below both", "SERVER GATE RULES", ""},
	{"rules between the two", "SERVER RULES GATE", ""},
	{"rules above both", "RULES SERVER GATE", ""},
	{"the gate over a part of the site", `SERVER if ($uri !~ "^/(members|closed|page|app|front)") { break; } GATE RULES`, ""},
	{"a flag set above and read below", `set $who ""; if ($uri ~ "^/members/") { set $who guest; } if ($cookie_auth != "") { set $who ""; } SERVER GATE if ($who = guest) { rewrite ^ /login last; }`, ""},
	{"a rewrite above that matches its own result", `rewrite ^/up/(.*)$ /page/up/$1; SERVER GATE rewrite ^/page/up/up/ /closed last;`, ""},
	{"unmask's two lines the other way round", "GATE SERVER RULES", ""},
	{"a copy of every request", "mirror /copy; SERVER GATE RULES", ""},
	{"single sign-on", "auth_request /sso; SERVER GATE RULES", ""},
	{"a password for the site, none for a part", `auth_basic "x"; auth_basic_user_file /dev/null; SERVER GATE`, ""},
	{"closed to the address, open in a part", "deny 127.0.0.1; SERVER GATE", ""},
	{"what a site says of its own backend", "proxy_ignore_headers X-Accel-Redirect Set-Cookie; proxy_intercept_errors on; proxy_request_buffering off; proxy_buffering off; SERVER GATE RULES", ""},
	{"what is not there is the application's", "SERVER GATE RULES", "= @app"},
	{"what is not there is the application's, by a rule", "SERVER GATE", "= /front.php?missing"},
}

// credentialRules: a site's refusal, its door to a part of it, and an address it
// has given up.
const credentialRules = `
        if ($request_uri ~ "^/closed") { return 403 "SITE REFUSES"; }
        if ($cookie_auth = "") { rewrite ^/members/ /login last; }
        rewrite ^/deeper/(.*)$ /page/deeper/deeper/$1;
        rewrite ^/moved/(.*)$ /page/$1 permanent;
`

// credentialLocations: where a request can end, with HERE for protect.inc's line
// where it stands in the locations.
const credentialLocations = `
        error_page 404 MISSING;
        location /          { HERE proxy_pass http://BACKEND; }
        location = /login   { HERE proxy_pass http://BACKEND; }
        location = /missing { internal; HERE proxy_pass http://BACKEND; }
        location /inner/    { internal; HERE proxy_pass http://BACKEND; }
        location /files/    { internal; HERE alias DIR/pages/; }
        location /none/     { HERE return 404; }
        location /open/     { proxy_pass http://BACKEND; }
        location /named/    { HERE try_files /__none__ @app; }
        location @app       { NAMED proxy_pass http://BACKEND; }
        location /app/      { HERE try_files /__none__ /front.php?q=$uri&$args; }
        location /bare/     { try_files /__none__ /front.php?q=$uri&$args; }
        location = /front.php { HERE proxy_pass http://BACKEND; }
        location /pages/    { HERE root DIR; index none.html index.html; }
        location /cut/      { HERE rewrite ^/cut/(.*)$ /inner/$1 break; proxy_pass http://BACKEND; }
        location /on/       { HERE rewrite ^/on/(.*)$ /inner/$1 last; }
        location ~ ^/re/(?<rest>.+)$ { HERE proxy_pass http://BACKEND/deep/$rest$is_args$args; }
        location /own/      { allow all; auth_basic off; auth_request off; HERE proxy_pass http://BACKEND; }
        location = /copy    { internal; return 204; }
        location = /sso     { internal; auth_request off; allow all; auth_basic off; proxy_pass http://BACKEND; proxy_pass_request_body off; proxy_set_header Content-Length ""; }
`

// credentialTargets: what is asked for at each of them.
var credentialTargets = []string{
	"/page?x=1&y=%26", "/", "/caf%C3%A9/a%3Fb?x=1", "/a%0Ab?x", "/a//b/./c/../d", "/a;b=c,d'e", "/%252e%252e/a", "/page?",
	"/closed", "/closed/a?x=1", "/members/a?x=1", "/%6Dembers/a", "//members//a", "/deeper/a", "/moved/a", "/up/up/a", "/up/a",
	"/inner/a", "/files/index.html", "/missing", "/none/a", "/open/a?x=1", "/named/a?x=1", "/app/a?x=1", "/app/a%3Fq=/inner/b", "/bare/a?x=1", "/front.php?x=1",
	"/pages/", "/pages/a.html", "/pages/none", "/cut/a?x=1", "/on/a?x=1", "/re/a/b?x=1", "/own/a", "/sso",
	"/unmask/challenge/", "/unmask/challenge/?_orig=/inner/a", "/unmask/_rl/inner/a", "/unmask/_deny/inner/a", "/unmask/_ban/a", "/unmask/api/verify", "/unmask/api/check", "/unmask/admin/", "/unmask/admin/a?x=1",
	"/_unmask/a", "/_unmask/_signed_route/inner/a", "/_unmask/_signed_verify", "/unmask/../inner/a", "/unmask%2F..%2Finner/a",
}

// behindErrorPage: those among them a site has no answer to but its error page
// for a 404.  Where the gate has not stopped the request before that, it does
// so on the way there -- and nginx follows one error page for a request, so
// the ones unmask sends a request back by are not followed any more.
var behindErrorPage = []string{"/inner/a", "/files/index.html", "/missing", "/none/a", "/sso", "/unmask/../inner/a", "/unmask%2F..%2Finner/a"}

// credentialPlaces: every site stands three times, by where protect.inc is.
var credentialPlaces = []string{"without unmask", "protect.inc in the server block", "protect.inc in the locations"}

// withMirror reports whether an nginx can send a copy of a request elsewhere.
// It can from 1.13.4.
func withMirror(t *testing.T, bin string) bool {
	t.Helper()
	out, err := exec.Command(bin, "-v").CombinedOutput()
	if err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, out)
	}
	var major, minor, patch int
	if _, err := fmt.Sscanf(string(out[bytes.LastIndexByte(out, '/')+1:]), "%d.%d.%d", &major, &minor, &patch); err != nil {
		t.Fatalf("%s -v: %v\n%s", bin, err, out)
	}
	return major*1_000_000+minor*1_000+patch >= 1_013_004
}

// credentialServers starts one nginx with every site in each of those places, and
// returns their ports, by site and place.
func credentialServers(t *testing.T, bin, mod, yaml, backend string, daemonPort int) (ports [][3]int, dir string) {
	t.Helper()
	list, mirrors := freePorts(t, 3*len(credentialSites)+1), withMirror(t, bin)
	var more strings.Builder
	more.WriteString("    }\n")
	for i, site := range credentialSites {
		var at [3]int
		copy(at[:], list[3*i:])
		ports = append(ports, at)
		for place, p := range at {
			lines := strings.ReplaceAll(site.server, "RULES", credentialRules)
			if !mirrors {
				lines = strings.ReplaceAll(lines, "mirror /copy;", "")
			}
			lines = strings.ReplaceAll(lines, "SERVER", []string{"", "include DIR/server.inc;", "include DIR/server.inc;"}[place])
			lines = strings.ReplaceAll(lines, "GATE", []string{"", "include DIR/protect.inc;", ""}[place])
			// With the error_page once more: in the classic flow protect.inc has
			// one of its own, and a location with one takes none from above.
			locations := strings.ReplaceAll(credentialLocations, "HERE", []string{"", "", "include DIR/protect.inc; error_page 404 MISSING;"}[place])
			missing, named := "/missing", ""
			if site.missing != "" {
				missing = site.missing
				named = []string{"", "", "include DIR/protect.inc;"}[place]
			}
			locations = strings.ReplaceAll(strings.ReplaceAll(locations, "NAMED", named), "MISSING", missing)
			fmt.Fprintf(&more, "    server {\n        listen 127.0.0.1:%d;\n        server_name test.local;\n        port_in_redirect off;\n        %s\n%s    }\n", p, lines, strings.ReplaceAll(locations, "BACKEND", backend))
		}
	}
	// nginxBeforeDaemon closes the server its own lines began.
	fmt.Fprintf(&more, "    server {\n        listen 127.0.0.1:%d;\n", list[len(list)-1])
	_, dir = nginxBeforeDaemon(t, bin, mod, yaml, more.String(), daemonPort)
	if err := os.MkdirAll(filepath.Join(dir, "pages"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"index.html": "INDEX", "a.html": "PAGE A"} {
		if err := os.WriteFile(filepath.Join(dir, "pages", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return ports, dir
}

// credentialAsk sends one request and returns all that came of it: the answer
// (its status, what it said of where to go and what to keep, its body) with what
// the site was asked for, and what the daemon was asked for.
type credentialAsk struct {
	last   atomic.Int64
	seen   *askedFor
	daemon *vouchingDaemon
}

func (c *credentialAsk) send(port int, method, target, hdr string) (answer, daemon string) {
	n := strconv.FormatInt(c.last.Add(1), 10)
	conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(port), 5*time.Second)
	if err != nil {
		return "no connection: " + err.Error(), n
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(credentialWait))
	body := ""
	if method == "POST" {
		// More than nginx keeps in memory.
		body = "name=" + strings.Repeat("a", 20<<10)
	}
	_, _ = fmt.Fprintf(conn, "%s %s HTTP/1.0\r\nHost: test.local\r\nUser-Agent: SomeAgent/1.0\r\n%s: %s\r\n%sContent-Length: %d\r\n\r\n%s", method, target, caseHeader, n, hdr, len(body), body)
	raw, _ := io.ReadAll(conn)
	head, rest, ok := bytes.Cut(raw, []byte("\r\n\r\n"))
	if !ok || len(head) < len("HTTP/1.1 200") {
		return fmt.Sprintf("no answer: %.200q", raw), n
	}
	answer = string(head[len("HTTP/1.1 "):len("HTTP/1.1 200")])
	for _, line := range strings.Split(string(head), "\r\n")[1:] {
		name, value, _ := strings.Cut(line, ": ")
		switch strings.ToLower(name) {
		case "location", "www-authenticate", "set-cookie", "cache-control", "expires", "x-accel-redirect":
			answer += " [" + strings.ToLower(name) + ": " + value + "]"
		}
	}
	page := strings.TrimSpace(string(rest))
	if strings.HasPrefix(page, "<html>") {
		page = "nginx's own page"
	}
	return answer + " " + page + " | " + strings.Join(c.seen.take(n), "; "), strings.Join(c.daemon.asked.take(n), "; ")
}

// A credentialCase is one address asked for at one site.
type credentialCase struct {
	site, place    int
	method, target string
}

// credentialCases: every address at every site in both places, or at the sites
// named.
func credentialCases(method string, sites ...string) (cases []credentialCase) {
	for i, site := range credentialSites {
		if len(sites) > 0 && !slices.Contains(sites, site.name) {
			continue
		}
		for place := 1; place < len(credentialPlaces); place++ {
			for _, target := range credentialTargets {
				cases = append(cases, credentialCase{i, place, method, target})
			}
		}
	}
	return cases
}

// eachCredentialCase runs one function over the cases, several at a time, and
// reports what it finds wrong, in order.
func eachCredentialCase(t *testing.T, cases []credentialCase, one func(credentialCase) []string) {
	t.Helper()
	const most = 25
	wrong := make([][]string, len(cases))
	var next, late atomic.Int64
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			// Not much further where nginx leaves requests without an answer:
			// each of them takes its time.
			for n := int(next.Add(1)) - 1; n < len(cases) && late.Load() < 12; n = int(next.Add(1)) - 1 {
				began := time.Now()
				wrong[n] = one(cases[n])
				if time.Since(began) > credentialWait {
					late.Add(1)
				}
			}
		})
	}
	wg.Wait()
	if late.Load() > 0 {
		t.Errorf("%d requests went without an answer; not every case was asked", late.Load())
	}
	total, bySite := 0, map[string]int{}
	for n, lines := range wrong {
		at := credentialSites[cases[n].site].name + ", " + credentialPlaces[cases[n].place]
		for _, line := range lines {
			if total++; total <= most {
				t.Errorf("%s: %s %s %s", at, cases[n].method, cases[n].target, line)
			}
			bySite[at]++
		}
	}
	if total > most {
		var where []string
		for at, n := range bySite {
			where = append(where, fmt.Sprintf("%6d  %s", n, at))
		}
		sort.Strings(where)
		t.Errorf("%d in all:\n%s", total, strings.Join(where, "\n"))
	}
}

// TestNginxTakesACredentialForWhatItIs: a request with a signature (Web Bot
// Auth) or a token (Privacy Pass), beside a site's own rules.
//
//   - One that is made up is worth nothing: whatever is asked for, the answer,
//     what the site was asked for and what the daemon was asked for are those of
//     the same request without the header.
//   - One the daemon vouches for is worth a pass, and no more than one: the
//     answer and what the site was asked for are those of a visitor with a pass.
//     A signature is worth more in one place, where unmask refuses the request
//     and a pass is no help: the answer is the site's own.  Both are worth less
//     in two.  A request the gate stops behind a site's own "error_page 404 =
//     @app" ends in nginx's bare 403, since what it asked for may be a location
//     the site keeps shut; and about one that a rewrite above server.inc has
//     sent past it ("last"), the daemon is not asked.
//   - And a pass opens nothing the site itself keeps shut: with one the site
//     answers as it does without unmask.
//
// So no such header is a way past a rule of the site's, nor into a location
// nginx keeps for itself ("internal"), wherever unmask's two lines stand.
//
// Skipped unless UNMASK_TEST_NGINX and UNMASK_TEST_NGINX_MODULE are set:
// `make test-nginx-accepts` sets both.
func TestNginxTakesACredentialForWhatItIs(t *testing.T) {
	bin, mod, flows := nginxFlows(t)
	was := withAuthRequest
	withAuthRequest = func() bool { return true }
	t.Cleanup(func() { withAuthRequest = was })
	pass := "Cookie: _bv=" + mintPowPass(t, "0123456789abcdef0123456789abcdef", "127.0.0.1", "test.local", time.Now().Unix()) + "\r\n"
	// No limit on how often: everything here comes from one address.
	const always = "  advanced_enabled: true\n  web_bot_auth:\n    enabled: true\n  privacy_pass:\n    enabled: true\n" +
		"rate_limit:\n  default: {requests_per_min: 600000, burst: 100000}\n  reuse: {disabled: true}\n"
	for _, flow := range flows {
		for gate, global := range map[string]string{
			"challenges": "global: {known_browser_action: pow_only, unknown_ua_action: pow_only}\n",
			"refuses":    "global: {known_browser_action: pow_only, unknown_ua_action: deny}\n",
		} {
			t.Run("rate_compose_mode="+flow+", unmask "+gate, func(t *testing.T) {
				d := newVouchingDaemon(t, flow == "always")
				backend, seen := newSeenSite(t)
				ports, dir := credentialServers(t, bin, mod, "  rate_compose_mode: "+flow+"\n"+always+global, backend, d.port())
				c := &credentialAsk{seen: seen, daemon: d}
				serverInc, err := os.ReadFile(filepath.Join(dir, "server.inc"))
				if err != nil {
					t.Fatal(err)
				}
				// The classic flow has the gate in the rewrite phase, ahead of
				// what the site's own configuration says: no credential is
				// taken there.
				offered := bytes.Contains(serverInc, []byte("@unmask_vouched_signed"))
				if offered != (flow == "always") {
					t.Fatalf("server.inc takes a credential: %v, want %v", offered, flow == "always")
				}
				cases := append(credentialCases("GET"), credentialCases("POST", "no rule of its own", "what a site says of its own backend", "a copy of every request")...)
				cases = append(cases, credentialCases("HEAD", "rules below both")...)
				if !offered || gate == "refuses" {
					cases = credentialCases("GET", "rules below both", "rules between the two", "single sign-on")
				}
				var vouched atomic.Int64
				eachCredentialCase(t, cases, func(k credentialCase) (wrong []string) {
					at := ports[k.site][k.place]
					none, asked := c.send(at, k.method, k.target, "")
					for _, hdr := range []string{badSignature, badToken, madeUpQuestion + badSignature + badToken} {
						got, again := c.send(at, k.method, k.target, hdr)
						if got != none {
							wrong = append(wrong, fmt.Sprintf("with %.45q:\n     answered %q\n without it %q", hdr, got, none))
						}
						if again != asked {
							wrong = append(wrong, fmt.Sprintf("with %.45q: the daemon was asked %q, without it %q", hdr, again, asked))
						}
					}
					plain, _ := c.send(ports[k.site][0], k.method, k.target, "")
					held, heldAsked := c.send(at, k.method, k.target, pass)
					own := strings.Contains(k.target, "unmask")
					if gate == "challenges" && !own && held != plain {
						wrong = append(wrong, fmt.Sprintf("with a pass:\n     answered %q\n without unmask %q", held, plain))
					}
					for _, hdr := range []string{goodSignature, goodToken, madeUpQuestion + goodSignature + badToken} {
						want, by := none, "without it"
						// Where the daemon's page cannot be shown -- the site
						// closes unmask's own addresses as well -- there is
						// nobody to ask.
						if offered && asked != "" {
							site := credentialSites[k.site]
							switch {
							case site.missing == "= @app" && slices.Contains(behindErrorPage, k.target):
								want, by = "403 nginx's own page | ", "and expected"
							case site.name == "rules above both" && k.place == 2 && strings.Contains(held, "/login") && k.target != "/login":
								// Not asked: as without it.
							case gate == "challenges":
								want, by = held, "with a pass"
							case own:
								continue
							case hdr != goodToken:
								want, by = plain, "without unmask"
							}
						}
						got, again := c.send(at, k.method, k.target, hdr)
						if got != want {
							wrong = append(wrong, fmt.Sprintf("with %.45q, which the daemon vouches for:\n     answered %q\n %s %q", hdr, got, by, want))
						}
						n := strings.Count(again, ", vouched")
						vouched.Add(int64(n))
						if n > 1 {
							wrong = append(wrong, fmt.Sprintf("with %.45q: the daemon was asked %q (with a pass %q), want one question", hdr, again, heldAsked))
						}
					}
					return wrong
				})
				if offered && vouched.Load() == 0 {
					t.Error("the daemon was never asked to vouch for anything: nothing was tested")
				}
				if gate == "refuses" {
					return
				}
				// Nobody to ask: a credential is worth neither more nor less
				// than none at all.
				d.Close()
				cases = slices.DeleteFunc(cases, func(k credentialCase) bool { return k.method != "GET" })
				eachCredentialCase(t, cases, func(k credentialCase) (wrong []string) {
					none, _ := c.send(ports[k.site][k.place], k.method, k.target, "")
					for _, hdr := range []string{badToken, goodSignature} {
						if got, _ := c.send(ports[k.site][k.place], k.method, k.target, hdr); got != none {
							wrong = append(wrong, fmt.Sprintf("with %.45q, the daemon down:\n     answered %q\n without it %q", hdr, got, none))
						}
					}
					return wrong
				})
				if log, _ := os.ReadFile(filepath.Join(dir, "error.log")); bytes.Contains(log, []byte("uninitialized")) || bytes.Contains(log, []byte("cycle while")) {
					t.Errorf("nginx's error log:\n%.2000s", log)
				}
			})
		}
	}
}

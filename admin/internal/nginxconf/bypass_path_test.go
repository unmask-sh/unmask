// Tests for bypass-path Pattern conventions and the renderer split.
//
// Convention: BypassPathRule.Pattern is a path-anchored PCRE regex
// (e.g., `^/api/`) evaluated against `$uri` (the normalized path) directly.  No host
// concatenation, no anchor stripping.  Per-host rules are emitted as
// separate path-only maps + a host dispatcher (see splitBypassPathsForRender).
package nginxconf

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// TestPresetPatternsArePathAnchored ensures every shipped preset stores its
// pattern as a path-anchored regex (= leading `^/`).  Patterns that drop the
// anchor would unintentionally match any URI containing the substring
// (= `/healthz` would match `/foo/healthz/bar`).
func TestPresetPatternsArePathAnchored(t *testing.T) {
	for _, g := range BypassPathPresetGroups {
		for _, r := range g.Rules {
			if r.Pattern == "" {
				t.Errorf("preset %s has empty pattern", g.ID)
				continue
			}
			if !strings.HasPrefix(r.Pattern, "^") {
				t.Errorf("preset %s pattern %q is not path-anchored (= add leading ^)", g.ID, r.Pattern)
			}
			// Quick sanity: the regex must compile.
			if _, err := regexp.Compile("(?i)" + r.Pattern); err != nil {
				t.Errorf("preset %s pattern %q does not compile: %v", g.ID, r.Pattern, err)
			}
		}
	}
}

// TestPresetPatternsMatchRealisticURIs sanity-checks each preset against the
// kind of URI it claims to cover.  Guards against typos like `/healtz$`.
func TestPresetPatternsMatchRealisticURIs(t *testing.T) {
	cases := []struct {
		presetID string
		uri      string
		want     bool
	}{
		{"static-assets", "/static/css/site.css", true},
		{"static-assets", "/assets/logo.png", true},
		{"static-assets", "/favicon.ico", true},
		{"static-assets", "/robots.txt", true},
		{"static-assets", "/sitemap.xml", true},
		// The sitemaps a sitemap index names, as sites and the common CMS
		// plugins write them.
		{"static-assets", "/sitemap-2026.xml", true},
		{"static-assets", "/sitemap_index.xml", true},
		{"static-assets", "/sitemap1.xml.gz", true},
		{"static-assets", "/wp-sitemap-posts-post-1.xml", true},
		{"static-assets", "/post-sitemap.xml", true},
		{"static-assets", "/news-sitemap.xml", true},
		{"static-assets", "/sitemap", false},           // an HTML sitemap page
		{"static-assets", "/sitemap.xml/extra", false}, // nothing below it
		{"static-assets", "/blog/sitemap.xml", false},  // top level only
		{"static-assets", "/sitemap.xml.bak", false},   // .xml or .xml.gz, nothing after
		{"static-assets", "/sitemap.php", false},       // a script is not a sitemap file
		{"static-assets", "/sitemapxml", false},        // the dot is a dot
		// The runs around "sitemap" are bounded (see the preset's comment).
		{"static-assets", "/" + strings.Repeat("a", 64) + "sitemap" + strings.Repeat("b", 64) + ".xml", true},
		{"static-assets", "/" + strings.Repeat("a", 65) + "sitemap.xml", false},
		{"static-assets", "/sitemap" + strings.Repeat("b", 65) + ".xml", false},
		{"static-assets", "/llms.txt", true},
		{"static-assets", "/llms-full.txt", true},
		{"static-assets", "/llms.txt.php", false},
		{"static-assets", "/docs/llms.txt", false},     // top level only
		{"static-assets", "/admin/static.html", false}, // not at start
		{"well-known", "/.well-known/acme-challenge/abc", true},
		{"health", "/healthz", true},
		{"health", "/api/health", true},
		{"health", "/healthcheck", false}, // anchor + $ on /healthz$
		{"api-paths", "/api/users", true},
		{"api-paths", "/v1/orders", true},
		{"api-paths", "/v2/items", true},
		{"api-paths", "/graphql", true},
		{"api-paths", "/foo/api/users", false}, // anchor blocks mid-URI hits
		{"git-http", "/alice/tool.git/info/refs?service=git-upload-pack", true},
		{"git-http", "/alice/tool/info/refs?service=git-receive-pack", true},
		{"git-http", "/alice/tool.git/git-upload-pack", true},
		{"git-http", "/alice/tool.git/git-receive-pack", true},
		{"git-http", "/alice/tool.git/info/lfs/objects/batch", true},
		{"git-http", "/alice/tool", false},                              // the repository's web page stays challenged
		{"git-http", "/alice/tool/src/branch/main/info/refs.md", false}, // a file that merely mentions the name
		{"git-http", "/search?q=/info/refs", false},                     // the name in a query string
	}
	for _, c := range cases {
		hit := false
		for _, g := range BypassPathPresetGroups {
			if g.ID != c.presetID {
				continue
			}
			for _, r := range g.Rules {
				re := regexp.MustCompile("(?i)" + r.Pattern)
				if re.MatchString(c.uri) {
					hit = true
					break
				}
			}
		}
		if hit != c.want {
			t.Errorf("preset %s vs URI %q: got %v want %v", c.presetID, c.uri, hit, c.want)
		}
	}
}

// TestSplitBypassPathsForRender_GlobalOnly: empty Site goes to globals.
func TestSplitBypassPathsForRender_GlobalOnly(t *testing.T) {
	rules := []BypassPathRule{
		{Pattern: `^/api/`},
		{Pattern: `^/static/`},
	}
	globals, perHost := splitBypassPathsForRender(rules)
	if got := len(globals); got != 2 {
		t.Errorf("globals: got %d want 2 (%v)", got, globals)
	}
	if got := len(perHost); got != 0 {
		t.Errorf("perHost: got %d want 0 (%v)", got, perHost)
	}
	if globals[0] != `^/api/` || globals[1] != `^/static/` {
		t.Errorf("global patterns preserved as-is; got %v", globals)
	}
}

// TestSplitBypassPathsForRender_PerHost: non-empty Site groups by host.
func TestSplitBypassPathsForRender_PerHost(t *testing.T) {
	rules := []BypassPathRule{
		{Pattern: `^/api/`},                            // global
		{Pattern: `^/admin/`, Site: "shop.example"},    // per-host
		{Pattern: `^/internal/`, Site: "shop.example"}, // per-host (same host)
		{Pattern: `^/secret/`, Site: "example.com"},    // per-host (different host)
	}
	globals, perHost := splitBypassPathsForRender(rules)
	if len(globals) != 1 || globals[0] != `^/api/` {
		t.Errorf("globals: got %v want [^/api/]", globals)
	}
	if len(perHost) != 2 {
		t.Fatalf("perHost groups: got %d want 2 (%+v)", len(perHost), perHost)
	}
	// Sorted by host -> example.com first, shop.example second.
	if perHost[0].Host != "example.com" {
		t.Errorf("perHost[0].Host: got %q want example.com", perHost[0].Host)
	}
	if perHost[0].VarName != "example_com" {
		t.Errorf("perHost[0].VarName: got %q want example_com", perHost[0].VarName)
	}
	if len(perHost[0].Patterns) != 1 || perHost[0].Patterns[0] != `^/secret/` {
		t.Errorf("perHost[0].Patterns: got %v want [^/secret/]", perHost[0].Patterns)
	}
	if perHost[1].Host != "shop.example" || perHost[1].VarName != "shop_example" {
		t.Errorf("perHost[1]: got %+v want host=shop.example varname=shop_example", perHost[1])
	}
	if len(perHost[1].Patterns) != 2 {
		t.Errorf("perHost[1].Patterns: got %d want 2 (%v)", len(perHost[1].Patterns), perHost[1].Patterns)
	}
}

// TestHostToNginxVarSegment covers the sanitizer used to derive nginx
// variable names from host strings.  Dots / hyphens / colons turn into `_`.
func TestHostToNginxVarSegment(t *testing.T) {
	cases := []struct{ in, want string }{
		{"shop.example", "shop_example"},
		{"web-jp.example.com", "web_jp_example_com"},
		{"", "default"},
		{"plain", "plain"},
		{"a1b2c3", "a1b2c3"},
		// IPv6 brackets / colons normalize too.
		{"[2001:db8::1]", "_2001_db8__1_"},
	}
	for _, c := range cases {
		if got := hostToNginxVarSegment(c.in); got != c.want {
			t.Errorf("hostToNginxVarSegment(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// TestRenderedMapRegexNaturalForm proves the rendered nginx map entry --
// `~^/api/` against a `$uri` input -- matches normally.  Guards
// against any future refactor that re-introduces a host concatenation.
func TestRenderedMapRegexNaturalForm(t *testing.T) {
	cases := []struct {
		pattern string
		uri     string
		want    bool
	}{
		{`^/api/`, "/api/speedtest/record", true},
		{`^/api/`, "/wp-login.php", false},
		{`^/healthz$`, "/healthz", true},
		{`^/healthz$`, "/healthz/extra", false},
		{`^/favicon\.ico$`, "/favicon.ico", true},
	}
	for _, c := range cases {
		// Mimic what nginx PCRE sees from `"~<pattern>"` directives.
		re := regexp.MustCompile(c.pattern)
		if got := re.MatchString(c.uri); got != c.want {
			t.Errorf("pattern %q vs uri %q: got %v want %v", c.pattern, c.uri, got, c.want)
		}
	}
}

// Hosts that fold to one fragment are told apart by a number, and every other
// host keeps the name it has: the file does not change for an install that has
// no such pair.
func TestHostVarNames(t *testing.T) {
	got := hostVarNames([]string{"shop.example.com", "a.b.example", "a-b.example", "a.b.example.2", "A.b.example", "a.b.example"})
	want := map[string]string{
		"shop.example.com": "shop_example_com",
		"A.b.example":      "A_b_example",
		"a-b.example":      "a_b_example_2",
		"a.b.example":      "a_b_example_3",
		"a.b.example.2":    "a_b_example_2_2",
	}
	if !maps.Equal(got, want) {
		t.Errorf("hostVarNames = %v, want %v", got, want)
	}
	if got := hostVarNames(nil); len(got) != 0 {
		t.Errorf("no hosts: %v", got)
	}
}

// A vhost may name a site's zone in a limit_req of its own: a zone keeps its
// name whatever other sites are called, and of two with the whole name in
// common the later one gets a number that is nobody's.
func TestZoneNames(t *testing.T) {
	got := zoneNames([]settings.RateZone{
		{Name: "api", Site: "a-b.example"},
		{Name: "login", Site: "a.b.example"},
		{Name: "api", Site: "a.b.example"},
		{Name: " api ", Site: "a.b.example"}, // the row twice
		{Name: "api", Site: "a-b-example-2"},
		{Name: "api", Site: "off.example", Disabled: true},
		{Name: "api"},
		{Name: "api"},
		{Name: "default_zone"},
		{Name: ""},
	}, "default_zone")
	want := []string{"a_b_example__api", "a_b_example__login", "a_b_example_3__api", "", "a_b_example_2__api", "", "api", "", "", ""}
	if !slices.Equal(got, want) {
		t.Errorf("zoneNames = %q, want %q", got, want)
	}
}

// Bypass paths (= per-path total opt-out from all unmask checks).
//
// Scope: matched requests are excluded from JA4 verdict / honeypot /
// protected paths / rate limit, every check.  Useful for "let static / api
// paths pass through on an unmask-protected site."
//
// Per-site restriction: each rule has a site column.  Empty = all sites.
// Non-empty = only hits when $host equals that value.
//
// Render layout (= http.conf.tmpl): patterns are evaluated against
// `$unmask_path` (the normalized path the request arrived with), never a `$host:$uri` concatenation, so a
// natural `^/api/` regex keeps its "start of path" meaning.  Per-site rules
// are emitted as one extra path-only map per unique host plus a host
// dispatcher map that selects the right per-host result.
//
// Methods: a path the operator lists passes whatever the method -- an API
// takes its POSTs -- unless the row says GET, HEAD and OPTIONS only
// (settings.BypassPath.SafeMethodsOnly), the choice for a path that is only
// ever fetched: a feed, a text file.  The default-on presets name files of
// that kind (robots.txt, a favicon, an ACME token, a health check), so they
// pass GET, HEAD and OPTIONS only; anything else on them is judged like any
// other request.  Without that, a POST to /robots.txt passed unjudged, and on
// a site that hands every path it has no file for to one script (a PHP front
// controller), the body reached that script's request parser: the exemption
// decided for /robots.txt still holds after try_files moves the request to
// /index.php, because nginx keeps a request's cached variables across an
// internal redirect.
package nginxconf

import (
	"fmt"
	"slices"
	"sort"
	"strings"
)

// BypassPathGroup: a group of bypass-path presets.  Same shape as the search-bots preset.
type BypassPathGroup struct {
	ID      string
	Label   string
	Rules   []BypassPathRule // {Pattern, Site}
	AddedIn string
	// UpdatedIn: the last release that changed the rules or the default,
	// shown as "updated vX" (v0.1.2 turned the machine-access presets on).
	UpdatedIn string
	// DefaultOn: the preset's factory state when the operator has recorded no
	// choice for it (= its ID is in neither EnabledPresets nor DisabledPresets).
	// ON is reserved for presets where staying OFF silently breaks machine
	// access (ACME renewal, robots.txt / SEO, health checks, browser metadata);
	// anything that could plausibly be a protection target (API paths) stays
	// OFF.  Every future preset declares its own default here — the config only
	// stores deviations, so a new preset's default reaches existing installs
	// too.
	DefaultOn bool
	// SafeMethodsOnly: the group's paths pass GET, HEAD and OPTIONS only --
	// the methods that fetch rather than send; another method on them is
	// judged as usual.  OPTIONS stays, for a CORS preflight; no server parses
	// a request body for any of the three.  Set on the presets for files
	// that are only ever fetched; an API or Git preset takes POSTs and leaves
	// it false.
	SafeMethodsOnly bool
}

// BypassPathRule: a single entry.  Empty Site = all sites.
//
// Pattern convention: a **path-anchored** PCRE regex evaluated against
// `$unmask_path` (= just the normalized path, NOT host:uri).  Operators write
// `^/api/` as they would for any path-matching regex; the nginx render in
// http.conf.tmpl feeds the pattern into a `map $unmask_path ...` directive (=
// per-site rules go through a host dispatcher map; pattern itself never
// carries host info).
//
// Empty Site selects the rule for the global path map; non-empty Site
// routes the rule into the per-host map for that exact host string.
type BypassPathRule struct {
	Pattern string // path-anchored PCRE (e.g., "^/api/", "/static/", "/foo$")
	Site    string // empty = global (= every host); else exact host match
	// SafeOnly: pass only GET, HEAD and OPTIONS -- a SafeMethodsOnly preset's
	// rule, or an operator's row set to them.  The render fills it.
	SafeOnly bool
}

// BypassPathPresetGroups: presets for typical bypass paths.  Each group
// declares its own factory default via DefaultOn (see the field docs);
// EffectiveBypassPathPresets resolves the operator's recorded deviations
// against those defaults.
var BypassPathPresetGroups = []BypassPathGroup{
	{
		ID:              "static-assets",
		DefaultOn:       true,      // robots.txt / sitemap.xml behind a challenge = SEO incident
		UpdatedIn:       "v0.1.57", // the sitemaps a sitemap index names, llms.txt
		SafeMethodsOnly: true,
		Label:           "Static assets (= /static/ /assets/ /favicon.ico /robots.txt /ads.txt /llms.txt, sitemaps etc.)",
		Rules: []BypassPathRule{
			{Pattern: `^/static/`},
			{Pattern: `^/assets/`},
			{Pattern: `^/favicon\.ico$`},
			{Pattern: `^/robots\.txt$`},
			// The sitemap and the ones a sitemap index names: a file at the
			// top level with "sitemap" in its name, .xml or .xml.gz
			// (/sitemap.xml, /sitemap-2026.xml, /sitemap_index.xml, and what
			// the common CMS plugins write: /wp-sitemap-posts-post-1.xml,
			// /post-sitemap.xml, /news-sitemap.xml).  With only /sitemap.xml
			// passed, a client that cannot run a challenge read the index and
			// could then be stopped on every sitemap it lists.
			//
			// The two runs around "sitemap" are bounded on purpose.  Written
			// with `*`, a path of "sitemap" repeated to the length nginx
			// accepts makes the matcher try every pair of positions, which
			// holds a worker for a hundred times as long as an ordinary
			// request -- and this map is asked on every request.  No
			// sitemap's name comes near 64 characters on either side.
			{Pattern: `^/[^/]{0,64}sitemap[^/]{0,64}\.xml(?:\.gz)?$`},
			// IAB ads ecosystem (= ad crawlers always fetch these).
			{Pattern: `^/ads\.txt$`},
			{Pattern: `^/app-ads\.txt$`},
			// Site / author metadata (= curious crawlers + browser extensions).
			{Pattern: `^/humans\.txt$`},
			// llms.txt (llmstxt.org): the site's own summary for language
			// models, and the long form many sites publish beside it.  What
			// reads it is mostly an assistant or a tool on someone's own
			// machine -- no published range, no way to run a challenge -- so
			// behind one the file a site wrote for them is never read.
			{Pattern: `^/llms\.txt$`},
			{Pattern: `^/llms-full\.txt$`},
		},
	},
	{
		ID:              "well-known",
		DefaultOn:       true,      // a challenged ACME HTTP-01 = failed cert renewal, noticed on expiry day
		UpdatedIn:       "v0.1.53", // GET / HEAD / OPTIONS only
		SafeMethodsOnly: true,
		Label:           "/.well-known/ (= ACME / OIDC discovery / security.txt etc.)",
		Rules: []BypassPathRule{
			{Pattern: `^/\.well-known/`},
		},
	},
	{
		ID:              "browser-metadata",
		DefaultOn:       true,      // browsers fetch these cookie-less without user action; a challenge page breaks them silently
		UpdatedIn:       "v0.1.65", // /site.webmanifest
		SafeMethodsOnly: true,
		Label:           "Browser metadata (= manifest / browserconfig / apple-touch-icon / service worker -- browsers fetch these without user action)",
		Rules: []BypassPathRule{
			// PWA manifests: the two names the specification's examples
			// have, and the one the favicon generators write.  A browser
			// reads the file without cookies, so a pass does not help it.
			{Pattern: `^/manifest\.json$`},
			{Pattern: `^/manifest\.webmanifest$`},
			{Pattern: `^/site\.webmanifest$`},
			// Microsoft IE / Edge tile config.
			{Pattern: `^/browserconfig\.xml$`},
			// iOS / iPadOS home-screen icons (= every size variant Safari probes).
			{Pattern: `^/apple-touch-icon(?:-\d+x\d+)?(?:-precomposed)?\.png$`},
			// Service workers -- /service-worker.js is the de-facto name,
			// /sw.js is the popular short alias.  Disable this preset and
			// add the path manually under bypass_paths.paths if your app
			// happens to occupy /sw.js for a different purpose.
			{Pattern: `^/service-worker\.js$`},
			{Pattern: `^/sw\.js$`},
		},
		AddedIn: "v0.1.0",
	},
	{
		ID:              "health",
		DefaultOn:       true,      // a challenged health check = LB marks the node unhealthy
		UpdatedIn:       "v0.1.53", // GET / HEAD / OPTIONS only
		SafeMethodsOnly: true,
		Label:           "Health checks (= /healthz / /readyz / /api/health)",
		Rules: []BypassPathRule{
			{Pattern: `^/healthz$`},
			{Pattern: `^/readyz$`},
			{Pattern: `^/api/health$`},
			{Pattern: `^/ping$`},
		},
	},
	{
		// DefaultOn stays false: APIs are a typical scraping target — silently
		// opening ^/api/ would un-protect the very thing many installs guard.
		ID:    "api-paths",
		Label: "API paths (= /api/ /v1/ /v2/ /graphql / etc. — assumes non-browser clients)",
		Rules: []BypassPathRule{
			{Pattern: `^/api/`},
			{Pattern: `^/v1/`},
			{Pattern: `^/v2/`},
			{Pattern: `^/graphql$`},
			{Pattern: `^/rpc/`},
		},
	},
	{
		// DefaultOn stays false: only a Git forge needs it.  The git client
		// cannot run a challenge, so behind unmask a clone over HTTPS fails
		// until these pass; the forge's web pages -- what crawlers take --
		// stay behind the challenge.  Patterns see $request_uri, query
		// included (= /owner/repo.git/info/refs?service=git-upload-pack).
		ID:    "git-http",
		Label: "Git over HTTP (= git clone / fetch / push and Git LFS on a Git forge — the git client cannot solve a challenge)",
		Rules: []BypassPathRule{
			// Smart HTTP: the ref advertisement, then the pack exchange.
			{Pattern: `^/[^?]+/info/refs(?:\?|$)`},
			{Pattern: `^/[^?]+/git-(?:upload|receive)-pack(?:\?|$)`},
			// Git LFS batch and transfer API.
			{Pattern: `^/[^?]+/info/lfs/`},
		},
		AddedIn: "v0.1.49",
	},
}

// EffectiveBypassPathPresets resolves which preset groups are active from the
// operator's recorded deviations.  A group is active when the operator
// explicitly enabled it (enabled list), or it is DefaultOn and not explicitly
// disabled (disabled list).  IDs unknown to the current build are ignored on
// both lists (they may belong to a newer / older version's presets).
//
// This is the single resolution point shared by the nginx renderer and the
// settings UI — the two must agree on what "enabled" means or the admin would
// lie about the conf it rendered.
//
// A preset is active from the release that ships it: there is no version gate
// here or in the callers (render / settings UI), so a preset added by an
// upgrade takes effect at its DefaultOn immediately.
func EffectiveBypassPathPresets(enabled, disabled []string) map[string]bool {
	on := map[string]bool{}
	en := map[string]bool{}
	dis := map[string]bool{}
	for _, id := range enabled {
		en[strings.TrimSpace(id)] = true
	}
	for _, id := range disabled {
		dis[strings.TrimSpace(id)] = true
	}
	for _, g := range BypassPathPresetGroups {
		on[g.ID] = en[g.ID] || (g.DefaultOn && !dis[g.ID])
	}
	return on
}

// BypassPathHostMaps describes the per-host bypass-path map that the
// http.conf.tmpl renders for a single host with non-empty Site rules.
// Patterns are the original path-anchored PCRE (= no anchor stripping).
// VarName is a sanitized identifier safe to embed in nginx variable names
// (= the rendered map sets `$<VarName>` from `$request_uri`).
type BypassPathHostMaps struct {
	Host     string   // exact host string (= goes into the dispatcher map key)
	VarName  string   // nginx-variable-safe identifier derived from Host
	Patterns []string // path-anchored regex list, evaluated against $request_uri
}

// splitBypassPathsForRender separates merged rules into:
//   - globals: patterns for rules with Site == "" (= apply to every host)
//   - perHost: one BypassPathHostMaps per unique non-empty Site
//
// Deterministic ordering: globals follow the input slice order (callers sort
// upstream); perHost groups are sorted by Host so the rendered map text is
// stable across runs.
func splitBypassPathsForRender(rules []BypassPathRule) (globals []string, perHost []BypassPathHostMaps) {
	byHost := map[string][]string{}
	hostOrder := []string{}
	for _, r := range rules {
		if r.Site == "" {
			globals = append(globals, r.Pattern)
			continue
		}
		if _, seen := byHost[r.Site]; !seen {
			hostOrder = append(hostOrder, r.Site)
		}
		byHost[r.Site] = append(byHost[r.Site], r.Pattern)
	}
	sort.Strings(hostOrder)
	names := hostVarNames(hostOrder)
	for _, host := range hostOrder {
		perHost = append(perHost, BypassPathHostMaps{
			Host:     host,
			VarName:  names[host],
			Patterns: byHost[host],
		})
	}
	return
}

// hostVarNames gives each host the fragment its maps are named with:
// hostToNginxVarSegment's, and a number behind it where another host has
// that one.  "a-b.example" and "a.b.example" fold to the same, and of two maps
// that define one variable nginx takes the second for both, without a word:
// one site ran on the rows of the other.
func hostVarNames(hosts []string) map[string]string {
	sorted := slices.Compact(slices.Sorted(slices.Values(hosts)))
	names, taken := make(map[string]string, len(sorted)), make(map[string]bool, len(sorted))
	for _, h := range sorted {
		name := hostToNginxVarSegment(h)
		// nginx reads a variable's name without regard to case.
		for n := 2; taken[strings.ToLower(name)]; n++ {
			name = fmt.Sprintf("%s_%d", hostToNginxVarSegment(h), n)
		}
		names[h], taken[strings.ToLower(name)] = name, true
	}
	return names
}

// hostToNginxVarSegment converts a hostname into a fragment safe for use
// inside an nginx variable name.  nginx accepts `[A-Za-z0-9_]` for variable
// names, so dots and hyphens are replaced with `_` (= "shop.example" ->
// "shop_example", "blog-edge.example" -> "blog_edge_example"): two hosts may
// come out the same, which is hostVarNames' to tell apart.  Empty input maps
// to "default" so the rendered identifier is always non-empty.
func hostToNginxVarSegment(host string) string {
	if host == "" {
		return "default"
	}
	var b strings.Builder
	b.Grow(len(host))
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z',
			r >= 'A' && r <= 'Z',
			r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			// Covers '.', '-', ':' (= IPv6 brackets get sanitized too).
			b.WriteByte('_')
		}
	}
	return b.String()
}

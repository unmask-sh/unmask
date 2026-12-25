// IP range presets (= bypass_ips presets).
//
// Official IP ranges for search / AI / advertising bots are published as JSON
// by each vendor.  UA alone can be spoofed (= fake Googlebot UA), so we need
// a two-stage rescue that also bypasses by IP.
//
// Two sources, per vendor file:
//  1. override dir (= /var/lib/unmask/iprange/<file>.json, populated by the
//     hub-pulled subscribe goroutine), so the install tracks upstream
//     changes without a release bump.
//  2. embed snapshot (= compiled-in JSON, ships with the binary).
//
// Whichever copy the vendor dated later is loaded (readNewest): a pulled
// copy while the pulls run, the snapshot of a newer release when they have
// stopped.
package nginxconf

import (
	"cmp"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/assets"
	"github.com/unmask-sh/unmask/admin/internal/feedrange"
)

// PrivateNetworkCIDRs is the stats-exclude "private networks" preset: RFC1918 +
// loopback + link-local, IPv4 and IPv6.  Deliberately NOT including CGNAT
// (100.64.0.0/10) — that is shared address space carrying real ISP/mobile
// users, not internal traffic.  Appended to StatsExcludeIPs at render time when
// nginx.stats_exclude_private_networks is on.
var PrivateNetworkCIDRs = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"127.0.0.0/8",    // loopback
	"169.254.0.0/16", // IPv4 link-local
	"::1/128",        // IPv6 loopback
	"fe80::/10",      // IPv6 link-local
	"fc00::/7",       // IPv6 unique-local (ULA)
}

// GCPLBHealthCheckCIDRs is the stats-exclude "GCP LB health checks" preset:
// Google Cloud's published, fixed source ranges for load-balancer health checks
// (cloud.google.com/load-balancing/docs/health-check-concepts).  A health check
// hitting the site is dashboard noise and must never be challenged (a failed
// check drops the node from rotation), so this preset both stats-excludes and
// bypasses them -- statsExcludeList feeds $is_bypass_ip too.  Off by default:
// only a GCP-LB-fronted deployment sees traffic from these ranges.
var GCPLBHealthCheckCIDRs = []string{
	"35.191.0.0/16",  // current GCP health-check range
	"130.211.0.0/22", // legacy GCP health-check range
}

// AddedIn versions for the stats-exclude toggles.  They drive the settings UI's
// "since vX.Y.Z" label + NEW badge only: these toggles fold into
// stats-exclude/bypass (a loosening), which upgrade-review never holds, so the
// value is informational, not load-bearing.
const (
	PrivateNetworkStatsExcludeAddedIn   = "v0.1.4"  // 5dc7d1f0
	GCPLBHealthCheckStatsExcludeAddedIn = "v0.1.26" // set to the release this ships in
)

// BypassIPGroup: one source of an official IP range.
//
// Enabled per-group via config.yml's nginx.bypass_ip_enabled_presets (= list
// of IDs to turn ON).  The settings ship with the crawlers' groups of 0.1.63
// in that list, so a fresh install rescues crawlers out of the box; one of a
// later release is turned on by the UA filter (settings' defaults say why).
// IDs are NOT in the same namespace as the UA whitelist (= managed separately).
type BypassIPGroup struct {
	ID      string // stable identifier (= "google-common", "bing", "openai-gptbot", etc.)
	Label   string // UI display name
	Source  string // upstream URL (= "https://developers.google.com/...", for display + auto-update reference)
	File    string // embed file name (= "iprange/<file>.json")
	AddedIn string
	// UpdatedIn: the last release that changed the group -- its source, its
	// file -- shown as "updated vX".  The ranges themselves are refreshed
	// every release and dated on their own; they do not count.
	UpdatedIn string
	// Populated post-load.  Don't build directly; go through Resolve().
	prefixes []string  // merged list of ipv4 / ipv6 prefixes
	creation time.Time // creationTime from the JSON (= for UI display)
}

// BypassIPGroups: list of bypass-IP preset groups.  Order is UI display order.
//
// Search bots come first because they have outsized SEO impact.  AI bots are
// debatable, but rescued by default (= 403-ing GPTBot etc. removes you from
// ChatGPT search results).
var BypassIPGroups = []BypassIPGroup{
	{
		ID:     "google-common",
		Label:  "Google (Googlebot / common crawler IP ranges)",
		Source: "https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
		File:   "iprange/googlebot.json",
	},
	{
		ID:     "google-special",
		Label:  "Google (special crawlers like AdsBot / Mediabot / Inspection)",
		Source: "https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
		File:   "iprange/special-crawlers.json",
	},
	{
		ID:     "google-user-triggered",
		Label:  "Google (user-triggered fetch = Site Search / Verify-this etc.)",
		Source: "https://developers.google.com/static/crawling/ipranges/user-triggered-fetchers-google.json",
		File:   "iprange/user-triggered-fetchers.json",
	},
	{
		ID:     "bing",
		Label:  "Bing (bingbot)",
		Source: "https://www.bing.com/toolbox/bingbot.json",
		File:   "iprange/bingbot.json",
	},
	{
		ID:     "duckduckbot",
		Label:  "DuckDuckGo (DuckDuckBot)",
		Source: "https://duckduckgo.com/duckduckbot.json",
		File:   "iprange/duckduckbot.json",
	},
	{
		ID:      "duckassistbot",
		Label:   "DuckDuckGo (DuckAssistBot = AI answers fetcher)",
		Source:  "https://duckduckgo.com/duckassistbot.json",
		File:    "iprange/duckassistbot.json",
		AddedIn: "v0.1.7",
	},
	{
		ID:      "applebot",
		Label:   "Apple (Applebot = Siri / Spotlight / Safari suggestions)",
		Source:  "https://search.developer.apple.com/applebot.json",
		File:    "iprange/applebot.json",
		AddedIn: "v0.1.7",
	},
	{
		// The official list is JSON embedded in an HTML page; the site
		// aggregator extracts it (see repo-site iprangefetch).  Prefixes are
		// bare host IPs (no CIDR suffix) — Resolve() accepts both.
		ID:      "amazonbot",
		Label:   "Amazon (Amazonbot = Alexa answers crawler)",
		Source:  "https://developer.amazon.com/amazonbot/ip-addresses/",
		File:    "iprange/amazonbot.json",
		AddedIn: "v0.1.7",
	},
	{
		// A list for each of Amazon's other two crawlers, named on its page
		// about the three.  Neither trains a model, by that page.
		ID:      "amzn-searchbot",
		Label:   "Amazon (Amzn-SearchBot = search in Amazon's products, Alexa's among them)",
		Source:  "https://amzndevresources.com/amazonbot/searchbot-ip-addresses.json",
		File:    "iprange/amzn-searchbot.json",
		AddedIn: "v0.1.64",
	},
	{
		ID:      "amzn-user",
		Label:   "Amazon (Amzn-User = user-triggered fetch)",
		Source:  "https://amzndevresources.com/amazonbot/amznuser-ip-addresses.json",
		File:    "iprange/amzn-user.json",
		AddedIn: "v0.1.64",
	},
	{
		ID:     "openai-gptbot",
		Label:  "OpenAI (GPTBot = LLM training crawler)",
		Source: "https://openai.com/gptbot.json",
		File:   "iprange/gptbot.json",
	},
	{
		ID:     "openai-searchbot",
		Label:  "OpenAI (OAI-SearchBot = generates ChatGPT search results)",
		Source: "https://openai.com/searchbot.json",
		File:   "iprange/oai-searchbot.json",
	},
	{
		ID:     "openai-chatgpt-user",
		Label:  "OpenAI (ChatGPT-User = user-triggered fetch)",
		Source: "https://openai.com/chatgpt-user.json",
		File:   "iprange/chatgpt-user.json",
	},
	{
		// The crawler that reads the landing page of an ad submitted to
		// ChatGPT: where it cannot, the ad's review fails.  OpenAI's bots
		// page gives the list beside the other three.  An install saw it
		// arrive under a Chrome User-Agent with the name appended and none
		// of a Chrome's client hints, and the header-integrity tier stopped
		// it (2026-12): its name was on no list.
		ID:      "openai-adsbot",
		Label:   "OpenAI (OAI-AdsBot = checks the landing pages of ads on ChatGPT)",
		Source:  "https://openai.com/adsbot.json",
		File:    "iprange/oai-adsbot.json",
		AddedIn: "v0.1.61",
	},
	{
		ID:        "perplexitybot",
		Label:     "Perplexity (PerplexityBot)",
		Source:    "https://www.perplexity.ai/perplexitybot.json",
		File:      "iprange/perplexitybot.json",
		UpdatedIn: "v0.1.7", // the source moved from perplexity.com
	},
	{
		ID:      "perplexity-user",
		Label:   "Perplexity (Perplexity-User = user-triggered fetch)",
		Source:  "https://www.perplexity.ai/perplexity-user.json",
		File:    "iprange/perplexity-user.json",
		AddedIn: "v0.1.7",
	},
	{
		// One shared list for the whole crawler fleet (ClaudeBot /
		// Claude-User / Claude-SearchBot): "If a crawler has a source IP
		// address on this list, it indicates that the crawler is coming from
		// Anthropic."  Anthropic previously published no ranges at all --
		// which left ClaudeBot as the one major AI crawler unmask could not
		// verify: every request wearing the name passed on the UA string
		// alone, and in production the overwhelming majority of them came
		// from somewhere else entirely.
		ID:      "claude",
		Label:   "Anthropic (ClaudeBot / Claude-User / Claude-SearchBot)",
		Source:  "https://claude.com/crawling/bots.json",
		File:    "iprange/claude.json",
		AddedIn: "v0.1.30",
	},
	{
		// Mistral's page about its crawlers (https://docs.mistral.ai/robots)
		// gives a list each for these two, and none for the third,
		// MistralAI-Training, which is on no list here.
		ID:      "mistralai-user",
		Label:   "Mistral (MistralAI-User = user-triggered fetch)",
		Source:  "https://mistral.ai/mistralai-user-ips.json",
		File:    "iprange/mistralai-user.json",
		AddedIn: "v0.1.64",
	},
	{
		ID:      "mistralai-index",
		Label:   "Mistral (MistralAI-Index = the index behind Mistral's search)",
		Source:  "https://mistral.ai/mistralai-index-ips.json",
		File:    "iprange/mistralai-index.json",
		AddedIn: "v0.1.64",
	},
	{
		// Common Crawl's page about its crawler (https://commoncrawl.org/ccbot)
		// says other crawlers call themselves CCBot, and names this list to
		// tell them by.
		ID:      "ccbot",
		Label:   "Common Crawl (CCBot = the public web archive, which AI models are trained on)",
		Source:  "https://index.commoncrawl.org/ccbot.json",
		File:    "iprange/ccbot.json",
		AddedIn: "v0.1.64",
	},
	{
		// Real-user Chrome prefetch traffic transits via *.fetch.tunnel.googlezip.net,
		// hits the origin without running JS, and otherwise loops on the challenge
		// page forever -- blocking degrades LCP for legitimate Chrome users by
		// 20-30% on prefetched navigations.  Official IP list is RFC 8805 geofeed,
		// converted to the same JSON schema as the rest of the presets.
		ID:      "chrome-prefetch-proxy",
		Label:   "Chrome Private Prefetch Proxy (real-user prefetch via *.fetch.tunnel.googlezip.net)",
		Source:  "https://developer.chrome.com/docs/privacy-security/private-prefetch-proxy-for-network-admins",
		File:    "iprange/chrome-prefetch-proxy.json",
		AddedIn: "v0.1.0",
	},
	{
		// The addresses Datadog's managed locations test a site from: its
		// synthetics.json, which the site aggregator converts to the shared
		// schema (see repo-site iprangefetch).
		//
		// Unlike every list above, these addresses carry requests their
		// vendor's customers wrote: a Synthetics test sends the method,
		// headers and body its author chose at the URL its author chose, and
		// anyone with a Datadog account can write one.  So the list is not
		// on by default, no User-Agent pattern derives it (uarange.go), and
		// what it does for every install is hold the name
		// "DatadogSynthetics" to these addresses (uagate.go), which bypasses
		// nothing.  The row is for the operator who monitors the site with
		// Datadog and wants every such test through, an API test and a POST
		// among them.
		ID:      "datadog-synthetics",
		Label:   "Datadog (Synthetic Monitoring = tests from Datadog's managed locations, which any Datadog account can run)",
		Source:  "https://ip-ranges.datadoghq.com/synthetics.json",
		File:    "iprange/datadog-synthetics.json",
		AddedIn: "v0.1.61",
	},
	// The four below are the same case: what comes from these addresses is
	// what a customer or a user asked the vendor for.  Each list holds a name
	// (uagate.go), and is a preset only for the operator who wants every
	// request of the vendor's through.
	{
		// AhrefsBot builds Ahrefs' index of the web; AhrefsSiteAudit crawls
		// the site an Ahrefs customer names.  One list for both, with no date
		// in it: the date shown is when the site aggregator read it.
		ID:      "ahrefs",
		Label:   "Ahrefs (AhrefsBot / AhrefsSiteAudit = its SEO index, and the site audits its customers run)",
		Source:  "https://api.ahrefs.com/v3/public/crawler-ip-ranges",
		File:    "iprange/ahrefs.json",
		AddedIn: "v0.1.64",
	},
	{
		ID:      "uptimerobot",
		Label:   "UptimeRobot (uptime checks from its own locations, which any UptimeRobot account can set up)",
		Source:  "https://api.uptimerobot.com/meta/ips",
		File:    "iprange/uptimerobot.json",
		AddedIn: "v0.1.64",
	},
	{
		// Two plain-text lists, IPv4 here and IPv6 at /probes/ipv6, which the
		// site aggregator puts together.  No date in either (see ahrefs).
		ID:      "pingdom",
		Label:   "Pingdom (uptime, page speed and transaction checks from its probe servers, which any Pingdom account can set up)",
		Source:  "https://my.pingdom.com/probes/ipv4",
		File:    "iprange/pingdom.json",
		AddedIn: "v0.1.64",
	},
	{
		// Google's agents that use a site for the person who asked them to.
		// They fill in and send forms as a browser does, so to pass the
		// addresses is to pass whatever anyone has them do.  Google's third
		// list of the kind, user-triggered-fetchers.json (not the -google one
		// google-user-triggered reads), is taken for nothing: Apps Script
		// and the like send from those addresses what anyone wrote.
		ID:      "google-agent",
		Label:   "Google (Google-Agent = agents that browse and act on sites for whoever asks them to)",
		Source:  "https://developers.google.com/static/crawling/ipranges/user-triggered-agents.json",
		File:    "iprange/google-agent.json",
		AddedIn: "v0.1.64",
	},
}

// iprangePayload: shared JSON schema across vendors.
//
//	{ "creationTime": "...", "prefixes": [{"ipv4Prefix": "..."} or {"ipv6Prefix": "..."}, ...] }
type iprangePayload struct {
	CreationTime string `json:"creationTime"`
	Prefixes     []struct {
		IPv4Prefix string `json:"ipv4Prefix"`
		IPv6Prefix string `json:"ipv6Prefix"`
	} `json:"prefixes"`
}

var (
	iprangeMu          sync.RWMutex
	iprangeLoaded      bool
	iprangeOverrideDir string // empty → embed-only.  Set via SetOverrideDir().
	// External-sync pickup: the cache must notice override files written by
	// ANOTHER process.  `unmask update-iprange` runs as its own process, so
	// the daemon's in-memory snapshot survived it -- and the next UI save
	// re-rendered nginx from the stale memory, silently rolling the on-disk
	// conf back to the pre-sync ranges (observed in production: a CLI sync
	// followed 12 minutes later by a settings save reverted 15 CIDRs).  The
	// fix: loadAll re-stats the override dir (throttled) and reloads when
	// any file is newer than what memory was built from.
	iprangeDiskStamp    time.Time // newest override-file mtime the cache reflects
	iprangeCheckedAt    time.Time // last time the override dir was stat'ed
	iprangeRecheckEvery = 2 * time.Second
	// iprangeGen counts the loads: a matcher built from the ranges can tell
	// it is out of date (IPRangeGeneration).
	iprangeGen uint64
)

// IPRangeGeneration: a number that changes whenever the crawler ranges are
// loaded again (a pull, an override file another process wrote).  A cache of
// something built from them rebuilds when it moves.
func IPRangeGeneration() uint64 {
	loadAll()
	iprangeMu.RLock()
	defer iprangeMu.RUnlock()
	return iprangeGen
}

// newestOverrideMtime: the newest mtime across the override dir's *.json
// (snapshot-meta.json included -- the sync always rewrites it, so it advances
// even when a vendor file's bytes happen to be unchanged).  Zero when the dir
// is unset, missing, or empty.
func newestOverrideMtime(dir string) time.Time {
	var newest time.Time
	if dir == "" {
		return newest
	}
	entries, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return newest
	}
	for _, e := range entries {
		if fi, err := os.Stat(e); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest
}

// SetOverrideDir registers the directory of pulled <file>.json copies, each
// loaded in place of the embed snapshot's when the vendor dated it later.
// Subsequent loadAll() calls re-parse from disk.  Call once at startup
// (= cmdServe) with /var/lib/unmask/iprange.
func SetOverrideDir(dir string) {
	iprangeMu.Lock()
	defer iprangeMu.Unlock()
	if dir == iprangeOverrideDir {
		return
	}
	iprangeOverrideDir = dir
	iprangeLoaded = false
	resetGroupsLocked()
}

// Reload discards cached state so the next access re-parses.  Used by the
// subscribe goroutine after writing fresh override files.
func Reload() {
	iprangeMu.Lock()
	defer iprangeMu.Unlock()
	iprangeLoaded = false
	resetGroupsLocked()
}

func resetGroupsLocked() {
	for i := range BypassIPGroups {
		BypassIPGroups[i].prefixes = nil
		BypassIPGroups[i].creation = time.Time{}
	}
}

// loadAll: parse JSON for every group, preferring the override dir over the
// embed snapshot.  Failed groups remain with empty prefixes (= so the UI can
// render "load failed" via a zero CreationTime()).
func loadAll() {
	iprangeMu.RLock()
	if iprangeLoaded && (iprangeOverrideDir == "" || time.Since(iprangeCheckedAt) < iprangeRecheckEvery) {
		iprangeMu.RUnlock()
		return
	}
	iprangeMu.RUnlock()

	iprangeMu.Lock()
	defer iprangeMu.Unlock()
	if iprangeLoaded {
		if iprangeOverrideDir == "" || time.Since(iprangeCheckedAt) < iprangeRecheckEvery {
			return
		}
		// Loaded, but due for a disk check: reload only when some override
		// file is newer than what memory was built from (see the var block).
		iprangeCheckedAt = time.Now()
		if stamp := newestOverrideMtime(iprangeOverrideDir); !stamp.After(iprangeDiskStamp) {
			return
		}
		iprangeLoaded = false
		resetGroupsLocked()
	}
	overrideDir := iprangeOverrideDir

	for i := range BypassIPGroups {
		g := &BypassIPGroups[i]
		if g.AddedIn == "" {
			g.AddedIn = "v0.1.0"
		}
		body := readNewest(overrideDir, g.File)
		if body == nil {
			continue
		}
		var p iprangePayload
		if err := json.Unmarshal(body, &p); err != nil {
			continue
		}
		seen := map[string]bool{}
		for _, pre := range p.Prefixes {
			c := rangeRow(pre.IPv4Prefix, pre.IPv6Prefix)
			if c == "" {
				continue
			}
			if seen[c] {
				continue
			}
			seen[c] = true
			g.prefixes = append(g.prefixes, c)
		}
		sort.Strings(g.prefixes)
		g.creation = parseCreationTime(p.CreationTime)
	}
	iprangeDiskStamp = newestOverrideMtime(overrideDir)
	iprangeCheckedAt = time.Now()
	iprangeLoaded = true
	iprangeGen++
}

// rangeRow is the address or range a row of a vendor's list stands for, "" for
// a row nobody can use.  It is read once, as nginx's geo, the module's run-time
// list and the daemon's matcher read it (feedrange.Parse), and kept in the
// spelling Go gives the parsed value.  The row went on as it came before, so a
// length written with leading zeros ("/08") passed a width check that could
// not read it and was then applied at the width its number says; and each
// consumer had its own parser to read the text with.  A canonical spelling is
// also what keeps the unquoted geo{} render (http.conf.tmpl) free of anything
// but an address and a length.  A padded row within the floor is kept: a
// vendor that pads its lengths must not lose its crawler's ranges.
//
// And not a range wider than a feed may carry: the pull refuses a source with
// one (iprange_sync.go), and a file that is already on disk -- written by a
// daemon from before that, or by hand -- is read by the same rule.
func rangeRow(v4, v6 string) string {
	v := cmp.Or(v4, v6)
	pfx, ok := feedrange.Parse(v)
	if !ok || feedrange.TooWide(pfx) {
		return ""
	}
	if !strings.Contains(v, "/") {
		return pfx.Addr().String()
	}
	return pfx.Masked().String()
}

// parseCreationTime: a vendor JSON's creationTime, whose format varies
// subtly per vendor.  Tried in order:
//   - "2026-05-01T14:46:54.000000"          (Google.  Assumed UTC but no Z)
//   - "2025-02-07T16:56:00.000000"          (Perplexity.  Same shape)
//   - "2026-04-29T21:03:15.207621"          (chatgpt-user.  Same shape)
//
// Zero when absent or unreadable.
func parseCreationTime(s string) time.Time {
	for _, layout := range []string{
		"2006-01-02T15:04:05.000000",
		"2006-01-02T15:04:05.000000Z",
		time.RFC3339Nano,
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	return time.Time{}
}

// readNewest: the group's file from <overrideDir>/<basename(file)> or the
// embed snapshot, whichever the vendor dated later.  The pulled copy used to
// win outright, so an install whose pulls had stopped -- switched off, or cut
// off -- kept its old copy through every upgrade and never used the snapshot
// the new release carried.  A copy with no readable date only wins where it
// is the only one, or where neither is dated (the pulled copy, as before).
// nil when neither exists (= caller skips the group).
func readNewest(overrideDir, file string) []byte {
	var pulled []byte
	if overrideDir != "" {
		if b, err := os.ReadFile(filepath.Join(overrideDir, filepath.Base(file))); err == nil {
			pulled = b
		}
	}
	shipped, err := assets.IPRange.ReadFile(file)
	if err != nil {
		shipped = nil
	}
	switch {
	case pulled == nil:
		return shipped
	case shipped == nil:
		return pulled
	}
	if payloadCreationTime(shipped).After(payloadCreationTime(pulled)) {
		return shipped
	}
	return pulled
}

func payloadCreationTime(b []byte) time.Time {
	var p struct {
		CreationTime string `json:"creationTime"`
	}
	if json.Unmarshal(b, &p) != nil {
		return time.Time{}
	}
	return parseCreationTime(p.CreationTime)
}

// CreationTime: the JSON's creationTime (= used to render "last update YYYY-MM-DD" in the UI).
func (g *BypassIPGroup) CreationTime() time.Time {
	loadAll()
	iprangeMu.RLock()
	defer iprangeMu.RUnlock()
	return g.creation
}

// Prefixes: list of loaded IP prefixes (= read-only).
func (g *BypassIPGroup) Prefixes() []string {
	loadAll()
	iprangeMu.RLock()
	defer iprangeMu.RUnlock()
	out := make([]string, len(g.prefixes))
	copy(out, g.prefixes)
	return out
}

// PrefixCount: for the UI count display.
func (g *BypassIPGroup) PrefixCount() int {
	loadAll()
	iprangeMu.RLock()
	defer iprangeMu.RUnlock()
	return len(g.prefixes)
}

// FlattenBypassPresets: concatenate prefixes from every group listed in
// enabledPresets.  Deduplicated.  Order is by group order → sort order
// within group.  An empty list returns no prefixes (= operator turned every
// preset OFF; UA-only crawler matching takes over as the rescue path).
func FlattenBypassPresets(enabledPresets []string) []string {
	loadAll()
	iprangeMu.RLock()
	defer iprangeMu.RUnlock()
	enabled := map[string]bool{}
	for _, id := range enabledPresets {
		enabled[id] = true
	}
	out := []string{}
	seen := map[string]bool{}
	for _, g := range BypassIPGroups {
		if !enabled[g.ID] {
			continue
		}
		for _, p := range g.prefixes {
			if seen[p] {
				continue
			}
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

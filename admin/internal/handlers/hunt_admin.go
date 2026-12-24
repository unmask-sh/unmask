// bot-hunting tab: page through unmask_event to find bots and act with a single click.
//
// Structure:
//  1. Top N rankings for the last N minutes (= top 30 by IP / JA4 / UA, ordered by req count desc).
//     Each row carries [BAN now] / [UA blacklist] / [JA4 verdict bot] buttons.
//  2. Raw-log pager (= unmask_event in reverse chronological order, 100-1000 / page via ?n=).
//     Filters: exact IP / JA4 substring / phase / time range.
//  3. Live tail (= reuses the existing SSE /admin/api/events/stream from JS in the template).
//
// Action endpoint:
//
//	POST /admin/hunt/action  op=ban|ua_blacklist|ja4_bot
package handlers

import (
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// staticAssetsTipPatterns are compiled from the static-assets bypass-path
// preset in nginxconf.BypassPathPresetGroups -- the same regex set that the
// rendered nginx map uses.  Reusing the preset keeps the hunt-page tip and
// the actual bypass behaviour in sync; if the preset gains a new pattern
// (e.g. another well-known asset path), the tip starts counting it too.
var (
	staticAssetsTipPatternsOnce sync.Once
	staticAssetsTipPatterns     []*regexp.Regexp
)

func compileStaticAssetsTipPatterns() []*regexp.Regexp {
	staticAssetsTipPatternsOnce.Do(func() {
		for _, g := range nginxconf.BypassPathPresetGroups {
			if g.ID != "static-assets" {
				continue
			}
			for _, r := range g.Rules {
				if re, err := regexp.Compile(r.Pattern); err == nil {
					staticAssetsTipPatterns = append(staticAssetsTipPatterns, re)
				}
			}
		}
	})
	return staticAssetsTipPatterns
}

// huntTipDismissedCookie carries a comma-separated list of tip IDs the
// operator has dismissed.  Written by hunt.html's dismiss button, read here
// so the banner does not re-appear after the page reload.
const huntTipDismissedCookie = "unmask_hunt_tip_dismissed"

func isHuntTipDismissed(r *http.Request, tipID string) bool {
	c, err := r.Cookie(huntTipDismissedCookie)
	if err != nil || c == nil {
		return false
	}
	v := decodeCookieValue(c.Value)
	for _, id := range strings.Split(v, ",") {
		if strings.TrimSpace(id) == tipID {
			return true
		}
	}
	return false
}

// bypassPathsPresetEnabled reports whether the given preset ID appears in
// the operator's BypassPathsConfig.EnabledPresets list.  Inline scan; the
// list is tiny (= a handful of preset IDs).
func bypassPathsPresetEnabled(b settings.BypassPathsConfig, id string) bool {
	for _, p := range b.EnabledPresets {
		if p == id {
			return true
		}
	}
	return false
}

// refFromQuery pulls the 16-hex support correlation id out of the hunt search
// box.  The operator normally pastes just the id (it double-click-selects), but
// tolerate a "Ref ID: <id>" paste by returning the first run of 16 hex chars.
// "" (no run found) disables the filter.  Hex-only by construction, so the
// FetchPaged LIKE pattern it feeds stays free of SQL/LIKE metacharacters.
func refFromQuery(s string) string {
	s = strings.ToLower(s)
	run, start := 0, -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			if run == 0 {
				start = i
			}
			run++
			if run == 16 {
				return s[start : start+16]
			}
		} else {
			run = 0
		}
	}
	return ""
}

// huntFilter is one part of the hunt page's query: a filter of its log, the
// period, or the place in it.  The page's links and forms carry them
// (hunt.html, partial_events_table.html, partial_range_modal.html).
type huntFilter struct{ Key, Value string }

// huntQuery is parts as a query string, "a=b&c=d", without the empty ones.
func huntQuery(parts []huntFilter) string {
	var q []string
	for _, p := range parts {
		if p.Value != "" {
			// %20 for a space, not +: an attribute escaper writes + as &#43;,
			// which is correct but reads badly in the page source and in tests.
			q = append(q, p.Key+"="+strings.ReplaceAll(url.QueryEscape(p.Value), "+", "%20"))
		}
	}
	return strings.Join(q, "&")
}

// huntPeriod is a period of the statistics page (rng, from start to end) as the
// bot-hunt page takes one.  That page has presets of an hour, six hours and a
// day; a shorter period opens on the next of them, and a longer one on its
// days.
func huntPeriod(rng string, start, end time.Time) []huntFilter {
	switch rng {
	case "1h", "6h", "24h":
		return []huntFilter{{"range", rng}}
	case "3h":
		return []huntFilter{{"range", "6h"}}
	case "12h":
		return []huntFilter{{"range", "24h"}}
	}
	return []huntFilter{{"range", "custom"}, {"from", start.Format("2006-01-02")}, {"to", end.Format("2006-01-02")}}
}

// huntBackQuery is the query of the hunt page a form was posted from, for the
// way back to it: the "back" field the page put in the form.  Read again part
// by part, so that nothing but what the page knows is carried on.  A form
// without the field (a page opened before there was one) has its period.
func huntBackQuery(r *http.Request) string {
	back, _ := url.ParseQuery(r.FormValue("back"))
	var parts []huntFilter
	for _, k := range []string{"range", "from", "to", "ip", "ja4", "ua", "ref", "phase", "force_reason", "asn", "n", "offset", "asof"} {
		parts = append(parts, huntFilter{k, back.Get(k)})
	}
	if back.Get("range") == "" {
		parts[0].Value = r.FormValue("range")
	}
	return huntQuery(parts)
}

// beaconsDroppedUnder is how many beacons the per-address limit refused from
// the addresses the log is narrowed to, and when the last was: the address or
// the network of the ip filter, the addresses of the ASN filter (byASN, as
// resolved into asnAddrs), or with both those the two have in common.  one
// says that it is a single address's count.  Zero with neither filter: the
// line answers "why is this trail thin", which is asked of somebody.
func (h *Handler) beaconsDroppedUnder(ipFilter string, byASN bool, asnAddrs []string) (n int, last time.Time, one bool) {
	network, err := events.ParseIPFilter(ipFilter)
	byIP := err == nil
	if ipFilter != "" && !byIP {
		return 0, time.Time{}, false // the log shows no rows either
	}
	now := time.Now()
	switch {
	case byASN:
		in := make(map[netip.Addr]bool, len(asnAddrs))
		for _, a := range asnAddrs {
			if addr, err := netip.ParseAddr(a); err == nil && (!byIP || network.Contains(addr)) {
				in[addr] = true
			}
		}
		if len(in) == 0 {
			return 0, time.Time{}, false
		}
		n, last = h.passTrace.droppedAmong(func(a netip.Addr) bool { return in[a] }, now)
	case byIP && network.IsSingleIP():
		n, last = h.passTrace.droppedFor(string(network.Addr().AsSlice()), now)
	case byIP:
		n, last = h.passTrace.droppedAmong(network.Contains, now)
	}
	return n, last, byIP && network.IsSingleIP()
}

// AdminHuntIndex: GET /admin/hunt/ — ranking + raw log + live tail.
func (h *Handler) AdminHuntIndex(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}

	q := r.URL.Query()
	rng := q.Get("range")
	var sinceMin int
	switch rng {
	case "1h", "":
		rng = "1h"
		sinceMin = 60
	case "6h":
		sinceMin = 360
	case "24h":
		sinceMin = 1440
	case "custom":
		sinceMin = 1440 // fallback span until valid dates are picked
	default:
		rng = "1h"
		sinceMin = 60
	}
	// custom range: from/to are operator-TZ calendar dates resolved to a UTC
	// window threaded through huntCtx; the event queries then bound to it instead
	// of the trailing sinceMin.  An invalid range keeps rng="custom" (so the
	// picker stays visible) but leaves the window unset, so sinceMin applies until
	// valid dates are entered.
	huntCtx := r.Context()
	var customFromTS, customToTS int64
	customValid := false
	if rng == "custom" {
		customFromTS, customToTS = parseCustomRange(q.Get("from"), q.Get("to"), resolveLocation(r))
		customValid = customFromTS > 0 && customToTS > customFromTS
		if customValid {
			huntCtx = events.WithHuntWindow(huntCtx, customFromTS, customToTS)
		}
	}

	ipFilter := strings.TrimSpace(q.Get("ip"))
	ja4Filter := strings.TrimSpace(q.Get("ja4"))
	// ua: substring over the stored User-Agent.  Length-capped to the column
	// width so a pathological paste can't blow up the LIKE; the value rides a ?
	// placeholder in FetchPaged, so trimming is all the sanitation it needs.
	uaFilter := strings.TrimSpace(q.Get("ua"))
	if len(uaFilter) > 255 {
		uaFilter = uaFilter[:255]
	}
	// ref: the support correlation id a blocked visitor quotes.  refFromQuery
	// pulls the 16-hex id out (tolerating a "Ref ID: <id>" paste) so the search
	// resolves the exact serve event.
	refFilter := refFromQuery(q.Get("ref"))
	phaseFilter := strings.TrimSpace(q.Get("phase"))
	forceReasonFilter := strings.TrimSpace(q.Get("force_reason"))
	// asn: drill down from the network ranking into the requests behind a row.
	// The event carries no ASN column, so this resolves the window's addresses
	// and filters on the ones that belong to the network -- the same scan the
	// ranking itself does, on a page the operator asked for explicitly.
	asnFilter := 0
	asnIPs, asnIPTotal := 0, 0
	asnOrg := ""
	if v := strings.TrimSpace(q.Get("asn")); v != "" {
		if n, err := strconv.Atoi(strings.TrimPrefix(strings.TrimPrefix(v, "AS"), "as")); err == nil && n > 0 {
			asnFilter = n
		}
	}
	// The filter takes a comma-separated list so the UI can offer groups
	// ("everything that passed"), so validate it as a list and keep the
	// canonical form -- validating it as one name silently dropped every
	// group back to "no filter", which reads as the filter having been
	// ignored.  An entirely unknown value is preserved rather than blanked:
	// FetchPaged then returns nothing, which is what a filter nobody
	// recognises should do, instead of quietly showing the whole log.
	if canon := events.CanonicalPhaseFilter(phaseFilter); canon != "" {
		phaseFilter = canon
	}
	// The address filter the same way: the box, the links and a rule made
	// from the filter carry the network it names, and one that cannot be
	// read stays as typed, over no rows and a line that says why.
	ipUnread := false
	if canon := events.CanonicalIPFilter(ipFilter); canon != "" {
		ipFilter = canon
	} else {
		ipUnread = ipFilter != ""
	}
	// Which rank cards the operator has folded away.  Resolved server-side, not
	// in JS, so the row does not render at full width and then jump -- the same
	// reason the host / site pickers read their cookies here.
	rankFolded := resolveRankFolded(r)
	// Whether the UA card shows the raw string instead of the summary.  Folding
	// a card can hand the UA column enough width to read one, and an operator
	// chasing a spoofed UA wants the whole thing, not "Windows 10+ · Chrome 142".
	rankUAFull := cookieIsSet(r, "unmask_rank_ua_full")
	// host filter (= global scope of the shared host_picker.  comes from
	// the unmask_hosts cookie / ?host=).
	hostFilters := resolveHostFilter(r)
	// site filter (= global scope of the shared site_picker.  single-select,
	// from the unmask_site cookie / ?site=).
	siteFilter := resolveSiteFilter(r)
	offset := 0
	if s := q.Get("offset"); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n >= 0 {
			offset = n
		}
	}
	// The event queries read no deeper than huntMaxOffset and took a
	// deeper offset for the first page; the page stops at the deepest one
	// instead, with no link past it.
	if offset > huntMaxOffset {
		offset = huntMaxOffset
	}

	// Freeze the result set the moment the operator leaves page 1, and carry
	// that id in the pager links (see events.WithHuntFreeze -- without it,
	// arriving events push already-read rows down into the next page).  Page 1
	// with no id stays live, so a plain reload shows the newest events and
	// starts a fresh freeze from there.
	freezeID := int64(0)
	if s := q.Get("asof"); s != "" {
		if n, err := strconv.ParseInt(s, 10, 64); err == nil && n > 0 {
			freezeID = n
		}
	}
	if freezeID == 0 {
		if id, err := events.MaxEventID(huntCtx, h.DB); err != nil {
			log.Printf("hunt freeze point: %v", err) // paging stays live; rows may repeat
		} else {
			freezeID = id
		}
	}
	if freezeID > 0 {
		huntCtx = events.WithHuntFreeze(huntCtx, freezeID)
	}

	// Rows per page.  Whitelisted so ?n= can't turn into an unbounded query;
	// operators hunting a burst want more than the classic 100 on screen.
	pageSize := 100
	switch q.Get("n") {
	case "200":
		pageSize = 200
	case "500":
		pageSize = 500
	case "1000":
		pageSize = 1000
	}
	var asnAddrs []string
	if asnFilter > 0 && h.IPGeo != nil && h.IPGeo.ASNLoaded() {
		ips, total, org, err := events.IPsInASN(huntCtx, h.DB, sinceMin, uint(asnFilter), siteFilter, hostFilters, h.IPGeo.LookupASN)
		if err != nil {
			log.Printf("hunt asn drill-down: %v", err)
		}
		asnAddrs = ips
		asnIPs, asnIPTotal, asnOrg = len(ips), total, org
		huntCtx = events.WithIPSet(huntCtx, ips)
	} else if asnFilter > 0 {
		// Asked for a network on an install that cannot resolve one.  Show
		// nothing rather than the unfiltered log, which would read as the
		// network accounting for every request on the page.
		huntCtx = events.WithIPSet(huntCtx, nil)
	}
	rows, windowStart, err := events.FetchPagedWithBleed(huntCtx, h.DB, ipFilter, ja4Filter, uaFilter, refFilter, phaseFilter, forceReasonFilter, siteFilter, hostFilters, sinceMin, pageSize, offset)
	beaconDroppedAgo := ""
	beaconDropped, beaconDroppedLast, beaconDroppedOne := h.beaconsDroppedUnder(ipFilter, asnFilter > 0, asnAddrs)
	if beaconDropped > 0 {
		beaconDroppedAgo = i18n.Ago(i18n.Resolve(r), time.Since(beaconDroppedLast))
	}
	if err != nil {
		log.Printf("hunt fetch: %v", err)
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	rows, hasMoreRows := ownedSessionRows(rows, windowStart, pageSize)

	// Hosts / HostSelected / SelfHostID (= for the shared host_picker) are
	// injected by addMeToData, which is shared by every admin page.

	// The ranking tables: the top entries of the tab's window, for the site
	// and the hosts picked in the top bar, as the log under them.  The page's
	// own filters are not applied; a page with one hides the tables.
	//
	// Bounded, and the failure is shown.  These are aggregate scans over the
	// event table; on a large database a cold one is slow, and with the request
	// context alone there was nothing to stop a ranking holding the whole page
	// until the visitor gave up.  Worse, the error was dropped: a query that
	// failed rendered as an empty table, which is the same thing the page shows
	// when a window genuinely has no traffic.  "Nothing happened" and "we could
	// not find out" are opposite answers for an operator hunting a bot.
	// Per table, because they fail independently: the UA scan is the expensive
	// one and can time out while the others land.  Saying so table by table is
	// the same rule the retention card follows -- name the metric that could
	// not be read, rather than blanking the card around it.
	//
	// Concurrent, each on its own budget, and reused across the pages of one
	// paging session (see hunt_rank.go).  A page that carries a freeze id is
	// such a page: it asks the cache first.  Page 1 always computes, and
	// keeps what it computed for the pages that will follow it.
	//
	// A search -- any of the page's own filters -- hides the tables (the site
	// and the hosts alone do not: the tables follow those), so it does not
	// wait for them either.
	filtering := ipFilter != "" || ja4Filter != "" || uaFilter != "" || refFilter != "" ||
		phaseFilter != "" || forceReasonFilter != "" || asnFilter > 0
	wantASN := h.IPGeo != nil && h.IPGeo.ASNLoaded()
	rankKey := huntRankKey(rng, sinceMin, customFromTS, customToTS, freezeID, siteFilter, hostFilters)
	ranks, reused := huntRankSet{}, false
	if q.Get("asof") != "" {
		ranks, reused = h.huntRank.get(rankKey)
	}
	if !reused && !filtering {
		ranks = h.runHuntRankings(huntCtx, sinceMin, siteFilter, hostFilters, wantASN)
		h.huntRank.put(rankKey, ranks)
	}
	rankFailed := ranks.failed
	if rankFailed == nil {
		rankFailed = map[string]bool{}
	}
	ipRankRaw, ja4RankRaw, uaRankRaw := ranks.ip, ranks.ja4, ranks.ua

	cur := h.snapshotSettings().Nginx

	// IP ranking: a badge where the address is banned, the BAN button
	// otherwise.  The button bans the address whatever its fingerprint, so
	// that is what the badge says: with one fingerprint of the address
	// banned -- a trap's ban -- the row says so and keeps the button.
	type ipRankRow struct {
		Key         string
		Count       int
		Banned      bool   // a ban on the address as a whole, or on a prefix that holds it
		PartBanned  bool   // a ban on the address with one of its fingerprints
		BypassIP    bool   // true if in the bypass_ips list (= rescued, BAN unnecessary)
		CountryCode string // ISO 3166-1 alpha-2 (= IP-geo lookup. empty if mmdb is not loaded)
	}
	ipRank := make([]ipRankRow, 0, len(ipRankRaw))
	bypassSet := map[string]bool{}
	for _, ip := range cur.BypassIPs {
		bypassSet[strings.TrimSpace(ip)] = true
	}
	for _, r0 := range ipRankRaw {
		row := ipRankRow{Key: r0.Key, Count: r0.Count}
		if r0.Key != "" && h.BanMgr != nil {
			row.Banned = h.BanMgr.IsAddressBanned(r.Context(), r0.Key)
			row.PartBanned = !row.Banned && h.BanMgr.IsBanned(r.Context(), r0.Key, "")
		}
		if bypassSet[r0.Key] {
			row.BypassIP = true
		}
		// With or without a database: a local address is ipgeo.Local either way.
		if h.IPGeo != nil && r0.Key != "" {
			row.CountryCode = h.IPGeo.LookupInfo(r0.Key).Country
		}
		ipRank = append(ipRank, row)
	}

	// JA4 ranking: run the existing verdict resolution (= preset / extra).
	type ja4RankRow struct {
		Key     string
		Count   int
		Verdict string // verdict name if already registered, "" otherwise (= show button)
		Action  string // "bot" / "suspect" / "ok"
		Source  string // "preset:<id>" or "extra"
		Banned  bool   // a ban on the fingerprint, wherever it comes from
	}
	ja4Rank := make([]ja4RankRow, 0, len(ja4RankRaw))
	for _, r0 := range ja4RankRaw {
		row := ja4RankRow{Key: r0.Key, Count: r0.Count}
		if r0.Key != "" {
			if v, a, src := lookupJA4Verdict(r0.Key, cur); v != "" {
				row.Verdict, row.Action, row.Source = v, a, src
			}
			row.Banned = h.BanMgr.IsFingerprintBanned(r0.Key)
		}
		ja4Rank = append(ja4Rank, row)
	}

	// UA ranking: decide whether the UA hits an already-registered list
	// (= challenge_targets / search_bots).
	type uaRankRow struct {
		Key      string
		Count    int
		Listed   string // already-registered group / "extra" name, "" if unregistered
		Category string // "challenge" (= blocked) / "search_ai" (= rescued) / "" (= unregistered)
	}
	uaRank := make([]uaRankRow, 0, len(uaRankRaw))
	for _, r0 := range uaRankRaw {
		row := uaRankRow{Key: r0.Key, Count: r0.Count}
		if r0.Key != "" {
			row.Listed, row.Category, _ = lookupUAListed(r0.Key, cur)
		}
		uaRank = append(uaRank, row)
	}

	// ASN ranking: which NETWORKS the window came from, ordered by how many
	// distinct addresses each contributed.  This is the view the IP ranking
	// cannot give -- a botnet renting a few thousand addresses inside one
	// hosting AS puts every single one of them near the bottom of a
	// by-request ranking, while the network it rents from is the one thing
	// all of them share and the only handle wide enough to act on.
	type asnRankRow struct {
		ASN   uint
		Org   string
		IPs   int
		Count int
		Rule  string // action of the ASN rule already covering it, "" if none
	}
	var asnRank []asnRankRow
	if wantASN {
		asnRank = make([]asnRankRow, 0, len(ranks.asn))
		for _, r0 := range ranks.asn {
			asnRank = append(asnRank, asnRankRow{
				ASN: r0.ASN, Org: r0.Org, IPs: r0.IPs, Count: r0.Count,
				Rule: lookupASNRuleAction(r0.ASN, r0.Org, cur.Asn),
			})
		}
	}

	// Row count is no longer the signal: rows now includes whatever spilled in
	// from the neighbouring pages to finish a session, so it can exceed
	// pageSize on a full page and fall short on the last one.
	hasMore := hasMoreRows && offset+pageSize <= huntMaxOffset

	// Attach country code + ban status to event rows.  The same client is on
	// several rows, so each is looked up once: the country by address, the ban
	// by address and fingerprint, as nginx does.
	//   - CountryCode: empty when IP-geo is not loaded
	//   - Banned     : a ban is in force on the row's client
	// huntBanInfo: the ban-list record behind an "already BANned" row, surfaced
	// in a popover so the operator sees WHY the client is banned without leaving
	// the hunt log.  Source/Reason answer "what tripped it"; Action is the
	// effective enforcement; When/By/Expires give provenance.  Times are
	// pre-formatted in the operator's TZ (same cookie the rest of the page uses).
	type huntBanInfo struct {
		Range   string // the prefix, or the fingerprint, the ban is on; "" for a ban on the address
		Source  string
		Reason  string
		Action  string
		When    string
		By      string
		Expires string // "" = permanent
	}
	banTZ := resolveLocation(r)
	type huntEventRow struct {
		events.Row
		CountryCode string
		Banned      bool
		Ban         *huntBanInfo // nil unless a ban holds on the row's client
	}
	enriched := make([]huntEventRow, 0, len(rows))
	// With or without a database: a local address is ipgeo.Local either way.
	geoOK := h.IPGeo != nil
	banOK := h.BanMgr != nil
	ipCC := map[string]string{}
	bans := map[string]*huntBanInfo{} // by address and fingerprint; nil is not banned
	for _, e := range rows {
		if e.IP == "" {
			continue
		}
		if geoOK {
			if _, ok := ipCC[e.IP]; !ok {
				ipCC[e.IP] = h.IPGeo.LookupInfo(e.IP).Country
			}
		}
		if client := e.IP + "|" + e.JA4; banOK {
			if _, asked := bans[client]; asked {
				continue
			}
			bans[client] = nil
			if be, ok := h.BanMgr.On(e.IP, e.JA4); ok {
				info := &huntBanInfo{
					Source: be.Source,
					Reason: be.Reason,
					Action: h.BanMgr.EffectiveAction(be.Action, be.Source),
					When:   be.BannedAt.In(banTZ).Format("2006-01-02 15:04"),
					By:     be.BannedBy,
				}
				switch {
				case be.Scope == ban.ScopeJA4Only:
					info.Range = be.JA4
				case strings.Contains(be.IP, "/"):
					info.Range = be.IP
				}
				if !be.ExpiresAt.IsZero() {
					info.Expires = be.ExpiresAt.In(banTZ).Format("2006-01-02 15:04")
				}
				bans[client] = info
			}
		}
	}
	// The entry a row names, as the page calls it (forceEntryName): a custom
	// rule by its label, a UA preset by its label, a deny row's AS number or
	// country code as recorded.
	huntLang := i18n.Lang(i18n.Resolve(r))
	for _, e := range rows {
		row := huntEventRow{
			Row:         e,
			CountryCode: ipCC[e.IP],
			Ban:         bans[e.IP+"|"+e.JA4],
		}
		row.Banned = row.Ban != nil
		row.RuleNote = h.forceEntryNote(huntLang, e.ForceReason, e.Rule)
		enriched = append(enriched, row)
	}

	// Static-assets tip: when many hunt rows hit paths the static-assets
	// bypass preset would cover (= /static/, /assets/, /favicon.ico etc.),
	// suggest enabling the preset.  Skipped when the preset is already on
	// or the operator dismissed the tip in this browser.  Threshold of 20
	// matches the "many rows" intent without firing on the occasional
	// /robots.txt hit in a quiet hour.
	staticAssetsTipHits := 0
	showStaticAssetsTip := false
	if !bypassPathsPresetEnabled(cur.BypassPaths, "static-assets") &&
		!isHuntTipDismissed(r, "static-assets") {
		pats := compileStaticAssetsTipPatterns()
		for _, e := range enriched {
			p := e.Path
			if p == "" {
				continue
			}
			if i := strings.IndexByte(p, '?'); i >= 0 {
				p = p[:i]
			}
			for _, re := range pats {
				if re.MatchString(p) {
					staticAssetsTipHits++
					break
				}
			}
		}
		if staticAssetsTipHits >= 20 {
			showStaticAssetsTip = true
		}
	}

	// Custom-range calendar: pre-fill the date inputs with the current window and
	// bound them to [oldest event, today] in the operator TZ.
	loc := resolveLocation(r)
	oldestTS, _ := dashboard.OldestEventTS(huntCtx, h.DB)
	dataMinDate := ""
	if oldestTS > 0 {
		dataMinDate = time.Unix(oldestTS, 0).In(loc).Format("2006-01-02")
	}
	nowT := time.Now()
	dataMaxDate := nowT.In(loc).Format("2006-01-02")
	customFrom := strings.TrimSpace(q.Get("from"))
	if customFrom == "" {
		if customValid {
			customFrom = time.Unix(customFromTS, 0).In(loc).Format("2006-01-02")
		} else {
			customFrom = nowT.Add(-time.Duration(sinceMin) * time.Minute).In(loc).Format("2006-01-02")
		}
	}
	customTo := strings.TrimSpace(q.Get("to"))
	if customTo == "" {
		customTo = nowT.In(loc).Format("2006-01-02")
	}

	// visibleSessions: what the session-collapse JS will leave on screen --
	// one line per beacon token plus every token-less row.  Feeds the pager
	// caption so "100 rows" and "20 visible lines" stop contradicting.
	visibleSessions := 0
	seenTok := map[string]bool{}
	for i := range enriched {
		tok := enriched[i].BeaconToken
		if tok == "" {
			visibleSessions++
			continue
		}
		if !seenTok[tok] {
			seenTok[tok] = true
			visibleSessions++
		}
	}
	rowUAList := make([]string, len(enriched))
	for i := range enriched {
		rowUAList[i] = enriched[i].UA
	}
	// The network card only renders when the ASN database can name networks.
	renderedCards := []string{"ip", "ja4", "ua"}
	if len(asnRank) > 0 {
		renderedCards = append(renderedCards, "asn")
	}
	rankFolded = dropFoldIfAllFolded(rankFolded, renderedCards)
	huntSites := make([]string, 0, len(enriched))
	for _, r := range enriched {
		huntSites = append(huntSites, r.Site)
	}
	// multi-site or not no longer gates the badge (a row always names its
	// site); only the ghost styling still needs the defined-set comparison.
	_, huntGhostSites := siteBadgeState(huntSites, h.snapshotSettings())
	huntBanAct, huntBanEffect := h.banDialogEffect()
	// The active filters, carried by the range links and the custom-range
	// form so that changing the period keeps what the operator narrowed
	// the log to (the preset links carried only the range and dropped the
	// rest).  Only what narrows the log: the page offset and the as-of mark
	// are a position in it and start over with the period.
	var filterPairs []huntFilter
	for _, f := range []huntFilter{
		{"ip", ipFilter}, {"ja4", ja4Filter}, {"ua", uaFilter}, {"ref", refFilter},
		{"phase", phaseFilter}, {"force_reason", forceReasonFilter},
		{"asn", map[bool]string{true: strconv.Itoa(asnFilter), false: ""}[asnFilter > 0]},
		{"n", map[bool]string{true: strconv.Itoa(pageSize), false: ""}[q.Get("n") != ""]},
	} {
		if f.Value != "" {
			filterPairs = append(filterPairs, f)
		}
	}
	filterQuery := ""
	if len(filterPairs) > 0 {
		filterQuery = "&" + huntQuery(filterPairs)
	}
	// And the period, carried by what narrows the log: a custom one is its
	// two dates.  "custom" without them is the last 24 hours, so a click on a
	// ranking's magnifier, the filter bar and a ban each led from the day
	// under study to an empty log.
	periodPairs := []huntFilter{{"range", rng}}
	if customValid {
		periodPairs = append(periodPairs, huntFilter{"from", customFrom}, huntFilter{"to", customTo})
	}
	// A ban or a rule comes back to the page it was made from, its place in
	// the log included.
	back := append(slices.Clone(periodPairs), filterPairs...)
	if offset > 0 {
		back = append(back, huntFilter{"offset", strconv.Itoa(offset)}, huntFilter{"asof", strconv.FormatInt(freezeID, 10)})
	}
	data := map[string]any{
		"FilterPairs": filterPairs,
		// A URL fragment the links append as it is; as a plain string the
		// escaper would take it for one query value and encode its & and =.
		"FilterQuery": template.URL(filterQuery),
		"PeriodPairs": periodPairs,
		"PeriodQuery": template.URL(huntQuery(periodPairs)),
		"BackQuery":   huntQuery(back),
		"Lang":        i18n.Resolve(r),
		"TZ":          resolveTZ(r),
		"CustomFrom":  customFrom,
		"CustomTo":    customTo,
		"DataMinDate": dataMinDate,
		"DataMaxDate": dataMaxDate,
		"BasePath":    h.cfg().Server.BasePath,
		"Version":     h.Version,
		"Range":       rng,
		"SinceMin":    sinceMin,
		"IPFilter":    ipFilter,
		"IPUnread":    ipUnread,
		// The beacons the per-address limit refused from the filtered address
		// (pass_trace.go): what the rows below cannot show about it.
		"BeaconDropped":    beaconDropped,
		"BeaconDroppedOne": beaconDroppedOne,
		"BeaconDroppedAgo": beaconDroppedAgo,
		"JA4Filter":        ja4Filter,
		"UAFilter":         uaFilter,
		"RefFilter":        refFilter,
		"Phase":            phaseFilter,
		"ForceReason":      forceReasonFilter,
		"RankFolded":       rankFolded,
		"RankUAFull":       rankUAFull,
		"ASNFilter":        asnFilter,
		"ASNFilterIPs":     asnIPs,
		"ASNFilterOrg":     asnOrg,
		"ASNFilterMore":    asnIPTotal > asnIPs,
		"Filtering":        filtering,
		// The filters as a custom-rule draft (the filter bar's "make a rule").
		"CustomRuleDraftHref": huntCustomRuleDraft(ipFilter, ja4Filter, uaFilter, asnFilter, i18n.Resolve(r)),
		// UABotNote: per listed-crawler UA, which reading its badge note
		// carries (address check failed / configured target / generic).
		"UABotNote":      uaBotNoteByUA(rowUAList, cur),
		"Rows":           enriched,
		"RowsGhostSites": huntGhostSites,
		"SiteBadge":      siteBadgeForJS(h.snapshotSettings()),
		"RankFailed":     rankFailed,
		"RankTimeout":    int(rankQueryTimeout / time.Second),
		"IPRank":         ipRank,
		"JA4Rank":        ja4Rank,
		"UARank":         uaRank,
		"ASNRank":        asnRank,
		"Offset":         offset,
		"PageSize":       pageSize,
		"NextOffset":     offset + pageSize,
		"PrevOffset":     maxInt(offset-pageSize, 0),
		"HasMore":        hasMore,
		"HasPrev":        offset > 0,
		// Range caption fits the seek pager's right-hand info slot.  We don't
		// expose a total (= unmask_event would need a window-scoped COUNT(*)
		// that doesn't scale), but "N-M 件目を表示中" is cheap and useful.
		"PagerSeek": buildHuntPagerSeek(
			i18n.Resolve(r), rng, ipFilter, ja4Filter, uaFilter, phaseFilter, q,
			offset, pageSize, offset > 0, hasMore,
			huntRangeText(i18n.Resolve(r), offset, len(enriched), visibleSessions),
			freezeID,
		),
		"Saved": q.Get("saved") != "",
		// SavedReload: the saved thing was a rule in the nginx config, which
		// unmask regenerates but does not load -- the banner says so, the same
		// way the settings tab does after a save.
		"SavedReload": q.Get("reload") == "1",
		"Error":       readFlash(w, r, h.cfg().Server.BasePath, "err"),
		// Static-assets tip: rendered as a dismissible banner above the
		// range bar when paths matching the static-assets preset show up
		// ≥ 20 times in the current page.
		"ShowStaticAssetsTip": showStaticAssetsTip,
		"StaticAssetsTipHits": staticAssetsTipHits,
		"StaticAssetsTipHref": h.cfg().Server.BasePath + "/admin/settings/bypass-paths/",
		// Hosts / HostSelected / SelfHostID are injected commonly by addMeToData.
		// CommunityBansActive: whether to show the shared row in the BAN
		// confirmation dialog.  true only when submit_enabled=true AND the
		// terms have been accepted.  false -> the dialog is a plain confirm.
		"CommunityBansActive": h.snapshotSettings().CommunityBans.SubmitActive(),
		"BanDialogAction":     huntBanAct,
		"BanDialogEffectKey":  huntBanEffect,
		"BanNet64":            h.banNet64,
		// Defaults the two rule dialogs quote back.  A UA rule carries no
		// action of its own -- the whole black list runs one -- so the UA
		// dialog states which one will apply instead of offering a choice the
		// config cannot store.  The ASN dialog does offer one, and labels its
		// "inherit" option with what inheriting resolves to.
		"UAResolvedAction":     h.resolvedUABlacklistAction(),
		"LabelMax":             labelMax,
		"ASNDefaultRuleAction": h.snapshotSettings().Nginx.Asn.ResolvedDefaultRuleAction(),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "hunt.html", data); err != nil {
		log.Printf("hunt render: %v", err)
	}
}

// rangeToMinutes mirrors the range parsing in AdminHunt so the action
// handler can resolve the same sample window the ranking aggregated over.
// Unknown / empty -> 60 minutes (= the "1h" default).
// lookupASNRuleAction reports the action of the ASN-tab rule already covering a
// network, or "" when none does.  It answers the only question the ranking has
// to answer before the operator acts: "have I already dealt with this one?"
//
// Both rule shapes are checked the way the ASN axis itself resolves them -- an
// exact AS number, and an organization-name substring (which is also how the
// built-in hosting-provider presets match, so an enabled "Amazon" preset shows
// up here for every Amazon AS), then the AS numbers a preset names outright
// (Linode, whose org name it shares with networks it does not run).
// Rate-mode rules are reported too: throttled is
// not untouched, and showing such a row as unhandled would invite a second,
// conflicting rule.
func lookupASNRuleAction(asn uint, org string, cfg settings.AsnConfig) string {
	if asn != 0 {
		for _, r := range cfg.EnabledASNRules() {
			if r.ASN == asn {
				return r.Action
			}
		}
	}
	if org != "" {
		lower := strings.ToLower(org)
		for _, p := range cfg.EnabledOrgPatterns() {
			if pat := strings.ToLower(strings.TrimSpace(p.Pattern)); pat != "" && strings.Contains(lower, pat) {
				return p.Action
			}
		}
	}
	if asn != 0 {
		for _, p := range cfg.EnabledProviderASNs() {
			if p.ASN == asn {
				return p.Action
			}
		}
	}
	// Rate-mode rules live in a separate list (they render as a throttle zone,
	// not an immediate action), so they need their own pass.
	for _, r := range cfg.RateRules() {
		if r.ASN != 0 && r.ASN == asn {
			return r.Action
		}
		if r.Org != "" && org != "" && strings.Contains(strings.ToLower(org), strings.ToLower(r.Org)) {
			return r.Action
		}
	}
	return ""
}

func rangeToMinutes(rng string) int {
	switch strings.TrimSpace(rng) {
	case "6h":
		return 360
	case "24h":
		return 1440
	default:
		return 60
	}
}

// AdminHuntAction: POST /admin/hunt/action — dispatch on op:
//
//	op=ban           : add ip + ja4 to the persistent BAN list
//	                   (= source=manual / reason="bot hunt")
//	op=ua_blacklist  : add a UA pattern to ChallengeTargets.Extra
//	op=ja4_bot       : add a JA4 pattern to JA4Verdicts.Extra (= action=bot)
//
// banReasonMax / shareCommentMax bound the BAN dialog's reason and comment;
// partial_ban_dialog.html carries the same numbers on the fields (a test holds
// the two together).  The reason column holds 255 characters; the hub clamps a
// comment at 280.
const (
	banReasonMax    = 200
	shareCommentMax = 280
)

func (h *Handler) AdminHuntAction(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	base := h.cfg().Server.BasePath
	redirFlag := func(msg, extra string) {
		dst := base + "/admin/hunt/?" + huntBackQuery(r)
		// The advisor page posts its BAN through this handler so both pages
		// share one dialog and one code path; send it back where it came from.
		switch strings.TrimSpace(r.FormValue("return_to")) {
		case "advisor":
			dst = h.advisorBack(r)
		case "let-through":
			// The "Let through" tab posts its BAN here too; its window rides
			// in the range field.
			dst = base + "/admin/let-through/?window=" + url.QueryEscape(r.FormValue("range"))
		}
		if msg == "" {
			dst += "&saved=1" + extra
		} else {
			setFlash(w, r, base, "err", msg)
		}
		http.Redirect(w, r, dst, http.StatusFound)
	}
	redir := func(msg string) { redirFlag(msg, "") }
	lang := i18n.Resolve(r)
	// A value past its limit is refused with the limit, the way the page
	// refuses it as the operator types (partial_ban_dialog.html, hunt.html):
	// this is for a request that did not come through the page.
	tooLong := func(s string, max int) bool { return utf8.RuneCountInString(s) > max }
	// redirRendered: for the ops that write a rule into the nginx config.  A
	// BAN lands in the ban file, which the module re-reads by mtime, so it is
	// live the moment it is saved -- these are not.  Rendering happens here;
	// the reload is the operator's (unmask never touches nginx), so the banner
	// has to say that the rule is on disk and not yet in the running server.
	redirRendered := func() { redirFlag("", "&reload=1") }

	pay := SessionFromContext(r)
	if pay == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	meUsername := ""
	if h.UserRepo != nil {
		if me, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
			meUsername = me.Username
		}
	}

	op := r.FormValue("op")
	switch op {
	case "ban":
		ip := strings.TrimSpace(r.FormValue("ip"))
		ja4 := strings.TrimSpace(r.FormValue("ja4"))
		durSec, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("duration_sec")), 10, 64)
		if ip == "" && ja4 == "" {
			redir("ip or ja4 is required")
			return
		}
		if h.BanMgr == nil {
			redir("ban manager not configured")
			return
		}
		// reason is operator-editable in the BAN dialog.  The local BAN always
		// needs a reason, so fall back to the auto default when empty; the
		// shared (hub) reason, however, is sent verbatim -- empty included (=
		// the operator chose to share without a reason).
		rawReason := strings.TrimSpace(r.FormValue("reason"))
		if tooLong(rawReason, banReasonMax) {
			redir("ban: " + i18n.Tf(lang, "err.value_long", banReasonMax))
			return
		}
		if tooLong(r.FormValue("comment"), shareCommentMax) {
			redir("ban: " + i18n.Tf(lang, "err.value_long", shareCommentMax))
			return
		}
		banReason := rawReason
		if banReason == "" {
			banReason = "bot hunt"
		}
		// Scope comes from the form (= JA4 ranking sets ja4_only).  Empty
		// falls back to DeriveScope.
		scope := strings.TrimSpace(r.FormValue("scope"))
		// An IPv6 client goes on from the next address of its /64, pass in
		// hand, so the ban is on the /64 and, like the automatic ones there
		// (ban.AddAutoNet), on every fingerprint -- unless the dialog came
		// back with "this address only".  A form that says neither (a page
		// opened before the dialog asked) gets the default the dialog has.  A
		// shared exit's /64 is not on offer (banNet64).
		banIP, banJA4, beside := ip, ja4, ""
		if net64 := h.banNet64(ip); net64 != "" && scope != ban.ScopeJA4Only && r.FormValue("address_only") != "1" {
			banIP, banJA4, scope = net64, "", ban.ScopeIPOnly
			beside = ip // for the audit record
		}
		// A ban an operator placed is not undone from a button: the row would be
		// written again with the default action, a new end and this reason, or
		// a narrower one put in front of it.  The pages show no button for a
		// banned client; this is for a page opened before the ban, and for a
		// button that asks for another width.
		if on, ok := h.BanMgr.OperatorsBan(banIP, banJA4, scope); ok {
			redir(i18n.Tf(lang, "hunt.ban.already", on.BannedBy, h.BanMgr.EffectiveAction(on.Action, on.Source)))
			return
		}
		if err := h.BanMgr.AddManualWithScope(r.Context(), banIP, banJA4, scope, banReason, meUsername, "", durSec); err != nil {
			if errors.Is(err, ban.ErrBypassed) && banIP != ip && !h.BanBypassMatch(ip) {
				redir(i18n.Tf(lang, "hunt.ban.net64_bypassed", banIP))
				return
			}
			redir("ban: " + err.Error())
			return
		}
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "hunt_ban", banClient(banIP, banJA4), banRecord{
				Address: beside, Scope: ban.EffectiveScope(banIP, banJA4, scope), Action: h.banActionRecord("", ban.SourceManual), Reason: banReason, DurationSec: &durSec}.String())
		}
		// submit to community bans (= async if the share checkbox is ON and a
		// CommunityBans client exists).  If the submit fails, the BAN itself
		// still succeeds.
		if h.CommunityBans != nil && strings.TrimSpace(r.FormValue("share")) == "1" {
			comment := r.FormValue("comment")
			// accept_terms=1: case where the user accepted the terms and shared
			// from inside the dialog while previously opted out.  Flip
			// settings.CommunityBans's SubmitEnabled + TermsAcceptedAt here so
			// that subsequent shares are enabled (= the user can revoke from
			// the settings tab).
			if strings.TrimSpace(r.FormValue("accept_terms")) == "1" {
				h.acceptCommunityTermsFrom(r, pay.UserID, meUsername, "hunt_ban_dialog")
			}
			go func(ip, ja4, reason, comment string) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := h.CommunityBans.Submit(ctx, communitybans.SubmitRequest{
					IP: ip, JA4: ja4, Reason: reason, Comment: comment,
					BanSource: ban.SourceManual,
				}); err != nil {
					log.Printf("communitybans: submit ban %s|%s: %v", LogSafe(ip), LogSafe(ja4), err)
				}
			}(ip, ja4, rawReason, comment)
		}
		redir("")
		return

	case "ua_blacklist":
		// One marker at most, as the settings form stores it.
		pat := settings.NormalizePattern(strings.TrimSpace(r.FormValue("pattern")))
		title := strings.TrimSpace(r.FormValue("title"))
		if tooLong(title, labelMax) {
			redir("ua_blacklist: " + i18n.Tf(lang, "err.value_long", labelMax))
			return
		}
		if pat == "" {
			redir("pattern is required")
			return
		}
		// The UA the pattern was built from, so the server can check the one
		// thing a regex check cannot: that the pattern still matches it.
		if src := r.FormValue("ua"); src != "" {
			if re, err := regexp.Compile(settings.PatternRegex(pat)); err == nil && !re.MatchString(src) {
				redir("ua_blacklist: the pattern does not match the UA it came from")
				return
			}
		}
		if err := h.appendUABlacklist(r, pat, title, strings.TrimSpace(r.FormValue("action")), meUsername, pay.UserID); err != nil {
			redir("ua_blacklist: " + err.Error())
			return
		}
		redirRendered()
		return

	// op=asn_rule: add an exact-ASN rule from the hunt ranking, so acting on a
	// network does not mean leaving the page the evidence is on.  The settings
	// tab remains the place to edit one (rate, org rules, ordering); this
	// writes the one shape the ranking can express -- a numbered AS with an
	// action.
	case "asn_rule":
		asn, err := strconv.ParseUint(strings.TrimPrefix(strings.TrimSpace(r.FormValue("asn")), "AS"), 10, 32)
		if err != nil || asn == 0 {
			redir("asn is required")
			return
		}
		if err := h.appendASNRule(r, uint(asn), strings.TrimSpace(r.FormValue("label")),
			strings.TrimSpace(r.FormValue("action")), meUsername, pay.UserID); err != nil {
			redir("asn_rule: " + err.Error())
			return
		}
		redirRendered()
		return

	case "ja4_bot":
		pat := strings.TrimSpace(r.FormValue("pattern"))
		title := strings.TrimSpace(r.FormValue("title"))
		if tooLong(title, labelMax) {
			redir("ja4_bot: " + i18n.Tf(lang, "err.value_long", labelMax))
			return
		}
		if pat == "" {
			redir("pattern is required")
			return
		}
		if err := h.appendJA4Bot(r, pat, title, meUsername, pay.UserID); err != nil {
			redir("ja4_bot: " + err.Error())
			return
		}
		// Optional community share: when share=1, POST (sample IP, JA4) to
		// the shared feed with BanSource=ja4_ranking so the hub's judge can
		// upgrade the entry to ja4_only (= operator endorsed the fingerprint,
		// not the specific IP).  The user only picked a JA4 in the ranking;
		// admin resolves a representative IP for the same window internally
		// so the hub still receives an (ip, ja4) pair (= ja4-only submit is
		// supported too, but a pair gives richer signal to other consumers).
		// Submit failures don't roll back the local JA4Verdicts.Extra append.
		if h.CommunityBans != nil && strings.TrimSpace(r.FormValue("share")) == "1" {
			ja4 := pat // ja4_bot's pattern IS the JA4 fingerprint
			rawReason := strings.TrimSpace(r.FormValue("reason"))
			comment := r.FormValue("comment")
			// Resolve a representative IP for this JA4 within the same window
			// the ranking aggregated over.  Best-effort: empty when no IP was
			// observed.  hub validation now accepts (ja4) without (ip).
			sampleIP, _ := events.SampleIPForJA4(r.Context(), h.DB, rangeToMinutes(r.FormValue("range")), ja4)
			// accept_terms=1: mirror the op=ban path so opting in via the JA4
			// ranking dialog also activates community submit for future BANs.
			if strings.TrimSpace(r.FormValue("accept_terms")) == "1" {
				h.acceptCommunityTermsFrom(r, pay.UserID, meUsername, "hunt_ja4_ranking_dialog")
			}
			go func(ip, ja4, reason, comment string) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := h.CommunityBans.Submit(ctx, communitybans.SubmitRequest{
					IP: ip, JA4: ja4, Reason: reason, Comment: comment,
					BanSource: ban.SourceJA4Ranking,
				}); err != nil {
					log.Printf("communitybans: submit ja4_ranking %s|%s: %v", LogSafe(ip), LogSafe(ja4), err)
				}
			}(sampleIP, ja4, rawReason, comment)
		}
		redirRendered()
		return

	default:
		redir("unknown op: " + op)
	}
}

// siteBadgeState decides whether an events row should show which site it
// belongs to, from the rows themselves rather than from how many options the
// site picker happens to offer.
//
// The badge used to be gated on `len(SitePickerOptions) > 1`, which is a proxy
// for "this install has several sites" -- and in defined mode the picker lists
// only DECLARED sites, so an install that declared exactly one never showed the
// badge at all.  That is precisely the install where it matters: the log still
// carries every Host the server answered, so the operator saw records for a
// Host they never declared with nothing naming it.  Observed on unmask.sh,
// where 296 scanner hits on the bare IP sat in the log indistinguishable from
// traffic to the real site.
//
// Returns whether the visible rows span more than one site, and the set of
// sites that are NOT declared (empty outside defined mode).  A row shows its
// site when either applies: mixed view, or a Host nobody declared.
func siteBadgeState(sites []string, cfg settings.Settings) (multi bool, ghosts map[string]bool) {
	seen := map[string]bool{}
	for _, s := range sites {
		if s != "" {
			seen[s] = true
		}
	}
	multi = len(seen) > 1
	ghosts = map[string]bool{}
	if cfg.Sites.ResolvedMode() != settings.SiteModeDefined {
		return multi, ghosts
	}
	defined := cfg.Sites.DefinedSet()
	for s := range seen {
		if !defined[s] {
			ghosts[s] = true
		}
	}
	return multi, ghosts
}

// ghostSiteSet: the ghosts among the sites a page names -- a site not in the
// defined list, in defined mode -- for the template that colours its label
// amber the way the hunt's rows are.  Every page that prints a site name
// reads such a map (RowsGhostSites on the events partial, GhostSites
// elsewhere), so a spoofed Host or an unregistered vhost looks the same
// wherever it appears.
func (h *Handler) ghostSiteSet(names []string) map[string]bool {
	// "default" is the all-sites sentinel the site list always carries as a
	// row (dashboard.Sites synthesizes it); no vhost normalizes to it, and it
	// is nobody's spoofed Host.
	real := make([]string, 0, len(names))
	for _, n := range names {
		if n != "default" {
			real = append(real, n)
		}
	}
	_, ghosts := siteBadgeState(real, h.snapshotSettings())
	return ghosts
}

// siteBadgeJS: what the hunt page's script needs to colour the site badge of
// a row it builds itself (the live tail) as the server-rendered rows are
// coloured.  A row that arrives live may name a site the page had not seen
// when it was rendered, so the script gets the defined list rather than the
// ghost list: in defined mode a site outside it is a ghost; in any other
// mode nothing is.
type siteBadgeJS struct {
	DefinedMode bool     `json:"definedMode"`
	Defined     []string `json:"defined"`
}

func siteBadgeForJS(cfg settings.Settings) siteBadgeJS {
	out := siteBadgeJS{Defined: []string{}}
	if cfg.Sites.ResolvedMode() != settings.SiteModeDefined {
		return out
	}
	out.DefinedMode = true
	for s := range cfg.Sites.DefinedSet() {
		out.Defined = append(out.Defined, s)
	}
	sort.Strings(out.Defined)
	return out
}

// resolvedUABlacklistAction: the chain a black-listed UA actually walks into.
// ChallengeTargets.DefaultAction when set, otherwise the operating mode's own
// default -- the same fallback the serve path takes.  The dialog shows this
// rather than a picker because the config has one action for the whole black
// list, not one per pattern.
func (h *Handler) resolvedUABlacklistAction() string {
	return h.snapshotSettings().UABlacklistChain()
}

// validUAPattern: the rule the settings-tab form applies to a UA pattern
// (pairExtras), in one place so the hunt path cannot drift from it.  Reject
// quote / backslash / control characters, which would break out of the
// quoted map entry, and anything that is not a regex, which nginx refuses to
// load at all.
func validUAPattern(pattern string) error {
	if strings.TrimSpace(pattern) == "" {
		return fmt.Errorf("pattern is empty")
	}
	// A literal pattern is escaped when it is rendered, so it may contain
	// anything a UA can -- the rules below are about what an operator may
	// hand-write as a regex, not about what a value may hold.
	if settings.IsLiteralPattern(pattern) {
		if strings.ContainsAny(pattern, "\x00\r\n") {
			return fmt.Errorf("pattern may not contain control characters")
		}
		return nil
	}
	if strings.ContainsAny(pattern, "\"\\\x00\r\n") {
		return fmt.Errorf(`pattern may not contain " \ or control characters`)
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("not a valid regular expression: %w", err)
	}
	return nil
}

// acceptCommunityTermsFrom turns community submit on for an operator who
// accepted the terms inside a hunt dialog (accept_terms=1), as the settings
// tab's clickwrap does, and records who did and from where.  Already
// active: nothing is written or recorded.  A failure is logged and no more,
// as the BAN the dialog was about still goes through.
func (h *Handler) acceptCommunityTermsFrom(r *http.Request, userID int64, username, from string) {
	errActive := errors.New("community submit is already active")
	_, err := h.mutateSettings(func(cur *settings.Settings) error {
		if cur.CommunityBans.SubmitActive() {
			return errActive
		}
		cur.CommunityBans.SubmitEnabled = true
		if cur.CommunityBans.TermsAcceptedAt == 0 {
			cur.CommunityBans.TermsAcceptedAt = time.Now().Unix()
		}
		// Stamp the version so SubmitActive()'s version gate is satisfied
		// (= same as the settings-tab clickwrap path).
		cur.CommunityBans.TermsAcceptedVersion = settings.CurrentCommunityBansTermsVersion
		cur.Nginx.SeenVersion = "v" + h.Version
		return nil
	})
	switch {
	case err == nil:
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), userID, username, "community_bans_accept_terms",
				"", `{"from":"`+from+`"}`)
		}
	case errors.Is(err, errActive):
	default:
		log.Printf("communitybans: accept_terms: %v", err)
	}
}

// renderHuntRule renders nginx's configuration for a rule hunt has just added.
// The rule is saved and has its row in the audit log by then: a render that
// fails on its own (a full disk, the output directory) used to return ahead of
// the row, and said nothing of the rule being in force, so it was added twice.
func (h *Handler) renderHuntRule(cur settings.Settings, tab string) error {
	if err := nginxconf.RenderFor(cur, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: tab}); err != nil {
		return fmt.Errorf("the rule is saved, but nginx's configuration could not be rendered: %w", err)
	}
	return nil
}

// appendASNRule: add an exact-ASN rule to Nginx.Asn.Rules.  Mirrors
// appendUABlacklist -- load, append, save, render -- and takes the same shape
// the settings tab writes so a rule added here is indistinguishable from one
// added there.  Rate is left unset (= inherit); the ranking has no opinion on
// throttling, and the settings tab is where that gets tuned.
func (h *Handler) appendASNRule(r *http.Request, asn uint, label, action, username string, userID int64) error {
	if action != "" && !settings.IsValidGeoAction(action) {
		return fmt.Errorf("unknown action %q", action)
	}
	label = strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(strings.TrimSpace(label))
	// Refused with the limit, as the dialog refuses it while typing; this is
	// for a request that did not come through the dialog.  In characters: a
	// byte count cut a Japanese label at a third of that, mid-character.
	if utf8.RuneCountInString(label) > labelMax {
		return errors.New(i18n.Tf(i18n.Resolve(r), "err.value_long", labelMax))
	}
	cur, err := h.mutateSettings(func(cur *settings.Settings) error {
		for i := range cur.Nginx.Asn.Rules {
			if cur.Nginx.Asn.Rules[i].ASN == asn {
				return fmt.Errorf("AS%d already has a rule", asn)
			}
		}
		cur.Nginx.Asn.Rules = append(cur.Nginx.Asn.Rules, settings.AsnRule{
			ASN: asn, Label: label, Action: action, Enabled: true, CreatedAt: nowUnix(),
		})
		cur.Nginx.SeenVersion = "v" + h.Version
		return nil
	})
	if err != nil {
		return err
	}
	if h.UserRepo != nil {
		h.UserRepo.Record(r.Context(), userID, username, "hunt_asn_rule",
			fmt.Sprintf("AS%d", asn), fmt.Sprintf(`{"label":%q,"action":%q}`, label, action))
	}
	return h.renderHuntRule(cur, "asn")
}

// fitColumn makes a parallel column of a rule list n entries long: the zero
// value -- no title, on, inherit -- where it stopped short, and cut where it
// ran past the rows (entries no row shows).  Then the entry appended next is
// the next row's.
func fitColumn[T any](col []T, n int) []T {
	if len(col) > n {
		return col[:n]
	}
	for len(col) < n {
		var zero T
		col = append(col, zero)
	}
	return col
}

// appendUABlacklist: append a new entry to ChallengeTargets.Extra.  Load
// the existing settings.yml -> append -> save -> render.
func (h *Handler) appendUABlacklist(r *http.Request, pattern, title, action, username string, userID int64) error {
	// Same validation as the settings-tab form: this path renders straight
	// into an nginx map, so it must not be the weaker way in.  It matters
	// most here, because the patterns arrive from the UA ranking and the
	// bots worth listing announce themselves as "Name/1.0 (+https://...)" --
	// the "(+" is an invalid repeat, so a raw UA from the ranking compiles
	// nowhere and nginx would refuse the config at the operator's NEXT
	// reload, which may be an urgent one for an unrelated reason.
	if err := validUAPattern(pattern); err != nil {
		return err
	}
	if action != "" && !settings.IsValidRateChallengeMode(action) {
		return fmt.Errorf("unknown action %q", action)
	}
	t := strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(title)
	cur, err := h.mutateSettings(func(cur *settings.Settings) error {
		// Every parallel column is fitted to the rows before this one takes its
		// entry, or the entry lands on another row: the action column has to grow
		// with the list even when this row inherits, and a title column that
		// stopped short (rows added in config.yml) or ran long (a row removed
		// there) put the new row's title on someone else's.
		ct := &cur.Nginx.ChallengeTargets
		rows := len(ct.Extra)
		ct.Extra = append(ct.Extra, pattern)
		ct.ExtraTitle = append(fitColumn(ct.ExtraTitle, rows), t)
		ct.ExtraDisabled = append(fitColumn(ct.ExtraDisabled, rows), false)
		// CreatedAt, not UpdatedAt: the row is new.  Stamping the edit date on a
		// row that has never been edited reads as "changed, origin unknown" in
		// the settings list, which is the opposite of what happened.
		ct.ExtraCreatedAt = append(fitColumn(ct.ExtraCreatedAt, rows), nowUnix())
		ct.ExtraUpdatedAt = append(fitColumn(ct.ExtraUpdatedAt, rows), 0)
		ct.ExtraAction = append(fitColumn(ct.ExtraAction, rows), action)
		cur.Nginx.SeenVersion = "v" + h.Version
		return nil
	})
	if err != nil {
		return err
	}
	if h.UserRepo != nil {
		h.UserRepo.Record(r.Context(), userID, username, "hunt_ua_blacklist",
			pattern, fmt.Sprintf(`{"title":%q,"action":%q}`, t, action))
	}
	return h.renderHuntRule(cur, "ua-filter")
}

// appendJA4Bot: add to JA4Verdicts.Extra with action=bot.
func (h *Handler) appendJA4Bot(r *http.Request, pattern, title, username string, userID int64) error {
	// Validate the pattern before it is rendered into the (root-loaded) nginx
	// map -- the settings-tab form does this, and this hunt path must not be a
	// weaker bypass.  Reject quote/backslash/control chars (config injection)
	// and an invalid regex (nginx -t failure).  render.go re-checks as a
	// backstop, but reject at the source for a clear error + no silent drop.
	pattern = strings.TrimSpace(pattern)
	if pattern == "" || strings.ContainsAny(pattern, "\"\\\x00\r\n") {
		return fmt.Errorf("invalid JA4 pattern")
	}
	if _, err := regexp.Compile(pattern); err != nil {
		return fmt.Errorf("invalid JA4 pattern regex: %w", err)
	}
	t := strings.NewReplacer("\n", " ", "\r", " ", "\"", "'", "\\", "/").Replace(title)
	// The name: "hunt_" and the pattern's letters and digits.  It used to
	// keep everything but "_" and "[", so a pattern anchored with "$" gave a
	// name nginx reads as a variable, and the configuration was refused
	// (settings.ValidVerdictLabel).
	var name strings.Builder
	for _, c := range pattern {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
			name.WriteRune(c)
		}
	}
	verdict := "hunt_" + name.String()
	if len(verdict) > 40 {
		verdict = verdict[:40]
	}
	cur, err := h.mutateSettings(func(cur *settings.Settings) error {
		// See appendUABlacklist: the columns are fitted to the rows first, and a
		// new row carries its creation date, not an edit.
		jv := &cur.Nginx.JA4Verdicts
		rows := len(jv.Extra)
		jv.Extra = append(jv.Extra,
			settings.JA4VerdictExtraRule{Pattern: pattern, Verdict: verdict, Action: nginxconf.JA4ActionBot})
		jv.ExtraTitle = append(fitColumn(jv.ExtraTitle, rows), t)
		jv.ExtraDisabled = append(fitColumn(jv.ExtraDisabled, rows), false)
		jv.ExtraCreatedAt = append(fitColumn(jv.ExtraCreatedAt, rows), nowUnix())
		jv.ExtraUpdatedAt = append(fitColumn(jv.ExtraUpdatedAt, rows), 0)
		settings.BackfillExtraVerdictIDs(cur) // ID-0 entries were just appended, so assign them now.
		cur.Nginx.SeenVersion = "v" + h.Version
		return nil
	})
	if err != nil {
		return err
	}
	if h.UserRepo != nil {
		h.UserRepo.Record(r.Context(), userID, username, "hunt_ja4_bot",
			pattern, fmt.Sprintf(`{"title":%q,"verdict":%q}`, t, verdict))
	}
	return h.renderHuntRule(cur, "ja4-verdicts")
}

// nowUnix: standalone helper (= a thin wrapper around time.Now().Unix() so
// tests don't need to stub it).
func nowUnix() int64 {
	return time.Now().Unix()
}

// huntRangeText builds the "N-M 件目 (S セッション) を表示中" caption shown
// next to the seek pager.  The session count is what the operator actually
// SEES: the client-side collapse folds a session's rows into one visible row,
// so a 100-row page can render as ~20 lines -- captioning only "100 件" reads
// as a bug ("where are my 100 rows?").  sessions <= 0 falls back to the plain
// row-range caption (overview and older callers).
func huntRangeText(lang i18n.Lang, offset, gotRows, sessions int) string {
	if gotRows <= 0 {
		return ""
	}
	if sessions > 0 {
		return i18n.Tf(lang, "pager.range_caption_sessions", offset+1, offset+gotRows, sessions)
	}
	return i18n.Tf(lang, "pager.range_caption", offset+1, offset+gotRows)
}

// huntMaxOffset: the deepest offset the event queries read
// (events.FetchPagedWithBleed).
const huntMaxOffset = 100000

// buildHuntPagerSeek builds a PagerSeekData for the hunt page.  The base
// query carries range / ip / ja4 / phase plus any host=... selections so
// pager links keep the operator's filters intact.
func buildHuntPagerSeek(lang i18n.Lang, rng, ipFilter, ja4Filter, uaFilter, phase string, q url.Values, offset, pageSize int, hasPrev, hasNext bool, rangeText string, freezeID int64) PagerSeekData {
	var sb strings.Builder
	sb.WriteByte('?')
	appendIfSet := func(k, v string) {
		if v == "" {
			return
		}
		sb.WriteString(url.QueryEscape(k))
		sb.WriteByte('=')
		sb.WriteString(url.QueryEscape(v))
		sb.WriteByte('&')
	}
	appendIfSet("range", rng)
	if rng == "custom" {
		appendIfSet("from", strings.TrimSpace(q.Get("from")))
		appendIfSet("to", strings.TrimSpace(q.Get("to")))
	}
	appendIfSet("ip", ipFilter)
	appendIfSet("ja4", ja4Filter)
	appendIfSet("ua", uaFilter)
	appendIfSet("phase", phase)
	// The other filters the page reads ride along too: the next page used
	// to drop them and list the whole window (a drill-down from a network
	// row or a Ref ID lost its subject on page 2).
	for _, k := range []string{"force_reason", "asn", "ref", "site"} {
		appendIfSet(k, strings.TrimSpace(q.Get(k)))
	}
	// host can be repeated (= multi-select).
	for _, h := range q["host"] {
		appendIfSet("host", h)
	}
	// Rows-per-page rides along so paging keeps the operator's choice; the
	// default is omitted to keep classic URLs stable.
	if pageSize != 100 {
		appendIfSet("n", strconv.Itoa(pageSize))
	}
	// The freeze id has to travel with the paging links: drop it and the next
	// page is computed against a log that has grown since, which is the
	// duplicate-rows bug it exists to prevent.
	live := sb.String()
	if freezeID > 0 {
		appendIfSet("asof", strconv.FormatInt(freezeID, 10))
	}
	seek := buildPagerSeekData(lang, sb.String(), offset, pageSize, hasPrev, hasNext, rangeText)
	// "First" is the exception, and deliberately so: it is the way back to the
	// newest events.  Carrying the freeze there would leave an operator who
	// paged away with no link that shows the log moving again -- they would
	// have to notice the URL.  The range buttons drop it for the same reason
	// (they rebuild the query from scratch).
	seek.FirstURL = strings.TrimSuffix(live, "&")
	if seek.FirstURL == "" {
		seek.FirstURL = "?"
	}
	return seek
}

// ownedSessionRows trims a bled read (page window + rows on both sides, see
// events.FetchPagedWithBleed) down to the sessions this page owns, keeping
// every row of those sessions even where it came from outside the window.
//
// A page owns a session when the session's NEWEST row falls inside the window.
// Without that rule the boundary sessions would render on both adjacent pages
// -- complete on each, but counted twice and read as duplicates.  With it,
// every session appears exactly once and whole: the page holding its newest
// row reaches back for the rest, and the neighbour skips it entirely.
//
// Rows with no beacon token (forward-auth `check`, anything ingested before
// the token existed) are their own session of one, so they simply have to be
// inside the window.
//
// hasMore reports whether the underlying query reached past the window's far
// edge, which is what the pager needs -- the returned row count cannot answer
// that any more, since it now includes borrowed rows.
func ownedSessionRows(rows []events.Row, windowStart, pageSize int) (owned []events.Row, hasMore bool) {
	windowEnd := windowStart + pageSize
	if windowEnd > len(rows) {
		windowEnd = len(rows)
	}
	if windowStart > len(rows) {
		windowStart = len(rows)
	}
	hasMore = len(rows) > windowEnd

	// Rows arrive newest-first, so the first row carrying a token is that
	// session's newest -- and the session belongs to this page only if that
	// row is in the window.
	ownedTok := map[string]bool{}
	for i := 0; i < len(rows); i++ {
		tok := rows[i].BeaconToken
		if tok == "" {
			continue
		}
		if _, seen := ownedTok[tok]; seen {
			continue
		}
		ownedTok[tok] = i >= windowStart && i < windowEnd
	}

	owned = make([]events.Row, 0, windowEnd-windowStart)
	for i, r := range rows {
		if r.BeaconToken == "" {
			if i >= windowStart && i < windowEnd {
				owned = append(owned, r)
			}
			continue
		}
		if ownedTok[r.BeaconToken] {
			owned = append(owned, r)
		}
	}
	return owned, hasMore
}

// rankCardKeys: the folding keys, and the only values accepted from the cookie.
// Anything else is dropped rather than passed to the template -- the value is
// operator-supplied and ends up in a class name.
var rankCardKeys = []string{"ip", "asn", "ja4", "ua"}

// resolveRankFolded reads unmask_rank_fold (comma-separated card keys) into a
// lookup the template can ask by name.
//
// The four rank cards share one row, and the widest data decides how much is
// left for the others -- a JA4 column of 36-character hashes or a network with
// long organisation names can leave the UA card too narrow to read.  Folding a
// card the operator does not need at that moment hands its width back to the
// ones they do, and the choice persists because it is a standing preference,
// not a per-visit one.
func resolveRankFolded(r *http.Request) map[string]bool {
	out := map[string]bool{}
	c, err := r.Cookie("unmask_rank_fold")
	if err != nil {
		return out
	}
	valid := map[string]bool{}
	for _, k := range rankCardKeys {
		valid[k] = true
	}
	for _, part := range strings.Split(decodeCookieValue(c.Value), ",") {
		if k := strings.TrimSpace(part); valid[k] {
			out[k] = true
		}
	}
	return out
}

// dropFoldIfAllFolded: keep at least one card open.
//
// The cookie names cards, not the ones this page actually renders -- the
// network card is omitted without an ASN database -- so a cookie written on an
// install that had one folds every card that is left, and the row renders empty
// with no control to click and no way back except clearing the cookie.  The
// browser guard cannot help: it only stops the state being created here.
func dropFoldIfAllFolded(folded map[string]bool, rendered []string) map[string]bool {
	for _, k := range rendered {
		if !folded[k] {
			return folded
		}
	}
	return map[string]bool{}
}

// cookieIsSet: a flag cookie the UI writes as "1" and deletes to clear.
func cookieIsSet(r *http.Request, name string) bool {
	c, err := r.Cookie(name)
	return err == nil && decodeCookieValue(c.Value) == "1"
}

// rebindLineageRow is one line of the lineage-travel table: what the events
// recorded, plus how much of the operator's cap the lineage has spent.
type rebindLineageRow struct {
	Lineage   string
	Short     string // first 8 chars -- the id is opaque, and the full 24 buys nothing
	IPs       int
	Rebinds   int
	Rejects   int
	Total     int  // lifetime re-binds, from the cap table
	Window    int  // re-binds inside the current hour
	CapKnown  bool // false when the cap row is gone (pruned / never written)
	AtCap     bool // the hourly budget is spent
	Spent     bool // the lifetime one is: it is re-bound no more
	LastSeen  template.HTML
	CapLimit  int
	HourLimit int
}

// rebindLineageRows merges the event-side ranking with the cap counters, which
// live in their own table so they survive event retention.  A lineage whose
// cap row has gone reports "unknown" rather than zero: zero would read as "has
// never re-bound", which is the opposite of what a listed lineage means.
func rebindLineageRows(ctx context.Context, h *Handler, rows []events.RebindLineageRow, loc *time.Location) []rebindLineageRow {
	if len(rows) == 0 {
		return nil
	}
	ids := make([]string, 0, len(rows))
	for _, r := range rows {
		ids = append(ids, r.Lineage)
	}
	caps := events.RebindLineageCaps(ctx, h.DB, ids)
	cfg := h.cfg()
	lifetime := cfg.Rebind.MaxRebindsResolved()
	hourly := cfg.Rebind.MaxRebindsPerHourResolved()
	out := make([]rebindLineageRow, 0, len(rows))
	for _, r := range rows {
		row := rebindLineageRow{
			Lineage: r.Lineage, Short: r.Lineage, IPs: r.IPs, Rebinds: r.Rebinds,
			Rejects: r.Rejects, LastSeen: timeTag(r.LastSeenTS, loc),
			CapLimit: lifetime, HourLimit: hourly,
		}
		if len(row.Short) > 8 {
			row.Short = row.Short[:8]
		}
		if c, ok := caps[r.Lineage]; ok {
			row.Total, row.Window, row.CapKnown = c[0], c[1], true
			row.AtCap = hourly > 0 && c[1] >= hourly
			row.Spent = lifetime > 0 && c[0] >= lifetime
		}
		out = append(out, row)
	}
	return out
}

// The rankings' budget (rankQueryTimeout) and the cache the pages of one
// paging session share live in hunt_rank.go.

// logRankErr records a ranking that could not be read.  Written to the log as
// well as shown in the UI: the operator sees WHICH table is missing, and the
// log says why -- a deadline against a slow scan reads differently from a
// database that is gone, and only one of them is fixed by waiting.
func logRankErr(name string, err error) {
	if err == nil {
		return
	}
	log.Printf("unmask: hunt %s ranking failed: %v", name, err)
}

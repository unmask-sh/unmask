// Persistent BAN tab: management screen for shared infrastructure used by
// multiple features (= honeypot / manual / future protected_failed etc.).
// admin role or higher can view / operate.
//
// Dispatch by op parameter:
//
//	op=add              : manual add with ip + ja4 + reason + duration_sec
//	op=delete           : unban by id
//	op=subscribe-toggle : turn the community bans subscribe (= pull) ON/OFF.  Top-right toggle only
//
// The honeypot-derived default TTL (= ban_duration) has been moved to settings/honeypot/.
// Detailed community-bans settings (terms / submit / URL override etc.) live in settings/community-bans/.
// The bans page is intentionally a shortcut UX that triggers only **subscribe (= receive)**.
package handlers

import (
	"context"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/cdn"
	"github.com/unmask-sh/unmask/admin/internal/communitybans"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// AdminBansIndex: GET /admin/bans/ — BAN list + manual-add form + community-bans browse.
func (h *Handler) AdminBansIndex(w http.ResponseWriter, r *http.Request) {
	if h.BanMgr == nil {
		http.Error(w, "ban manager not configured", http.StatusInternalServerError)
		return
	}
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}
	// Every ban is looked at -- the filter, the counts and the note on the
	// CDNs' addresses go over all of them -- and one page of them is drawn.
	entries, err := h.BanMgr.List(r.Context())
	if err != nil {
		log.Printf("bans: list: %v", err)
	}
	unread := err != nil

	// The country code draws the flag to the left of the address.  Cached per
	// address; empty where no database of countries is loaded.
	type banRow struct {
		ban.Entry
		CountryCode string
		// ResolvedAction is the action that actually applies once
		// Entry.Action falls back via BansConfig.ResolveAction.  Surfaced
		// in the list view so "(default)" rows still tell the operator
		// what's going to happen.
		ResolvedAction string
		// CDN: the CDN whose origin-facing address an automatic ban sits
		// on (cdn package) -- shown as such, and not written to nginx's
		// file nor held by the daemon's check.  "" otherwise.
		CDN string
	}
	cdnExtra := cdn.ParsePrefixes(h.cfg().Nginx.CDNEgressExtra)
	cdnBanned := h.cfg().Nginx.CDNEgressBan
	cdnOf := func(e ban.Entry) string {
		if cdnBanned || e.BannedBy != "" || e.IP == "" {
			return ""
		}
		if v, ok := cdn.Match(e.IP, cdnExtra); ok {
			return cdn.Name(v)
		}
		return ""
	}
	cdnRows := 0
	for _, e := range entries {
		if cdnOf(e) != "" {
			cdnRows++
		}
	}
	lang := i18n.Resolve(r)
	filter := banFilterOf(r.URL.Query())
	matched := filter.pick(entries)
	pageNo, pages := banPageOf(r.URL.Query().Get("page"), len(matched))
	banAction := h.cfg().BanAction
	banRows := make([]banRow, 0, bansPageSize)
	for _, e := range matched[min((pageNo-1)*bansPageSize, len(matched)):min(pageNo*bansPageSize, len(matched))] {
		row := banRow{Entry: e, ResolvedAction: strings.TrimSpace(e.Action), CDN: cdnOf(e)}
		if row.ResolvedAction == "" {
			row.ResolvedAction = banAction(e.Source)
		}
		// Asked with or without a database: a local address is ipgeo.Local
		// either way.
		if e.IP != "" && h.IPGeo != nil {
			row.CountryCode = h.IPGeo.LookupInfo(e.IP).Country
		}
		banRows = append(banRows, row)
	}
	cur := h.snapshotSettings()

	// The name this install has at the hub; the operator's own choice before
	// the one derived from its account.
	myHN := strings.TrimSpace(cur.CommunityBans.HNOverride)
	if myHN == "" {
		myHN = strings.TrimSpace(cur.CommunityBans.HN)
	}
	lifted, _ := strconv.Atoi(r.URL.Query().Get("lifted"))
	data := map[string]any{
		"BanTab":      "bans",
		"Lang":        lang,
		"TZ":          resolveTZ(r),
		"BasePath":    h.cfg().Server.BasePath,
		"Version":     h.Version,
		"Entries":     banRows,
		"Unread":      unread,
		"Total":       len(entries),
		"Matched":     len(matched),
		"Filter":      filter,
		"Sources":     banSourcesOf(entries),
		"Liftable":    newBanLift(filter, matched),
		"Lifted":      lifted,
		"Pager":       buildPagerData(lang, pageNo, pages, bansPageSize, len(matched), "?"+filter.query()),
		"CDNRows":     cdnRows,
		"Bans":        h.cfg().Nginx.Bans,
		"Saved":       r.URL.Query().Get("saved") != "",
		"SavedReload": r.URL.Query().Get("reload") == "1",
		"Error":       readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"MyHN":        myHN,
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "bans.html", data); err != nil {
		log.Printf("bans render: %v", err)
	}
}

// AdminCommunityBansIndex: GET /admin/community-bans/{$} — dedicated browse
// page for the hub feed.  Was an inline card on /admin/bans/ until v2
// landed; with 100+ rows expected per install, split into its own tab so
// the BAN management table stays compact and the community list can
// paginate / filter without crowding the rest of the page.
//
// Pagination: ?page=N, 50 entries per page.  Filtering (= ?q, ?match)
// applies before pagination so navigating pages keeps the filter window.
func (h *Handler) AdminCommunityBansIndex(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template: "+err.Error(), http.StatusInternalServerError)
		return
	}
	cur := h.snapshotSettings()
	mapDir := strings.TrimSpace(cur.CommunityBans.MapDir)
	if mapDir == "" {
		mapDir = strings.TrimSpace(cur.Nginx.OutputDir)
	}
	if mapDir == "" {
		mapDir = settings.DefaultOutputDir
	}
	var doc communitybans.FeedDocument
	if h.CommunityBans != nil {
		doc = h.CommunityBans.GetCachedDoc()
	}

	ipCC := map[string]string{}
	lookupCC := func(ip string) string {
		// Asked with or without a database: a local address is ipgeo.Local
		// either way.
		if ip == "" || h.IPGeo == nil {
			return ""
		}
		if cc, ok := ipCC[ip]; ok {
			return cc
		}
		cc := h.IPGeo.LookupInfo(ip).Country
		ipCC[ip] = cc
		return cc
	}

	match := strings.TrimSpace(r.URL.Query().Get("match"))
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	type feedRow struct {
		communitybans.FeedEntry
		CountryCode string
		Bypassed    bool // IP sits in a bypass range -> exempt from enforcement
		// Pending: held back by the client's own limits (communitybans
		// guard.go) -- PendingMajors / PendingGrace / PendingCapped /
		// PendingLocal -- so the row is not enforced although promoted;
		// "" otherwise.
		Pending string
	}
	bypass := communitybans.NewBypassMatcher(cur)
	pendingKinds := h.CommunityBans.PendingKinds()
	filtered := make([]feedRow, 0, len(doc.Entries))
	for _, e := range doc.Entries {
		if match != "" && string(e.Match) != match {
			continue
		}
		if q != "" {
			hay := e.IP + " " + e.JA4 + " " + e.Reason
			for _, c := range e.Comments {
				hay += " " + c.Text
			}
			if !strings.Contains(strings.ToLower(hay), strings.ToLower(q)) {
				continue
			}
		}
		filtered = append(filtered, feedRow{FeedEntry: e, CountryCode: lookupCC(e.IP), Bypassed: bypass.Match(e.IP),
			Pending: pendingKinds[communitybans.MuteKey(e)]})
	}

	var countIPJA4, countJA4, countIP int
	for _, e := range doc.Entries {
		switch e.Match {
		case communitybans.MatchIPJA4:
			countIPJA4++
		case communitybans.MatchJA4:
			countJA4++
		case communitybans.MatchIPOnly:
			countIP++
		}
	}

	// Sorting -- ?sort=KEY&order=asc|desc.  Default sort: score desc, tie-broken
	// by report count desc + first-seen desc for stable ordering.  Unknown
	// keys fall back to the default so a bookmarked URL with a typo still
	// renders.  Numeric keys default to desc (= "biggest first", which is
	// what you almost always want on a ranking-style table).
	sortKey := strings.TrimSpace(r.URL.Query().Get("sort"))
	switch sortKey {
	case "score", "reports", "good", "bad", "comments", "first_seen", "last_seen", "expires":
		// keep
	default:
		sortKey = "score"
	}
	orderParam := strings.TrimSpace(r.URL.Query().Get("order"))
	desc := orderParam != "asc" // default desc unless explicitly asc
	sort.SliceStable(filtered, func(i, j int) bool {
		a, b := filtered[i], filtered[j]
		var less bool
		switch sortKey {
		case "score":
			less = a.Score < b.Score
		case "reports":
			less = a.Reports < b.Reports
		case "good":
			less = a.LikeCount < b.LikeCount
		case "bad":
			less = a.BadCount < b.BadCount
		case "comments":
			less = a.CommentCount < b.CommentCount
		case "first_seen":
			less = a.FirstSeen < b.FirstSeen
		case "last_seen":
			// FeedEntry has no LastSeen field; use ExpiresAt - 30 days as a
			// proxy (= ExpiresAt is LastSeen + retention).
			less = a.ExpiresAt < b.ExpiresAt
		case "expires":
			less = a.ExpiresAt < b.ExpiresAt
		}
		if desc {
			return !less
		}
		return less
	})

	// Pagination -- 50 rows per page, 1-indexed.  Out-of-range pages clamp
	// to the last available page so a bookmarked URL still renders.
	const perPage = 50
	page := 1
	if v, err := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("page"))); err == nil && v >= 1 {
		page = v
	}
	total := len(filtered)
	totalPages := (total + perPage - 1) / perPage
	if totalPages < 1 {
		totalPages = 1
	}
	if page > totalPages {
		page = totalPages
	}
	start := (page - 1) * perPage
	end := start + perPage
	if end > total {
		end = total
	}
	pageRows := []feedRow{}
	if start < total {
		pageRows = filtered[start:end]
	}

	myHN := strings.TrimSpace(cur.CommunityBans.HNOverride)
	if myHN == "" {
		myHN = strings.TrimSpace(cur.CommunityBans.HN)
	}

	// "Community Bans 効果": past-30d block count from unmask_event (= traffic
	// that hub-derived BANs actually stopped on this install).  Served from
	// the communityHits TTL cache -- the query scans the whole 30-day serve
	// window and must not run per page load (see community_hits.go).  When no
	// figure is known yet the template renders an em dash, never a fake zero.
	hitStats, hitsKnown, hitsComputing, hitsUnavailable := h.communityHitsFigure()
	hitsDays := communityHitsMaxDays
	var hitsFromHub int
	if h.DB != nil {
		// Rows currently in the local BAN list sourced from the hub (= shown
		// next to the past-30d hits as "rows copied from the hub").  unmask_ban
		// is small (the live ban list), so this stays a direct query.
		_ = h.DB.QueryRowContext(r.Context(),
			`SELECT COUNT(*) FROM unmask_ban WHERE source = 'community_bans'`).Scan(&hitsFromHub)
		oldest, _ := dashboard.OldestEventTS(r.Context(), h.DB)
		hitsDays = communityHitsDays(oldest, time.Now())
	}

	// "Next fetch" estimate: the pull loop re-fetches every
	// communitybans.PullInterval (fixed), updating LastPulledAt only on a
	// *successful* pull -- so the next fetch lands ~one interval after the last
	// success.  Shown only when subscribe is active and we have pulled at least
	// once (0 -> the template hides the line).
	var nextPullAt int64
	if cur.CommunityBans.SubscribeActive() && cur.CommunityBans.LastPulledAt > 0 {
		nextPullAt = cur.CommunityBans.LastPulledAt + int64(communitybans.PullInterval.Seconds())
	}

	// SavedReload / Error: the subscribe mode is saved from this page
	// (return_to): a change that rendered nginx's configuration says it
	// waits for a reload, and a save that failed says why.
	data := map[string]any{
		"BanTab":                       "community",
		"SavedReload":                  r.URL.Query().Get("reload") == "1",
		"Error":                        readFlash(w, r, h.cfg().Server.BasePath, "err"),
		"Lang":                         i18n.Resolve(r),
		"TZ":                           resolveTZ(r),
		"BasePath":                     h.cfg().Server.BasePath,
		"Version":                      h.Version,
		"SubscribeMode":                cur.CommunityBans.ResolvedSubscribeMode(),
		"MyHN":                         myHN,
		"CommunityBansEntries":         pageRows,
		"CommunityBansTotalEntries":    len(doc.Entries),
		"CommunityBansFiltered":        total,
		"CommunityBansCountIPJA4":      countIPJA4,
		"CommunityBansCountJA4":        countJA4,
		"CommunityBansCountIP":         countIP,
		"CommunityBansLastPulledAt":    cur.CommunityBans.LastPulledAt,
		"CommunityBansGeneratedAt":     doc.GeneratedAt,
		"CommunityBansVersion":         doc.Version,
		"CommunityBansNextPullAt":      nextPullAt,
		"CommunityBansHits30d":         hitStats.Count,
		"CommunityBansHitsDays":        hitsDays,
		"CommunityBansHitsUniqueIP30d": hitStats.UniqueIP,
		"CommunityBansHitsKnown":       hitsKnown,
		// Computing: the figure is not known yet but a background scan is in
		// flight, so the template shows a spinner ("computing…") instead of a
		// bare em dash (which reads as "no data").  The page's JS polls
		// /admin/api/community-bans/impact and swaps in the number when it lands.
		"CommunityBansHitsComputing": hitsComputing,
		// Unavailable: the last scan failed (its budget ran out on a large
		// database) and no retry is due yet: an em dash with the reason, and
		// the page does not poll.
		"CommunityBansHitsUnavailable": hitsUnavailable,
		"CommunityBansFromHub":         hitsFromHub,
		// Pending: what the last pull held back (a current browser's JA4,
		// the day's grace for a new ja4_only entry, the per-pull cap).
		"CommunityBansPending": h.CommunityBans.Pending(),
		"CommunityBansMatch":   match,
		"CommunityBansQuery":   q,
		"CommunityBansMapDir":  mapDir,
		"CommunityBansSort":    sortKey,
		"CommunityBansOrder":   orderParam,
		"SortBase":             template.URL(buildQueryBase([2]string{"q", q}, [2]string{"match", match})),
		"Page":                 page,
		"PageNext":             page + 1,
		"PagePrev":             page - 1,
		"TotalPages":           totalPages,
		"PerPage":              perPage,
		"PageStart":            start + 1,
		"PageEnd":              end,
		"Pager": buildPagerData(
			i18n.Resolve(r),
			page, totalPages, perPage, total,
			buildBansBaseURL(q, match, sortKey, orderParam),
		),
		// MutedKeys: presence of a feed entry's MuteKey here means this
		// install has opted out (= LocalMutes); the row should render a
		// "muted" badge and an "unmute" toggle instead of "mute".
		"MutedKeys": muteLookupForTemplate(cur.CommunityBans.LocalMutes),
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if err := tmpl.ExecuteTemplate(w, "community_bans.html", data); err != nil {
		log.Printf("community-bans render: %v", err)
	}
}

// communityHitsFigure returns the cached 30-day Community Bans impact figure,
// whether it is known yet, whether a background computation is in flight, and
// whether the figure is unavailable because the last scan failed and no retry
// is due yet.  Shared by the page render and the impact-poll JSON endpoint.
// The compute is always dispatched to the background (community_hits.go), so
// this never blocks on the 30-day scan.
func (h *Handler) communityHitsFigure() (stats communityHitStats, known, computing, unavailable bool) {
	if h.DB == nil {
		return communityHitStats{}, false, false, false
	}
	now := time.Now()
	stats, known = h.communityHits.get(now, func() (communityHitStats, error) {
		// Background-safe: independent of the request context so a page abort
		// can't kill the refresh half-way.
		return communityBansHits30d(context.Background(), h.DB)
	})
	return stats, known, !known && h.communityHits.Refreshing(), h.communityHits.Unavailable(now)
}

// AdminCommunityBansImpact: GET /admin/api/community-bans/impact — the 30-day
// impact figure as JSON.  The community-bans page polls this while the
// background scan runs so the spinner resolves into the number without a manual
// reload.  A scan that failed is not re-dispatched by the poll: "unavailable"
// tells the page to show an em dash with the reason and stop polling
// (community_hits.go, communityHitsRetryAfter).
func (h *Handler) AdminCommunityBansImpact(w http.ResponseWriter, r *http.Request) {
	stats, known, computing, unavailable := h.communityHitsFigure()
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"known":       known,
		"computing":   computing,
		"unavailable": unavailable,
		"count":       stats.Count,
		"uniqueIP":    stats.UniqueIP,
	})
}

// AdminCommunityBansDetail: GET /admin/api/community-bans/detail?ip=...&ja4=...
//
// Thin proxy to the hub's public /api/feed/aggregate endpoint.  The hub
// endpoint is open by design (= raw signals are intentionally public so users
// can audit verdicts), but the admin still proxies it so:
//
//  1. the browser only talks to its own admin origin (= avoids a CORS round-trip)
//  2. the operator can point CommunityBans.AggregateURL at a custom hub
//     without touching the front-end
//  3. local debugging works behind networks that block the public hub
//
// Returns the hub JSON body verbatim with a short cache header so a busy
// expand-collapse loop doesn't hammer the hub.
func (h *Handler) AdminCommunityBansDetail(w http.ResponseWriter, r *http.Request) {
	entry, ok := hubEntry(w, r)
	if !ok {
		return
	}
	if len(entry) == 0 {
		http.Error(w, "ip or ja4 is required", http.StatusBadRequest)
		return
	}
	cur := h.snapshotSettings()
	base := strings.TrimRight(cur.CommunityBans.ResolvedAggregateURL(), "?&")
	target := base + "?" + entry.Encode()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		http.Error(w, "build request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header.Set("User-Agent", "unmask/"+h.Version+" community-bans-detail-proxy")
	resp, err := outboundClient.Do(req)
	if err != nil {
		log.Printf("bans: aggregate proxy: %v", err)
		http.Error(w, "hub unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=15")
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// hubEntry reads which entry of the shared-ban list a request is about: its
// address, its fingerprint, or both, as the query a hub endpoint takes.  Empty
// when the request names none.
//
// What is no address or no fingerprint is refused here (ok is false and the
// answer written) and does not go out: no entry has that name, and the hub
// would see it come from this install.  The address is held to the check the
// hub makes on a report's, and both go on in the spelling they came in,
// because the hub looks an entry up by its text.
func hubEntry(w http.ResponseWriter, r *http.Request) (entry url.Values, ok bool) {
	ip := strings.TrimSpace(r.URL.Query().Get("ip"))
	ja4 := strings.TrimSpace(r.URL.Query().Get("ja4"))
	entry = url.Values{}
	if ip != "" {
		if net.ParseIP(ip) == nil {
			http.Error(w, "invalid ip", http.StatusBadRequest)
			return nil, false
		}
		entry.Set("ip", ip)
	}
	if ja4 != "" {
		if safeJA4(ja4) == "" {
			http.Error(w, "invalid ja4", http.StatusBadRequest)
			return nil, false
		}
		entry.Set("ja4", ja4)
	}
	return entry, true
}

// resolveHubAPIBase: derive the hub /api/feed/ base from the RegisterURL the
// install is pinned to.  Stripping the last path segment lets the operator
// keep one URL field for /api/feed/* and not maintain a parallel constant per
// endpoint -- the hub always exposes vote / comment / submission siblings of
// register on the same base.
func resolveHubAPIBase(register string) string {
	if i := strings.LastIndex(register, "/"); i > 0 {
		return register[:i]
	}
	return register
}

// proxyToHub: forward an admin request to a hub URL with the install's bearer
// token attached.  Body is copied verbatim; the response is streamed back so
// the caller does not need to materialize the full payload.  Errors short-
// circuit with 502 (= hub unreachable) or 401 (= no install token yet).
func (h *Handler) proxyToHub(w http.ResponseWriter, r *http.Request, target string, withBody bool) {
	cur := h.snapshotSettings()
	token := strings.TrimSpace(cur.CommunityBans.Token)
	if token == "" {
		http.Error(w, "community-bans token not registered yet", http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	var body io.Reader
	if withBody {
		body = http.MaxBytesReader(nil, r.Body, 16*1024) // 16 KiB hard cap
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, target, body)
	if err != nil {
		http.Error(w, "build request: "+err.Error(), http.StatusInternalServerError)
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if withBody {
		ct := r.Header.Get("Content-Type")
		if ct == "" {
			ct = "application/json"
		}
		req.Header.Set("Content-Type", ct)
	}
	req.Header.Set("User-Agent", "unmask/"+h.Version+" community-bans-proxy")
	resp, err := outboundClient.Do(req)
	if err != nil {
		log.Printf("bans: hub proxy %s: %v", target, err)
		http.Error(w, "hub unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "" {
		w.Header().Set("Content-Type", ct)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// muteLookupForTemplate: build a map[string]bool the template can use as a
// set lookup ({{ index .MutedKeys $key }}).  Blank entries are dropped.
func muteLookupForTemplate(mutes []string) map[string]bool {
	if len(mutes) == 0 {
		return nil
	}
	out := make(map[string]bool, len(mutes))
	for _, m := range mutes {
		m = strings.TrimSpace(m)
		if m != "" {
			out[m] = true
		}
	}
	return out
}

// AdminCommunityBansMuteToggle: POST /admin/community-bans/mute-toggle
//
//	form: key=<MuteKey>   action=mute | unmute
//
// Local-only override: flips an entry on / off in
// settings.CommunityBans.LocalMutes without touching the hub, and brings the
// map files in line.  nginx follows at its next reload, which the page then
// asks for.  Roles: admin / superadmin only.
func (h *Handler) AdminCommunityBansMuteToggle(w http.ResponseWriter, r *http.Request) {
	pay := SessionFromContext(r)
	if pay == nil || !user.CanWrite(pay.Role) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	key := strings.TrimSpace(r.FormValue("key"))
	action := strings.TrimSpace(r.FormValue("action"))
	if key == "" || (action != "mute" && action != "unmute") {
		http.Error(w, "key + action=mute|unmute required", http.StatusBadRequest)
		return
	}
	base := h.cfg().Server.BasePath
	_, err := h.mutateSettings(func(cur *settings.Settings) error {
		mutes := cur.CommunityBans.LocalMutes
		seen := make(map[string]bool, len(mutes))
		out := mutes[:0]
		for _, m := range mutes {
			m = strings.TrimSpace(m)
			if m == "" || seen[m] {
				continue
			}
			if m == key && action == "unmute" {
				continue // drop this entry
			}
			seen[m] = true
			out = append(out, m)
		}
		if action == "mute" && !seen[key] {
			out = append(out, key)
		}
		cur.CommunityBans.LocalMutes = out
		return nil
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if h.UserRepo != nil {
		username := ""
		if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
			username = u.Username
		}
		h.UserRepo.Record(r.Context(), pay.UserID, username, "community_bans_"+action,
			key, "")
	}
	// An excluded row leaves the map files here, before the page asks for the
	// reload that has to find it gone.  A resumed one is the hub's to give:
	// it comes back with a pull, started now instead of within the hour.  A
	// failure only delays the change until the scheduled pull -- it doesn't
	// break the save.
	if h.CommunityBans != nil {
		pull := action == "unmute"
		if !pull {
			if err := h.CommunityBans.Exclude(key); err != nil {
				log.Printf("communitybans: taking the excluded row out of the map files: %v", err)
				pull = true
			}
		}
		if pull {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if _, err := h.CommunityBans.Pull(ctx); err != nil {
					log.Printf("communitybans: immediate re-pull after mute toggle: %v", err)
				}
			}()
		}
	}
	http.Redirect(w, r, base+"/admin/community-bans/", http.StatusFound)
}

// AdminCommunityBansVote: POST /admin/api/community-bans/vote
//
//	body: {"submission_id": int, "kind": "like" | "bad"}
//
// Forwards to the hub /api/feed/vote endpoint with the install's bearer
// token.  Hub UPSERTs the vote (= switching like -> bad reuses the same row).
func (h *Handler) AdminCommunityBansVote(w http.ResponseWriter, r *http.Request) {
	cur := h.snapshotSettings()
	base := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL())
	h.proxyToHub(w, r, base+"/vote", true)
}

// AdminCommunityBansVoteDelete: DELETE /admin/api/community-bans/vote/{id}
func (h *Handler) AdminCommunityBansVoteDelete(w http.ResponseWriter, r *http.Request) {
	cur := h.snapshotSettings()
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	base := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL())
	h.proxyToHub(w, r, base+"/vote/"+url.PathEscape(id), false)
}

// AdminCommunityBansComment: POST /admin/api/community-bans/comment
//
//	body: {"submission_id": int, "text": "..."}
func (h *Handler) AdminCommunityBansComment(w http.ResponseWriter, r *http.Request) {
	cur := h.snapshotSettings()
	base := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL())
	h.proxyToHub(w, r, base+"/comment", true)
}

// AdminCommunityBansCommentDelete: DELETE /admin/api/community-bans/comment/{id}
func (h *Handler) AdminCommunityBansCommentDelete(w http.ResponseWriter, r *http.Request) {
	cur := h.snapshotSettings()
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	base := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL())
	h.proxyToHub(w, r, base+"/comment/"+url.PathEscape(id), false)
}

// AdminCommunityBansMySubmissions: GET /admin/api/community-bans/me/submissions[?ip=...&ja4=...]
//
// Bearer-forwarded proxy that returns every row owned by this install's
// token -- the operator's own BAN reports, comments, and votes.  Powers the
// "What you sent to the hub" panel of the settings (= GDPR Art 15 surface).
//
// With an ip and / or a ja4, the rows on that entry alone: how the shared-ban
// list knows an entry's own rows.  A hub that does not know the two answers
// with everything, which tells as well.
func (h *Handler) AdminCommunityBansMySubmissions(w http.ResponseWriter, r *http.Request) {
	entry, ok := hubEntry(w, r)
	if !ok {
		return
	}
	cur := h.snapshotSettings()
	target := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL()) + "/me/submissions"
	if len(entry) > 0 {
		target += "?" + entry.Encode()
	}
	h.proxyToHub(w, r, target, false)
}

// AdminCommunityBansSubmissionDelete: DELETE /admin/api/community-bans/submission/{id}
func (h *Handler) AdminCommunityBansSubmissionDelete(w http.ResponseWriter, r *http.Request) {
	cur := h.snapshotSettings()
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		http.Error(w, "id required", http.StatusBadRequest)
		return
	}
	base := resolveHubAPIBase(cur.CommunityBans.ResolvedRegisterURL())
	h.proxyToHub(w, r, base+"/submission/"+url.PathEscape(id), false)
}

// AdminBansSave: POST /admin/bans/save — dispatch by op parameter.
func (h *Handler) AdminBansSave(w http.ResponseWriter, r *http.Request) {
	if h.BanMgr == nil {
		http.Error(w, "ban manager not configured", http.StatusInternalServerError)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	base := h.cfg().Server.BasePath
	// return_to lets a form posted from a different page (= the subscribe
	// toggle lives on both /admin/bans/ and /admin/community-bans/) come
	// back to where it was submitted.  Whitelist to known admin sub-paths
	// so the field can't be turned into an open redirect.
	returnTo := base + "/admin/bans/"
	switch strings.TrimSpace(r.FormValue("return_to")) {
	case "community-bans":
		returnTo = base + "/admin/community-bans/"
	case "advisor":
		returnTo = base + "/admin/advisor/"
	case "bans", "":
		returnTo = base + "/admin/bans/"
	}
	// Back to the part of the ban list the button was on.
	at := ""
	if returnTo == base+"/admin/bans/" {
		at = h.bansListAt(r)
	}
	redir := func(msg string) {
		dst := returnTo + "?" + at
		if msg == "" {
			dst += "saved=1"
		} else {
			setFlash(w, r, base, "err", msg)
		}
		http.Redirect(w, r, strings.TrimRight(dst, "?&"), http.StatusFound)
	}
	// redirRendered: a save that rendered nginx's configuration, whose page
	// says the change waits for a reload.
	redirRendered := func() {
		http.Redirect(w, r, returnTo+"?saved=1&reload=1", http.StatusFound)
	}

	pay := SessionFromContext(r)
	if pay == nil {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	meUsername := ""
	if me, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil {
		meUsername = me.Username
	}

	// typed is the ban's key as the form gave it, or why it bans nobody.
	typed := func() (ip, ja4, scope, bad string) {
		scope = strings.TrimSpace(r.FormValue("scope"))
		ip, ja4, addrBad, ja4Bad := ban.TypedKey(r.FormValue("ip"), r.FormValue("ja4"), scope)
		switch lang := i18n.Resolve(r); {
		case addrBad:
			bad = i18n.Tf(lang, "bans.err.ip", clip(ip, 80))
		case ja4Bad:
			bad = i18n.Tf(lang, "bans.err.ja4", clip(ja4, 80))
		}
		return ip, ja4, scope, bad
	}

	op := r.FormValue("op")
	switch op {
	case "add":
		ip, ja4, scope, bad := typed()
		if bad != "" {
			redir(bad)
			return
		}
		reason := strings.TrimSpace(r.FormValue("reason"))
		durSec, _ := strconv.ParseInt(strings.TrimSpace(r.FormValue("duration_sec")), 10, 64)
		// Per-row action override.  Empty / unknown drops back to
		// settings.Bans.ManualDefaultAction at flush time.  Field name is
		// "ban_action" (not "action") so it does not shadow the form's
		// action property in the DOM, which other JS code may rely on.
		action := strings.TrimSpace(r.FormValue("ban_action"))
		if action != "" && !settings.IsValidRateChallengeMode(action) {
			action = ""
		}
		if ip == "" && ja4 == "" {
			redir("ip or ja4 is required")
			return
		}
		if err := h.BanMgr.AddManualWithScope(r.Context(), ip, ja4, scope, reason, meUsername, action, durSec); err != nil {
			redir("add: " + err.Error())
			return
		}
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "ban_add", banClient(ip, ja4), banRecord{
				Scope: ban.EffectiveScope(ip, ja4, scope), Action: h.banActionRecord(action, ban.SourceManual), Reason: reason, DurationSec: &durSec}.String())
		}
		redir("")
		return

	case "delete":
		// A ban placed while the database's writes were held was not a row
		// yet when the page was drawn: it is lifted by its key.
		if r.FormValue("held") == "1" {
			ip, ja4, scope := strings.TrimSpace(r.FormValue("ip")), strings.TrimSpace(r.FormValue("ja4")), strings.TrimSpace(r.FormValue("scope"))
			was, err := h.BanMgr.LiftKept(r.Context(), ip, ja4, scope)
			if err != nil {
				redir("unban: " + err.Error())
				return
			}
			if h.UserRepo != nil {
				h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "ban_remove", banClient(was.IP, was.JA4), h.liftedRecord(was).String())
			}
			redir("")
			return
		}
		id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
		if err != nil || id <= 0 {
			redir("invalid id")
			return
		}
		// A row lifted during a hold is unbanned at once and deleted when
		// the lock is free (ban.Manager.Remove).
		was, err := h.BanMgr.Remove(r.Context(), id)
		if err != nil {
			redir("unban: " + err.Error())
			return
		}
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "ban_remove", banClient(was.IP, was.JA4), h.liftedRecord(was).String())
		}
		redir("")
		return

	case "lift-matching":
		// The automatic bans the list is narrowed to, on its other pages too.
		// Those placed since the page was drawn stay (banLift).
		filter := banFilterOf(r.PostForm)
		upTo, err := strconv.ParseInt(r.PostFormValue("up_to"), 10, 64)
		placedBy, errAt := strconv.ParseInt(r.PostFormValue("placed_by"), 10, 64)
		if err != nil || errAt != nil || !filter.active() {
			redir("unban: which bans is missing")
			return
		}
		drawn := banLift{UpTo: upTo, PlacedBy: placedBy}
		lifted, err := h.BanMgr.LiftAuto(r.Context(), func(e ban.Entry) bool { return drawn.had(e) && filter.matches(e) })
		if h.UserRepo != nil && len(lifted) > 0 {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "ban_remove_many", "", liftManyRecord(filter, lifted))
		}
		if err != nil {
			redir(fmt.Sprintf("unban: %d lifted, then: %v", len(lifted), err))
			return
		}
		if len(lifted) == 0 {
			redir("unban: none of them is in force any more")
			return
		}
		http.Redirect(w, r, returnTo+"?"+at+"lifted="+strconv.Itoa(len(lifted)), http.StatusFound)
		return

	case "edit":
		// An edit rewrites the row: while a schema update holds the
		// database's writes it waits, and the page says so.
		if h.DB != nil && h.DB.WritesHeld() {
			h.respondWritesHeld(w, r)
			return
		}
		// Inline edit of an existing manual BAN row -- the dialog opened
		// from the row's 「編集」 button posts here.  Match scope (= IP+JA4 /
		// IP-only / JA4-only) flips by clearing one of the input fields
		// during edit; the manager re-validates uniqueness.
		id, err := strconv.ParseInt(strings.TrimSpace(r.FormValue("id")), 10, 64)
		if err != nil || id <= 0 {
			redir("invalid id")
			return
		}
		ip, ja4, scope, bad := typed()
		if bad != "" {
			redir(bad)
			return
		}
		reason := strings.TrimSpace(r.FormValue("reason"))
		// The dialog opens with the duration empty: the ban's end stays
		// where it is unless the operator writes one, 0 for none.  What is
		// no number is not taken for a 0, which would make the ban
		// permanent.
		durSec := int64(ban.KeepExpiry)
		if raw := strings.TrimSpace(r.FormValue("duration_sec")); raw != "" {
			n, err := strconv.ParseInt(raw, 10, 64)
			if err != nil || n < 0 {
				redir(fmt.Sprintf("edit: duration %q: a number of seconds, 0 for no end, or empty to keep the end", raw))
				return
			}
			durSec = n
		}
		action := strings.TrimSpace(r.FormValue("ban_action"))
		if action != "" && !settings.IsValidRateChallengeMode(action) {
			action = ""
		}
		if ip == "" && ja4 == "" {
			redir("ip or ja4 is required")
			return
		}
		was, err := h.BanMgr.UpdateManual(r.Context(), id, ip, ja4, scope, reason, action, durSec)
		if err != nil {
			redir("edit: " + err.Error())
			return
		}
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "ban_edit",
				fmt.Sprintf("%d|%s", id, banClient(ip, ja4)), h.editedRecord(was, ip, ja4, scope, reason, action, durSec).String())
		}
		redir("")
		return

	case "save-defaults":
		// Manual BAN default action editor inlined on /admin/bans/ so the
		// operator can adjust the deny / captcha_only knob from the same
		// page that lists active BANs and exposes the add form.  The
		// shared-bans fallback lives on the "共有 BAN" settings tab now
		// (= /admin/settings/community-bans/) to keep all shared-bans
		// preferences in one place.
		manualAct := strings.TrimSpace(r.FormValue("bans_manual_default_action"))
		if manualAct != "" && !settings.IsValidRateChallengeMode(manualAct) {
			manualAct = ""
		}
		if _, err := h.mutateSettings(func(cur *settings.Settings) error {
			cur.Nginx.Bans.ManualDefaultAction = manualAct
			cur.Nginx.SeenVersion = "v" + h.Version
			return nil
		}); err != nil {
			redir(err.Error())
			return
		}
		// The manual bans that defer to the default are enforced with
		// the new one now: the file is written at once.
		h.BanMgr.SettingsChanged()
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "bans_save_defaults",
				"", fmt.Sprintf(`{"manual":%q}`, manualAct))
		}
		redir("")
		return

	case "subscribe-toggle":
		// Set the community-bans subscribe mode (off / fetch / fetch_apply).
		// terms / submit / URL override etc. live in settings/community-bans/.
		modeVal := strings.TrimSpace(r.FormValue("subscribe_mode"))
		switch modeVal {
		case settings.SubscribeOff, settings.SubscribeFetch, settings.SubscribeFetchApply:
			// valid
		default:
			modeVal = settings.SubscribeOff
		}
		// The mode decides whether http.inc includes the community-bans maps
		// (fetch_apply) or not, so the same RenderSignature diff as the
		// settings save decides whether to render.  Without the render, a
		// switch to fetch_apply applied nothing after a reload, and a switch
		// away from it kept the shared bans enforced.
		reload := false
		cur, err := h.mutateSettings(func(cur *settings.Settings) error {
			before, beforeErr := nginxconf.RenderSignature(*cur, "", h.Version)
			cur.CommunityBans.SubscribeMode = modeVal
			cur.Nginx.SeenVersion = "v" + h.Version
			after, afterErr := nginxconf.RenderSignature(*cur, "", h.Version)
			reload = beforeErr != nil || afterErr != nil || after != before
			return nil
		})
		if err != nil {
			redir(err.Error())
			return
		}
		renderErr := error(nil)
		if reload {
			renderErr = nginxconf.RenderFor(cur, "", h.Version, nginxconf.RenderCause{Kind: nginxconf.RenderBySettings, Detail: "community-bans"})
		}

		// To keep the first pull right after turning this ON from hitting "no
		// token", trigger register asynchronously if no token is set yet
		// (= communitybans.Submit has a sync retry too, but get it ahead of time here).
		// With a token, the hub hears of a handle name saved while it was OFF.
		if modeVal != settings.SubscribeOff && h.CommunityBans != nil {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				if err := h.CommunityBans.Register(ctx); err != nil {
					log.Printf("communitybans: subscribe-toggle register: %v", err)
				}
				if err := h.CommunityBans.TellHN(ctx); err != nil {
					log.Printf("communitybans: handle name: %v", err)
				}
			}()
		}
		if h.UserRepo != nil {
			h.UserRepo.Record(r.Context(), pay.UserID, meUsername, "subscribe_toggle",
				"", fmt.Sprintf(`{"mode":%q}`, modeVal))
		}
		switch {
		case renderErr != nil:
			// As the settings save: the mode is saved, nginx keeps the
			// configuration it has until a render succeeds.
			redir("save ok / render failed: " + renderErr.Error())
		case reload:
			redirRendered()
		default:
			redir("")
		}
		return

	default:
		redir("unknown op: " + op)
	}
}

// direct-access reference (= suppress the "imported and not used" warning)
var _ = user.RoleAdmin

// Package dashboard: aggregation queries for the dashboard.
//
// Layout: 1) funnel (per verdict) 2) cookie passage 3) flags distribution
// 4) JA4 verdict distribution 5) JA4 hit verdict 6) reload loop 7) CAPTCHA fail IP
// 8) cookie_set_ok=false 9) stealth bypass 10) JS error 11) 30-day trend.
package dashboard

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
	"github.com/unmask-sh/unmask/admin/internal/logsafe"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// BotVerdictNames: collects all verdict names with action=bot or suspect from
// settings. Combines preset (= all, including disabled) and extra rules (= same)
// into a deduped list.
//
// Use: building `ja4_verdict IN (?, ?, ...)` SQL + classify fast lookup (= map).
//
// "Includes disabled" because we aggregate historical events. Even after a user
// disables a verdict, past events were recorded with that verdict name and
// should still count as bot.
func BotVerdictNames(n settings.Nginx) []string {
	seen := map[string]bool{}
	for _, g := range nginxconf.JA4VerdictGroups {
		for _, rule := range g.Rules {
			if nginxconf.IsBotAction(rule.Action) {
				seen[rule.Verdict] = true
			}
		}
	}
	for _, p := range n.JA4Verdicts.Extra {
		if nginxconf.IsBotAction(p.Action) {
			seen[p.Verdict] = true
		}
	}
	out := make([]string, 0, len(seen))
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

// BotVerdictSet: set form of the same list. For classify cache lookup.
func BotVerdictSet(n settings.Nginx) map[string]bool {
	out := map[string]bool{}
	for _, v := range BotVerdictNames(n) {
		out[v] = true
	}
	return out
}

// inClause: helper to build `IN (?, ?, ...)`. Also appends values to args slice.
// Empty list returns "IN (”)" (= no match). Dialect-independent.
func inClause(values []string) (string, []any) {
	if len(values) == 0 {
		return "IN ('')", nil
	}
	placeholders := make([]string, len(values))
	args := make([]any, len(values))
	for i, v := range values {
		placeholders[i] = "?"
		args[i] = v
	}
	return "IN (" + strings.Join(placeholders, ",") + ")", args
}

// inClauseInt: `IN (?, ?, ...)` for an int slice. Used for ID-based linking.
// Empty list returns "IN (-1)" (= no match; -1 is never used as an ID).
func inClauseInt(values []int) (string, []any) {
	if len(values) == 0 {
		return "IN (-1)", nil
	}
	placeholders := make([]string, len(values))
	args := make([]any, len(values))
	for i, v := range values {
		placeholders[i] = "?"
		args[i] = v
	}
	return "IN (" + strings.Join(placeholders, ",") + ")", args
}

// parseDateTimeToUnix: converts a SQLite/MariaDB datetime string
// ("2006-01-02 15:04:05" UTC) to unix seconds. Returns 0 for parse error / empty.
//
// Use: lets the template reformat LastSeen-style columns in browser TZ by
// passing <time class="js-datetime" data-ts="<unix>">.
func parseDateTimeToUnix(s string) int64 {
	if s == "" {
		return 0
	}
	// Accept the millisecond ingest format ("2006-01-02 15:04:05.000"), the
	// legacy second-precision format and RFC3339.  Treat as UTC when no TZ
	// info is present (= timestamps are stamped in UTC).
	for _, layout := range []string{
		"2006-01-02 15:04:05.000",
		"2006-01-02T15:04:05.000Z",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05Z",
		time.RFC3339,
	} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.Unix()
		}
	}
	return 0
}

// RangeHours resolves a range token to its trailing span in hours.  Short
// sub-day presets exist for "what happened since I changed that rule" reads
// -- a fresh JA4 / geo rule is judged on the last hour, not on a day that is
// mostly pre-change noise.  Invalid input falls back to 24h.
func RangeHours(s string) int {
	switch s {
	case "1h":
		return 1
	case "3h":
		return 3
	case "6h":
		return 6
	case "12h":
		return 12
	case "7d":
		return 24 * 7
	case "30d":
		return 24 * 30
	case "90d":
		return 24 * 90
	case "180d":
		return 24 * 180
	case "365d", "all":
		// "all" resolves to [oldest event, now] via the ctx window; this is only
		// its fallback span when the oldest timestamp is unavailable.
		return 24 * 365
	default:
		return 24
	}
}

// siteCond returns "AND site = '<site>'" if site is non-empty.
// Empty string → "" (= aggregate across all sites).
//
// SQL injection guard: caller must validate site (= [a-z0-9-]{1,32}) before
// passing in. handlers.pickSite gates with a regex so this concatenates literally.
// siteValRE: allowed chars for a site filter value (= a normalized request
// Host).  Embedded into SQL literally, so restrict to hostname-safe chars
// (alnum . - _ and : for IPv6 literals).  See hostValRE.
var siteValRE = regexp.MustCompile(`^[a-z0-9.:_-]+$`)

// siteCond: SQL fragment for the single-select site filter.  "" or the
// "default" sentinel means "all sites" (= the dashboard's unfiltered view; a
// real per-vhost site never equals "default" after normalizeSite).  A value
// failing siteValRE is ignored (= SQL injection guard, mirrors hostCond).
func siteCond(site string) string {
	if site == "" || site == "default" {
		return ""
	}
	if !siteValRE.MatchString(site) {
		return ""
	}
	return " AND site = '" + site + "'"
}

// hostValRE: allowed chars for host filter values (= hostname / host id). Since
// it is embedded into SQL literally, restrict strictly to alnum + ._- only.
// Values containing anything else are ignored in hostCond (= SQL injection guard).
var hostValRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// hostCond: SQL fragment for the host multi-select filter. Returns "" if empty
// or all-invalid (= all hosts). unmask_event has a host column (= identifies
// machine of origin in shared DB). Note: unmask_cookie_minute lacks a host
// column, so the host filter has no effect on CookieStatus / DailyPassByDay
// (= they remain aggregated across all hosts).
//
// Disabled hosts (= events.SetDisabledHosts) are always excluded with an extra
// "host NOT IN (...)" so a retired / mis-configured instance drops out of
// every aggregation regardless of the picker selection.
func hostCond(hosts []string) string {
	cond := ""
	if in := quotedHosts(hosts); in != "" {
		cond = " AND host IN (" + in + ")"
	}
	if off := quotedHosts(events.DisabledHosts()); off != "" {
		cond += " AND host NOT IN (" + off + ")"
	}
	return cond
}

// disabledHostCond is the other side of hostCond: the disabled hosts' rows
// alone.  Returns "" when no host is disabled, which is no row and not every
// row: the caller has nothing to read.
func disabledHostCond() string {
	off := quotedHosts(events.DisabledHosts())
	if off == "" {
		return ""
	}
	return " AND host IN (" + off + ")"
}

// quotedHosts is the SQL list of the host ids that pass the charset guard.
func quotedHosts(hosts []string) string {
	valid := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if hostValRE.MatchString(h) {
			valid = append(valid, "'"+h+"'")
		}
	}
	return strings.Join(valid, ",")
}

// SiteSummary: per-site summary for the /admin/ index.
type SiteSummary struct {
	Site       string
	Events     int
	Serve      int
	Verify     int
	UniqIP     int
	LastSeen   string
	LastSeenTS int64 // unix sec UTC; template emits <time class="js-datetime" data-ts="..."> and JS formats it in browser TZ
}

// Sites returns one row per distinct site observed in the last `hours` hours,
// plus 'default' even if no events.  The hourly aggregate (= bucket_kinds
// hkSiteAll / hkSiteServe / hkSiteBV / hkSiteIP) supplies all counts when
// available; the raw scan stays as a fallback for the brief window after a
// fresh start before AggregateHourly has run to completion.
func Sites(ctx context.Context, d *db.DB, hours int) ([]SiteSummary, error) {
	if hourlyAggUsable(ctx, hours) {
		return sitesAgg(ctx, d, hours)
	}
	return sitesScan(ctx, d, hours)
}

// sitesAgg reads SiteSummary from unmask_aggregate_hourly + unmask_aggregate_hll.
// O(buckets * sites) -> stable a few hundred rows even on 30d / multi-site
// installs, vs the raw GROUP BY site that scales with the event table.
func sitesAgg(ctx context.Context, d *db.DB, hours int) ([]SiteSummary, error) {
	by := map[string]SiteSummary{}

	// plain counts: total / serve / passed per site over the hour window.
	// >= matches the funnel / country aggregate readers: hourAgoExpr names
	// the boundary bucket (= the one covering 'now - hours'), so the bucket
	// itself must be included or the count is short by one hour.
	cntStmt := fmt.Sprintf(`
        SELECT bucket_kind, bucket_key, SUM(cnt) AS c, MAX(bucket_hour) AS last_hour
        FROM unmask_aggregate_hourly
        WHERE %s
          AND bucket_kind IN ('%s','%s','%s')
        GROUP BY bucket_kind, bucket_key`,
		hourWindow(ctx, hours, "bucket_hour"), hkSiteAll, hkSiteServe, hkSiteBV)
	rows, err := d.QueryContext(ctx, cntStmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var kind, site string
		var cnt int64
		var lastHour sql.NullString
		if err := rows.Scan(&kind, &site, &cnt, &lastHour); err != nil {
			return nil, err
		}
		s := by[site]
		s.Site = site
		switch kind {
		case hkSiteAll:
			s.Events = int(cnt)
			// last_hour is 'YYYY-MM-DD HH'; expand to 'YYYY-MM-DD HH:00:00'
			// so the read side / template can parse it the same way as the
			// raw scan's MAX(date_created).
			if lastHour.Valid && lastHour.String != "" {
				s.LastSeen = lastHour.String + ":00:00"
				s.LastSeenTS = parseDateTimeToUnix(s.LastSeen)
			}
		case hkSiteServe:
			s.Serve = int(cnt)
		case hkSiteBV:
			s.Verify = int(cnt)
		}
		by[site] = s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// distinct IP: HLL union per site over the hour window.  Use the same
	// shape as VerdictDistribution's per-verdict HLL read (= load sketches
	// grouped by key, then estimate in Go).
	hllStmt := fmt.Sprintf(`
        SELECT bucket_key, sketch
        FROM unmask_aggregate_hll
        WHERE %s AND bucket_kind = '%s'`,
		hourWindow(ctx, hours, "bucket"), hkSiteIP)
	hRows, err := d.QueryContext(ctx, hllStmt)
	if err != nil {
		return nil, err
	}
	defer hRows.Close()
	sketches := map[string]*hll{}
	for hRows.Next() {
		var site string
		var blob []byte
		if err := hRows.Scan(&site, &blob); err != nil {
			return nil, err
		}
		h := loadHLL(blob)
		if existing, ok := sketches[site]; ok {
			existing.merge(h)
		} else {
			sketches[site] = h
		}
	}
	if err := hRows.Err(); err != nil {
		return nil, err
	}
	for site, h := range sketches {
		s := by[site]
		s.Site = site
		s.UniqIP = int(h.estimate())
		by[site] = s
	}

	if _, ok := by["default"]; !ok {
		by["default"] = SiteSummary{Site: "default"}
	}
	out := make([]SiteSummary, 0, len(by))
	for _, v := range by {
		out = append(out, v)
	}
	sortSites(out)
	return out, nil
}

// sitesScan is the original raw-event implementation, retained as a fallback
// for the pre-aggregate-ready window after a fresh start.
func sitesScan(ctx context.Context, d *db.DB, hours int) ([]SiteSummary, error) {
	// "passed" = any terminal _bv issuance phase (= sum of all challenge_mode
	// success paths).  Matches the meaning of the old verify_ok counter but
	// covers PoW-only completions too.
	stmt := fmt.Sprintf(`
        SELECT site,
               COUNT(*) AS n,
               SUM(CASE WHEN phase='serve' THEN 1 ELSE 0 END) AS n_serve,
               SUM(CASE WHEN phase IN ('bv_pow_only','bv_captcha_only','bv_pow_then_captcha') THEN 1 ELSE 0 END) AS n_passed,
               COUNT(DISTINCT ip_address) AS uniq,
               MAX(date_created) AS last_seen
        FROM unmask_event
        WHERE %s%s
        GROUP BY site`, tsWindow(ctx, hours, "date_created"), hostCond(nil))
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string]SiteSummary{}
	for rows.Next() {
		var s SiteSummary
		var serve, verify, uniq sql.NullInt64
		var ls sql.NullString
		if err := rows.Scan(&s.Site, &s.Events, &serve, &verify, &uniq, &ls); err != nil {
			return nil, err
		}
		s.Serve = int(serve.Int64)
		s.Verify = int(verify.Int64)
		s.UniqIP = int(uniq.Int64)
		s.LastSeen = ls.String
		s.LastSeenTS = parseDateTimeToUnix(ls.String)
		by[s.Site] = s
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// "default" always appears in the list
	if _, ok := by["default"]; !ok {
		by["default"] = SiteSummary{Site: "default"}
	}
	out := make([]SiteSummary, 0, len(by))
	for _, v := range by {
		out = append(out, v)
	}
	sortSites(out)
	return out, nil
}

// sortSites: default first, then by event count desc, site name asc.
func sortSites(out []SiteSummary) {
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Site == "default" {
			return true
		}
		if out[j].Site == "default" {
			return false
		}
		if out[i].Events != out[j].Events {
			return out[i].Events > out[j].Events
		}
		return out[i].Site < out[j].Site
	})
}

// HostInfo: one observed unmask instance (= host) for the host inventory.
type HostInfo struct {
	HostID       string
	Events       int
	EventsApprox bool // Events is the O(1) id-range estimate (single-host DB), not an exact COUNT — rendered with "≈"
	EventsUnread bool // the count did not end in time: Events is no 0
	LastSeen     string
	LastSeenTS   int64 // unix sec UTC; template renders via <time class="js-datetime">
}

// HostInventory returns one row per distinct host that has ever written to
// unmask_event, most-recently-active first.  Unlike Sites it has no time
// window: a retired instance should still appear (with an old last-seen) so
// the operator can spot stale entries in a shared DB.  Capped at 200.
//
// The hosts and when each last wrote are a few seeks of the (host,
// date_created) index a host, on either database: a GROUP BY that counts
// reads the whole of it (~34s cold on a multi-million-row table), which
// MariaDB's skip over an index does not spare a COUNT(*) either.  The counts
// are what costs, so they are read last: when ctx ends before them, the hosts
// are still listed.
func HostInventory(ctx context.Context, d *db.DB) ([]HostInfo, error) {
	hosts, err := events.DistinctHosts(ctx, d)
	if err != nil {
		return nil, err
	}
	out := make([]HostInfo, 0, len(hosts))
	for _, host := range hosts {
		hi := HostInfo{HostID: host}
		var ls sql.NullString
		// All-time, so a retired host keeps its true last-seen.
		if err := d.QueryRowContext(ctx,
			`SELECT MAX(date_created) FROM unmask_event WHERE host = ?`, host).Scan(&ls); err == nil {
			hi.LastSeen = ls.String
			hi.LastSeenTS = parseDateTimeToUnix(ls.String)
		}
		out = append(out, hi)
	}
	countHostEvents(ctx, d, out)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].LastSeenTS > out[j].LastSeenTS
	})
	return out, nil
}

// countHostEvents fills in how many events each host has written: one host's
// rows of the index a host, or for the only host there is (the common case)
// the O(1) MAX(id)-MIN(id)+1 estimate of the table.
func countHostEvents(ctx context.Context, d *db.DB, hosts []HostInfo) {
	for i := range hosts {
		var err error
		if len(hosts) == 1 {
			hosts[i].EventsApprox = true
			hosts[i].Events, err = tableRowEstimate(ctx, d)
		} else {
			err = d.QueryRowContext(ctx, `SELECT COUNT(*) FROM unmask_event WHERE host = ?`, hosts[i].HostID).Scan(&hosts[i].Events)
		}
		hosts[i].EventsUnread = err != nil
	}
}

// tableRowEstimate approximates the unmask_event row count from the id range
// (MAX-MIN+1) in two O(1) index-endpoint seeks — near-exact for an append-only,
// pruned-oldest-first table.  Same trick the retention tab uses.
func tableRowEstimate(ctx context.Context, d *db.DB) (int, error) {
	var minID, maxID int64
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(MIN(id), 0) FROM unmask_event`).Scan(&minID); err != nil {
		return 0, err
	}
	if err := d.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM unmask_event`).Scan(&maxID); err != nil {
		return 0, err
	}
	if maxID <= 0 {
		return 0, nil
	}
	return int(maxID - minID + 1), nil
}

// fixedVerdicts: verdicts always shown even at 0 (= all presets + (none)).
// Preset verdict names are collected dynamically from nginxconf.JA4VerdictGroups
// (= no hardcode). User-added extra-rule verdicts appear on first observed
// traffic, so they are not part of the fixed list.  "ok" has no seat: current
// versions record a rule miss as NULL (= the "(none)" bucket), so a fixed ok
// row would just sit at 0 forever; legacy data that still holds 'ok' rides as
// an ordinary observed verdict.
func fixedVerdicts() []string {
	out := make([]string, 0, 16)
	seen := map[string]bool{}
	for _, g := range nginxconf.JA4VerdictGroups {
		for _, rule := range g.Rules {
			if rule.Verdict == "" || seen[rule.Verdict] {
				continue
			}
			seen[rule.Verdict] = true
			out = append(out, rule.Verdict)
		}
	}
	sort.Strings(out)
	out = append(out, "(none)")
	return out
}

// keyFlags: representative flags-column values always shown for the load phase.
var keyFlags = []int{0, 1, 2, 4, 8, 16, 3, 5, 9, 17, 31}

// FunnelRow: one row = one verdict (= JA4 verdict + aggregated categories).
//
// Authentication outcome is broken out per challenge_mode so the row answers
// "what path issued _bv?" directly.  Each BV* field name mirrors a
// challenge_mode value, which means adding a new mode in the future maps
// 1:1 to a new column (= no overloaded "chain" bucket).
//
//	BVPowOnly         : _bv issued via challenge_mode=pow_only
//	BVCaptchaOnly     : _bv issued via challenge_mode=captcha_only
//	BVPowThenCaptcha  : _bv issued via challenge_mode=pow_then_captcha
//
// PowPass counts the multi-step midpoint (= PoW solved, still unauthenticated;
// the follow-up stage is in payload.next).  PowSolved / BVTotal are derived
// summaries for chart rendering.
type FunnelRow struct {
	Verdict string // free label. "ok" / "rate_limit" / "TOTAL" / preset / extra
	// Force: the row of a reason that raised the challenge (honeypot, asn, ...),
	// one of forceReasonFunnelKinds.  It overlaps the verdict rows.
	Force bool
	Serve int // count of challenge HTML deliveries
	// ServeRL: serves over a rate limit (payload rl=1).  On the rate_limit row
	// as well, whose Serve is every challenge its addresses were served.
	ServeRL  int
	Load     int
	LoadUniq int // unique IPs in the load phase
	// LoadUniqUnknown: the addresses could not be counted, or are not (the
	// rows by reason, the rate_limit row), and LoadUniq is no 0.
	LoadUniqUnknown bool
	Silent          int // = max(0, Serve - Load). Challenge served but JS never started
	Stealth         int // load phase rows with flags=0 + verdict configured as bot/suspect
	// StealthUnknown: not counted (the rows by reason), and Stealth is no 0.
	StealthUnknown   bool
	PowPass          int // midpoint: PoW solved, handing off to next stage
	Captcha          int // CAPTCHA UI displayed (= still unauthenticated)
	BVPowOnly        int // terminal: _bv issued via challenge_mode=pow_only
	BVCaptchaOnly    int // terminal: _bv issued via challenge_mode=captcha_only
	BVPowThenCaptcha int // terminal: _bv issued via challenge_mode=pow_then_captcha
	VerifyNG         int
	CookieErr        int
	JSError          int
	PowSolved        int     // = BVPowOnly + PowPass (= total PoW pass-through; chart-facing)
	BVTotal          int     // = BVPowOnly + BVCaptchaOnly + BVPowThenCaptcha (= total auth completions; chart-facing)
	CaptchaPassed    int     // = BVCaptchaOnly + BVPowThenCaptcha (= _bv issued after a CAPTCHA was shown; PoW-only is excluded)
	PowRate          float64 // = PowSolved / Load
	CaptchaRate      float64 // = Captcha / Load
	// PartsRefused, on the TOTAL row alone: requests for a page's own parts
	// that were refused (events.PhasePartRefused).  They are in no column --
	// no page was served for one, so none is a script that never started --
	// and the page says their number in a line under the table.
	PartsRefused int
}

// Funnel returns one row per verdict in the fixed list plus a rate_limit row
// (= IP-joined for serves where payload.rl=1) and a TOTAL row.
//
// botVerdicts is the list of verdict names configured as action=bot or suspect
// in settings (= preset + extra merged). Used for stealth-count classification.
// An empty list disables the stealth concept (stealth=0 is always emitted).
// funnelVP / funnelLoad are the intermediate aggregation maps shared by
// Funnel's scan and aggregate paths.
type funnelVP struct{ verdict, phase string }
type funnelLoad struct{ uniq, stealth int }

// canonVerdict normalizes a verdict for ID-based linking: a known ID snaps to
// the current preset name (= reflects renames); unknown IDs (= NULL / 0) fall
// back to a registry name lookup and then the raw name. This merges pre- and
// post-rename events sharing one ID into a single group.
func canonVerdict(reg *nginxconf.VerdictRegistry, id int64, raw string) string {
	if reg != nil {
		if id > 0 {
			if cur := reg.IDToVerdict(int(id)); cur != "" {
				return cur
			}
		}
		if raw != "" {
			if regID := reg.NameToID(raw); regID > 0 {
				if cur := reg.IDToVerdict(regID); cur != "" {
					return cur
				}
			}
		}
	}
	return raw
}

// Funnel returns the challenge funnel for the window. The default view (no
// site / no host filter) reads the hourly aggregate (unmask_aggregate_hourly).
// A declared site (siteAggregated=true) reads its per-site aggregate twins.
// Undeclared-site or host-filtered views, and the brief pre-backfill window
// after a restart, fall back to scanning raw events (bounded by events_retention).
//
// Rows can come back with an error: the ones that were read, when what failed
// is a row or a figure beside them.  The caller shows them and says that the
// table is not complete.
func Funnel(ctx context.Context, d *db.DB, site string, hosts []string, hours int, botVerdicts []string, reg *nginxconf.VerdictRegistry, siteAggregated bool) ([]FunnelRow, error) {
	if FunnelFromHourly(ctx, site, hosts, hours, siteAggregated) {
		return funnelAgg(ctx, d, site, hours, botVerdicts, reg)
	}
	return funnelScan(ctx, d, site, hosts, hours, botVerdicts, reg)
}

// funnelScan builds the funnel by scanning raw unmask_event. Used for
// site/host-filtered views, which the hourly aggregate deliberately does not
// dimension.
// eventWindowHint pins a raw unmask_event window scan to the date index when
// nothing narrower applies.  A GROUP BY on an indexed column with no equality
// predicate on it makes SQLite walk that column's covering index end to end
// (the GROUP BY order comes free that way), so the scan costs the whole
// table, not the window -- unless the planner has statistics, which a large
// install rarely does (migrate builds them only under 256 MiB, and ANALYZE
// on a multi-GB file is a write lock of many minutes).  Measured on 8M rows:
// the funnel's one-hour scan read 369 MB of the verdict index, 17-23 s cold /
// 1.3-2 s warm; pinned, 12-40 MB and 0.5-1.5 s cold / 0.07-0.23 s warm.
//
// A site or host predicate has its own (col, date_created) index to seek, so
// the hint is left out there: INDEXED BY would forbid that better plan.
func eventWindowHint(d *db.DB, since, sc string) string {
	if sc != "" {
		return ""
	}
	return d.EventDateIndexHint(since)
}

// queryHinted runs the statement built with the date hint and, when the hint
// names an index this database does not have (failed or blocked migrate, a
// hand-rebuilt schema), the unhinted one: slow, but an answer.  INDEXED BY
// turns a missing index into a hard error rather than a slow plan.
func queryHinted(ctx context.Context, d *db.DB, hint string, build func(hint string) string, args ...any) (*sql.Rows, error) {
	rows, err := d.QueryContext(ctx, build(hint), args...)
	if err != nil && hint != "" && strings.Contains(err.Error(), "idx_unmask_event_date") {
		rows, err = d.QueryContext(ctx, build(""), args...)
	}
	return rows, err
}

// funnelScanSQL is the funnel's base aggregation (verdict x phase over the
// window); hint is the date-index pin, "" for none.  Exposed to the planner test.
func funnelScanSQL(hint, since, sc string) string {
	return fmt.Sprintf(`
        SELECT COALESCE(ja4_verdict, '(none)') AS v, ja4_verdict_id AS vid, phase, COUNT(*) AS n
        FROM unmask_event%s WHERE %s%s
        GROUP BY ja4_verdict, ja4_verdict_id, phase`, hint, since, sc)
}

func funnelScan(ctx context.Context, d *db.DB, site string, hosts []string, hours int, botVerdicts []string, reg *nginxconf.VerdictRegistry) ([]FunnelRow, error) {
	since := tsWindow(ctx, hours, "date_created")
	sc := siteCond(site) + hostCond(hosts)

	// A) base aggregation by verdict × phase. SELECT id too so canon can use it.
	rows, err := queryHinted(ctx, d, eventWindowHint(d, since, sc), func(hint string) string {
		return funnelScanSQL(hint, since, sc)
	})
	if err != nil {
		return nil, err
	}
	byVP := map[funnelVP]int{}
	for rows.Next() {
		var v, p string
		var vid sql.NullInt64
		var n int
		if err := rows.Scan(&v, &vid, &p, &n); err != nil {
			rows.Close()
			return nil, err
		}
		byVP[funnelVP{canonVerdict(reg, vid.Int64, v), p}] += n
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// B) uniq IP + stealth (= flags=0 + verdict configured as bot/suspect) for
	// verdict × phase=load. Stealth detection is ID-based; falls back to
	// name-based if the bot ID list is empty.
	var botFilter string
	var botFilterArgs []any
	if reg != nil {
		botFilter, botFilterArgs = inClauseInt(reg.BotIDs())
		botFilter = "ja4_verdict_id " + botFilter
	} else {
		nameIn, nameArgs := inClause(botVerdicts)
		botFilter = "ja4_verdict " + nameIn
		botFilterArgs = nameArgs
	}
	rows2, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT COALESCE(ja4_verdict, '(none)') AS v, ja4_verdict_id AS vid,
               COUNT(DISTINCT ip_address) AS uniq_ip,
               SUM(CASE WHEN flags = 0 AND %s THEN 1 ELSE 0 END) AS stealth
        FROM unmask_event WHERE %s%s AND phase = 'load'
        GROUP BY ja4_verdict, ja4_verdict_id`, botFilter, since, sc), botFilterArgs...)
	if err != nil {
		return nil, err
	}
	loadByV := map[string]funnelLoad{}
	for rows2.Next() {
		var v string
		var vid, u, st sql.NullInt64
		if err := rows2.Scan(&v, &vid, &u, &st); err != nil {
			rows2.Close()
			return nil, err
		}
		k := canonVerdict(reg, vid.Int64, v)
		ex := loadByV[k]
		// Strictly, uniq IP should be re-computed with COUNT(DISTINCT) on the DB
		// side to avoid duplicates, but this approximation is good enough for the
		// rename-merge case (= unlikely the same IP hits both old and new names).
		loadByV[k] = funnelLoad{ex.uniq + int(u.Int64), ex.stealth + int(st.Int64)}
	}
	if err := rows2.Err(); err != nil {
		rows2.Close()
		return nil, err
	}
	rows2.Close()

	// C) per-verdict counts where phase=serve and payload.rl=1
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	rows3, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT COALESCE(ja4_verdict, '(none)') AS v, ja4_verdict_id AS vid,
               SUM(CASE WHEN %s IN ('1', 1) THEN 1 ELSE 0 END) AS rl
        FROM unmask_event WHERE %s%s AND phase = 'serve'
        GROUP BY ja4_verdict, ja4_verdict_id`, jsonRL, since, sc))
	if err != nil {
		return nil, err
	}
	rlByV := map[string]int{}
	for rows3.Next() {
		var v string
		var vid, n sql.NullInt64
		if err := rows3.Scan(&v, &vid, &n); err != nil {
			rows3.Close()
			return nil, err
		}
		rlByV[canonVerdict(reg, vid.Int64, v)] += int(n.Int64)
	}
	if err := rows3.Err(); err != nil {
		rows3.Close()
		return nil, err
	}
	rows3.Close()

	return buildFunnelRows(ctx, d, site, hosts, since, byVP, loadByV, rlByV, botVerdicts)
}

// funnelAgg builds the funnel from unmask_aggregate_hourly. The verdict×phase
// counts and the stealth / rate-limit-serve sums are summed from the hourly
// buckets; only the per-verdict distinct-IP figures (not summable across
// buckets) are read raw — cheap, as they are phase=load filtered. Used for the
// default no-filter view.
func funnelAgg(ctx context.Context, d *db.DB, site string, hours int, botVerdicts []string, reg *nginxconf.VerdictRegistry) ([]FunnelRow, error) {
	// bot test mirrors funnelScan's botFilter: id-based when a registry is
	// present, else name-based.
	botID := map[int]bool{}
	if reg != nil {
		for _, id := range reg.BotIDs() {
			botID[id] = true
		}
	}
	botName := map[string]bool{}
	for _, v := range botVerdicts {
		botName[v] = true
	}
	isBot := func(vid int, verdict string) bool {
		if reg != nil {
			return botID[vid]
		}
		return botName[verdict]
	}

	// A declared site reads its per-site funnel twins (fnls/lf0s/frfs + lvips),
	// which are written on the same fixed 32-day window as every other aggregate.
	// The install-wide path below is left exactly as it was.
	if site != "" {
		return funnelAggSite(ctx, d, site, hours, botVerdicts, reg, isBot)
	}

	byVP := map[funnelVP]int{}
	loadByV := map[string]funnelLoad{}
	rlByV := map[string]int{}

	rows, err := d.QueryContext(ctx, `
        SELECT bucket_kind, bucket_key, cnt FROM unmask_aggregate_hourly
        WHERE `+hourWindow(ctx, hours, "bucket_hour")+`
          AND bucket_kind IN ('fnl', 'lf0', 'srl')`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, key string
		var cnt int
		if err := rows.Scan(&kind, &key, &cnt); err != nil {
			rows.Close()
			return nil, err
		}
		switch kind {
		case hkFunnel:
			vid, verdict, phase, ok := splitFnlKey(key)
			if !ok {
				continue
			}
			byVP[funnelVP{canonVerdict(reg, int64(vid), verdict), phase}] += cnt
		case hkLoadF0:
			vid, verdict, ok := splitVVKey(key)
			if ok && isBot(vid, verdict) {
				k := canonVerdict(reg, int64(vid), verdict)
				e := loadByV[k]
				e.stealth += cnt
				loadByV[k] = e
			}
		case hkServeRL:
			if vid, verdict, ok := splitVVKey(key); ok {
				rlByV[canonVerdict(reg, int64(vid), verdict)] += cnt
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// per-verdict distinct IP for phase=load: HLL merge across the hour
	// buckets, then estimate per-key.  The same sketches feed the TOTAL row's
	// LoadUniq via a single union pass.  No raw scan in the agg path.
	// since is consumed by buildFunnelRowsWithUniq / rateLimitFunnelRow as a
	// full date_created predicate.  Keep the hour-aligned bounds so the raw
	// rate-limit row covers the same hours as the hourWindow agg buckets above;
	// tsWindow's exact-second bounds would desync the two.
	since := windowOr(ctx, hours).HourTimestampClause("date_created")
	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkLoadVerdictIP+`'`)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var verdict string
		var blob []byte
		if err := sRows.Scan(&verdict, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		h := loadHLL(blob)
		if existing, ok := sketches[verdict]; ok {
			existing.merge(h)
		} else {
			sketches[verdict] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	// per-verdict estimate → loadByV.uniq; total union → totalUniqOverride.
	totalSketch := &hll{}
	for v, h := range sketches {
		k := canonVerdict(reg, 0, v)
		e := loadByV[k]
		e.uniq += int(h.estimate())
		loadByV[k] = e
		totalSketch.merge(h)
	}
	totalUniq := int(totalSketch.estimate())

	// rate-limit row skip gate: when the aggregate already accumulates zero
	// rate-limited serves in the window, the row would be empty -- skip it.
	var rlTotal int64
	if err := d.QueryRowContext(ctx, `
        SELECT COALESCE(SUM(cnt), 0) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkServeRL+`' AND `+hourWindow(ctx, hours, "bucket_hour")).Scan(&rlTotal); err != nil {
		return nil, err
	}

	// Prefer the hourly rate-limit-funnel rollup (settled hours) + a short raw
	// tail over the per-IP self-join scan of the whole window.  Fall back to that
	// scan only until the rollup has completed its first pass (rolled == false).
	// With no rate-limited serve in the window the row is empty and left out,
	// so its tail is not read at all.
	var rlRow FunnelRow
	rolled := false
	if rlTotal > 0 {
		if rlRow, rolled, err = rateLimitFunnelRowAgg(ctx, d, hours, botVerdicts); err != nil {
			return nil, err
		}
	}
	if rolled || rlTotal == 0 {
		rows, err := buildFunnelRowsWithUniq(ctx, d, "", nil, since, byVP, loadByV, rlByV, botVerdicts, &totalUniq, true)
		if err != nil {
			return nil, err
		}
		// header/asn/geo pseudo-rows from the frf aggregate (skipRateLimitRow=true
		// above meant buildFunnelRowsWithUniq did not add the scan-path ones).
		frRows, err := forceReasonFunnelRowsAgg(ctx, d, "", hours)
		rows = append(frRows, rows...)
		if rolled && rlTotal > 0 {
			rlRow.ServeRL = int(rlTotal)
			rows = append([]FunnelRow{rlRow}, rows...)
		}
		return rows, err
	}
	// Not rolled yet and there are rate-limited serves: raw scan (pre-rollup only).
	return buildFunnelRowsWithUniq(ctx, d, "", nil, since, byVP, loadByV, rlByV, botVerdicts, &totalUniq, false)
}

// funnelAggSite builds a declared site's funnel from the per-site aggregate
// twins (fnls/lf0s/srls + lvips HLL + frfs), so a site-filtered 30-day funnel
// reads the fixed 32-day aggregate instead of scanning raw unmask_event (which
// events_retention bounds).  The verdict rows, stealth, ServeRL, per-verdict
// distinct-IP and force-reason pseudo-rows all come from the aggregate; only
// the rate_limit pseudo-row is still built from raw (it needs a per-IP window
// self-join that is not aggregated), so that one row is bounded by
// events_retention exactly as it was under the raw scan path -- and it is
// skipped entirely when the srls aggregate shows zero rate-limited serves,
// mirroring the install-wide agg path's skip gate.
func funnelAggSite(ctx context.Context, d *db.DB, site string, hours int, botVerdicts []string, reg *nginxconf.VerdictRegistry, isBot func(int, string) bool) ([]FunnelRow, error) {
	byVP := map[funnelVP]int{}
	loadByV := map[string]funnelLoad{}
	rlByV := map[string]int{}
	lo, hi := site+"|", site+"}" // '|' (0x7C) is excluded from site names, '}' (0x7D) caps the prefix

	rows, err := d.QueryContext(ctx, `
        SELECT bucket_kind, bucket_key, cnt FROM unmask_aggregate_hourly
        WHERE `+hourWindow(ctx, hours, "bucket_hour")+`
          AND bucket_kind IN ('`+hkFunnelSite+`', '`+hkLoadF0Site+`', '`+hkServeRLSite+`')
          AND bucket_key >= ? AND bucket_key < ?`, lo, hi)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, key string
		var cnt int
		if err := rows.Scan(&kind, &key, &cnt); err != nil {
			rows.Close()
			return nil, err
		}
		key = key[len(site)+1:] // strip "<site>|" (the range guarantees the prefix)
		switch kind {
		case hkFunnelSite:
			if vid, verdict, phase, ok := splitFnlKey(key); ok {
				byVP[funnelVP{canonVerdict(reg, int64(vid), verdict), phase}] += cnt
			}
		case hkLoadF0Site:
			if vid, verdict, ok := splitVVKey(key); ok && isBot(vid, verdict) {
				k := canonVerdict(reg, int64(vid), verdict)
				e := loadByV[k]
				e.stealth += cnt
				loadByV[k] = e
			}
		case hkServeRLSite:
			if vid, verdict, ok := splitVVKey(key); ok {
				rlByV[canonVerdict(reg, int64(vid), verdict)] += cnt
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	// per-verdict load distinct IP: HLL merge across the site's hour buckets.
	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkLoadVerdictIPSite+`'
          AND bucket_key >= ? AND bucket_key < ?`, lo, hi)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var key string
		var blob []byte
		if err := sRows.Scan(&key, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		verdict := key[len(site)+1:] // strip "<site>|"
		h := loadHLL(blob)
		if existing, ok := sketches[verdict]; ok {
			existing.merge(h)
		} else {
			sketches[verdict] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	totalSketch := &hll{}
	for v, h := range sketches {
		k := canonVerdict(reg, 0, v)
		e := loadByV[k]
		e.uniq += int(h.estimate())
		loadByV[k] = e
		totalSketch.merge(h)
	}
	totalUniq := int(totalSketch.estimate())

	// force-reason pseudo-rows from the per-site frfs aggregate (30d).
	frRows, err := forceReasonFunnelRowsAgg(ctx, d, site, hours)
	if err != nil {
		return nil, err
	}
	// Verdict rows + TOTAL from the aggregate.  skipRateLimitRow=true: with
	// skip=false the builder would attach its own RAW-scan fr rows on top of the
	// aggregate ones above (double rows) and always pay the per-IP rl self-join.
	// since is hour-aligned like the aggregate's window (see funnelAgg).
	since := windowOr(ctx, hours).HourTimestampClause("date_created")
	vRows, err := buildFunnelRowsWithUniq(ctx, d, site, nil, since, byVP, loadByV, rlByV, botVerdicts, &totalUniq, true)
	if err != nil {
		return nil, err
	}
	out := append(frRows, vRows...)
	// rate_limit pseudo-row: raw per-IP self-join scoped to this site (bounded
	// by events_retention), prepended on top like the scan path -- but only when
	// the srls aggregate saw any rate-limited serve in the window.
	rlTotal := 0
	for _, n := range rlByV {
		rlTotal += n
	}
	if rlTotal > 0 {
		rlRow, err := rateLimitFunnelRow(ctx, d, site, nil, since, botVerdicts)
		if err != nil {
			return out, err
		}
		rlRow.ServeRL = rlTotal
		out = append([]FunnelRow{rlRow}, out...)
	}
	return out, nil
}

// forceReasonFunnelRowsScan builds the header/asn/geo funnel pseudo-rows by
// scanning raw events (site/host-filtered views + the pre-rollup fallback).
// force_reason rides every phase beacon, so a plain force_reason x phase
// group-by reconstructs each axis's serve->load->pass chain -- no IP-window
// correlation (the rate_limit row needs that only because "rate-limited" is not
// a per-event flag).  `since` is a raw date_created predicate; empty axes are
// omitted.
func forceReasonFunnelRowsScan(ctx context.Context, d *db.DB, site string, hosts []string, since string) ([]FunnelRow, error) {
	reasonExpr := jsonExtract(d, "payload_json", "$.force_reason")
	stmt := fmt.Sprintf(`
        SELECT %s AS fr, phase, COUNT(*) AS n
        FROM unmask_event
        WHERE %s%s AND %s IN (%s)
        GROUP BY fr, phase`, reasonExpr, since, siteCond(site)+hostCond(hosts), reasonExpr, forceReasonFunnelInList())
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byRP := map[string]map[string]int{}
	for rows.Next() {
		var fr, phase string
		var n int
		if err := rows.Scan(&fr, &phase, &n); err != nil {
			return nil, err
		}
		if byRP[fr] == nil {
			byRP[fr] = map[string]int{}
		}
		byRP[fr][phase] += n
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return forceReasonRowsFromPhaseMaps(byRP), nil
}

// forceReasonFunnelRowsAgg builds the header/asn/geo funnel rows from the hourly
// frf aggregate (install-wide default view).  key = '<reason>|<phase>'.
func forceReasonFunnelRowsAgg(ctx context.Context, d *db.DB, site string, hours int) ([]FunnelRow, error) {
	// Declared site: read the per-site twin (frfs, key '<site>|<reason>|<phase>')
	// with a prefix range; install-wide reads frf ('<reason>|<phase>').
	kind := hkForceFunnel
	q := `
        SELECT bucket_key, cnt FROM unmask_aggregate_hourly
        WHERE ` + hourWindow(ctx, hours, "bucket_hour") + `
          AND bucket_kind = '` + kind + `'`
	var rows *sql.Rows
	var err error
	if site != "" {
		q = `
        SELECT bucket_key, cnt FROM unmask_aggregate_hourly
        WHERE ` + hourWindow(ctx, hours, "bucket_hour") + `
          AND bucket_kind = '` + hkForceFunnelSite + `'
          AND bucket_key >= ? AND bucket_key < ?`
		rows, err = d.QueryContext(ctx, q, site+"|", site+"}")
	} else {
		rows, err = d.QueryContext(ctx, q)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	byRP := map[string]map[string]int{}
	for rows.Next() {
		var key string
		var cnt int
		if err := rows.Scan(&key, &cnt); err != nil {
			return nil, err
		}
		if site != "" {
			key = key[len(site)+1:] // strip "<site>|" (query guarantees the prefix)
		}
		i := strings.IndexByte(key, '|')
		if i < 0 {
			continue
		}
		reason, phase := key[:i], key[i+1:]
		if byRP[reason] == nil {
			byRP[reason] = map[string]int{}
		}
		byRP[reason][phase] += cnt
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return forceReasonRowsFromPhaseMaps(byRP), nil
}

// buildFunnelRows turns the per-verdict aggregation maps into ordered
// FunnelRows: the rate_limit pseudo-row, the verdict rows in fixed order, then
// the TOTAL row. The rate-limit row and the total distinct-IP count are read
// raw from unmask_event over `since` (a SQL datetime expression); both Funnel
// paths supply a window-consistent `since`.
// buildFunnelRows is the scan-path entry point: it queries TOTAL distinct IP
// raw.  Agg-path callers should use buildFunnelRowsWithUniq so the LoadUniq
// piece can be sourced from a pre-computed HLL merge instead.
func buildFunnelRows(ctx context.Context, d *db.DB, site string, hosts []string, since string, byVP map[funnelVP]int, loadByV map[string]funnelLoad, rlByV map[string]int, botVerdicts []string) ([]FunnelRow, error) {
	return buildFunnelRowsWithUniq(ctx, d, site, hosts, since, byVP, loadByV, rlByV, botVerdicts, nil, false)
}

func buildFunnelRowsWithUniq(ctx context.Context, d *db.DB, site string, hosts []string, since string, byVP map[funnelVP]int, loadByV map[string]funnelLoad, rlByV map[string]int, botVerdicts []string, totalLoadUniq *int, skipRateLimitRow bool) ([]FunnelRow, error) {
	// D) verdict list = fixed-list order + unknown verdicts seen in the DB
	// (= appended in name order). The fixed list is all presets + ok + (none).
	// User extra-rule verdicts are added via seenInDB when first observed.
	seen := map[string]bool{}
	order := fixedVerdicts()
	for _, v := range order {
		seen[v] = true
	}
	total := FunnelRow{Verdict: "TOTAL"}
	var unknown []string
	for k, n := range byVP {
		if k.phase == "part_refused" {
			// In no column of the table: a verdict seen on nothing else has no
			// row, and its parts are in the total all the same.
			total.PartsRefused += n
			continue
		}
		if !seen[k.verdict] {
			seen[k.verdict] = true
			unknown = append(unknown, k.verdict)
		}
	}
	sort.Strings(unknown)
	order = append(order, unknown...)

	// "(none)" (= no verdict recorded) always reads last among the verdict
	// rows, below every named and unknown verdict: the row carrying no signal
	// sinks to the bottom.  Without this, verdicts first observed in the DB
	// append after the fixed list and strand "(none)" mid-table.
	{
		reordered := make([]string, 0, len(order))
		for _, v := range order {
			if v != "(none)" {
				reordered = append(reordered, v)
			}
		}
		order = append(reordered, "(none)")
	}

	var out []FunnelRow
	for _, v := range order {
		row := FunnelRow{
			Verdict:          v,
			Serve:            byVP[funnelVP{v, "serve"}],
			ServeRL:          rlByV[v],
			Load:             byVP[funnelVP{v, "load"}],
			LoadUniq:         loadByV[v].uniq,
			Stealth:          loadByV[v].stealth,
			PowPass:          byVP[funnelVP{v, "pow_pass"}],
			Captcha:          byVP[funnelVP{v, "captcha"}],
			BVPowOnly:        byVP[funnelVP{v, "bv_pow_only"}],
			BVCaptchaOnly:    byVP[funnelVP{v, "bv_captcha_only"}],
			BVPowThenCaptcha: byVP[funnelVP{v, "bv_pow_then_captcha"}],
			VerifyNG:         byVP[funnelVP{v, "verify_ng"}],
			CookieErr:        byVP[funnelVP{v, "cookie_err"}],
			JSError:          byVP[funnelVP{v, "error"}],
		}
		if row.Serve > row.Load {
			row.Silent = row.Serve - row.Load
		}
		row.PowSolved = row.BVPowOnly + row.PowPass
		row.BVTotal = row.BVPowOnly + row.BVCaptchaOnly + row.BVPowThenCaptcha
		row.CaptchaPassed = row.BVCaptchaOnly + row.BVPowThenCaptcha
		if row.Load > 0 {
			row.PowRate = float64(row.PowSolved) / float64(row.Load)
			row.CaptchaRate = float64(row.Captcha) / float64(row.Load)
		}
		total.Serve += row.Serve
		total.ServeRL += row.ServeRL
		total.Load += row.Load
		total.Silent += row.Silent
		total.Stealth += row.Stealth
		total.PowPass += row.PowPass
		total.Captcha += row.Captcha
		total.BVPowOnly += row.BVPowOnly
		total.BVCaptchaOnly += row.BVCaptchaOnly
		total.BVPowThenCaptcha += row.BVPowThenCaptcha
		total.VerifyNG += row.VerifyNG
		total.CookieErr += row.CookieErr
		total.JSError += row.JSError
		out = append(out, row)
	}
	total.PowSolved = total.BVPowOnly + total.PowPass
	total.BVTotal = total.BVPowOnly + total.BVCaptchaOnly + total.BVPowThenCaptcha
	total.CaptchaPassed = total.BVCaptchaOnly + total.BVPowThenCaptcha

	// rate_limit row: aggregate all-phase transitions of IPs with rl=1 serves
	// via IP join.  Agg-path callers pass skipRateLimitRow=true when the
	// hkServeRL aggregate shows zero rate-limited serves in the window --
	// otherwise this raw scan sweeps the whole phase=serve subset only to
	// return an empty row.
	var missing error // what the table is short of
	if !skipRateLimitRow {
		// header/asn/geo pseudo-rows first, then the rate_limit row prepended on
		// top, so the cross-verdict axis rows cluster above the per-verdict rows.
		// Like rate_limit, these overlap the verdict rows and stay out of TOTAL.
		frRows, err := forceReasonFunnelRowsScan(ctx, d, site, hosts, since)
		missing = errors.Join(missing, err)
		out = append(frRows, out...)
		rlRow, err := rateLimitFunnelRow(ctx, d, site, hosts, since, botVerdicts)
		missing = errors.Join(missing, err)
		if err == nil {
			rlRow.ServeRL = total.ServeRL
			out = append([]FunnelRow{rlRow}, out...)
		}
	}

	// total uniq is a separate SQL (= so the same IP is not counted across verdicts).
	// Agg path skips this round-trip by passing the value down via totalLoadUniq.
	if totalLoadUniq != nil {
		total.LoadUniq = *totalLoadUniq
	} else {
		row := d.QueryRowContext(ctx, fmt.Sprintf(
			`SELECT COUNT(DISTINCT ip_address) FROM unmask_event WHERE %s%s AND phase = 'load'`,
			since, siteCond(site)+hostCond(hosts)))
		if err := row.Scan(&total.LoadUniq); err != nil {
			total.LoadUniqUnknown = true
			missing = errors.Join(missing, err)
		}
	}
	if total.Load > 0 {
		total.PowRate = float64(total.PowSolved) / float64(total.Load)
		total.CaptchaRate = float64(total.Captcha) / float64(total.Load)
	}
	out = append(out, total)
	return out, missing
}

// rateLimitFunnelRow scans one window with a single boundary for both the
// counted events and the rate-limited-IP set.  ServeRL is the caller's to fill:
// the window's rate-limited serves, which it has per verdict already -- each is
// one of these addresses' by definition.  The agg-path tail uses
// rateLimitFunnelRowRange to look the IP set back slightly further than the
// counted events (so an interaction straddling the settled/tail boundary is
// still attributed), so this wrapper just passes the same bound for both.
func rateLimitFunnelRow(ctx context.Context, d *db.DB, site string, hosts []string, since string, botVerdicts []string) (FunnelRow, error) {
	return rateLimitFunnelRowRange(ctx, d, site, hosts, since, since, botVerdicts)
}

func rateLimitFunnelRowRange(ctx context.Context, d *db.DB, site string, hosts []string, outerSince, innerSince string, botVerdicts []string) (FunnelRow, error) {
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	sc := siteCond(site) + hostCond(hosts)
	botIn, botArgs := inClause(botVerdicts)
	// The window's events come from the date cover index when the read is
	// install-wide (see rollupRateLimitFunnelRange); a site or host filter
	// leaves the plan to the planner, which has those columns' indexes.
	outer := ""
	if sc == "" {
		outer = d.EventDateCoverHint()
	}
	stmt := fmt.Sprintf(`
        SELECT
          SUM(CASE WHEN phase='serve' THEN 1 ELSE 0 END)                AS n_serve,
          SUM(CASE WHEN phase='load' THEN 1 ELSE 0 END)                 AS n_load,
          SUM(CASE WHEN phase='load' AND flags=0 AND ja4_verdict `+botIn+` THEN 1 ELSE 0 END) AS n_stealth,
          SUM(CASE WHEN phase='pow_pass' THEN 1 ELSE 0 END)             AS n_pow_pass,
          SUM(CASE WHEN phase='captcha' THEN 1 ELSE 0 END)              AS n_captcha,
          SUM(CASE WHEN phase='bv_pow_only' THEN 1 ELSE 0 END)          AS n_bv_pow_only,
          SUM(CASE WHEN phase='bv_captcha_only' THEN 1 ELSE 0 END)      AS n_bv_captcha_only,
          SUM(CASE WHEN phase='bv_pow_then_captcha' THEN 1 ELSE 0 END)  AS n_bv_pow_then_captcha,
          SUM(CASE WHEN phase='verify_ng' THEN 1 ELSE 0 END)            AS n_verify_ng,
          SUM(CASE WHEN phase='cookie_err' THEN 1 ELSE 0 END)            AS n_cookie_err,
          SUM(CASE WHEN phase='error' THEN 1 ELSE 0 END)                AS n_error
        FROM unmask_event%s
        WHERE %s%s
          AND ip_address IN (
              SELECT ip_address FROM unmask_event%s
              WHERE %s%s AND phase='serve'%s
                AND %s IN ('1', 1)
          )`, outer, outerSince, sc, d.CardIndexHint(db.IdxEventRateLimited), innerSince, sc, d.CardPayloadTerm(), jsonRL)
	row := d.QueryRowContext(ctx, stmt, botArgs...)
	var r FunnelRow
	r.Verdict = "rate_limit"
	var serve, load, stealth, powPass, capt, bvPowOnly, bvCaptOnly, bvPowThenCapt, vng, ce, jse sql.NullInt64
	if err := row.Scan(&serve, &load, &stealth, &powPass, &capt, &bvPowOnly, &bvCaptOnly, &bvPowThenCapt, &vng, &ce, &jse); err != nil {
		return r, err
	}
	r.LoadUniqUnknown = true
	r.Serve = int(serve.Int64)
	r.Load = int(load.Int64)
	r.Stealth = int(stealth.Int64)
	r.PowPass = int(powPass.Int64)
	r.Captcha = int(capt.Int64)
	r.BVPowOnly = int(bvPowOnly.Int64)
	r.BVCaptchaOnly = int(bvCaptOnly.Int64)
	r.BVPowThenCaptcha = int(bvPowThenCapt.Int64)
	r.VerifyNG = int(vng.Int64)
	r.CookieErr = int(ce.Int64)
	r.JSError = int(jse.Int64)
	if r.Serve > r.Load {
		r.Silent = r.Serve - r.Load
	}
	r.PowSolved = r.BVPowOnly + r.PowPass
	r.BVTotal = r.BVPowOnly + r.BVCaptchaOnly + r.BVPowThenCaptcha
	r.CaptchaPassed = r.BVCaptchaOnly + r.BVPowThenCaptcha
	if r.Load > 0 {
		r.PowRate = float64(r.PowSolved) / float64(r.Load)
		r.CaptchaRate = float64(r.Captcha) / float64(r.Load)
	}
	return r, nil
}

// VerdictCount: per-JA4-verdict count + uniq IP.
type VerdictCount struct {
	Verdict string
	Count   int
	UniqIP  int
}

// VerdictDistribution returns per-verdict counts + distinct IPs. The default
// view (no site / no host filter) reads the hourly aggregate; filtered views
// and the pre-backfill window fall back to scanning raw events.
func VerdictDistribution(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]VerdictCount, error) {
	if FromHourly(ctx, site, hosts, hours) {
		return verdictDistAgg(ctx, d, hours)
	}
	return verdictDistScan(ctx, d, site, hosts, hours)
}

// verdictDistScanSQL is the raw verdict distribution over the window; hint is
// the date-index pin, "" for none.  Exposed to the planner test.
func verdictDistScanSQL(hint, since, sc string) string {
	return fmt.Sprintf(`
        SELECT COALESCE(ja4_verdict, '(none)') AS v,
               COUNT(*) AS cnt,
               COUNT(DISTINCT ip_address) AS uniq
        FROM unmask_event%s WHERE %s%s
        GROUP BY ja4_verdict`, hint, since, sc)
}

func verdictDistScan(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]VerdictCount, error) {
	since := tsWindow(ctx, hours, "date_created")
	sc := siteCond(site) + hostCond(hosts)
	rows, err := queryHinted(ctx, d, eventWindowHint(d, since, sc), func(hint string) string {
		return verdictDistScanSQL(hint, since, sc)
	})
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string]VerdictCount{}
	for rows.Next() {
		var v VerdictCount
		if err := rows.Scan(&v.Verdict, &v.Count, &v.UniqIP); err != nil {
			return nil, err
		}
		by[v.Verdict] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return buildVerdictRows(by), nil
}

// verdictDistAgg builds the distribution from the hourly aggregate: per-verdict
// counts summed from the 'fnl' buckets, distinct-IP estimated by merging the
// 'vdip' HLL sketches in the window.
func verdictDistAgg(ctx context.Context, d *db.DB, hours int) ([]VerdictCount, error) {
	by := map[string]VerdictCount{}

	// counts: sum fnl over (verdict id, phase) per raw verdict name.
	crows, err := d.QueryContext(ctx, `
        SELECT bucket_key, cnt FROM unmask_aggregate_hourly
        WHERE `+hourWindow(ctx, hours, "bucket_hour")+` AND bucket_kind = 'fnl'`)
	if err != nil {
		return nil, err
	}
	for crows.Next() {
		var key string
		var cnt int
		if err := crows.Scan(&key, &cnt); err != nil {
			crows.Close()
			return nil, err
		}
		if _, verdict, _, ok := splitFnlKey(key); ok {
			r := by[verdict]
			r.Verdict = verdict
			r.Count += cnt
			by[verdict] = r
		}
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return nil, err
	}
	crows.Close()

	// distinct IP: merge the per-hour vdip sketches per verdict.
	sketches := map[string]*hll{}
	hrows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+` AND bucket_kind = 'vdip'`)
	if err != nil {
		return nil, err
	}
	for hrows.Next() {
		var verdict string
		var blob []byte
		if err := hrows.Scan(&verdict, &blob); err != nil {
			hrows.Close()
			return nil, err
		}
		s := sketches[verdict]
		if s == nil {
			s = &hll{}
			sketches[verdict] = s
		}
		s.merge(loadHLL(blob))
	}
	if err := hrows.Err(); err != nil {
		hrows.Close()
		return nil, err
	}
	hrows.Close()
	for verdict, s := range sketches {
		r := by[verdict]
		r.Verdict = verdict
		r.UniqIP = s.estimate()
		by[verdict] = r
	}
	return buildVerdictRows(by), nil
}

// buildVerdictRows orders the verdict map: the fixed verdict list first,
// unknown verdicts seen in the data appended in name order, then sorted by
// count desc (0-count rows trail, keeping the 0-row display policy).
func buildVerdictRows(by map[string]VerdictCount) []VerdictCount {
	all := fixedVerdicts()
	seen := map[string]bool{}
	for _, v := range all {
		seen[v] = true
	}
	var unknown []string
	for v := range by {
		if !seen[v] {
			unknown = append(unknown, v)
		}
	}
	sort.Strings(unknown)
	all = append(all, unknown...)

	out := make([]VerdictCount, 0, len(all))
	for _, v := range all {
		if r, ok := by[v]; ok {
			out = append(out, r)
		} else {
			out = append(out, VerdictCount{Verdict: v})
		}
	}
	// Sort by count desc → verdict alpha. 0-count rows trail in declaration order.
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return false
	})
	return out
}

// CookieStatusRow: 4-way breakdown of all nginx requests by the pass cookie that
// let them in.
//
// Data source: unmask_cookie_minute table (= aggregated from nginx access_log
// over a unix socket). If /var/lib/unmask/nginx/http.inc is not included in
// http {}, everything returns 0 (= the access_log directive never fires).
//
//	total          : all nginx-received requests
//	captcha_passed : let in on a pass cookie a CAPTCHA earned
//	pow_passed     : let in on a pass cookie a proof-of-work earned
//	none           : neither -- no such cookie, or stopped with one in hand
type CookieStatusRow struct {
	Kind        string // "total" / "captcha_passed" / "pow_passed" / "none"
	Label       string // display label ("total" / "CAPTCHA passed" / "PoW passed" / "no cookie")
	Count       int
	Description string // right-column description
	Color       string // row text color
}

// CookieStatus: SUM aggregation from the unmask_cookie_minute table.
// hours = 24 / 168 / 720. site = "" aggregates all sites (not used by dashboard).
//
// In environments where nginx log.conf is not included the table stays empty,
// so all-zero rows are returned (= the card itself is still rendered).
func CookieStatus(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CookieStatusRow, error) {
	cond := siteCond(site) // validates via siteValRE; never interpolate site raw

	// kind/cnt normalized schema. Aggregate the 3 kinds total / captcha / pow in one query.
	stmt := fmt.Sprintf(`
        SELECT
          COALESCE(SUM(CASE WHEN kind = 'total'   THEN cnt ELSE 0 END), 0) AS total,
          COALESCE(SUM(CASE WHEN kind = 'captcha' THEN cnt ELSE 0 END), 0) AS bv,
          COALESCE(SUM(CASE WHEN kind = 'pow'     THEN cnt ELSE 0 END), 0) AS bp
        FROM unmask_cookie_minute
        WHERE %s%s`, minWindow(ctx, hours, "bucket_min"), cond)
	row := d.QueryRowContext(ctx, stmt)
	var total, bv, bp sql.NullInt64
	if err := row.Scan(&total, &bv, &bp); err != nil {
		return nil, err
	}
	t := int(total.Int64)
	b := int(bv.Int64)
	p := int(bp.Int64)
	none := t - b - p
	if none < 0 {
		none = 0
	}
	// Label / Description are resolved by i18n on the template side
	// (= "cookie.row.<kind>" / "cookie.desc.<kind>"). Server side only sets
	// Kind / Count / Color.
	return []CookieStatusRow{
		{Kind: "total", Count: t},
		{Kind: "captcha_passed", Count: b, Color: "#16a34a"},
		{Kind: "pow_passed", Count: p, Color: "#0ea5e9"},
		{Kind: "none", Count: none, Color: "#94a3b8"},
	}, nil
}

// FlagsRow: flags-bit distribution (load phase).
type FlagsRow struct {
	Flags  int
	Bin    string // 5-bit binary notation
	Count  int
	UniqIP int
	Note   string
}

// Flag-bit notes. Short keywords like "webdriver", "no-plugins", "chrome-spoof".
var flagsNotes = map[int]string{
	0:  "-",
	1:  "webdriver",
	2:  "no-plugins",
	4:  "no-languages",
	8:  "screen-zero",
	16: "chrome-spoof",
	3:  "webdriver, no-plugins",
	5:  "webdriver, no-languages",
	9:  "webdriver, screen-zero",
	17: "webdriver, chrome-spoof",
	31: "webdriver, no-plugins, no-languages, screen-zero, chrome-spoof",
}

func FlagsDistribution(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]FlagsRow, error) {
	if FromHourly(ctx, site, hosts, hours) {
		return flagsDistributionAgg(ctx, d, hours)
	}
	return flagsDistributionScan(ctx, d, site, hosts, hours)
}

// flagsDistributionScan: the original raw-scan path.  Used when a host or
// site filter rules out the install-wide aggregate.
func flagsDistributionScan(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]FlagsRow, error) {
	// The known bits, as the rollup counts them (events.BeaconFlagsMask): a
	// row from before the beacon held the value to them can carry any number.
	stmt := fmt.Sprintf(`
        SELECT (flags & %[3]d) AS fl, COUNT(*) AS n, COUNT(DISTINCT ip_address) AS uniq
        FROM unmask_event WHERE %[1]s%[2]s AND phase='load'
        GROUP BY (flags & %[3]d)`, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), events.BeaconFlagsMask)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[int]FlagsRow{}
	for rows.Next() {
		var fl, n, u int
		if err := rows.Scan(&fl, &n, &u); err != nil {
			return nil, err
		}
		by[fl] = FlagsRow{Flags: fl, Count: n, UniqIP: u}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return orderFlagsRows(by), nil
}

// flagsDistributionAgg: install-wide aggregate read.  hkFlags supplies the
// count per flags value; hkFlagsIP HLL sketches are merged per flags value
// for the distinct-IP estimate.
func flagsDistributionAgg(ctx context.Context, d *db.DB, hours int) ([]FlagsRow, error) {
	by := map[int]FlagsRow{}

	cRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkFlags+`' AND `+hourWindow(ctx, hours, "bucket_hour")+`
        GROUP BY bucket_key`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var keyStr string
		var n int64
		if err := cRows.Scan(&keyStr, &n); err != nil {
			cRows.Close()
			return nil, err
		}
		fl, err := strconv.Atoi(keyStr)
		if err != nil {
			continue // malformed key (shouldn't happen for new rows)
		}
		r := by[fl]
		r.Flags = fl
		r.Count = int(n)
		by[fl] = r
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()

	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkFlagsIP+`'`)
	if err != nil {
		return nil, err
	}
	sketches := map[int]*hll{}
	for sRows.Next() {
		var keyStr string
		var blob []byte
		if err := sRows.Scan(&keyStr, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		fl, err := strconv.Atoi(keyStr)
		if err != nil {
			continue
		}
		h := loadHLL(blob)
		if existing, ok := sketches[fl]; ok {
			existing.merge(h)
		} else {
			sketches[fl] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	for fl, h := range sketches {
		r := by[fl]
		r.Flags = fl
		r.UniqIP = int(h.estimate())
		by[fl] = r
	}

	return orderFlagsRows(by), nil
}

// orderFlagsRows materialises the by-flags map into UI display order:
// keyFlags first (= always shown so the table doesn't lose a familiar slot
// on a quiet hour), then any remaining observed values, then re-sort by
// count desc / flags asc, then cap at 30 rows.
func orderFlagsRows(by map[int]FlagsRow) []FlagsRow {
	seen := map[int]bool{}
	var out []FlagsRow
	for _, fl := range keyFlags {
		seen[fl] = true
		r := by[fl]
		r.Flags = fl
		r.Bin = bin5(fl)
		r.Note = flagsNotes[fl]
		out = append(out, r)
	}
	for fl := range by {
		if !seen[fl] {
			r := by[fl]
			r.Bin = bin5(fl)
			r.Note = flagsNotes[fl]
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Flags < out[j].Flags
	})
	if len(out) > 30 {
		out = out[:30]
	}
	return out
}

// CaptchaForceRow: per-reason counts from load-phase payload_json.force_reason.
//
// Reason values are decided at serve time:
//
//	"none"       the Operating mode's own screen (= not forced)
//	"ja4_bot"    JA4 verdict action=bot
//	"honeypot"   hit a honeypot path
//	"banned"     hit the persistent BAN list
//	"protected"  protected path (captcha / strict mode)
//	"community_bans" matched the shared ban list (a challenge-action entry)
//	"rate_limit" rate-limit redirect (= /_rl/...)
//	"reuse_limit" the pass-cookie reuse cap's redirect (a valid pass over its budget)
//	"test"       debug path (_test_ja4 / _force=captcha)
//	"stale" / "header" / "ua_tls" / "ua_target" / "asn" / "geo"  the page-side axes
//	"custom_rule" one of the operator's custom rules picked the challenge
//	"cloud_herd" one browser from dozens of a cloud's addresses: a CAPTCHA behind the proof of work
//	"unknown"    flag not recorded (= old challenge.html etc.; normally absent)
type CaptchaForceRow struct {
	Kind   string
	Count  int
	UniqIP int
}

// captchaForceKinds: display order = none / each forced reason / unknown.
// It is also the one list of the reasons the card names: the rollup's
// normalizeForceReason and the raw scan's CASE fold are both built from it,
// so a reason added here is counted under its own name on both paths.  (The
// two used to carry copies of their own, and the reasons added since --
// community_bans, ua_target, custom_rule -- were counted as "unknown".)
var captchaForceKinds = []string{"none", "ja4_bot", "honeypot", "banned", "community_bans", "protected", "rate_limit", "reuse_limit", "test", "stale", "header", "ua_tls", "ua_target", "asn", "geo", "cloud_herd", "custom_rule", "unknown"}

// captchaForceNamed: captchaForceKinds without the "unknown" fallback.
var captchaForceNamed = func() map[string]bool {
	m := make(map[string]bool, len(captchaForceKinds))
	for _, k := range captchaForceKinds {
		if k != "unknown" {
			m[k] = true
		}
	}
	return m
}()

// captchaForceSQLList: captchaForceNamed as an SQL IN list, in display
// order.  The values are this file's constants, never input.
func captchaForceSQLList() string {
	q := make([]string, 0, len(captchaForceKinds))
	for _, k := range captchaForceKinds {
		if captchaForceNamed[k] {
			q = append(q, "'"+k+"'")
		}
	}
	return strings.Join(q, ",")
}

// CaptchaForceRuleRow: one entry's share of a reason's row on the stats
// card -- the reason, the entry as the serve named it (payload force_rule:
// a rule id, a preset, a country code...), how many challenge pages loaded
// under it and from how many addresses.  Rows carry the entry; the handler
// names it.
type CaptchaForceRuleRow struct {
	Kind   string
	Rule   string
	Count  int
	UniqIP int
}

// CaptchaForceRules breaks each reason's row on the card down by the entry
// that raised the challenge: payload force_rule, which the page echoes on
// its beacons the way it echoes force_reason.  The same two paths and the
// same window as CaptchaForceBreakdown, so a reason's rows sum to at most
// its count there: a load the page beaconed without an entry (an older
// challenge page) counts there and not here.  Busiest first within a reason.
func CaptchaForceRules(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CaptchaForceRuleRow, error) {
	if FromHourly(ctx, site, hosts, hours) {
		return captchaForceRulesAgg(ctx, d, hours)
	}
	return captchaForceRulesScan(ctx, d, site, hosts, hours)
}

func captchaForceRulesScan(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CaptchaForceRuleRow, error) {
	reasonExpr := jsonExtract(d, "payload_json", "$.force_reason")
	ruleExpr := jsonExtract(d, "payload_json", "$.force_rule")
	stmt := fmt.Sprintf(`
        SELECT %s AS kind, %s AS rule, COUNT(*) AS n, COUNT(DISTINCT ip_address) AS uniq
        FROM unmask_event WHERE %s%s AND phase='load' AND %s IN (%s) AND %s IS NOT NULL AND %s <> ''
        GROUP BY kind, rule`, reasonExpr, ruleExpr, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), reasonExpr, captchaForceSQLList(), ruleExpr, ruleExpr)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaptchaForceRuleRow
	for rows.Next() {
		var v CaptchaForceRuleRow
		if err := rows.Scan(&v.Kind, &v.Rule, &v.Count, &v.UniqIP); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return orderCaptchaForceRuleRows(out), rows.Err()
}

func captchaForceRulesAgg(ctx context.Context, d *db.DB, hours int) ([]CaptchaForceRuleRow, error) {
	by := map[string]CaptchaForceRuleRow{}
	// The bucket key is '<reason>|<entry>'; the entry may hold '|' itself (a
	// UA pattern), so it is cut at the first.
	split := func(key string) (string, string, bool) {
		return strings.Cut(key, "|")
	}
	cRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkCaptchaForceRule+`' AND `+hourWindow(ctx, hours, "bucket_hour")+`
        GROUP BY bucket_key`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var key string
		var n int64
		if err := cRows.Scan(&key, &n); err != nil {
			cRows.Close()
			return nil, err
		}
		if kind, rule, ok := split(key); ok {
			by[key] = CaptchaForceRuleRow{Kind: kind, Rule: rule, Count: int(n)}
		}
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()

	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkCaptchaForceRuleIP+`'`)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var key string
		var blob []byte
		if err := sRows.Scan(&key, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		if _, _, ok := split(key); !ok {
			continue
		}
		h := loadHLL(blob)
		if existing, ok := sketches[key]; ok {
			existing.merge(h)
		} else {
			sketches[key] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	for key, h := range sketches {
		r := by[key]
		r.Kind, r.Rule, _ = split(key)
		r.UniqIP = int(h.estimate())
		by[key] = r
	}
	out := make([]CaptchaForceRuleRow, 0, len(by))
	for _, r := range by {
		out = append(out, r)
	}
	return orderCaptchaForceRuleRows(out), nil
}

// orderCaptchaForceRuleRows: by reason, busiest first within it, ties by
// entry, so the rows hold still between readings.
func orderCaptchaForceRuleRows(rows []CaptchaForceRuleRow) []CaptchaForceRuleRow {
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Kind != rows[j].Kind {
			return rows[i].Kind < rows[j].Kind
		}
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Rule < rows[j].Rule
	})
	return rows
}

// AITrafficRow: one crawler-tag's traffic share over the window.
//
// `Tag` is a crawler-user-agents.json tag (= "ai-crawler", "ai-training",
// "ai-user", "search-engine", etc.).  This card answers "how much of the
// rl-clean serve traffic was attributable to each crawler family" — the
// agent-commerce dashboard AWS WAF and Cloudflare are surfacing in 2026.
type AITrafficRow struct {
	Tag    string
	Count  int
	UniqIP int
}

// AITrafficBreakdown returns per-crawler-tag counts + distinct IP for the
// last `hours` window.
//
// It reads the hourly table alone: the install-wide buckets (hkAITag /
// hkAITagIP), or a site's own (hkAITagSite / hkAITagSiteIP, keyed
// '<site>|<tag>').  No rows (nil) mean there is no figure to give, and the
// card says so -- a row of 0 would read "none of these was challenged":
//
//   - a host is picked: the table has no host, and a raw scan of the events
//     would take the dashboard's whole budget;
//   - no pass of the aggregate has finished in this process, and an earlier
//     one did not come within aiTrafficBehind of now.  (Where it did, what it
//     left is read as it stands: the first pass after a restart has little to
//     add.  After a long backlog the table is filled from its oldest hour on,
//     and what it holds is a part of the figure.)
//
// Note: unlike the funnel / verdict / flags cards, this one stays on the
// hourly rollup even for a sub-day window (hourlyAggUsable).  It has no raw
// path to fall through to -- by design, per the paragraph above -- so honouring
// sub-hour precision here would mean rendering an empty card instead of a
// slightly over-inclusive one.  A crawler breakdown reads the same either way;
// it is not the card anyone judges a just-changed rule by.
func AITrafficBreakdown(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]AITrafficRow, error) {
	if len(hosts) > 0 {
		return nil, nil
	}
	if !HourlyAggReady() {
		_, boundary, ok, err := hourlySettledBoundary(ctx, d)
		if err != nil || !ok || time.Since(boundary) > aiTrafficBehind {
			return nil, err
		}
	}
	if site == "" {
		return aiTrafficBreakdownAgg(ctx, d, hours)
	}
	return aiTrafficBreakdownAggSite(ctx, d, site, hours)
}

// aiTrafficBehind is how far back the first hour still to be folded may lie
// for the crawler card to have a figure: the hour before this one.
const aiTrafficBehind = 2 * time.Hour

// aiTrafficBreakdownAgg reads the hkAITag count + hkAITagIP HLL bucket
// kinds.  Order is classify.CrawlerTagOrder (= AI tags first) so the
// table layout stays stable across refreshes.
func aiTrafficBreakdownAgg(ctx context.Context, d *db.DB, hours int) ([]AITrafficRow, error) {
	by := map[string]AITrafficRow{}

	cRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkAITag+`' AND `+hourWindow(ctx, hours, "bucket_hour")+`
        GROUP BY bucket_key`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var tag string
		var n int64
		if err := cRows.Scan(&tag, &n); err != nil {
			cRows.Close()
			return nil, err
		}
		r := by[tag]
		r.Tag = tag
		r.Count = int(n)
		by[tag] = r
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()

	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkAITagIP+`'`)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var tag string
		var blob []byte
		if err := sRows.Scan(&tag, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		h := loadHLL(blob)
		if existing, ok := sketches[tag]; ok {
			existing.merge(h)
		} else {
			sketches[tag] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	for tag, h := range sketches {
		r := by[tag]
		r.Tag = tag
		r.UniqIP = int(h.estimate())
		by[tag] = r
	}
	return orderAITrafficRows(by), nil
}

// aiTrafficBreakdownAggSite reads the per-site bucket (hkAITagSite /
// hkAITagSiteIP).  bucket_key is '<site>|<tag>'; the SQL WHERE narrows by
// the '<site>|' prefix and Scan splits the tag off the key.
func aiTrafficBreakdownAggSite(ctx context.Context, d *db.DB, site string, hours int) ([]AITrafficRow, error) {
	by := map[string]AITrafficRow{}
	prefix := site + "|"
	likeArg := prefix + "%"

	cRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkAITagSite+`'
          AND `+hourWindow(ctx, hours, "bucket_hour")+`
          AND bucket_key LIKE ?
        GROUP BY bucket_key`, likeArg)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var key string
		var n int64
		if err := cRows.Scan(&key, &n); err != nil {
			cRows.Close()
			return nil, err
		}
		tag := strings.TrimPrefix(key, prefix)
		if tag == key {
			continue // unexpected key shape; skip rather than mis-bucket
		}
		r := by[tag]
		r.Tag = tag
		r.Count = int(n)
		by[tag] = r
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()

	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkAITagSiteIP+`'
          AND bucket_key LIKE ?`, likeArg)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var key string
		var blob []byte
		if err := sRows.Scan(&key, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		tag := strings.TrimPrefix(key, prefix)
		if tag == key {
			continue
		}
		h := loadHLL(blob)
		if existing, ok := sketches[tag]; ok {
			existing.merge(h)
		} else {
			sketches[tag] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	for tag, h := range sketches {
		r := by[tag]
		r.Tag = tag
		r.UniqIP = int(h.estimate())
		by[tag] = r
	}
	return orderAITrafficRows(by), nil
}

// orderAITrafficRows materialises by-tag map sorted by Count DESC, with
// classify.CrawlerTagOrder as the stable tie-breaker.  Every tag is returned
// even when its count is zero so operators see the full crawler-tag taxonomy
// at a glance and can confirm an install really got nothing rather than
// wondering whether the card silently dropped a row.  Zero-count tags fall
// to the bottom but stay visible (feedback_zero_row_policy).  Mirrors
// orderCaptchaForceRows.
func orderAITrafficRows(by map[string]AITrafficRow) []AITrafficRow {
	out := make([]AITrafficRow, 0, len(classify.CrawlerTagOrder))
	for _, tag := range classify.CrawlerTagOrder {
		if r, ok := by[tag]; ok {
			r.Tag = tag
			out = append(out, r)
		} else {
			out = append(out, AITrafficRow{Tag: tag})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

func CaptchaForceBreakdown(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CaptchaForceRow, error) {
	if FromHourly(ctx, site, hosts, hours) {
		return captchaForceBreakdownAgg(ctx, d, hours)
	}
	return captchaForceBreakdownScan(ctx, d, site, hosts, hours)
}

// captchaForceBreakdownScan: the original raw-scan path.  Used when a host
// or site filter rules out the install-wide aggregate (= aggregates don't
// carry host / site dimensions for this card).
func captchaForceBreakdownScan(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CaptchaForceRow, error) {
	reasonExpr := jsonExtract(d, "payload_json", "$.force_reason")
	stmt := fmt.Sprintf(`
        SELECT
          CASE
            WHEN %s IN (%s) THEN %s
            ELSE 'unknown'
          END AS kind,
          COUNT(*) AS n,
          COUNT(DISTINCT ip_address) AS uniq
        FROM unmask_event WHERE %s%s AND phase='load'
        GROUP BY kind`, reasonExpr, captchaForceSQLList(), reasonExpr, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts))
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	by := map[string]CaptchaForceRow{}
	for rows.Next() {
		var v CaptchaForceRow
		if err := rows.Scan(&v.Kind, &v.Count, &v.UniqIP); err != nil {
			return nil, err
		}
		by[v.Kind] = v
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return orderCaptchaForceRows(by), nil
}

// captchaForceBreakdownAgg: install-wide aggregate read.  hkCaptchaForce
// supplies the count per reason; hkCaptchaForceIP HLL sketches are merged
// per reason for the distinct-IP estimate.  Same row shape as the scan
// path so the template doesn't care which one ran.
func captchaForceBreakdownAgg(ctx context.Context, d *db.DB, hours int) ([]CaptchaForceRow, error) {
	by := map[string]CaptchaForceRow{}

	cRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkCaptchaForce+`' AND `+hourWindow(ctx, hours, "bucket_hour")+`
        GROUP BY bucket_key`)
	if err != nil {
		return nil, err
	}
	for cRows.Next() {
		var kind string
		var n int64
		if err := cRows.Scan(&kind, &n); err != nil {
			cRows.Close()
			return nil, err
		}
		r := by[kind]
		r.Kind = kind
		r.Count = int(n)
		by[kind] = r
	}
	if err := cRows.Err(); err != nil {
		cRows.Close()
		return nil, err
	}
	cRows.Close()

	sRows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+hourWindow(ctx, hours, "bucket")+`
          AND bucket_kind = '`+hkCaptchaForceIP+`'`)
	if err != nil {
		return nil, err
	}
	sketches := map[string]*hll{}
	for sRows.Next() {
		var kind string
		var blob []byte
		if err := sRows.Scan(&kind, &blob); err != nil {
			sRows.Close()
			return nil, err
		}
		h := loadHLL(blob)
		if existing, ok := sketches[kind]; ok {
			existing.merge(h)
		} else {
			sketches[kind] = h
		}
	}
	if err := sRows.Err(); err != nil {
		sRows.Close()
		return nil, err
	}
	sRows.Close()
	for kind, h := range sketches {
		r := by[kind]
		r.Kind = kind
		r.UniqIP = int(h.estimate())
		by[kind] = r
	}

	return orderCaptchaForceRows(by), nil
}

// orderCaptchaForceRows materialises the by-kind map into captchaForceKinds
// display order, filling missing kinds with zero rows so the UI table never
// drops a reason.
func orderCaptchaForceRows(by map[string]CaptchaForceRow) []CaptchaForceRow {
	out := make([]CaptchaForceRow, 0, len(captchaForceKinds))
	for _, k := range captchaForceKinds {
		if r, ok := by[k]; ok {
			out = append(out, r)
		} else {
			out = append(out, CaptchaForceRow{Kind: k})
		}
	}
	return out
}

// ReloadLoopRow: same IP, load phase, reload_count >= 2.
type ReloadLoopRow struct {
	IP          string
	Count       int
	MaxReload   int
	MaxFlags    int
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	LastSeen    string
	LastSeenTS  int64
	CountryCode string
}

func ReloadLoops(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]ReloadLoopRow, error) {
	stmt := fmt.Sprintf(`
        SELECT ip_address, COUNT(*) AS n, MAX(reload_count) AS max_rc,
               MAX(flags) AS max_flags, MAX(user_agent) AS ua, MAX(date_created) AS last_seen
        FROM unmask_event%s WHERE %s%s AND phase='load' AND reload_count >= 1
        GROUP BY ip_address
        HAVING max_rc >= 2 OR n >= 3
        ORDER BY max_rc DESC, n DESC LIMIT 30`, d.CardIndexHint(db.IdxEventReload), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts))
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReloadLoopRow
	for rows.Next() {
		var raw []byte
		var n, mr, mf int
		var ua, ls sql.NullString
		if err := rows.Scan(&raw, &n, &mr, &mf, &ua, &ls); err != nil {
			return nil, err
		}
		out = append(out, ReloadLoopRow{
			IP: ipFromBytes(raw), Count: n, MaxReload: mr, MaxFlags: mf,
			UA: truncate(ua.String, 50), UAFull: ua.String,
			LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String),
		})
	}
	return out, rows.Err()
}

// RLIPRow: phase=serve + payload.rl=1 aggregated per IP.
type RLIPRow struct {
	IP          string
	Count       int
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	LastSeen    string
	LastSeenTS  int64
	CountryCode string
}

// RLPathRow: phase=serve + payload.rl=1 aggregated per original path.
type RLPathRow struct {
	Path  string
	Count int
	// Site / Scheme / Port: enough to name WHICH host the path belongs to and
	// to open it.  A path on its own does not identify anything on an install
	// serving several hosts -- and the stats page's default view is exactly
	// that, since site="default" means "no site filter" in the SQL below.
	// "/article/detail/1" then belongs to any of them.
	Site   string
	Scheme string
	Port   int
}

// RLSummary: the number of hits and the moments of the first and the last one
// (unix seconds, 0 without a hit) -- the line under the card's heading.
type RLSummary struct {
	FirstTS int64
	LastTS  int64
	Total   int
}

// HasRateLimited reports whether any phase=serve+rl=1 events landed in the
// last `hours`.  Read straight off the existing hkServeRL aggregate (= per-
// verdict rate-limited serve count).  Site/host scoping is not modelled in
// the aggregate, so we conservatively return true when filtered; callers
// only use this as a "skip all RateLimit* cards when nothing happened" gate.
func HasRateLimited(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (bool, error) {
	if site != "" || len(hosts) > 0 || !HourlyAggReady() {
		return true, nil
	}
	var total int64
	err := d.QueryRowContext(ctx, `
        SELECT COALESCE(SUM(cnt), 0) FROM unmask_aggregate_hourly
        WHERE bucket_kind = '`+hkServeRL+`' AND `+hourWindow(ctx, hours, "bucket_hour")).Scan(&total)
	if err != nil {
		return true, err
	}
	return total > 0, nil
}

// RateLimitAll computes all four rate-limit cards (summary / by-IP / by-path /
// queries-per-path) from a SINGLE pass over the phase=serve, payload.rl=1 rows
// in the window.  The stats page used to run them as four independent parallel
// cards, each re-scanning the serve window and re-reading every serve row's
// payload_json — so a cold DB paid ~4x the I/O and the four contended for the
// same pages.  SQLite now fetches the rl=1 rows once and aggregates in Go;
// MariaDB keeps the four grouped queries (InnoDB handles them and avoids
// shipping the raw rows over the wire).
func RateLimitAll(ctx context.Context, d *db.DB, site string, hosts []string, hours, ipLimit, pathLimit, perPathQ int) (RLSummary, []RLIPRow, []RLPathRow, map[string][]RLQueryCount, error) {
	if d.Driver != db.DriverSQLite {
		s, err := RateLimitSummary(ctx, d, site, hosts, hours)
		if err != nil {
			return s, nil, nil, nil, err
		}
		ips, err := RateLimitIPs(ctx, d, site, hosts, hours, ipLimit)
		if err != nil {
			return s, nil, nil, nil, err
		}
		paths, err := RateLimitPaths(ctx, d, site, hosts, hours, pathLimit)
		if err != nil {
			return s, ips, nil, nil, err
		}
		q, err := RateLimitQueriesByPath(ctx, d, site, hosts, hours, perPathQ, paths)
		return s, ips, paths, q, err
	}

	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	jsonPath := payloadValue(d, "$.orig_path")
	stmt := fmt.Sprintf(`
        SELECT ip_address, COALESCE(user_agent, ''), date_created, COALESCE(%s, ''),
               COALESCE(site, ''), COALESCE(scheme, ''), COALESCE(port, 0)
        FROM unmask_event%s
        WHERE %s%s AND phase='serve'%s AND %s IN ('1', 1)`,
		jsonPath, d.CardIndexHint(db.IdxEventRateLimited), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), d.CardPayloadTerm(), jsonRL)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return RLSummary{}, nil, nil, nil, err
	}
	defer rows.Close()

	type ipAcc struct {
		count        int
		ua, lastSeen string
	}
	ipm := map[string]*ipAcc{}
	pathCount := map[string]int{}
	// Which host each path was hit on, so the ranking can say where it lives.
	// First one wins: this aggregation counts a path across hosts as one row
	// (the SQL twin groups by path+site and would split them), so naming the
	// first host seen is the honest reading of a single row -- and on the
	// installs this view is for, a path belongs to one host anyway.
	pathMeta := map[string]struct {
		site, scheme string
		port         int
	}{}
	queryCount := map[string]map[string]int{}
	var total int
	var minDate, maxDate string
	for rows.Next() {
		var raw []byte
		var ua, dc, path, site, scheme string
		var portRaw sql.NullString
		if err := rows.Scan(&raw, &ua, &dc, &path, &site, &scheme, &portRaw); err != nil {
			return RLSummary{}, nil, nil, nil, err
		}
		total++
		if minDate == "" || dc < minDate {
			minDate = dc
		}
		if dc > maxDate {
			maxDate = dc
		}
		ip := ipFromBytes(raw)
		a := ipm[ip]
		if a == nil {
			a = &ipAcc{}
			ipm[ip] = a
		}
		a.count++
		if ua > a.ua { // MAX(user_agent) parity
			a.ua = ua
		}
		if dc > a.lastSeen {
			a.lastSeen = dc
		}
		// path / query split (jsonExtract may wrap the value in quotes); rows
		// with no orig_path are still counted above (summary / IPs) but skipped
		// for the path breakdown, matching RateLimitPaths' `<> ''` filter.
		p := strings.Trim(path, `"`)
		if p == "" {
			continue
		}
		base, q := p, ""
		if i := strings.Index(p, "?"); i >= 0 {
			base, q = p[:i], p[i+1:]
		}
		pathCount[base]++
		if _, ok := pathMeta[base]; !ok {
			pathMeta[base] = struct {
				site, scheme string
				port         int
			}{site, scheme, atoiOrZero(portRaw.String)}
		}
		if q != "" {
			if queryCount[base] == nil {
				queryCount[base] = map[string]int{}
			}
			queryCount[base][q]++
		}
	}
	if err := rows.Err(); err != nil {
		return RLSummary{}, nil, nil, nil, err
	}

	summary := RLSummary{Total: total, FirstTS: parseDateTimeToUnix(minDate), LastTS: parseDateTimeToUnix(maxDate)}

	ipRows := make([]RLIPRow, 0, len(ipm))
	for ip, a := range ipm {
		ipRows = append(ipRows, RLIPRow{
			IP: ip, Count: a.count,
			UA: truncate(a.ua, 60), UAFull: a.ua,
			LastSeen: a.lastSeen, LastSeenTS: parseDateTimeToUnix(a.lastSeen),
		})
	}
	sort.Slice(ipRows, func(i, j int) bool { return ipRows[i].Count > ipRows[j].Count })
	if len(ipRows) > ipLimit {
		ipRows = ipRows[:ipLimit]
	}

	pathRows := make([]RLPathRow, 0, len(pathCount))
	for p, c := range pathCount {
		m := pathMeta[p]
		pathRows = append(pathRows, RLPathRow{
			Path: p, Count: c, Site: m.site, Scheme: m.scheme, Port: m.port,
		})
	}
	sort.Slice(pathRows, func(i, j int) bool { return pathRows[i].Count > pathRows[j].Count })
	if len(pathRows) > pathLimit {
		pathRows = pathRows[:pathLimit]
	}

	// Of the paths shown, not of every path in the window: a crawler over the
	// limit asks for each URL once, and all of them went into the page.
	queriesByPath := map[string][]RLQueryCount{}
	for _, shown := range pathRows {
		p, qm := shown.Path, queryCount[shown.Path]
		if len(qm) == 0 {
			continue
		}
		qs := make([]RLQueryCount, 0, len(qm))
		for q, c := range qm {
			qs = append(qs, RLQueryCount{Query: q, Count: c})
		}
		sort.Slice(qs, func(i, j int) bool { return qs[i].Count > qs[j].Count })
		if len(qs) > perPathQ {
			qs = qs[:perPathQ]
		}
		queriesByPath[p] = qs
	}

	return summary, ipRows, pathRows, queriesByPath, nil
}

func RateLimitIPs(ctx context.Context, d *db.DB, site string, hosts []string, hours, limit int) ([]RLIPRow, error) {
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	stmt := fmt.Sprintf(`
        SELECT ip_address,
               COUNT(*) AS n,
               MAX(user_agent) AS ua,
               MAX(date_created) AS last_seen
        FROM unmask_event
        WHERE %s%s AND phase='serve' AND %s IN ('1', 1)
        GROUP BY ip_address ORDER BY n DESC LIMIT ?`, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), jsonRL)
	rows, err := d.QueryContext(ctx, stmt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RLIPRow
	for rows.Next() {
		var raw []byte
		var n int
		var ua, ls sql.NullString
		if err := rows.Scan(&raw, &n, &ua, &ls); err != nil {
			return nil, err
		}
		out = append(out, RLIPRow{
			IP: ipFromBytes(raw), Count: n,
			UA: truncate(ua.String, 60), UAFull: ua.String,
			LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String),
		})
	}
	return out, rows.Err()
}

// --- CAPTCHA pass report (= "CAPTCHA 突破レポート") -------------------------
//
// Surfaces the clients that completed a CAPTCHA -- phase bv_captcha_only /
// bv_pow_then_captcha, i.e. ones that obtained a reusable _bv cookie by solving
// the CAPTCHA.  The headline signal is how many carry a NON-ok JA4 verdict: a
// real human solving a CAPTCHA has an 'ok' TLS fingerprint, so a high bot-JA4
// share means automated clients are passing the CAPTCHA and can then reuse the
// cookie to scrape.  These read unmask_event directly (raw, not the aggregate):
// captcha passes are rare (a handful/day) so the filtered scan is cheap and the
// per-row detail the report needs isn't in the minute rollups anyway.
const captchaPassPhases = "('bv_captcha_only','bv_pow_then_captcha')"

// CaptchaPassRow is one captcha-pass event (= the recent-detail list).
type CaptchaPassRow struct {
	TS          int64
	Date        string
	IP          string
	Verdict     string
	JA4         string // raw TLS fingerprint behind the verdict (= verdict-cell popover)
	UA          string
	UAFull      string
	Path        string
	Ref         string
	Phase       string
	ForceReason string        // "$.force_reason": axis that raised the challenge (none = normal path)
	Rule        string        // "$.force_rule": the entry behind the reason (a rule id, a preset, a country code...)
	RuleNote    template.HTML // the popover behind the reason badge (Rule by name, linked); filled by the handler
	IsBot       bool          // filled by the handler from the verdict->action map
	CountryCode string        // filled by the handler from IP-geo
	// Which host the path was requested on, and how to reach it.  Without
	// these the path column names a path and nothing else -- on the default
	// view, which spans every site, that is not enough to know where to look.
	Site   string
	Scheme string
	Port   int
}

// CaptchaPassIPRow is one IP's repeated captcha passes (= the ranking).
type CaptchaPassIPRow struct {
	IP          string
	Verdict     string
	JA4         string // raw TLS fingerprint behind the verdict (= verdict-cell popover)
	UA          string
	UAFull      string
	Passes      int
	Paths       int
	LastSeen    string
	LastSeenTS  int64
	IsBot       bool
	CountryCode string
}

// CaptchaPassVerdictCounts returns captcha passes grouped by JA4 verdict over
// the window, so the handler can roll them into bot / ok totals for the KPI.
func CaptchaPassVerdictCounts(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (map[string]int, error) {
	stmt := fmt.Sprintf(`
        SELECT COALESCE(ja4_verdict, ''), COUNT(*)
        FROM unmask_event%s
        WHERE %s%s AND phase IN %s%s
        GROUP BY ja4_verdict`, d.CardIndexHint(db.IdxEventCaptchaPass), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), captchaPassPhases, d.CardPayloadTerm())
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		out[v] = n
	}
	return out, rows.Err()
}

// CaptchaPassForceReasonCounts breaks the CAPTCHA passes down by the force_reason
// that raised the challenge (header / stale / asn / geo / honeypot / banned /
// protected / rate_limit / none / ...), so an operator can see WHICH axis's
// CAPTCHAs are being solved -- a high count on a bot-facing axis flags a solver.
// force_reason rides the pass beacon; passes served before the challenge.js
// carried it fold into "none".  Same small phase=bv_* subset as the verdict
// counts, so no extra full scan.
func CaptchaPassForceReasonCounts(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (map[string]int, error) {
	stmt := payloadFieldCounts(d, "$.force_reason", "unmask_event"+d.CardIndexHint(db.IdxEventCaptchaPass),
		tsWindow(ctx, hours, "date_created")+siteCond(site)+hostCond(hosts)+" AND phase IN "+captchaPassPhases+d.CardPayloadTerm())
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		if v == "" {
			v = "none"
		}
		out[v] += n
	}
	return out, rows.Err()
}

// CaptchaFailForceReasonCounts is the fail-side twin of
// CaptchaPassForceReasonCounts: it breaks the CAPTCHA *failures* (verify_ng)
// down by the force_reason that raised the challenge, so pass-by-axis and
// fail-by-axis read together as each axis's CAPTCHA effectiveness (a high fail
// count on a bot-facing axis = the wall is working; a high pass count = solver).
func CaptchaFailForceReasonCounts(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (map[string]int, error) {
	stmt := payloadFieldCounts(d, "$.force_reason", "unmask_event"+d.CardIndexHint(db.IdxEventVerifyNG),
		tsWindow(ctx, hours, "date_created")+siteCond(site)+hostCond(hosts)+" AND phase = 'verify_ng'"+d.CardPayloadTerm())
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v string
		var n int
		if err := rows.Scan(&v, &n); err != nil {
			return nil, err
		}
		if v == "" {
			v = "none"
		}
		out[v] += n
	}
	return out, rows.Err()
}

// CaptchaPassTopIPs ranks IPs by how many times they passed a CAPTCHA in the
// window (= repeat passers are the persistent bots re-solving for fresh cookies).
func CaptchaPassTopIPs(ctx context.Context, d *db.DB, site string, hosts []string, hours, limit int) ([]CaptchaPassIPRow, error) {
	pathExpr := payloadValue(d, "$.orig_path")
	stmt := fmt.Sprintf(`
        SELECT ip_address,
               MAX(ja4_verdict)  AS verdict,
               MAX(ja4)          AS ja4,
               MAX(user_agent)   AS ua,
               COUNT(*)          AS passes,
               COUNT(DISTINCT %s) AS paths,
               MAX(date_created) AS last_seen
        FROM unmask_event%s
        WHERE %s%s AND phase IN %s%s
        GROUP BY ip_address
        ORDER BY passes DESC, last_seen DESC LIMIT ?`,
		pathExpr, d.CardIndexHint(db.IdxEventCaptchaPass), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), captchaPassPhases, d.CardPayloadTerm())
	rows, err := d.QueryContext(ctx, stmt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaptchaPassIPRow
	for rows.Next() {
		var raw []byte
		var passes, paths int
		var verdict, ja4, ua, ls sql.NullString
		if err := rows.Scan(&raw, &verdict, &ja4, &ua, &passes, &paths, &ls); err != nil {
			return nil, err
		}
		out = append(out, CaptchaPassIPRow{
			IP: ipFromBytes(raw), Verdict: verdict.String, JA4: ja4.String,
			UA: truncate(ua.String, 80), UAFull: ua.String,
			Passes: passes, Paths: paths,
			LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String),
		})
	}
	return out, rows.Err()
}

// CaptchaPassRecent returns the latest captcha passes (= the per-client detail
// list) with the path requested and the support Ref ID at the time of the pass.
func CaptchaPassRecent(ctx context.Context, d *db.DB, site string, hosts []string, hours, limit int) ([]CaptchaPassRow, error) {
	pathExpr := jsonExtract(d, "payload_json", "$.orig_path")
	refExpr := jsonExtract(d, "payload_json", "$.ref")
	frExpr := jsonExtract(d, "payload_json", "$.force_reason")
	ruleExpr := jsonExtract(d, "payload_json", "$.force_rule")
	stmt := fmt.Sprintf(`
        SELECT date_created, ip_address, COALESCE(ja4_verdict, ''), COALESCE(ja4, ''), COALESCE(user_agent, ''),
               COALESCE(%s, ''), COALESCE(%s, ''), phase, COALESCE(%s, ''), COALESCE(%s, ''),
               COALESCE(site, ''), COALESCE(scheme, ''), COALESCE(port, 0)
        FROM %s`,
		pathExpr, refExpr, frExpr, ruleExpr, captchaPassRecentRows(d, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts)))
	rows, err := d.QueryContext(ctx, stmt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CaptchaPassRow
	for rows.Next() {
		var raw []byte
		var dc, verdict, ja4, ua, path, ref, phase, fr, rule, site, scheme string
		// port is scanned as text and parsed, not straight into an int: the
		// column is INTEGER in the schema but SQLite stores whatever it was
		// given, and a row written with an empty string (fixtures, a
		// hand-repaired database) fails an int scan and takes the whole
		// report down with it.  An unreadable port is 0, which the URL
		// builder already treats as "no port".
		var portRaw sql.NullString
		if err := rows.Scan(&dc, &raw, &verdict, &ja4, &ua, &path, &ref, &phase, &fr, &rule,
			&site, &scheme, &portRaw); err != nil {
			return nil, err
		}
		out = append(out, CaptchaPassRow{
			TS: parseDateTimeToUnix(dc), Date: dc, IP: ipFromBytes(raw),
			Verdict: verdict, JA4: ja4, UA: truncate(ua, 80), UAFull: ua,
			Path: path, Ref: ref, Phase: phase, ForceReason: fr, Rule: rule,
			Site: site, Scheme: scheme, Port: atoiOrZero(portRaw.String),
		})
	}
	return out, rows.Err()
}

// captchaPassRecentRows is where CaptchaPassRecent's rows come from: what
// follows its FROM, with the LIMIT its one argument fills.  On SQLite the
// newest ids come from the CAPTCHA pass card index and only those rows are
// read; reading every pass of the window to sort them read the table row by
// row.  SQLite takes the two sides of a CROSS JOIN in the order they are
// written.  As id IN (...) the order was the planner's to choose, and with
// statistics from the first day of an install it read the date index from end
// to end, looking for the ids.  MariaDB reads them the way it always did.
func captchaPassRecentRows(d *db.DB, window, sc string) string {
	if d.Driver != db.DriverSQLite {
		return fmt.Sprintf("unmask_event\n        WHERE %s%s AND phase IN %s\n        ORDER BY date_created DESC LIMIT ?", window, sc, captchaPassPhases)
	}
	return fmt.Sprintf(`(SELECT id AS pass_id FROM unmask_event%s
              WHERE %s%s AND phase IN %s%s
              ORDER BY date_created DESC LIMIT ?)
        CROSS JOIN unmask_event ON id = pass_id
        ORDER BY date_created DESC`, d.CardIndexHint(db.IdxEventCaptchaPass), window, sc, captchaPassPhases, d.CardPayloadTerm())
}

// --- cookie reuse ranking (= "使い回しクッキー アクセスランキング") -----------
//
// Ranks IPs by how many requests they made REUSING a valid _bv cookie (= the
// actual scrape volume of a single cookie).  Unlike the CAPTCHA-pass report
// above -- which reads unmask_event, where the challenge fires -- a reused valid
// cookie triggers NO challenge, so this signal exists only in the nginx
// access-log stream the nginxlog worker aggregates into unmask_cookie_ip_minute.
// Every other per-IP view on this dashboard reads unmask_event, which is exactly
// why this traffic is invisible without the card.
//
// The two kinds read very differently:
//
//	captcha -- the client had to clear a CAPTCHA, so holding the cookie at all
//	           is already a suspicion signal; volume alone is the story.
//	pow     -- the transparent challenge every first-time visitor solves, so
//	           ordinary humans hold these too.  Volume alone is NOT a signal:
//	           a carrier CGNAT egress or a corporate proxy will out-request any
//	           scraper simply by having hundreds of people behind it.  What
//	           separates them is fingerprint spread -- a NAT shows many distinct
//	           JA4s, one scraper riding one solve shows exactly one.  Hence
//	           JA4Count, which is what makes the PoW section worth reading.

// CookieReuseRow is one IP's cookie-reuse volume over the window.
type CookieReuseRow struct {
	IP      string
	JA4     string
	Verdict string // filled by the handler by resolving JA4 -> verdict name
	UA      string
	UAFull  string
	// JA4Count: distinct JA4s seen for this IP in the window.  1 alongside a
	// high request count means a single client; many means shared egress.
	JA4Count int
	// Requests is every access-log line carrying the cookie: the pages, the
	// static files outside the protected locations, the challenge page's own
	// parts under /unmask/.  Judged is the lines the gate judged (inside a
	// protected location, not a bypass address or path): the reuse cap's own
	// universe, and the figure the ranking orders by.  An operator who read
	// Requests against the cap saw it run several times past it.
	Requests int
	Judged   int
	// Capped is the challenges the reuse cap raised for the address in the
	// window (serve rows with force_reason reuse_limit), filled by
	// FillReuseCapHits; 0 for the CAPTCHA section, whose cookies the cap
	// does not count.
	Capped int
	// Cookies and Peak belong to the per-day pass count (PassIPTop): the
	// distinct passes the address presented on its busiest day of the window,
	// and the most judged requests one of them made in a single hour.  0 on
	// the reuse rankings.
	Cookies     int
	Peak        int
	LastSeen    string
	LastSeenTS  int64
	IsBot       bool   // filled by the handler by classifying JA4 -> verdict action
	CountryCode string // filled by the handler from IP-geo
}

// CookieReuseTopIPs ranks IPs by reused-cookie request volume from
// unmask_cookie_ip_minute for one cookie kind ("captcha" / "pow").  Like the
// other cookie_minute-backed reads (CookieStatus / DailyPassByDay) it filters by
// site only: the table carries no host column, so the hosts argument is accepted
// for signature parity but not applied.  Valid on both SQLite (glebarez) and
// MariaDB.
//
// kind is bound as a parameter, never interpolated.
func CookieReuseTopIPs(ctx context.Context, d *db.DB, site, kind string, hosts []string, hours, limit int) ([]CookieReuseRow, error) {
	_ = hosts              // no host column on unmask_cookie_ip_minute (mirrors CookieStatus / DailyPassByDay)
	cond := siteCond(site) // validates via siteValRE; never interpolate site raw
	// The row keeps one ja4 per (minute, ip), so COUNT(DISTINCT ja4) over the
	// window is a lower bound on the fingerprints behind the IP -- enough to
	// tell "one client" from "shared egress", which is all the column claims.
	// Ordered by the judged count, the figure the cap counts; the whole
	// breaks ties, and carries the rows from before the column existed.
	stmt := fmt.Sprintf(`
        SELECT ip,
               MAX(ja4)                 AS ja4,
               MAX(ua)                  AS ua,
               COUNT(DISTINCT ja4)      AS ja4n,
               COALESCE(SUM(cnt), 0)    AS reqs,
               COALESCE(SUM(judged), 0) AS judged,
               MAX(last_seen)           AS last_seen
        FROM unmask_cookie_ip_minute
        WHERE %s%s AND kind = ?
        GROUP BY ip
        ORDER BY judged DESC, reqs DESC, last_seen DESC LIMIT ?`, minWindow(ctx, hours, "bucket_min"), cond)
	rows, err := d.QueryContext(ctx, stmt, kind, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CookieReuseRow
	for rows.Next() {
		var raw []byte
		var ja4n, reqs, judged int
		var ja4, ua, ls sql.NullString
		if err := rows.Scan(&raw, &ja4, &ua, &ja4n, &reqs, &judged, &ls); err != nil {
			return nil, err
		}
		out = append(out, CookieReuseRow{
			IP: ipFromBytes(raw), JA4: ja4.String,
			UA: truncate(ua.String, 80), UAFull: ua.String,
			JA4Count: ja4n, Requests: reqs, Judged: judged,
			LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String),
		})
	}
	return out, rows.Err()
}

// FillReuseCapHits sets each row's Capped: the challenges the pass-cookie
// reuse cap raised for its address in the window, the serve rows whose
// force_reason is reuse_limit.  Beside the judged count it answers the
// question the ranking raises -- is this address over the cap, or merely
// busy -- from the record.  The rows' addresses are listed in the query, so
// it reads the address index (ip_address, date_created) for them alone.
func FillReuseCapHits(ctx context.Context, d *db.DB, site string, hosts []string, hours int, rows []CookieReuseRow) error {
	if len(rows) == 0 {
		return nil
	}
	args := make([]any, 0, len(rows))
	marks := make([]string, 0, len(rows))
	for _, r := range rows {
		if p := events.PackIP(r.IP); p != nil {
			args = append(args, p)
			marks = append(marks, "?")
		}
	}
	if len(args) == 0 {
		return nil
	}
	stmt := fmt.Sprintf(`
        SELECT ip_address, COUNT(*)
        FROM unmask_event
        WHERE ip_address IN (%s) AND %s%s AND phase = 'serve' AND %s = 'reuse_limit'
        GROUP BY ip_address`,
		strings.Join(marks, ","), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts),
		jsonExtract(d, "payload_json", "$.force_reason"))
	res, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	defer res.Close()
	hits := map[string]int{}
	for res.Next() {
		var raw []byte
		var n int
		if err := res.Scan(&raw, &n); err != nil {
			return err
		}
		hits[ipFromBytes(raw)] = n
	}
	if err := res.Err(); err != nil {
		return err
	}
	for i := range rows {
		rows[i].Capped = hits[rows[i].IP]
	}
	return nil
}

func RateLimitPaths(ctx context.Context, d *db.DB, site string, hosts []string, hours, limit int) ([]RLPathRow, error) {
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	jsonPath := jsonExtract(d, "payload_json", "$.orig_path")
	// When aggregating by path, drop the query string (= merge different queries
	// for /api/x into a single row). The SUBSTRING function name differs per driver:
	//   SQLite : CASE WHEN instr(p, '?') > 0 THEN substr(p, 1, instr(p, '?')-1) ELSE p END
	//   MySQL  : SUBSTRING_INDEX(p, '?', 1)
	var pathExpr string
	if d.Driver == db.DriverSQLite {
		pathExpr = fmt.Sprintf(`CASE WHEN instr(%s, '?') > 0 THEN substr(%s, 1, instr(%s, '?')-1) ELSE %s END`,
			jsonPath, jsonPath, jsonPath, jsonPath)
	} else {
		pathExpr = fmt.Sprintf(`SUBSTRING_INDEX(%s, '?', 1)`, jsonPath)
	}
	stmt := fmt.Sprintf(`
        SELECT %s AS path, COUNT(*) AS n, site,
               COALESCE(MAX(scheme), ''), COALESCE(MAX(port), 0)
        FROM unmask_event
        WHERE %s%s AND phase='serve' AND %s IN ('1', 1)
          AND %s IS NOT NULL AND %s <> ''
        GROUP BY path, site ORDER BY n DESC LIMIT ?`,
		pathExpr, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), jsonRL, jsonPath, jsonPath)
	rows, err := d.QueryContext(ctx, stmt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RLPathRow
	for rows.Next() {
		var p, portRaw sql.NullString
		var n int
		var site, scheme string
		if err := rows.Scan(&p, &n, &site, &scheme, &portRaw); err != nil {
			return nil, err
		}
		path := strings.Trim(p.String, `"`)
		out = append(out, RLPathRow{Path: path, Count: n, Site: site, Scheme: scheme, Port: atoiOrZero(portRaw.String)})
	}
	return out, rows.Err()
}

// atoiOrZero: a numeric column read as text.  Anything unparseable is 0,
// which every caller here already means as "unknown".
func atoiOrZero(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 0 || n > 65535 {
		return 0
	}
	return n
}

// RLQueryCount: a single query string for a given path with its count.
type RLQueryCount struct {
	Query string
	Count int
}

// RateLimitQueriesByPath: returns the top-N frequent query strings of each of
// the paths shown (RateLimitPaths' rows).
// Result: path string → []RLQueryCount (= count desc, up to perPathLimit entries).
// Empty queries (= requests with no query string) are skipped.
func RateLimitQueriesByPath(ctx context.Context, d *db.DB, site string, hosts []string, hours, perPathLimit int, shown []RLPathRow) (map[string][]RLQueryCount, error) {
	if len(shown) == 0 {
		return map[string][]RLQueryCount{}, nil
	}
	in := make([]string, 0, len(shown))
	args := make([]any, 0, len(shown))
	for _, p := range shown {
		in, args = append(in, "?"), append(args, p.Path)
	}
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	jsonPath := jsonExtract(d, "payload_json", "$.orig_path")
	// Split path / query in SQL.
	var pathExpr, queryExpr string
	if d.Driver == db.DriverSQLite {
		pathExpr = fmt.Sprintf(`CASE WHEN instr(%s, '?') > 0 THEN substr(%s, 1, instr(%s, '?')-1) ELSE %s END`,
			jsonPath, jsonPath, jsonPath, jsonPath)
		queryExpr = fmt.Sprintf(`CASE WHEN instr(%s, '?') > 0 THEN substr(%s, instr(%s, '?')+1) ELSE '' END`,
			jsonPath, jsonPath, jsonPath)
	} else {
		pathExpr = fmt.Sprintf(`SUBSTRING_INDEX(%s, '?', 1)`, jsonPath)
		queryExpr = fmt.Sprintf(`CASE WHEN LOCATE('?', %s) > 0 THEN SUBSTRING(%s, LOCATE('?', %s)+1) ELSE '' END`,
			jsonPath, jsonPath, jsonPath)
	}
	stmt := fmt.Sprintf(`
        SELECT %s AS p, %s AS q, COUNT(*) AS n
        FROM unmask_event
        WHERE %s%s AND phase='serve' AND %s IN ('1', 1)
          AND %s IS NOT NULL AND %s <> '' AND %s IN (%s)
        GROUP BY p, q
        HAVING q <> ''
        ORDER BY p, n DESC`,
		pathExpr, queryExpr, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), jsonRL, jsonPath, jsonPath, pathExpr, strings.Join(in, ", "))
	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := map[string][]RLQueryCount{}
	for rows.Next() {
		var p, q sql.NullString
		var n int
		if err := rows.Scan(&p, &q, &n); err != nil {
			return nil, err
		}
		path := strings.Trim(p.String, `"`)
		query := strings.Trim(q.String, `"`)
		if len(out[path]) >= perPathLimit {
			continue // already at top N, skip
		}
		out[path] = append(out[path], RLQueryCount{Query: query, Count: n})
	}
	return out, rows.Err()
}

func RateLimitSummary(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (RLSummary, error) {
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	stmt := fmt.Sprintf(`
        SELECT COUNT(*) AS n,
               MIN(date_created) AS f,
               MAX(date_created) AS t
        FROM unmask_event
        WHERE %s%s AND phase='serve' AND %s IN ('1', 1)`,
		tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), jsonRL)
	row := d.QueryRowContext(ctx, stmt)
	var s RLSummary
	var n sql.NullInt64
	var f, t sql.NullString
	if err := row.Scan(&n, &f, &t); err != nil {
		return s, err
	}
	s.Total = int(n.Int64)
	s.FirstTS = parseDateTimeToUnix(f.String)
	s.LastTS = parseDateTimeToUnix(t.String)
	return s, nil
}

// splitReasons turns a GROUP_CONCAT(DISTINCT force_reason) result into a slice,
// dropping empty entries (the "none"-folded NULLs leave nothing to show).
func splitReasons(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := parts[:0]
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// VerifyNGRow: verify_ng IP ranking with method (math/behavioral) breakdown.
type VerifyNGRow struct {
	IP          string
	Total       int
	Math        int
	Behavioral  int
	AvgScore    float64
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	JA4         string
	LastSeen    string
	LastSeenTS  int64
	CountryCode string
	// ForceReasons: the distinct escalation axes behind this IP's failures
	// ("none" dropped) -- an IP is usually escalated by one rule, so this reads
	// as a single badge; mixed rules show the honest set.
	ForceReasons []string
}

func VerifyNGRanking(ctx context.Context, d *db.DB, site string, hosts []string, hours, limit int) ([]VerifyNGRow, error) {
	method := payloadValue(d, "$.method")
	score := payloadValue(d, "$.score")
	fr := payloadValue(d, "$.force_reason")
	// GROUP_CONCAT(DISTINCT ...) with "none"/NULL folded to NULL so the join
	// keeps only the real escalation axes; portable across SQLite + MariaDB
	// (both default the separator to ",").
	stmt := fmt.Sprintf(`
        SELECT ip_address,
               COUNT(*) AS total,
               SUM(CASE WHEN %s = 'math' THEN 1 ELSE 0 END) AS n_math,
               COUNT(*) - SUM(CASE WHEN %s = 'math' THEN 1 ELSE 0 END) AS n_beh,
               AVG(%s + 0.0) AS avg_score,
               MAX(user_agent) AS ua,
               COALESCE(MAX(ja4_verdict), '') AS ja4,
               MAX(date_created) AS last_seen,
               GROUP_CONCAT(DISTINCT NULLIF(COALESCE(%s, 'none'), 'none')) AS reasons
        FROM unmask_event%s WHERE %s%s AND phase='verify_ng'%s
        GROUP BY ip_address ORDER BY total DESC LIMIT ?`, method, method, score, fr, d.CardIndexHint(db.IdxEventVerifyNG), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), d.CardPayloadTerm())
	rows, err := d.QueryContext(ctx, stmt, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []VerifyNGRow
	for rows.Next() {
		var raw []byte
		var total int
		var math, beh sql.NullInt64
		var avg sql.NullFloat64
		var ua, ja4, ls, reasons sql.NullString
		if err := rows.Scan(&raw, &total, &math, &beh, &avg, &ua, &ja4, &ls, &reasons); err != nil {
			return nil, err
		}
		out = append(out, VerifyNGRow{
			IP: ipFromBytes(raw), Total: total,
			Math: int(math.Int64), Behavioral: int(beh.Int64),
			AvgScore:     avg.Float64,
			UA:           truncate(ua.String, 50),
			UAFull:       ua.String,
			JA4:          ja4.String,
			LastSeen:     ls.String,
			LastSeenTS:   parseDateTimeToUnix(ls.String),
			ForceReasons: splitReasons(reasons.String),
		})
	}
	return out, rows.Err()
}

// CookieFailRow: an address whose visits ended on the screen that asks for
// cookies (phase cookie_err, which the page reports each time it draws it):
// the browser keeps none, did not keep the pass, or came back without it.
// The rows of the funnel's cookie_err column, by address.
type CookieFailRow struct {
	IP          string
	Count       int
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	LastSeen    string
	LastSeenTS  int64
	CountryCode string
}

func CookieSetFails(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]CookieFailRow, error) {
	stmt := fmt.Sprintf(`
        SELECT ip_address, COUNT(*) AS n, MAX(user_agent) AS ua, MAX(date_created) AS ls
        FROM unmask_event
        WHERE %s%s AND phase='cookie_err'
        GROUP BY ip_address ORDER BY n DESC LIMIT 30`, tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts))
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []CookieFailRow
	for rows.Next() {
		var raw []byte
		var n int
		var ua, ls sql.NullString
		if err := rows.Scan(&raw, &n, &ua, &ls); err != nil {
			return nil, err
		}
		out = append(out, CookieFailRow{IP: ipFromBytes(raw), Count: n, UA: truncate(ua.String, 50), UAFull: ua.String, LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String)})
	}
	return out, rows.Err()
}

// StealthRow: clients with a bot/suspect ja4_verdict that nonetheless passed
// the CAPTCHA and obtained an _bv cookie (= phase bv_captcha_only or
// bv_pow_then_captcha).  PoW-only passes (bv_pow_only) are deliberately
// excluded — PoW is automatable by design, so only a CAPTCHA pass is a
// meaningful "stealth bot got through" signal.
type StealthRow struct {
	IP          string
	Verdict     string
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	Count       int
	LastSeen    string
	LastSeenTS  int64
	CountryCode string
}

// StealthPassed: botVerdicts is the list of verdict names configured as
// action=bot or suspect in settings. Prefix-based detection is removed
// (= supports arbitrary naming).
func StealthPassed(ctx context.Context, d *db.DB, site string, hosts []string, hours int, botVerdicts []string) ([]StealthRow, error) {
	if len(botVerdicts) == 0 {
		return nil, nil // no verdicts marked as bot → stealth is 0 by definition
	}
	botIn, botArgs := inClause(botVerdicts)
	stmt := fmt.Sprintf(`
        SELECT ip_address, COALESCE(ja4_verdict,'(none)') AS v,
               MAX(user_agent) AS ua, COUNT(*) AS n, MAX(date_created) AS ls
        FROM unmask_event%s
        WHERE %s%s
          AND phase IN %s%s
          AND ja4_verdict %s
        GROUP BY ip_address, ja4_verdict ORDER BY n DESC LIMIT 30`, d.CardIndexHint(db.IdxEventCaptchaPass), tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), captchaPassPhases, d.CardPayloadTerm(), botIn)
	rows, err := d.QueryContext(ctx, stmt, botArgs...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StealthRow
	for rows.Next() {
		var raw []byte
		var v string
		var ua, ls sql.NullString
		var n int
		if err := rows.Scan(&raw, &v, &ua, &n, &ls); err != nil {
			return nil, err
		}
		out = append(out, StealthRow{
			IP: ipFromBytes(raw), Verdict: v, UA: truncate(ua.String, 80), UAFull: ua.String,
			Count: n, LastSeen: ls.String, LastSeenTS: parseDateTimeToUnix(ls.String),
		})
	}
	return out, rows.Err()
}

// JSErrorRow: a JS error carried in payload of the error phase.
type JSErrorRow struct {
	IP          string
	UA          string
	UAFull      string // raw UA before truncate, for cellpop full-value popover
	Flags       int
	Error       string
	Date        string
	DateTS      int64
	CountryCode string
}

// jsForeignCond: error-phase rows whose source is NOT unmask's own code.
// challenge.js classifies at capture time (payload kind=js_foreign: in-app
// webview bridges, extensions, carrier-injected scripts); rows ingested
// before that classification existed are caught by the masked message
// cross-origin scripts always produce ("Script error.").  Rows from before
// challenge.js counted the page's own URL at line 1 as foreign get the same
// test here: that line is the doctype, so an error there is code an app
// evaluated into the page from outside (Brave on iOS setting
// window.ethereum.* after every navigation), while an /unmask/ asset keeps
// its line 1.
func jsForeignCond(d *db.DB) string {
	kind := jsonExtract(d, "payload_json", "$.kind")
	errMsg := jsonExtract(d, "payload_json", "$.error_msg")
	file := jsonExtract(d, "payload_json", "$.error_filename")
	line := jsonExtract(d, "payload_json", "$.error_lineno")
	return fmt.Sprintf("(COALESCE(%s,'') = 'js_foreign' OR COALESCE(%s,'') = 'Script error.'"+
		" OR (COALESCE(%s,'') = 'js_exception' AND COALESCE(%s,0) <= 1 AND COALESCE(%s,'') NOT LIKE '%%/unmask/%%'))",
		kind, errMsg, kind, line, file)
}

func jsErrorRows(ctx context.Context, d *db.DB, site string, hosts []string, hours int, foreign bool, limit int) ([]JSErrorRow, error) {
	cond := "NOT " + jsForeignCond(d)
	if foreign {
		cond = jsForeignCond(d)
	}
	stmt := fmt.Sprintf(`
        SELECT ip_address, user_agent, flags, %s, %s, %s, %s, date_created
        FROM unmask_event
        WHERE %s%s AND phase='error' AND %s
        ORDER BY id DESC LIMIT %d`,
		jsonExtract(d, "payload_json", "$.error_msg"), jsonExtract(d, "payload_json", "$.kind"),
		jsonExtract(d, "payload_json", "$.error"), jsonExtract(d, "payload_json", "$.http_status"),
		tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), cond, limit)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []JSErrorRow
	for rows.Next() {
		var raw []byte
		var ua, msg, kind, why, status, ds sql.NullString
		var fl int
		if err := rows.Scan(&raw, &ua, &fl, &msg, &kind, &why, &status, &ds); err != nil {
			return nil, err
		}
		out = append(out, JSErrorRow{
			IP: ipFromBytes(raw), UA: truncate(ua.String, 80), UAFull: ua.String, Flags: fl,
			Error:  truncate(jsErrorText(msg.String, kind.String, why.String, status.String), 120),
			Date:   ds.String,
			DateTS: parseDateTimeToUnix(ds.String),
		})
	}
	return out, rows.Err()
}

// jsErrorText is what the card shows for a row: the message, where there is
// one.  Only an exception and a CAPTCHA provider's failure carry one; the
// other reports of the page -- a check left open until it expired, an answer
// that could not be sent -- say what they are in kind, some with a detail in
// error and the answer's status.  Showing the message alone left those rows
// with nothing in the column.
func jsErrorText(msg, kind, why, status string) string {
	if msg = strings.Trim(msg, `"`); msg != "" {
		return msg
	}
	if why != "" && why != kind {
		if kind != "" {
			kind += ": "
		}
		kind += why
	}
	if n, err := strconv.Atoi(status); err == nil && n > 0 {
		kind = strings.TrimSpace(kind + " (HTTP " + status + ")")
	}
	return kind
}

// JSErrors: failures attributable to the challenge page itself (inline page
// script / /unmask/ assets / external CAPTCHA provider kinds).
func JSErrors(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]JSErrorRow, error) {
	return jsErrorRows(ctx, d, site, hosts, hours, false, 30)
}

// JSForeignErrors: ambient noise from scripts unmask did not ship.  Stored
// verbatim like every raw event; only the dashboard presentation separates
// them so they don't bury real challenge-JS failures.
func JSForeignErrors(ctx context.Context, d *db.DB, site string, hosts []string, hours int) ([]JSErrorRow, error) {
	return jsErrorRows(ctx, d, site, hosts, hours, true, 15)
}

// JSForeignErrorCount: window total of foreign-script error rows (the list
// above is capped at 15, the count shows the real volume).
func JSForeignErrorCount(ctx context.Context, d *db.DB, site string, hosts []string, hours int) (int, error) {
	stmt := fmt.Sprintf(`
        SELECT COUNT(*)
        FROM unmask_event
        WHERE %s%s AND phase='error' AND %s`,
		tsWindow(ctx, hours, "date_created"), siteCond(site)+hostCond(hosts), jsForeignCond(d))
	var n int
	if err := d.QueryRowContext(ctx, stmt).Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

// DailyBucket: daily trend series.
type DailyBucket struct {
	Date             string
	Serve            int
	Load             int
	PowPass          int // chain midpoint: PoW solved, handing off to next stage
	Captcha          int
	BVPowOnly        int // _bv issued via challenge_mode=pow_only
	BVCaptchaOnly    int // _bv issued via challenge_mode=captcha_only
	BVPowThenCaptcha int // _bv issued via challenge_mode=pow_then_captcha
}

// is_bot kind: same as classify.Category (= 0/1/2/4/5/6) + 99 = rate_limit (= >100r/min).
const KindRateLimit = 99

// pass kind: the breakdown for the 30-day chart (= derived from unmask_cookie_minute).
//
//	KindWhitePass  : passed through with no signal (= cnt_total - bv - bp - fc - parts)
//	KindCaptchaPass: let in on a CAPTCHA-passed cookie (= cnt_bv)
//	KindPoWPass    : let in on a PoW-passed cookie (= cnt_bp)
//	KindNotPass    : received a challenge, or was stopped with a pass in hand
//	                 (= cnt_fc)
//	KindPartRefused: a page's own part (an image, a fetch) refused for want of
//	                 a pass: no challenge was shown for it, and it did not pass
//
// Numeric order = stacked-bar stack order, so white → captcha → pow →
// not_pass → the refused parts.
const (
	KindWhitePass   = 1
	KindCaptchaPass = 2
	KindPoWPass     = 3
	KindNotPass     = 4
	KindPartRefused = 5
)

// DailyKindBucket: per-(date × is_bot kind) request count.
type DailyKindBucket struct {
	Date string
	Kind int
	Req  int
}

// DailyTotal: per-day totals (req + uniq IP).
type DailyTotal struct {
	Date    string
	Req     int
	UniqIPs int
}

// CountryRow: per-country totals (= for the right-side horizontal bar on the 30-day chart).
type CountryRow struct {
	CountryCode string // ISO 3166-1 alpha-2 (= "JP", "US")
	Req         int
	UniqIPs     int
}

// DailyServeByKind: per-(date × kind) request counts for the 30-day chart 2,
// plus per-day req + uniq IP totals.
//
// Return:
//   - daily: list of (date, kind, req) for the stacked bar
//   - total: list of per-day req + uniq IP
//
// Fast path reads pre-aggregated rows from unmask_aggregate (written hourly by
// `unmask aggregate` → AggregateServeKind).  Scanning the large, growing
// unmask_event table on every dashboard load was the page's dominant latency;
// the pre-aggregation moves that cost to the hourly cron.  Falls back to a
// live scan when a host filter is active (unmask_aggregate has no host
// dimension) or when the aggregate table has not been populated yet.
// eventTimeLayouts lists the date_created layouts unmask has used over time;
// SQLite hands TEXT back, MariaDB a time.Time.  Kept private to the dashboard
// package -- the events package has its own (different signature) variant.
var eventTimeLayouts = []string{
	"2006-01-02 15:04:05.000",
	"2006-01-02T15:04:05.000Z",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05Z",
}

// normalizeEventTime turns a driver-returned date_created cell into a UTC
// time.Time so callers can apply *time.Location for the operator's cookie TZ.
// Returns (zero, false) when the value cannot be parsed.
func normalizeEventTime(v any) (time.Time, bool) {
	switch x := v.(type) {
	case time.Time:
		return x.UTC(), true
	case []byte:
		return parseEventTimeStr(string(x))
	case string:
		return parseEventTimeStr(x)
	}
	return time.Time{}, false
}

func parseEventTimeStr(s string) (time.Time, bool) {
	for _, layout := range eventTimeLayouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func DailyServeByKind(ctx context.Context, d *db.DB, site string, hosts []string, days int, botVerdicts []string, tz *time.Location) ([]DailyKindBucket, []DailyTotal, error) {
	t0 := time.Now()
	defer func() {
		if elapsed := time.Since(t0); elapsed > 500*time.Millisecond {
			log.Printf("DailyServeByKind: %v elapsed (slow)", elapsed)
		}
	}()
	// Aggregate fast path: unmask_aggregate_hourly stores per-(hour, ua-class,
	// verdict) counts and a per-hour HLL of distinct IPs.  We pull those rows
	// and group them in Go using *time.Location, so the day boundaries follow
	// the operator's cookie TZ -- the constraint that made the old DATE-column
	// fast path impossible.  Site / host filters and the brief post-restart
	// window still drop to the raw scan.
	if site == "" && len(hosts) == 0 {
		if HourlyAggReady() {
			return dailyServeByKindAgg(ctx, d, days, botVerdicts, tz)
		}
		// No full pass in this process yet: read every hour the rollup has
		// settled from the rollup and scan only what it has not reached.
		return dailyServeByKindSettled(ctx, d, days, botVerdicts, tz)
	}
	return dailyServeByKindScan(ctx, d, site, hosts, days, botVerdicts, tz)
}

// serveDKKey / serveKindAcc: per-day serve counts by kind, request totals
// and a distinct-IP sketch per day, accumulated from rollup buckets and raw
// rows alike.  The settled read (dailyServeByKindSettled) feeds both kinds
// of source into one accumulator; the pure paths use it too.
type serveDKKey struct {
	date string
	kind int
}

type serveKindAcc struct {
	byDateKind map[serveDKKey]int
	byTotal    map[string]int
	sketch     map[string]*hll
}

func newServeKindAcc() *serveKindAcc {
	return &serveKindAcc{byDateKind: map[serveDKKey]int{}, byTotal: map[string]int{}, sketch: map[string]*hll{}}
}

func (a *serveKindAcc) addKind(date string, kind, cnt int) {
	a.byDateKind[serveDKKey{date, kind}] += cnt
	a.byTotal[date] += cnt
}

func (a *serveKindAcc) daySketch(date string) *hll {
	h := a.sketch[date]
	if h == nil {
		h = &hll{}
		a.sketch[date] = h
	}
	return h
}

func (a *serveKindAcc) finish() ([]DailyKindBucket, []DailyTotal) {
	keys := make([]serveDKKey, 0, len(a.byDateKind))
	for k := range a.byDateKind {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].date != keys[j].date {
			return keys[i].date < keys[j].date
		}
		return keys[i].kind < keys[j].kind
	})
	daily := make([]DailyKindBucket, 0, len(keys))
	for _, k := range keys {
		daily = append(daily, DailyKindBucket{Date: k.date, Kind: k.kind, Req: a.byDateKind[k]})
	}
	totals := make([]DailyTotal, 0, len(a.byTotal))
	for date, req := range a.byTotal {
		uniq := 0
		if h := a.sketch[date]; h != nil {
			uniq = h.estimate()
		}
		totals = append(totals, DailyTotal{Date: date, Req: req, UniqIPs: uniq})
	}
	sort.Slice(totals, func(i, j int) bool { return totals[i].Date < totals[j].Date })
	return daily, totals
}

// serveKindFromAggKey turns a hkServeKind bucket key ('<ua_class>|<verdict>')
// into the kind the card shows.  ja4Action="" was used at rollup time, so the
// read side promotes any non-search category to JA4Bot when the verdict is
// currently flagged a bot verdict -- the one piece classify needs that the
// rollup could not preserve, and the same precedence classify.IsBot applies
// on the scan path (promoting only Human here once made the default view
// under-report ja4_bot against the filtered one).
func serveKindFromAggKey(key string, botSet map[string]bool) (int, bool) {
	sep := strings.IndexByte(key, '|')
	if sep < 0 {
		return 0, false
	}
	uaClassN, err := strconv.Atoi(key[:sep])
	if err != nil {
		return 0, false
	}
	verdict := key[sep+1:]
	kind := classify.Category(uaClassN)
	if kind != classify.SearchAI && verdict != "(none)" && botSet[verdict] {
		kind = classify.JA4Bot
	}
	return int(kind), true
}

// serveKindMemo is how many answers serveKindClassifier keeps before it
// starts over: the name is the client's to choose, and a new one may come with
// every request.
const serveKindMemo = 1 << 15

// serveKindClassifier memoizes classify.IsBot per (ua, isBot) for the raw
// paths: a 30-day scan repeats the same user agents tens of thousands of
// times.
func serveKindClassifier(botVerdicts []string) func(ua, verdict string) int {
	botSet := map[string]bool{}
	for _, v := range botVerdicts {
		botSet[v] = true
	}
	type key struct {
		ua    string
		isBot bool
	}
	cache := make(map[key]int, 256)
	return func(ua, verdict string) int {
		k := key{ua, botSet[verdict]}
		if kind, ok := cache[k]; ok {
			return kind
		}
		action := ""
		if k.isBot {
			action = "bot"
		}
		kind := int(classify.IsBot(ua, action))
		if len(cache) >= serveKindMemo {
			clear(cache)
		}
		cache[k] = kind
		return kind
	}
}

// serveKindAggRows streams the hkServeKind counts and the hkServeIP sketches
// of the window, hour by hour.  upTo ('YYYY-MM-DD HH', UTC) excludes that
// hour and everything after it -- the settled read stops where the rollup
// stops; "" reads the whole window.
func serveKindAggRows(ctx context.Context, d *db.DB, days int, upTo string,
	onCount func(hour time.Time, key string, cnt int), onSketch func(hour time.Time, blob []byte)) error {
	hours := days * 24
	bound := func(col string) string {
		if upTo == "" {
			return ""
		}
		return fmt.Sprintf(" AND %s < '%s'", col, upTo)
	}
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT bucket_hour, bucket_key, cnt
        FROM unmask_aggregate_hourly
        WHERE bucket_kind = '%s'
          AND %s%s`, hkServeKind, hourWindow(ctx, hours, "bucket_hour"), bound("bucket_hour")))
	if err != nil {
		return err
	}
	for rows.Next() {
		var bucketHour, key string
		var cnt int
		if err := rows.Scan(&bucketHour, &key, &cnt); err != nil {
			rows.Close()
			return err
		}
		// bucket_hour is 'YYYY-MM-DD HH' (UTC); the caller shifts it into
		// the operator's TZ before a date label is assigned.
		hourT, perr := time.ParseInLocation("2006-01-02 15", bucketHour, time.UTC)
		if perr != nil {
			continue
		}
		onCount(hourT, key, cnt)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	hRows, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT bucket, sketch
        FROM unmask_aggregate_hll
        WHERE bucket_kind = '%s'
          AND %s%s`, hkServeIP, hourWindow(ctx, hours, "bucket"), bound("bucket")))
	if err != nil {
		return err
	}
	defer hRows.Close()
	for hRows.Next() {
		var bucketHour string
		var blob []byte
		if err := hRows.Scan(&bucketHour, &blob); err != nil {
			return err
		}
		hourT, perr := time.ParseInLocation("2006-01-02 15", bucketHour, time.UTC)
		if perr != nil {
			continue
		}
		onSketch(hourT, blob)
	}
	return hRows.Err()
}

// serveKindScanRows streams the raw serve rows that satisfy where -- the
// timestamp, the verdict, the user agent (whole, as it is stored: the rollup
// classifies the same) and the packed address -- bucketing is the caller's,
// in Go, so day boundaries follow the operator's cookie TZ (GROUP BY in SQL
// would force a server-side DATE()).
// rate_limit serve hits are excluded here: they have their own card.
func serveKindScanRows(ctx context.Context, d *db.DB, where string, fn func(t time.Time, verdict, ua string, ip []byte)) error {
	jsonRL := jsonExtract(d, "payload_json", "$.rl")
	notRL := fmt.Sprintf("COALESCE(%s, '') NOT IN ('1', 1)", jsonRL)
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT date_created,
               COALESCE(ja4_verdict, '') AS verdict,
               COALESCE(user_agent, '') AS ua,
               ip_address
        FROM unmask_event
        WHERE phase='serve' AND %s AND %s`, where, notRL))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var ts any
		var verdict, ua string
		var ip []byte
		if err := rows.Scan(&ts, &verdict, &ua, &ip); err != nil {
			return err
		}
		t, ok := normalizeEventTime(ts)
		if !ok {
			continue
		}
		fn(t, verdict, ua, ip)
	}
	return rows.Err()
}

// dailyServeByKindAgg reads the whole window from the rollup: hkServeKind
// counts and hkServeIP sketches folded into the operator's cookie TZ on the
// way out.  Only for a rollup that has completed a pass in this process.
func dailyServeByKindAgg(ctx context.Context, d *db.DB, days int, botVerdicts []string, tz *time.Location) ([]DailyKindBucket, []DailyTotal, error) {
	if tz == nil {
		tz = time.UTC
	}
	botSet := map[string]bool{}
	for _, v := range botVerdicts {
		botSet[v] = true
	}
	acc := newServeKindAcc()
	err := serveKindAggRows(ctx, d, days, "",
		func(hour time.Time, key string, cnt int) {
			if kind, ok := serveKindFromAggKey(key, botSet); ok {
				acc.addKind(hour.In(tz).Format("2006-01-02"), kind, cnt)
			}
		},
		func(hour time.Time, blob []byte) {
			acc.daySketch(hour.In(tz).Format("2006-01-02")).merge(loadHLL(blob))
		})
	if err != nil {
		return nil, nil, err
	}
	daily, totals := acc.finish()
	return daily, totals, nil
}

// dailyServeByKindSettled is the read while the rollup has not completed a
// pass in this process: every hour before the rollup's settled boundary
// comes from the rollup (those buckets are final -- a finished hour never
// changes, and a restart must not throw it away), and only the remainder is
// scanned raw: the rows from the boundary on, plus the odd straggler the
// cursor has not reached with an older timestamp.  Distinct addresses go
// into the same per-day sketch from both sources, which a sketch absorbs
// even where the two overlap.  With no cursor recorded yet the whole window
// is scanned, as before.
func dailyServeByKindSettled(ctx context.Context, d *db.DB, days int, botVerdicts []string, tz *time.Location) ([]DailyKindBucket, []DailyTotal, error) {
	cursor, boundary, ok, err := hourlySettledBoundary(ctx, d)
	if err != nil {
		return nil, nil, err
	}
	if !ok {
		return dailyServeByKindScan(ctx, d, "", nil, days, botVerdicts, tz)
	}
	if tz == nil {
		tz = time.UTC
	}
	botSet := map[string]bool{}
	for _, v := range botVerdicts {
		botSet[v] = true
	}
	acc := newServeKindAcc()
	err = serveKindAggRows(ctx, d, days, boundary.UTC().Format("2006-01-02 15"),
		func(hour time.Time, key string, cnt int) {
			if kind, ok := serveKindFromAggKey(key, botSet); ok {
				acc.addKind(hour.In(tz).Format("2006-01-02"), kind, cnt)
			}
		},
		func(hour time.Time, blob []byte) {
			acc.daySketch(hour.In(tz).Format("2006-01-02")).merge(loadHLL(blob))
		})
	if err != nil {
		return nil, nil, err
	}
	classifyKind := serveKindClassifier(botVerdicts)
	add := func(t time.Time, verdict, ua string, ip []byte) {
		date := t.In(tz).Format("2006-01-02")
		acc.addKind(date, classifyKind(ua, verdict), 1)
		if len(ip) > 0 {
			acc.daySketch(date).add(ip)
		}
	}
	for _, where := range settledRemainderClauses(windowOr(ctx, days*24), cursor, boundary) {
		if err := serveKindScanRows(ctx, d, where, add); err != nil {
			return nil, nil, err
		}
	}
	daily, totals := acc.finish()
	return daily, totals, nil
}

// settledRemainderClauses are the raw-row predicates that complement a
// rollup read up to boundary: everything from the boundary hour to the end
// of the window (folded or not -- the boundary hour's bucket is partial and
// is not read), plus the rows before it the cursor has not folded.  Each
// clause is indexable on its own (the date index, the primary key), which is
// why they are two queries and not one OR.  They leave the disabled hosts out,
// as the fold does.
func settledRemainderClauses(w Window, cursor int64, boundary time.Time) []string {
	return remainderClauses(w, cursor, boundary, hostCond(nil))
}

// remainderClauses are settledRemainderClauses for the hosts of hostCond, the
// condition that picks them.
func remainderClauses(w Window, cursor int64, boundary time.Time, hostCond string) []string {
	lo := time.Unix(w.Start, 0).UTC()
	hi := time.Unix(w.End, 0).UTC()
	const layout = "2006-01-02 15:04:05"
	if !boundary.After(lo) {
		// Nothing settled inside the window: scan all of it.
		return []string{fmt.Sprintf("date_created >= '%s' AND date_created <= '%s'", lo.Format(layout), hi.Format(layout)) + hostCond}
	}
	out := []string{}
	if !boundary.After(hi) {
		out = append(out, fmt.Sprintf("date_created >= '%s' AND date_created <= '%s'", boundary.Format(layout), hi.Format(layout))+hostCond)
	}
	out = append(out, fmt.Sprintf("id > %d AND date_created >= '%s' AND date_created < '%s'", cursor, lo.Format(layout), boundary.Format(layout))+hostCond)
	return out
}

// dailyServeByKindScan reads the window raw: the site- and host-filtered
// views, and the default view before any rollup pass has recorded a cursor.
// Distinct addresses are exact here (a set per day), not a sketch.
func dailyServeByKindScan(ctx context.Context, d *db.DB, site string, hosts []string, days int, botVerdicts []string, tz *time.Location) ([]DailyKindBucket, []DailyTotal, error) {
	if tz == nil {
		tz = time.UTC
	}
	classifyKind := serveKindClassifier(botVerdicts)
	byDateKind := map[serveDKKey]int{}
	type totAcc struct {
		req  int
		seen map[string]struct{}
	}
	byTotal := map[string]*totAcc{}
	where := tsWindow(ctx, days*24, "date_created") + siteCond(site) + hostCond(hosts)
	err := serveKindScanRows(ctx, d, where, func(t time.Time, verdict, ua string, ip []byte) {
		date := t.In(tz).Format("2006-01-02")
		byDateKind[serveDKKey{date, classifyKind(ua, verdict)}]++
		tot := byTotal[date]
		if tot == nil {
			tot = &totAcc{seen: make(map[string]struct{})}
			byTotal[date] = tot
		}
		tot.req++
		if len(ip) > 0 {
			tot.seen[string(ip)] = struct{}{}
		}
	})
	if err != nil {
		return nil, nil, err
	}

	// daily: sort by date asc, kind asc
	dailyKeys := make([]serveDKKey, 0, len(byDateKind))
	for k := range byDateKind {
		dailyKeys = append(dailyKeys, k)
	}
	sort.Slice(dailyKeys, func(i, j int) bool {
		if dailyKeys[i].date != dailyKeys[j].date {
			return dailyKeys[i].date < dailyKeys[j].date
		}
		return dailyKeys[i].kind < dailyKeys[j].kind
	})
	daily := make([]DailyKindBucket, 0, len(dailyKeys))
	for _, k := range dailyKeys {
		daily = append(daily, DailyKindBucket{Date: k.date, Kind: k.kind, Req: byDateKind[k]})
	}

	// totals: sort by date asc
	totals := make([]DailyTotal, 0, len(byTotal))
	for date, tot := range byTotal {
		totals = append(totals, DailyTotal{Date: date, Req: tot.req, UniqIPs: len(tot.seen)})
	}
	sort.Slice(totals, func(i, j int) bool { return totals[i].Date < totals[j].Date })

	return daily, totals, nil
}

// DailyPassByDay: aggregate all nginx requests from unmask_cookie_minute by
// date and return a stacked-bar list by pass kind (KindWhitePass and the ones
// after it).
//
// Data source: nginx access_log syslog datagram → memory bucket → DB UPSERT.
// In environments where http.inc is not included in http {}, the
// table stays empty (= returns all zeros).
//
// Day boundaries are UTC (= SQLite DATE(...,unixepoch) without 'localtime' /
// MariaDB DATE(FROM_UNIXTIME(...)) under session time_zone='+00:00').  The
// operator's cookie TZ is then applied by the caller via *time.Location.
// Uniq IP cannot be computed because the
// cookie_minute table has no IP column → DailyTotal.UniqIPs is left at 0
// (= per-IP detail is available via ip-popover / a separate card).
func DailyPassByDay(ctx context.Context, d *db.DB, site string, hosts []string, days int, tz *time.Location) ([]DailyKindBucket, []DailyTotal, error) {
	if tz == nil {
		tz = time.UTC
	}
	type acc struct{ total, bv, bp, fc, parts int }
	byDate := map[string]*acc{}
	var ordered []string // dates in first-seen order; sorted ascending before output
	get := func(date string) *acc {
		a := byDate[date]
		if a == nil {
			a = &acc{}
			byDate[date] = a
			ordered = append(ordered, date)
		}
		return a
	}

	win := windowOr(ctx, days*24)
	cutoffMin := win.Start / 60
	untilMin := win.End / 60
	liveFromMin := cutoffMin

	// The default (all-sites) view reads settled hours from the install-wide
	// hourly rollup (hkCookiePass, ~720 rows) instead of scanning ~333k
	// per-minute, per-site rows; the current unsettled hours come from the live
	// per-minute tail below.  A site-scoped view has no fan-out to avoid, so it
	// reads the per-minute table for the whole window (settled path skipped, so
	// the cursor stays effectively -1 and liveFromMin is the window start).
	cond := siteCond(site) // validates via siteValRE; never interpolate site raw
	if cond == "" {
		cursor, err := stateCursor(ctx, d, installWideState)
		if err != nil {
			return nil, nil, err
		}
		if cursor >= 0 {
			cutoffHour := time.Unix(cutoffMin*60, 0).UTC().Format("2006-01-02 15")
			// Cap the settled upper bound at the window end (a custom range that
			// ends in the past must not pull settled hours past it).
			upToSec := cursor * 3600
			if u := untilMin * 60; u < upToSec {
				upToSec = u
			}
			upToHour := time.Unix(upToSec, 0).UTC().Format("2006-01-02 15")
			hrows, err := d.QueryContext(ctx,
				`SELECT bucket_hour, bucket_key, cnt FROM unmask_aggregate_hourly
                WHERE bucket_kind = ? AND bucket_hour >= ? AND bucket_hour <= ?`,
				hkCookiePass, cutoffHour, upToHour)
			if err != nil {
				return nil, nil, err
			}
			for hrows.Next() {
				var bucketHour, kind string
				var cnt int
				if err := hrows.Scan(&bucketHour, &kind, &cnt); err != nil {
					hrows.Close()
					return nil, nil, err
				}
				t, perr := time.ParseInLocation("2006-01-02 15", bucketHour, time.UTC)
				if perr != nil {
					continue // unparseable bucket: skip rather than mis-date
				}
				a := get(t.In(tz).Format("2006-01-02"))
				switch kind {
				case "total":
					a.total += cnt
				case "captcha":
					a.bv += cnt
				case "pow":
					a.bp += cnt
				case "challenge_served":
					a.fc += cnt
				case "part_refused":
					a.parts += cnt
				}
			}
			if err := hrows.Err(); err != nil {
				hrows.Close()
				return nil, nil, err
			}
			hrows.Close()
			if m := (cursor + 1) * 60; m > liveFromMin {
				liveFromMin = m
			}
		}
	}

	// Live tail (all-sites, after the cursor) or the whole window (site-scoped):
	// raw minute buckets aggregated per day in Go using the operator's cookie TZ.
	// This is what makes day boundaries follow the user (= 2026-05-30 in Tokyo
	// runs 2026-05-29 15:00 UTC -> 2026-05-30 14:59 UTC).
	stmt := fmt.Sprintf(`
        SELECT bucket_min,
               COALESCE(SUM(CASE WHEN kind = 'total'            THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'captcha'          THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'pow'              THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'challenge_served' THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'part_refused'     THEN cnt ELSE 0 END), 0)
        FROM unmask_cookie_minute
        WHERE bucket_min >= %d AND bucket_min <= %d%s
        GROUP BY bucket_min`, liveFromMin, untilMin, cond)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucketMin int64
		var total, bv, bp, fc, parts int
		if err := rows.Scan(&bucketMin, &total, &bv, &bp, &fc, &parts); err != nil {
			return nil, nil, err
		}
		a := get(time.Unix(bucketMin*60, 0).In(tz).Format("2006-01-02"))
		a.total += total
		a.bv += bv
		a.bp += bp
		a.fc += fc
		a.parts += parts
	}
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}

	sort.Strings(ordered)

	daily := []DailyKindBucket{}
	totals := []DailyTotal{}
	for _, date := range ordered {
		a := byDate[date]
		notPass := a.fc
		white := a.total - a.bv - a.bp - notPass - a.parts
		if white < 0 {
			white = 0
		}
		// Drop 0-count buckets (= cleaner stacked bar on the chart)
		if white > 0 {
			daily = append(daily, DailyKindBucket{Date: date, Kind: KindWhitePass, Req: white})
		}
		if a.bv > 0 {
			daily = append(daily, DailyKindBucket{Date: date, Kind: KindCaptchaPass, Req: a.bv})
		}
		if a.bp > 0 {
			daily = append(daily, DailyKindBucket{Date: date, Kind: KindPoWPass, Req: a.bp})
		}
		if notPass > 0 {
			daily = append(daily, DailyKindBucket{Date: date, Kind: KindNotPass, Req: notPass})
		}
		if a.parts > 0 {
			daily = append(daily, DailyKindBucket{Date: date, Kind: KindPartRefused, Req: a.parts})
		}
		totals = append(totals, DailyTotal{Date: date, Req: a.total, UniqIPs: 0})
	}
	return daily, totals, nil
}

// DailyCountryBucket: per-(date × country × kind) request count for the
// 30-day chart's country breakdown.  Same kind catalogue as DailyKindBucket
// so the read side can render both with the same stack semantics.
type DailyCountryBucket struct {
	Date    string
	Country string // ISO 2-letter; "" = unmappable (rendered as "Unknown")
	Kind    int    // KindWhitePass / KindCaptchaPass / KindPoWPass / KindNotPass / KindPartRefused
	Req     int
}

// DailyUniq: per-day unique-IP estimate.
type DailyUniq struct {
	Date    string
	UniqIPs int64
}

// DailyPassByCountry: same axis as DailyPassByDay but split by client country.
// Returns one row per (date, country, kind) tuple; country="" carries requests
// that ipgeo could not resolve (= no mmdb, or private IP).
//
// Data source: unmask_traffic_country_hourly (= written by nginxlog.Reader on
// each hour flush, with country resolved per-packet through ipgeo).  When the
// nginxlog pipeline is not running, this table stays empty and the function
// returns an empty slice — callers should treat that as "country breakdown
// unavailable" and fall back to DailyPassByDay's totals.
func DailyPassByCountry(ctx context.Context, d *db.DB, site string, days int, tz *time.Location) ([]DailyCountryBucket, error) {
	if tz == nil {
		tz = time.UTC
	}
	type dcKey struct{ date, country string }
	type acc struct{ total, bv, bp, fc, parts int }
	byKey := map[dcKey]*acc{}
	var ordered []dcKey
	get := func(date, country string) *acc {
		key := dcKey{date, country}
		a := byKey[key]
		if a == nil {
			a = &acc{}
			byKey[key] = a
			ordered = append(ordered, key)
		}
		return a
	}

	win := windowOr(ctx, days*24)
	cutoffHour := win.Start / 3600
	untilHour := win.End / 3600
	liveFromHour := cutoffHour

	// The default (all-sites) view reads settled hours from the install-wide
	// per-country rollup (hkCountryPass) instead of scanning every site's
	// country_hourly rows; the current unsettled hours come from the live tail
	// below.  A site-scoped view reads country_hourly directly for the whole
	// window (settled path skipped).  See DailyPassByDay for the rationale.
	cond := siteCond(site) // validates via siteValRE; never interpolate site raw
	if cond == "" {
		cursor, err := stateCursor(ctx, d, installWideCountryState)
		if err != nil {
			return nil, err
		}
		if cursor >= 0 {
			cutoffHourStr := time.Unix(cutoffHour*3600, 0).UTC().Format("2006-01-02 15")
			upToHour := cursor
			if untilHour < upToHour {
				upToHour = untilHour
			}
			upToHourStr := time.Unix(upToHour*3600, 0).UTC().Format("2006-01-02 15")
			srows, err := d.QueryContext(ctx,
				`SELECT bucket_hour, bucket_key, cnt FROM unmask_aggregate_hourly
                WHERE bucket_kind = ? AND bucket_hour >= ? AND bucket_hour <= ?`,
				hkCountryPass, cutoffHourStr, upToHourStr)
			if err != nil {
				return nil, err
			}
			for srows.Next() {
				var bucketHour, key string
				var cnt int
				if err := srows.Scan(&bucketHour, &key, &cnt); err != nil {
					srows.Close()
					return nil, err
				}
				t, perr := time.ParseInLocation("2006-01-02 15", bucketHour, time.UTC)
				if perr != nil {
					continue // unparseable bucket: skip rather than mis-date
				}
				country, kind, ok := strings.Cut(key, "|")
				if !ok {
					continue
				}
				a := get(t.In(tz).Format("2006-01-02"), country)
				switch kind {
				case "total":
					a.total += cnt
				case "captcha":
					a.bv += cnt
				case "pow":
					a.bp += cnt
				case "challenge_served":
					a.fc += cnt
				case "part_refused":
					a.parts += cnt
				}
			}
			if err := srows.Err(); err != nil {
				srows.Close()
				return nil, err
			}
			srows.Close()
			if cursor+1 > liveFromHour {
				liveFromHour = cursor + 1
			}
		}
	}

	// Live tail (all-sites, after the cursor) or the whole window (site-scoped):
	// raw hourly buckets aggregated per (TZ-shifted date, country) in Go.
	stmt := fmt.Sprintf(`
        SELECT bucket_hour, country,
               COALESCE(SUM(CASE WHEN kind = 'total'            THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'captcha'          THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'pow'              THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'challenge_served' THEN cnt ELSE 0 END), 0),
               COALESCE(SUM(CASE WHEN kind = 'part_refused'     THEN cnt ELSE 0 END), 0)
        FROM unmask_traffic_country_hourly
        WHERE bucket_hour >= %d AND bucket_hour <= %d%s
        GROUP BY bucket_hour, country`, liveFromHour, untilHour, cond)
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bucketHour int64
		var cc sql.NullString
		var total, bv, bp, fc, parts int
		if err := rows.Scan(&bucketHour, &cc, &total, &bv, &bp, &fc, &parts); err != nil {
			return nil, err
		}
		country := ""
		if cc.Valid {
			country = cc.String
		}
		a := get(time.Unix(bucketHour*3600, 0).In(tz).Format("2006-01-02"), country)
		a.total += total
		a.bv += bv
		a.bp += bp
		a.fc += fc
		a.parts += parts
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Stable order: date asc, country asc.
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].date != ordered[j].date {
			return ordered[i].date < ordered[j].date
		}
		return ordered[i].country < ordered[j].country
	})
	out := []DailyCountryBucket{}
	for _, k := range ordered {
		a := byKey[k]
		notPass := a.fc
		white := a.total - a.bv - a.bp - notPass - a.parts
		if white < 0 {
			white = 0
		}
		if white > 0 {
			out = append(out, DailyCountryBucket{Date: k.date, Country: k.country, Kind: KindWhitePass, Req: white})
		}
		if a.bv > 0 {
			out = append(out, DailyCountryBucket{Date: k.date, Country: k.country, Kind: KindCaptchaPass, Req: a.bv})
		}
		if a.bp > 0 {
			out = append(out, DailyCountryBucket{Date: k.date, Country: k.country, Kind: KindPoWPass, Req: a.bp})
		}
		if notPass > 0 {
			out = append(out, DailyCountryBucket{Date: k.date, Country: k.country, Kind: KindNotPass, Req: notPass})
		}
		if a.parts > 0 {
			out = append(out, DailyCountryBucket{Date: k.date, Country: k.country, Kind: KindPartRefused, Req: a.parts})
		}
	}
	return out, nil
}

// DailyUniqueIPs: per-day unique client-IP estimate, read off merged HLL
// sketches. Days are bucketed using the operator's cookie TZ so the labels
// align with DailyPassByDay's output.
//
// The window is split at the RollupTrafficHLL cursor: settled hours come
// pre-merged from unmask_aggregate_hll(bucket_kind=hkTrafficIP, ~24 sketches
// per day), and everything after the cursor is read live from the per-minute
// unmask_traffic_hll(kind='ip') table so the current hours never lag. Folding
// ~720 hourly sketches + a short tail keeps this well under the card timeout;
// merging all ~65k per-minute rows directly took ~15s and tripped it. When the
// rollup is behind (fresh start / post-downtime) the live side simply covers
// more hours and stays correct — the background rollup then catches up and
// later reads get fast again. When neither table has data the result is empty.
func DailyUniqueIPs(ctx context.Context, d *db.DB, site string, days int, tz *time.Location) ([]DailyUniq, error) {
	if tz == nil {
		tz = time.UTC
	}
	// Window in minute buckets.  Trailing fallback (no ctx window) reproduces the
	// old "now/60 - days*1440 .. now" bounds exactly; a custom range narrows both.
	win := windowOr(ctx, days*24)
	cutoffMin := win.Start / 60
	untilMin := win.End / 60
	// The default (site="") view reads the install-wide hourly sketch
	// (hkTrafficIPAll, one row per hour) folded by RollupInstallWideHourly on its
	// own cursor; a site-scoped view reads that site's per-site hourly sketch
	// (hkTrafficIP) on the traffic cursor.  Either way the live per-minute tail
	// below covers hours the rollup hasn't settled yet.
	// "all sites" (the default view) maps to the install-wide rollup; a real,
	// validated site maps to its per-site rollup.  Reuse siteCond's exact
	// all-vs-one test (it also folds "default"/invalid into "all") so this never
	// diverges from the live-tail filter below.
	perSite := siteCond(site) != ""
	settledKind, settledKey, cursorState := hkTrafficIPAll, "", installWideState
	if perSite {
		settledKind, settledKey, cursorState = hkTrafficIP, site, trafficIPState
	}
	cursor, err := stateCursor(ctx, d, cursorState)
	if err != nil {
		return nil, err
	}

	by := map[string]*hll{}
	var order []string
	get := func(date string) *hll {
		s, ok := by[date]
		if !ok {
			s = &hll{}
			by[date] = s
			order = append(order, date)
		}
		return s
	}

	// 1) settled hours from the hourly rollup (bucket = UTC 'YYYY-MM-DD HH',
	//    chronologically ordered as a fixed-width string).
	if cursor >= 0 {
		cutoffHour := time.Unix(cutoffMin*60, 0).UTC().Format("2006-01-02 15")
		// Cap the settled-hours upper bound at the window end, so a custom range
		// that ends in the past doesn't pull settled hours past it.
		upToSec := cursor * 3600
		if u := untilMin * 60; u < upToSec {
			upToSec = u
		}
		upToHour := time.Unix(upToSec, 0).UTC().Format("2006-01-02 15")
		rows, err := d.QueryContext(ctx,
			`SELECT bucket, sketch FROM unmask_aggregate_hll
            WHERE bucket_kind = ? AND bucket_key = ? AND bucket >= ? AND bucket <= ?`,
			settledKind, settledKey, cutoffHour, upToHour)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var bucket string
			var blob []byte
			if err := rows.Scan(&bucket, &blob); err != nil {
				rows.Close()
				return nil, err
			}
			t, perr := time.ParseInLocation("2006-01-02 15", bucket, time.UTC)
			if perr != nil {
				continue // unparseable bucket: skip rather than mis-date
			}
			get(t.In(tz).Format("2006-01-02")).mergeBytes(blob)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
	}

	// 2) live tail from the per-minute table: minutes after the cursor's last
	//    settled hour (or the whole window when nothing is rolled yet), never
	//    before the 30-day cutoff.
	liveMin := cutoffMin
	if cursor >= 0 {
		if m := (cursor + 1) * 60; m > liveMin {
			liveMin = m
		}
	}
	args := []any{liveMin, untilMin}
	cond := ""
	if perSite {
		cond = " AND site = ?"
		args = append(args, site)
	}
	rows, err := d.QueryContext(ctx,
		`SELECT bucket_min, sketch FROM unmask_traffic_hll
        WHERE kind = 'ip' AND bucket_min >= ? AND bucket_min <= ?`+cond, args...)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var bm int64
		var blob []byte
		if err := rows.Scan(&bm, &blob); err != nil {
			rows.Close()
			return nil, err
		}
		get(time.Unix(bm*60, 0).In(tz).Format("2006-01-02")).mergeBytes(blob)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	sort.Strings(order)
	out := make([]DailyUniq, 0, len(order))
	for _, date := range order {
		out = append(out, DailyUniq{Date: date, UniqIPs: int64(by[date].estimate())})
	}
	return out, nil
}

// CountriesByServe: aggregate phase='serve' per IP → ipgeo lookup → return
// per-country req / uniq IP aggregates. Returns an empty list when ipgeo.Reader
// is empty (= mmdb not configured / failed to load), so callers know not to
// show the country chart.
// CountriesByServe returns the top serve-traffic source countries. The default
// view (no site / no host filter) reads the hourly aggregate; filtered views
// and the pre-backfill window fall back to scanning raw events.
func CountriesByServe(ctx context.Context, d *db.DB, gip *ipgeo.Reader, site string, hosts []string, days, limit int) ([]CountryRow, error) {
	if gip == nil || !gip.Loaded() {
		return nil, nil
	}
	if site == "" && len(hosts) == 0 {
		if HourlyAggReady() {
			return countriesAgg(ctx, d, days, limit)
		}
		// No full pass in this process yet: settled hours from the rollup,
		// the remainder raw (see dailyServeByKindSettled).
		return countriesSettled(ctx, d, gip, days, limit)
	}
	return countriesScan(ctx, d, gip, site, hosts, days, limit)
}

// countryAcc: per-country serve count and distinct-address sketch.
type countryAcc struct {
	req    int
	sketch *hll
}

func countryRows(byCC map[string]*countryAcc, limit int) []CountryRow {
	out := make([]CountryRow, 0, len(byCC))
	for cc, a := range byCC {
		uniq := 0
		if a.sketch != nil {
			uniq = a.sketch.estimate()
		}
		out = append(out, CountryRow{CountryCode: cc, Req: a.req, UniqIPs: uniq})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Req > out[j].Req })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

// countriesScanRows streams the raw serve rows of the window grouped by
// address -- the address, its serve count, and its country -- for the
// caller to fold; rows with no country are skipped.
func countriesScanRows(ctx context.Context, d *db.DB, gip *ipgeo.Reader, where string, fn func(cc string, ip []byte, n int)) error {
	rows, err := d.QueryContext(ctx, fmt.Sprintf(`
        SELECT ip_address, COUNT(*) AS n
        FROM unmask_event
        WHERE %s AND phase='serve'
        GROUP BY ip_address`, where))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var n int
		if err := rows.Scan(&raw, &n); err != nil {
			return err
		}
		if cc := gip.LookupBytes(raw); cc != "" {
			fn(cc, raw, n)
		}
	}
	return rows.Err()
}

func countriesScan(ctx context.Context, d *db.DB, gip *ipgeo.Reader, site string, hosts []string, days, limit int) ([]CountryRow, error) {
	type acc struct {
		req     int
		uniqIPs int
	}
	byCC := map[string]*acc{}
	where := tsWindow(ctx, days*24, "date_created") + siteCond(site) + hostCond(hosts)
	err := countriesScanRows(ctx, d, gip, where, func(cc string, _ []byte, n int) {
		a, ok := byCC[cc]
		if !ok {
			a = &acc{}
			byCC[cc] = a
		}
		a.req += n
		a.uniqIPs++
	})
	if err != nil {
		return nil, err
	}
	out := make([]CountryRow, 0, len(byCC))
	for cc, a := range byCC {
		out = append(out, CountryRow{CountryCode: cc, Req: a.req, UniqIPs: a.uniqIPs})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Req > out[j].Req })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// countriesAggRows streams the rollup's per-country serve counts (hourly
// 'cc' buckets, summed) and the daily 'ccip' sketches of the window.  upTo
// ('YYYY-MM-DD HH', UTC) stops the counts before that hour -- the settled
// read stops where the rollup stops; the daily sketches are read whole,
// since a sketch absorbs the overlap with the raw remainder.
func countriesAggRows(ctx context.Context, d *db.DB, days int, upTo string,
	onCount func(cc string, req int), onSketch func(cc string, blob []byte)) error {
	bound := ""
	if upTo != "" {
		bound = fmt.Sprintf(" AND bucket_hour < '%s'", upTo)
	}
	crows, err := d.QueryContext(ctx, `
        SELECT bucket_key, SUM(cnt) FROM unmask_aggregate_hourly
        WHERE `+hourWindow(ctx, days*24, "bucket_hour")+bound+` AND bucket_kind = 'cc'
        GROUP BY bucket_key`)
	if err != nil {
		return err
	}
	for crows.Next() {
		var cc string
		var req int
		if err := crows.Scan(&cc, &req); err != nil {
			crows.Close()
			return err
		}
		onCount(cc, req)
	}
	if err := crows.Err(); err != nil {
		crows.Close()
		return err
	}
	crows.Close()

	hrows, err := d.QueryContext(ctx, `
        SELECT bucket_key, sketch FROM unmask_aggregate_hll
        WHERE `+dateWindow(ctx, days*24, "bucket")+` AND bucket_kind = 'ccip'`)
	if err != nil {
		return err
	}
	defer hrows.Close()
	for hrows.Next() {
		var cc string
		var blob []byte
		if err := hrows.Scan(&cc, &blob); err != nil {
			return err
		}
		onSketch(cc, blob)
	}
	return hrows.Err()
}

// countriesAgg builds the country ranking from the rollup alone: per-country
// serve counts summed from the hourly 'cc' buckets, distinct addresses
// estimated by merging the daily 'ccip' sketches.
func countriesAgg(ctx context.Context, d *db.DB, days, limit int) ([]CountryRow, error) {
	byCC := map[string]*countryAcc{}
	get := func(cc string) *countryAcc {
		a := byCC[cc]
		if a == nil {
			a = &countryAcc{sketch: &hll{}}
			byCC[cc] = a
		}
		return a
	}
	err := countriesAggRows(ctx, d, days, "",
		func(cc string, req int) { get(cc).req += req },
		func(cc string, blob []byte) { get(cc).sketch.merge(loadHLL(blob)) })
	if err != nil {
		return nil, err
	}
	return countryRows(byCC, limit), nil
}

// countriesSettled: the rollup for every hour before its settled boundary,
// the raw rows for the remainder, one sketch per country for both.
func countriesSettled(ctx context.Context, d *db.DB, gip *ipgeo.Reader, days, limit int) ([]CountryRow, error) {
	cursor, boundary, ok, err := hourlySettledBoundary(ctx, d)
	if err != nil {
		return nil, err
	}
	if !ok {
		return countriesScan(ctx, d, gip, "", nil, days, limit)
	}
	byCC := map[string]*countryAcc{}
	get := func(cc string) *countryAcc {
		a := byCC[cc]
		if a == nil {
			a = &countryAcc{sketch: &hll{}}
			byCC[cc] = a
		}
		return a
	}
	err = countriesAggRows(ctx, d, days, boundary.UTC().Format("2006-01-02 15"),
		func(cc string, req int) { get(cc).req += req },
		func(cc string, blob []byte) { get(cc).sketch.merge(loadHLL(blob)) })
	if err != nil {
		return nil, err
	}
	for _, where := range settledRemainderClauses(windowOr(ctx, days*24), cursor, boundary) {
		err := countriesScanRows(ctx, d, gip, where, func(cc string, ip []byte, n int) {
			a := get(cc)
			a.req += n
			a.sketch.add(ip)
		})
		if err != nil {
			return nil, err
		}
	}
	return countryRows(byCC, limit), nil
}

// ---- legacy: per-phase daily series (= for the existing chart; deprecated) ----

func DailySeries(ctx context.Context, d *db.DB, days int, tz *time.Location) ([]DailyBucket, error) {
	if tz == nil {
		tz = time.UTC
	}
	stmt := fmt.Sprintf(`
        SELECT date_created, phase FROM unmask_event
        WHERE %s`, tsWindow(ctx, days*24, "date_created"))
	rows, err := d.QueryContext(ctx, stmt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	by := map[string]*DailyBucket{}
	var order []string
	for rows.Next() {
		var ts any
		var phase string
		if err := rows.Scan(&ts, &phase); err != nil {
			return nil, err
		}
		t, ok := normalizeEventTime(ts)
		if !ok {
			continue
		}
		ds := t.In(tz).Format("2006-01-02")
		b, ok := by[ds]
		if !ok {
			b = &DailyBucket{Date: ds}
			by[ds] = b
			order = append(order, ds)
		}
		switch phase {
		case "serve":
			b.Serve++
		case "load":
			b.Load++
		case "pow_pass":
			b.PowPass++
		case "captcha":
			b.Captcha++
		case "bv_pow_only":
			b.BVPowOnly++
		case "bv_captcha_only":
			b.BVCaptchaOnly++
		case "bv_pow_then_captcha":
			b.BVPowThenCaptcha++
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]DailyBucket, 0, len(order))
	for _, k := range order {
		out = append(out, *by[k])
	}
	return out, nil
}

// ----------------------------------------------------------------
// helpers
// ----------------------------------------------------------------

// jsonExtract returns a SQL fragment that extracts a JSON path. SQLite and
// MariaDB use different function names / quoting.
func jsonExtract(d *db.DB, col, path string) string {
	if d.Driver == db.DriverSQLite {
		return fmt.Sprintf("json_extract(%s, '%s')", col, path)
	}
	return fmt.Sprintf("JSON_UNQUOTE(JSON_EXTRACT(%s, '%s'))", col, path)
}

// payloadValue reads a payload field the way the card indexes (migration
// 0037) carry it: payload_json ->> '$.field' on SQLite.  SQLite reads that
// value back from an index; a json_extract it does not (the function may
// return a JSON subtype an index cannot keep), so a card naming one went to
// the table for every row.  Elsewhere it is jsonExtract.
func payloadValue(d *db.DB, path string) string {
	if d.Driver == db.DriverSQLite {
		return fmt.Sprintf("payload_json ->> '%s'", path)
	}
	return jsonExtract(d, "payload_json", path)
}

// payloadFieldCounts is SELECT COALESCE(<field>, 'none'), COUNT(*) over the
// rows of `from WHERE where`, grouped by the field.  On SQLite the field is
// read in a subquery and grouped outside it: SQLite reads an indexed value
// back for a column the query returns or aggregates, but goes to the table
// for a GROUP BY on the expression itself (seconds instead of milliseconds
// over a day of CAPTCHA passes, cold).  LIMIT -1 keeps the subquery from being
// folded into the outer query, which would put the GROUP BY back on it.
func payloadFieldCounts(d *db.DB, field, from, where string) string {
	v := payloadValue(d, field)
	if d.Driver != db.DriverSQLite {
		return fmt.Sprintf("SELECT COALESCE(%s, 'none'), COUNT(*) FROM %s WHERE %s GROUP BY %s", v, from, where, v)
	}
	return fmt.Sprintf("SELECT COALESCE(r, 'none'), COUNT(*) FROM (SELECT %s AS r FROM %s WHERE %s LIMIT -1) GROUP BY r", v, from, where)
}

func ipFromBytes(b []byte) string {
	switch len(b) {
	case 4:
		return net.IP(b).To4().String()
	case 16:
		return net.IP(b).To16().String()
	}
	return ""
}

func bin5(n int) string {
	return fmt.Sprintf("%05b", n&0x1F)
}

// truncate shortens s to n bytes at most, and marks the cut.
func truncate(s string, n int) string {
	if len(s) > n {
		return logsafe.Cut(s, n) + "…"
	}
	return s
}

// Pinger: dashboard health helper.
func Pinger(d *db.DB) error {
	return d.PingContext(context.Background())
}

// TrafficRequests: the overview's non-human figures counted in requests rather
// than in distinct clients, over the last <minutes> and optionally one site.
//
//	total   = every request                       (unmask_cookie_minute 'total')
//	challenged = requests the data plane answered with a challenge or a deny
//	          ('challenge_served').  The caller subtracts the solves and the
//	          abandons, both of which are events -- one row per occurrence --
//	          because this table's 'pow' / 'captcha' count every request from a
//	          client already carrying a pass cookie, not the act of clearing
//	          one.  Reading the fires from the event log instead undercounts
//	          badly wherever the action is deny: no challenge page is served,
//	          so no serve event exists, while the access log still records it.
//	          Observed: serve events an order of magnitude below the log
//	          fires, on a site that denies bots outright.
//	bypassed = requests let through without being judged (a bypass IP or path).
//	parts   = requests for a page's own parts refused for want of a pass
//	          ('part_refused'): an image, a fetch, the web app manifest.  No
//	          challenge was shown for one and none was let through, so they
//	          are in neither figure.
//	observe = requests a site in monitor mode let through ('observe_pass'):
//	          judged, and going live would have challenged or denied them.
//	benign  = requests from listed crawlers we passed on purpose
//	          ('crawler_pass')
//	passed  = requests let in on a valid pass cookie they arrived with ('pow' /
//	          'captcha'); one stopped with a pass in hand is challenged.  Not
//	          the act of clearing one -- that is an event, and the caller adds
//	          it.
//	unchallenged = every request the counters did not name: judged, let through,
//	          and neither challenged nor bypassed nor a listed crawler.  An
//	          Operating-mode bucket set to pass produces these; the default
//	          (pow_only) produces none.  By subtraction, so a kind added later
//	          lands here until it is named rather than vanishing from the total.
//
// Requests, not clients, because that is the unit of the question: a crawler
// making twenty requests from one address is twenty requests of load, and the
// figures either side of this one on the page -- the hero above, the crawler
// card below -- are both request counts.  Counting clients here put three
// numbers in two units next to each other, and made a fleet of one-shot
// addresses look larger than a search engine that outweighed it in traffic.
//
// Exact counters rather than HLL, so there is no estimate to caveat.
// OK=false when there is no counter data at all (= access-log feed off).
type TrafficComposition struct {
	Total        int
	Benign       int
	Bypassed     int
	Challenged   int
	Passed       int // = PowPass + CaptchaPass
	PowPass      int // Passed split by what the cookie's holder solved: the
	CaptchaPass  int // PoW share and the CAPTCHA share.  The landing KPIs show
	Rebound      int // these beside the solve counts, which count solves, not
	Passthrough  int // the requests a solve's cookie then admits.
	Observe      int // let through by monitor mode: judged, nothing enforced.
	Parts        int // a page's own parts, refused for want of a pass.
	Unchallenged int
	OK           bool
}

// TrafficRequests sums the access-log request kinds over the last `minutes`:
// the composition behind the landing page's headline and tiles, on the day
// tab and the week tab alike.  The install-wide read (site == "") takes the
// hours the install-wide fold has settled from its hourly rollup
// (hkCookiePass, a row per kind and hour) and reads unmask_cookie_minute only
// around them -- the partial hour the window opens in and the hours past the
// cursor -- so a week costs a few hundred rows where the per-minute scan cost
// a row per site, kind and minute (seven days of a many-site install ran past
// the page's budget and the page showed its "timed out" banner).  A
// site-scoped read has no rollup and scans the window's minutes, as before.
func TrafficRequests(ctx context.Context, d *db.DB, minutes int, site string) (TrafficComposition, error) {
	if d == nil {
		return TrafficComposition{}, nil
	}
	untilMin := time.Now().Unix() / 60
	return trafficRequestsFrom(ctx, d, untilMin-int64(minutes), untilMin, site)
}

// cookieMinuteTailSlack bounds the minute reads a day past the clock.  A row
// stamped ahead of it still counts, as it always did; what the bound buys is
// the plan.  With no statistics for the table -- the state of a large
// database, which never gets an ANALYZE on its own and loses the one it had
// when a migration rebuilds the table -- SQLite served the open-ended
// `bucket_min >= ?` of the request-count card by walking the WHOLE table
// through its kind index, a row lookup per entry: every page of a month of
// minutes, from a cold disk, on each open of the landing page (an operator's
// card timed out on three opens in a row, 2026-10-23).  Bounded on both ends
// the read goes through the primary key whatever the statistics say
// (TestCookieMinuteTailReadsTheKeyRange).
const cookieMinuteTailSlack = 24 * 60

// trafficRequestsFrom is TrafficRequests over the minutes from cutoffMin on.
// untilMin keeps the current hour out of the rollup read; the minute reads run
// to cookieMinuteTailSlack past it.
func trafficRequestsFrom(ctx context.Context, d *db.DB, cutoffMin, untilMin int64, site string) (TrafficComposition, error) {
	var c TrafficComposition
	liveFrom := cutoffMin
	tailTo := untilMin + cookieMinuteTailSlack
	if site == "" {
		cursor, err := stateCursor(ctx, d, installWideState)
		if err != nil {
			return TrafficComposition{}, err
		}
		if last := untilMin/60 - 1; cursor > last {
			cursor = last
		}
		// The first hour wholly inside the window; the minutes before it are
		// the window's partial opening hour, read from the minute table.
		firstFull := (cutoffMin + 59) / 60
		if cursor >= firstFull {
			if cutoffMin < firstFull*60 {
				if err := c.addCookieMinutes(ctx, d, cutoffMin, firstFull*60, ""); err != nil {
					return TrafficComposition{}, err
				}
			}
			if err := c.addCookieHours(ctx, d, firstFull, cursor); err != nil {
				return TrafficComposition{}, err
			}
			liveFrom = (cursor + 1) * 60
		}
	}
	if err := c.addCookieMinutes(ctx, d, liveFrom, tailTo, site); err != nil {
		return TrafficComposition{}, err
	}
	c.Passed = c.PowPass + c.CaptchaPass
	c.Unchallenged = c.Total - c.Benign - c.Bypassed - c.Challenged - c.Passed - c.Rebound - c.Passthrough - c.Observe - c.Parts
	if c.Unchallenged < 0 {
		c.Unchallenged = 0
	}
	c.OK = c.Total > 0
	return c, nil
}

// addKind folds one request kind's count into the composition; the kinds are
// unmask_cookie_minute's, which the install-wide rollup carries unchanged.
func (c *TrafficComposition) addKind(kind string, n int) {
	switch kind {
	case "total":
		c.Total += n
	case "crawler_pass":
		c.Benign += n
	case "bypass_pass":
		c.Bypassed += n
	case "challenge_served":
		c.Challenged += n
	case "pow":
		c.PowPass += n
	case "captcha":
		c.CaptchaPass += n
	case "rebind":
		c.Rebound += n
	case "passthrough":
		c.Passthrough += n
	case "observe_pass":
		c.Observe += n
	case "part_refused":
		c.Parts += n
	}
}

// addCookieMinutes adds the minute table's counts from fromMin up to but not
// including toMin, for one site or every site.  Callers pass a bound (see
// cookieMinuteTailSlack); 0 leaves the read open-ended, which only a test
// should want.
func (c *TrafficComposition) addCookieMinutes(ctx context.Context, d *db.DB, fromMin, toMin int64, site string) error {
	stmt, args := cookieMinutesStmt(fromMin, toMin, site)
	return c.addRows(ctx, d, stmt, args...)
}

// cookieMinutesStmt is addCookieMinutes's statement, on its own so a test can
// ask the planner about it.
func cookieMinutesStmt(fromMin, toMin int64, site string) (string, []any) {
	stmt := `SELECT kind, COALESCE(SUM(cnt), 0) FROM unmask_cookie_minute WHERE bucket_min >= ?`
	args := []any{fromMin}
	if toMin > 0 {
		stmt += ` AND bucket_min < ?`
		args = append(args, toMin)
	}
	if site != "" {
		stmt += ` AND site = ?`
		args = append(args, site)
	}
	return stmt + ` GROUP BY kind`, args
}

// addCookieHours adds the install-wide hourly rollup's counts for the hours
// fromHour through toHour (unix hours, both inclusive).
func (c *TrafficComposition) addCookieHours(ctx context.Context, d *db.DB, fromHour, toHour int64) error {
	bucket := func(h int64) string { return time.Unix(h*3600, 0).UTC().Format("2006-01-02 15") }
	return c.addRows(ctx, d, `SELECT bucket_key, COALESCE(SUM(cnt), 0) FROM unmask_aggregate_hourly
        WHERE bucket_kind = ? AND bucket_hour >= ? AND bucket_hour <= ? GROUP BY bucket_key`,
		hkCookiePass, bucket(fromHour), bucket(toHour))
}

func (c *TrafficComposition) addRows(ctx context.Context, d *db.DB, stmt string, args ...any) error {
	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var kind string
		var n int
		if err := rows.Scan(&kind, &n); err != nil {
			return err
		}
		c.addKind(kind, n)
	}
	return rows.Err()
}

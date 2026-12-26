// /admin/ — top dashboard (= summary page).
//
// Layout:
//   - 4 KPI boxes: events / serves / verify_ok / currently-BANNED, all over the last 24h
//   - 10 most recent detections (= latest unmask_event rows)
//   - shortcuts to each tab (= stats / bot hunt / persistent BAN / settings / docs)
//
// Data source is only the existing events package.  Lightweight.
package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/dashboard"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/hll"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// decodeCookieValue percent-decodes a cookie value.  The pickers write cookies
// with the browser's encodeURIComponent (so a comma-joined host list becomes
// "a%2Cb", an IPv6 site keeps its %3A), but net/http hands back the raw value
// undecoded — without this the host filter would split "a%2Cb" into one junk
// entry.  Falls back to the raw value on a malformed escape.
func decodeCookieValue(v string) string {
	if d, err := url.PathUnescape(v); err == nil {
		return d
	}
	return v
}

// AdminTopOverview: GET /admin/  — top dashboard.
func (h *Handler) AdminTopOverview(w http.ResponseWriter, r *http.Request) {
	tmpl, err := loadDashboardTemplate()
	if err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		return
	}
	// The section's window: the day (24 h, the default) or the week (?range=7d,
	// the "1 週間" tab).  Every figure below -- the hero, the composition, the
	// tiles, the crawler card and the reasons -- reads the same window, and the
	// arithmetic does not change with it.  On the default view the week reads
	// seven times the hours from the same rollups, so it costs about what the
	// day does; a site or host filter scans events over the window instead,
	// so the week gets a longer budget before the "timed out" banner.
	week := r.URL.Query().Get("range") == "7d"
	winHours := 24
	budget := 5 * time.Second
	if week {
		winHours = 168
		budget = 8 * time.Second
	}
	winMinutes := winHours * 60
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	// While a schema update or a compaction holds the database -- an index
	// build on a slow disk reads it flat out for hours -- the section's
	// reads would stand in line behind the build's and hold the page with
	// them (2026-10-17: a day's figures took five hours to not come back).
	// The section's budget is nothing then: every read below returns at
	// once, the page says it is waiting, and the realtime tab, which reads
	// nothing, stands in.
	dayHeld := h.DB != nil && h.DB.WritesHeld()
	if dayHeld {
		cancel()
	}
	defer cancel()

	// host filter (= global scope of the shared host_picker.  Sourced from
	// cookie / ?host=); a pick of every host is no filter (dashboardHosts,
	// which reads the hosts there are, in the section's time).
	hosts := h.dashboardHosts(r.WithContext(ctx))
	// The access log's counters are kept per site, not per host.  With hosts
	// picked they are not read: beside the picked hosts' own passes, every
	// host's challenges made the other hosts' visitors "blocked bots".  The
	// section is then the event log's alone, and the figures only the access
	// log has say that they are not counted per host.
	perHost := len(hosts) > 0
	// site filter (= shared site_picker, single-select.  cookie / ?site=).
	site := resolveSiteFilter(r)

	// Last-24h KPIs, traffic uniqueness, the recent-detections list, and the AI
	// crawler funnel are all independent read queries.  Issue them concurrently so
	// a cold cache pays the slowest one, not their sum -- the landing page's
	// biggest win (they were previously run back-to-back).
	var (
		kpiServes, kpiPoWPass, kpiCaptchaPass int
		kpiLoaded                             int
		powLoaded, powAbandon                 int
		comp                                  dashboard.TrafficComposition
		uBlocked                              int
		uKnown                                bool
		overBlock                             OverBlockHealth
		// The crawler card (the stats page's, same partial and the same three
		// reads over the day) and the detections-by-reason card.
		aiAll      []AITrafficRow
		aiDetail   map[string][]AICrawlerRow
		aiPreSplit bool
		aiServed   []dashboard.AITrafficRow
		reasons    map[string]int
		reasonsOK  bool
	)
	var wg sync.WaitGroup
	launch := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	// unread: a figure the headline and the tiles are made of could not be
	// read.  It is not 0, and what is worked out from it is no figure either.
	var unread atomic.Bool
	count := func(dst *int, read func() (int, error)) {
		launch(func() {
			n, err := read()
			if err != nil {
				unread.Store(true)
			}
			*dst = n
		})
	}
	count(&kpiServes, func() (int, error) { return countEvents(ctx, h, winMinutes, "serve", site, hosts) })
	// Passed counts split by how the visitor cleared the challenge.  PoW-only is
	// transparent (mostly real browsers); the CAPTCHA paths mean a human solved
	// one.  The old "verify" phase does not exist in native mode.
	count(&kpiPoWPass, func() (int, error) { return countEvents(ctx, h, winMinutes, "bv_pow_only", site, hosts) })
	// Challenge pages that actually ran their JS.  `load` rather than `serve`
	// because a scraper that never executes JS is served a page and emits no
	// load, so counting serves would fold every bot into a number meant to
	// describe real visitors.  Used by the funnel below.
	count(&kpiLoaded, func() (int, error) { return countEvents(ctx, h, winMinutes, "load", site, hosts) })
	// ...and the abandon rate's own pair, narrowed to ordinary visitors facing
	// the transparent proof-of-work.  See countUnruledPoW: counting every
	// abandon made the tile a readout of how much targeted traffic the rules
	// were turning away, which is the configuration working rather than
	// visitors lost.
	count(&powLoaded, func() (int, error) { return countUnruledPoW(ctx, h, winMinutes, "load", site, hosts) })
	count(&powAbandon, func() (int, error) { return countUnruledPoW(ctx, h, winMinutes, "abandon", site, hosts) })
	count(&kpiCaptchaPass, func() (int, error) {
		return countEventsPhases(ctx, h, winMinutes, []string{"bv_captcha_only", "bv_pow_then_captcha"}, site, hosts)
	})
	// What visitors did with their challenges on the disabled hosts (Settings >
	// Sites).  None of the counts above has them; the access log's have.
	var disabledPassed, disabledLeft int
	launch(func() {
		if perHost {
			return
		}
		var err error
		disabledPassed, disabledLeft, err = dashboard.DisabledHostAnswers(ctx, h.DB, site, winHours)
		if err != nil {
			log.Printf("disabledHostAnswers: %v", err)
			unread.Store(true)
		}
	})
	// Non-human %: request counts from the access log's minute table and its
	// hourly rollup.  "—" when the access-log feed is off (no counters at
	// all), and when they could not be read, which the page says as that.
	logUnread := false
	launch(func() {
		if perHost {
			return
		}
		var err error
		comp, err = dashboard.TrafficRequests(ctx, h.DB, winMinutes, site)
		if err != nil {
			log.Printf("trafficRequests: %v", err)
			logUnread = true
			unread.Store(true)
		}
	})
	// Distinct clients, for the hero's "from an estimated N addresses" line --
	// the one figure on this page where a distinct count is what is being
	// asked for rather than a proxy for volume.
	launch(func() {
		if !perHost {
			_, uBlocked, uKnown = trafficUnique(ctx, h, winMinutes, site)
		}
	})
	// ?partial=day redraws the section (the hero, the tiles and the hourly
	// chart) for the page's minute refresh.  The recent detections and the
	// live strip are the realtime page's (/admin/live/).
	partial := r.URL.Query().Get("partial")
	// Over-block circuit-breaker health -- a global signal, so it lives on the
	// landing rather than the per-site stats dashboard.
	launch(func() { overBlock, _ = h.OverBlockHealth(ctx) })
	// Who the known crawlers were and whether any was challenged.  Both tabs
	// follow the site picker, as on the stats page: the access log's crawler
	// counters are kept per site as well, and with one picked the "all" tab
	// reads that site's.  The window may still reach back to before they
	// were, to requests no site's rows hold; the card says so.
	launch(func() { aiAll = aiTrafficSummary(ctx, h, winMinutes, site) })
	launch(func() { aiDetail = aiTrafficDrilldown(ctx, h, winMinutes, site) })
	launch(func() { aiPreSplit = aiTrafficPreSplit(ctx, h, winMinutes, site) })
	launch(func() {
		var err error
		if aiServed, err = dashboard.AITrafficBreakdown(ctx, h.DB, site, hosts, winHours); err != nil {
			log.Printf("overview crawler card: %v", err)
		}
	})
	// What sent visitors to a challenge or a deny page today, by reason.
	launch(func() { reasons, reasonsOK = dashboard.ServeReasons(ctx, h.DB, site, hosts, winHours) })
	wg.Wait()
	// One line when the section ran past its budget: the window, the filters,
	// whether the rollup was readable -- so whether the cards read it or
	// scanned unmask_event -- and the time waited.  The cards above each log
	// the one query that missed; this names what they shared, which is what
	// decided their path: a site or host filter, or a rollup not yet caught
	// up, sends every card to a scan.  A report of eight cards timing out was
	// read against the wrong browser's filter for a day without it
	// (2026-10-23).  A held database cancels the context instead, and says so
	// on the page.
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		path := "rollup"
		if site != "" || len(hosts) > 0 || !dashboard.HourlyAggReady() {
			path = "scan"
		}
		log.Printf("overview: the %dh section ran past its %v budget after %v (partial=%q site=%q hosts=%v aggReady=%v path=%s)",
			winHours, budget, time.Since(t0).Round(time.Millisecond), partial, site, LogSafeAll(hosts), dashboard.HourlyAggReady(), path)
	}

	// "Blocked" for the hero: challenges fired that produced no pass, minus the
	// visitors who loaded the challenge and left.  Someone who walked away was
	// not stopped -- and the abandons are recorded, so they can be taken out
	// rather than disclosed in a footnote on every figure that uses this.  What
	// remains is still an estimate at the edges (a serve in the last seconds
	// has not had time to pass, and an abandon that never sent its beacon
	// cannot be told from a bot that fetched the page and left).
	// Challenges fired comes from the access log, not the event log: a deny
	// serves no challenge page, so it writes no serve event while the log still
	// records it.  On a site that denies bots outright the event log saw 493 of
	// 6,329 -- a 12x undercount of the headline claim.  kpiServes stays for the
	// funnel below, where it means "challenge pages served", which is what the
	// pass counts beside it are a fraction of.
	kpiFired := comp.Challenged
	if !comp.OK {
		// No log feed at all, or hosts picked (perHost): fall back to what
		// the events know, where a deny page is a serve like a challenge.
		//
		// The condition used to be `kpiFired < kpiServes`, which also fired
		// whenever the event side merely read HIGHER -- and it systematically
		// does.  The log side is counted in minute buckets over exactly 1440
		// of them; the event side comes from hourly buckets bounded inclusively
		// on both ends, so it carries up to a whole extra hour.  On a busy
		// node that is thousands of requests of difference, drifting in and
		// out as the window slides.
		//
		// Everything else in the composition comes from one snapshot of one
		// table, and the solve counts cancel exactly (same variable on both
		// sides).  So this was the ONLY term that could push the segments past
		// the total -- which it did, by 926 on a production node, taking the
		// whole residue breakdown down with it.  A feed that is merely behind
		// now understates the card consistently instead of mixing two rulers.
		kpiFired = kpiServes
		disabledPassed, disabledLeft = 0, 0 // the serves are the enabled hosts' as well
	}
	// The abandon figure: ordinary visitors who ran the transparent
	// proof-of-work and left without finishing it.
	//
	// Both halves are narrowed the same way, because the question is whether
	// the challenge costs real visitors -- not how much targeted traffic the
	// rules are turning away.  Deriving it from every load instead (load minus
	// passes) read 99.2% on a node where a residential browser farm was being
	// sent to a CAPTCHA it never solves; ordinary visitors there abandoned 32
	// times.  Using the `abandon` beacon but counting all of it still read
	// 83.6%, because that farm sends the beacon faithfully.
	abandon := powAbandon
	abandonPct := 0.0
	if powLoaded > 0 {
		abandonPct = float64(abandon) / float64(powLoaded) * 100
	}
	// Blocked subtracts only the visitors who walked away, not everything that
	// loaded and did not pass: a targeted client shown a CAPTCHA it never
	// solves WAS stopped, and crediting it as "walked away" hands the malicious
	// side back to the traffic the rules exist to catch.  On the farm node that
	// is 65,634 of 65,676 abandons.
	kpiBlocked := kpiFired - kpiPoWPass - kpiCaptchaPass - abandon - disabledPassed - disabledLeft
	if kpiBlocked < 0 {
		kpiBlocked = 0
	}
	// Observe mode fires no challenge, so the arithmetic above is structurally
	// zero -- and the card then reported "no attacks" on installs that were
	// being scanned continuously.  The judgement is still recorded, so when the
	// mode is on the headline switches to what unmask WOULD have stopped, and
	// says which question it is answering.
	observeOnly := h.cfg().Challenge.Resolve(site).IsObserveOnly()
	kpiWouldBlock := 0
	if observeOnly {
		// The module logs the judgement, and the aggregator files the line
		// under its own kind.
		kpiWouldBlock = comp.Observe
	}
	// Abandon rate: of the visitors whose browser LOADED the challenge, how
	// many never finished it.  This is the one number that says whether the
	// challenge is too heavy for real people -- it excludes bots by
	// construction (they do not run the JS, so they never reach `load`), which
	// is what separates it from the blocked count above.  Measured at 6.55%
	// across the fleet when the proof-of-work still ran on the UI thread.
	// (Computed with the blocked figure above, which subtracts the same count.)
	//
	// If the shared 5s deadline expired during the COUNT(*) queries above, or
	// one of them failed, the kpi* values are partial zeros rather than real
	// measurements.  Flag it so the template renders "—" and suppresses the
	// reassuring "😴 quiet / 0 blocked" hero -- a DB-busy landing must not
	// masquerade as a calm one.
	kpiKnown := ctx.Err() == nil && !unread.Load()
	logSuffix := ""
	if perHost {
		logSuffix = "_host"
	} else if logUnread {
		logSuffix = "_unread"
	}
	// The composition is worked out from the events as well.
	compSuffix := logSuffix
	if comp.OK && !kpiKnown {
		compSuffix = "_unread"
	}
	nonHumanPct := 0.0
	// Non-human = requests from bots we deliberately passed PLUS requests we
	// answered with a challenge nobody cleared.  Each request is counted once
	// on one side or the other, so the sum cannot exceed the total.
	// Blocked = the challenges the data plane actually fired, minus the ones
	// that were cleared or walked away from.  The fires come from the access
	// log rather than the event log: a deny serves no challenge page, so it
	// writes no serve event while the log still records it -- on a site that
	// denies bots outright the event log saw 493 of 6,329.  The solves and the
	// abandons stay events, because each is one row per occurrence, which is
	// exactly what this table's 'pow' / 'captcha' are not (they count every
	// request from a client that already holds a cookie).
	//
	// Both sides are the site's.  The log totals carry no host, so with hosts
	// picked there is no share at all (perHost), rather than the picked
	// hosts' events over every host's requests.
	tileBlocked := kpiBlocked
	rNonHuman := comp.Benign + tileBlocked
	if rNonHuman > comp.Total {
		rNonHuman = comp.Total
	}
	// BAN has no host axis (= keyed on the IP+JA4 pair, global).  Same number for every host.
	currentBans := 0
	if h.BanMgr != nil {
		currentBans = h.BanMgr.Count("")
	}

	// Human is COUNTED, not left over: requests let in on a pass cookie they
	// arrived with, plus the ones that cleared a challenge inside the window
	// (those arrived without a cookie, so the counters filed them under
	// challenge_served and the blocked figure above has already given them
	// back).  As a remainder it silently absorbed everything the other three
	// segments could not explain -- including the people who loaded the
	// challenge and left, who are not human traffic that got through and were
	// being reported on the abandon tile as a problem at the same moment this
	// card was counting them as fine.
	rHuman := comp.Passed + kpiPoWPass + kpiCaptchaPass + disabledPassed
	// Requests that arrived on a credential re-bound onto this address after a
	// solve somewhere else.  Kept OUT of the human share -- "solved once, then
	// roamed" is the shape a distributed crawler has and a person rarely does,
	// and folding it in there is what hid one for months -- but not given a
	// segment of its own either: across the fleet it is a low single-digit
	// percentage on the busiest node and rounds to nothing on the others, and
	// a bar segment that is invisible everywhere teaches the eye to skip the
	// card.  It
	// lands in the residue with a line of its own in the breakdown, so the
	// number is still one hover away and still not claimed as people.
	//
	// The signal itself lives in hunt's lineage table, which answers the
	// question this share cannot: not how many such requests there were, but
	// how many addresses ONE solve reached.
	rRebound := comp.Rebound
	// ...which leaves a residue, and it gets its own segment rather than being
	// hidden in a neighbour.  Three things are in it, all real and none
	// belonging to a named share:
	//
	//   - the abandons, per above.
	//   - requests judged and let through with no challenge at all (an
	//     Operating-mode bucket set to pass).  Not "bypassed" -- that means
	//     exempted from judgement -- and not blocked.  Zero on a default
	//     install, which is why this went unnoticed.
	//   - a page's own parts that were refused (an image, a fetch, the web app
	//     manifest without the pass).  Nothing was challenged there, and the
	//     page they belong to may well be a person's: no bot stopped, and no
	//     one let through.
	//
	// All are non-negative, so under exclusive counters this cannot go below
	// zero.  When it does, the exclusivity has broken again, and "other" is
	// where that is visible instead of a named segment quietly absorbing it --
	// so the unknown case lives HERE now, and the human share always renders a
	// real measurement.
	// The shares are measured by two systems -- the access log counts requests,
	// the event log counts solves and abandons -- read by five queries at five
	// different instants.  On a busy node they disagree by a fraction of a
	// percent, and when the disagreement runs the wrong way the parts come out
	// slightly over the whole -- observed on a production node at around a
	// tenth of a percent of the total.
	//
	// That used to hide the entire breakdown behind "the counters are double
	// counting", which is both a dead end for the reader and, as far as the
	// counters go, untrue: summed straight from the access-log table the parts
	// equal the total exactly.  Keep the segment at zero on the bar, show the
	// breakdown as always, and let the balance line carry the real figure --
	// negative is a legitimate reading there and says what it is.
	rOtherRaw := comp.Total - comp.Benign - tileBlocked - comp.Bypassed - rHuman
	rOther := rOtherRaw
	if rOther < 0 {
		rOther = 0
	}
	rOtherKnown := true
	// Named components for the segment's popover, so "other" is a description
	// rather than a shrug.  The balance is what the two measured terms do not
	// account for: window edges (a solve counted whose serve fell before the
	// cutoff) and the clamps above.  Always rendered, including at zero and
	// including when negative -- "0" is the statement that the parts explain the
	// whole, which is worth more than the line's absence, and a skew worth
	// noticing is exactly what an operator should see rather than a tidied
	// number.
	rOtherSkew := rOtherRaw - abandon - disabledLeft - comp.Unchallenged - comp.Passthrough - comp.Observe - comp.Parts - rRebound

	// Which denominator the share is taken against.  Bypassed requests are the
	// ones the operator exempted from judgement -- package managers, monitors,
	// a feed -- and on a real install they are not a rounding error: 56% of a
	// day's traffic on one fleet node.  Left in the denominator they dilute
	// every other share, so the headline answers "what is this server
	// serving?" when the question an operator usually has is "of what unmask
	// actually judged, how much was not a person?".  Both are legitimate, and
	// they differ by about 2x here, so the card names the denominator it used
	// and lets the operator switch rather than picking one silently.
	//
	// BOTH denominators are computed here and BOTH are rendered; the toggle
	// only changes which one is on screen.  That keeps the arithmetic in one
	// place -- recomputing it in JS on click would put the same formula in two
	// languages, the drift this codebase keeps paying for -- while costing
	// nothing: the two views come from counts already in hand, so switching
	// needs no request at all, let alone a navigation.
	// The two named denominators generalised: every legend segment is a
	// toggle, and the denominator is whatever remains switched on.  "All" and
	// "judged" survive as presets over the same state -- one rule instead of
	// two mechanisms, and the operator can also ask the questions the presets
	// could not ("of the bot traffic alone, how much is malicious?").
	//
	// The selected view is still rendered SERVER-side from the cookie/query,
	// so the page is truthful without JS and never flashes a default; the
	// script below mirrors the arithmetic only for the in-place toggle.
	enabledSegs := resolveCompSegs(r)
	segCounts := []compSegDef{
		{compSegBenign, comp.Benign, true},
		{compSegBad, tileBlocked, true},
		{compSegBypass, comp.Bypassed, false},
		{compSegHuman, rHuman, false},
		{compSegOther, rOther, false},
	}
	// Denominator by subtraction, not by summing the enabled parts: with every
	// segment on it must equal comp.Total even while the residue is "unknown"
	// (parts that do not sum), exactly as the old all-view did.
	selDenom := comp.Total
	for _, sg := range segCounts {
		if !enabledSegs[sg.key] {
			selDenom -= sg.count
		}
	}
	if selDenom < 0 {
		selDenom = 0
	}
	if comp.OK && selDenom > 0 {
		num := 0
		for _, sg := range segCounts {
			if sg.nonHuman && enabledSegs[sg.key] {
				num += sg.count
			}
		}
		nonHumanPct = float64(num) / float64(selDenom) * 100
	}
	compSegs := make([]map[string]any, 0, len(segCounts))
	for _, sg := range segCounts {
		toggled := make(map[string]bool, len(enabledSegs))
		for k, v := range enabledSegs {
			toggled[k] = v
		}
		toggled[sg.key] = !toggled[sg.key]
		target := compSegsParam(toggled)
		// The last enabled segment cannot be switched off (a share of nothing
		// answers nothing), and an unknown residue cannot leave the
		// denominator (its count is not a number that can be subtracted).
		if target == "" || (sg.key == compSegOther && !rOtherKnown) {
			target = ""
		}
		compSegs = append(compSegs, map[string]any{
			"Key": sg.key, "Count": sg.count, "NonHuman": sg.nonHuman,
			"On": enabledSegs[sg.key], "ToggleParam": target,
		})
	}
	compState := compSegsParam(enabledSegs)
	// The requests tile follows the card's denominator in one respect: with
	// the bypassed requests out of it (the judged view, or any set without
	// them), the tile counts the requests unmask judged and names what it
	// leaves out.  Nothing bypassed: nothing to leave out, the plain tile.
	reqJudged := !enabledSegs[compSegBypass] && comp.Bypassed > 0
	// The pass tiles' headline: every request the gate of that kind admitted
	// -- the solves (a fresh cookie each) plus the requests that came back on
	// such a cookie.  The same request unit as "challenge fired", so the two
	// read side by side; the solves stay on the breakdown line as the
	// visitor count and the abandon rate's base (2026-09-09: a headline of
	// solves alone read as "2 million challenged, 20 thousand passed").
	// Without the access-log feed the cookie share is unknown and the
	// headline is the solves alone, said so on the tile.
	kpiPoWTotal, kpiCaptchaTotal := kpiPoWPass, kpiCaptchaPass
	if comp.OK {
		kpiPoWTotal += comp.PowPass
		kpiCaptchaTotal += comp.CaptchaPass
	}
	lang := i18n.Resolve(r)
	// Bot hunt over the card's own window.  It has no preset of a week: that
	// one goes by its dates, from the day the week began in.
	hunt := h.cfg().Server.BasePath + "/admin/hunt/?range=24h"
	if week {
		loc, now := resolveLocation(r), time.Now()
		hunt = h.cfg().Server.BasePath + "/admin/hunt/?range=custom&from=" +
			now.Add(-time.Duration(winHours)*time.Hour).In(loc).Format("2006-01-02") + "&to=" + now.In(loc).Format("2006-01-02")
	}
	reasonRows, reasonsTotal := overviewReasonRows(lang, h.cfg().Server.BasePath, hunt, reasons)
	data := map[string]any{
		"Lang": lang,
		// Crawler card (partial_ai_traffic_card), same keys as the stats page.
		"AITraffic":         aiAll,
		"AITrafficServed":   aiServed,
		"AITrafficDetail":   aiDetail,
		"AITrafficPreSplit": aiPreSplit,
		// The card's CSV link.  The section's own window is a day or a week,
		// where a table by day is wanted over a longer run, and this page has
		// no range of the statistics page's to hand over: the file covers the
		// last 30 days.
		"AITrafficCSV": crawlersCSVLink{Range: "30d"},
		// Detections by reason: every known reason (zeros collapse behind the
		// table's toggle), then any the daemon wrote that no label covers.
		"Reasons":         reasonRows,
		"HuntAll":         hunt,
		"ReasonsTotal":    reasonsTotal,
		"ReasonsKnown":    reasonsOK,
		"TZ":              resolveTZ(r),
		"KPIServes":       kpiFired,
		"KPIPoWTotal":     kpiPoWTotal,
		"KPICaptchaTotal": kpiCaptchaTotal,
		"KPIPoWPass":      kpiPoWPass,
		"KPICaptchaPass":  kpiCaptchaPass,
		// The breakdown's cookie share: requests admitted on a cookie of that
		// kind, from the same counters as the non-human card, so "no feed"
		// renders the same way there and here.
		"KPIPoWCookie":     comp.PowPass,
		"KPICaptchaCookie": comp.CaptchaPass,
		"KPICookieKnown":   comp.OK,
		// Why the figures only the access log has are missing, when they are:
		// hosts picked, a read that failed, or no feed.  The first two have
		// texts of their own (LogSuffix).
		"LogAllHosts":   perHost,
		"LogSuffix":     logSuffix,
		"CompSuffix":    compSuffix,
		"KPIBlocked":    kpiBlocked,
		"ObserveOnly":   observeOnly,
		"KPIWouldBlock": kpiWouldBlock,
		"KPILoaded":     kpiLoaded,
		// The abandon tile's own denominator: ordinary visitors who ran the
		// transparent PoW.  Deliberately NOT kpiLoaded -- showing "N / <every
		// load>" beside a rate computed over a narrower population is two
		// figures that cannot be divided into each other.
		"KPIPoWLoaded":   powLoaded,
		"KPIAbandon":     abandon,
		"KPIAbandonPct":  abandonPct,
		"KPIKnown":       kpiKnown,
		"DayHeld":        dayHeld,
		"KPIReqTotal":    comp.Total,
		"KPIReqJudged":   comp.Total - comp.Bypassed,
		"ReqJudged":      reqJudged,
		"KPIReqKnown":    comp.OK, // the requests tile: a figure only with the access-log feed
		"KPIReqBenign":   comp.Benign,
		"KPIReqNonHuman": rNonHuman,
		// Requests let in on a pass cookie plus the challenges cleared inside the
		// window: a count, not a remainder, so the label means what it says.
		"KPIReqHuman":    rHuman,
		"KPIReqRebound":  rRebound,
		"KPIReqBypassed": comp.Bypassed,
		// The residue, with the things in it named for the popover.
		"KPIReqOther":        rOther,
		"KPIReqPassthrough":  comp.Passthrough,
		"KPIReqObserve":      comp.Observe,
		"KPIReqOtherKnown":   rOtherKnown,
		"KPIReqOtherAbandon": abandon + disabledLeft,
		"KPIReqOtherUnchall": comp.Unchallenged,
		"KPIReqOtherParts":   comp.Parts,
		"KPIReqOtherSkew":    rOtherSkew,
		// CompState is the canonical name of the enabled-segment set; CompSegs
		// the denominator its own headline, bar and legend shares are taken
		// against -- so a card can never show a percentage of one total beside
		// a caption naming another.
		"CompState":        compState,
		"CompSegs":         compSegs,
		"CompDenom":        selDenom,
		"CompPct":          nonHumanPct,
		"KPIReqBlocked":    tileBlocked,
		"KPIUniqueBlocked": uBlocked,
		"KPIUniqueKnown":   uKnown,
		"KPINonHumanPct":   nonHumanPct,
		"KPINonHumanKnown": kpiKnown && comp.OK && comp.Total > 0,
		"KPICurrentBans":   currentBans,
		"OverBlock":        overBlock,
	}
	// One line of now at the top of the day section: the last thirty
	// minutes and the last minute, pointing at the realtime page, which has
	// the strip, the map and the recent detections.
	// When the day's figures were computed: the section's header shows it,
	// since the section redraws only on the operator's button.
	data["DayRenderedTS"] = time.Now().Unix()
	// The window, for the tab bar's mark and for the texts that name it:
	// WinSuffix is "" for the day and "_7d" for the week, the suffix of the
	// overview.*_7d keys the template picks with printf.
	data["WeekView"] = week
	data["WinSuffix"] = ""
	if week {
		data["WinSuffix"] = "_7d"
	}
	// Persist the denominator choice when it arrived as a link click, so the
	// next visit opens on the view the operator picked.  Written only for an
	// explicit ?comp= (never on a plain load) so a bookmarked URL cannot
	// silently repin someone else's session, and Lax/HttpOnly-free because the
	// value is a view preference the template reads back, not a credential.
	if v := r.URL.Query().Get("comp"); v != "" {
		if on, ok := parseCompSegs(v); ok {
			http.SetCookie(w, &http.Cookie{
				Name: compSegCookieName, Value: compSegsParam(on), Path: h.basePath(),
				MaxAge: 365 * 24 * 3600, SameSite: http.SameSiteLaxMode,
				// Secure on the same terms as every other cookie here.  This one
				// is a view preference rather than a credential, so nothing is
				// disclosed by it travelling in the clear -- but an install that
				// is on HTTPS has no reason to emit a cookie that would also go
				// over HTTP, and being the one exception is how a convention
				// stops being one.
				Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
			})
		}
	}
	// Enforcement presets held for upgrade review (empty under the "apply"
	// policy); drives the dashboard banner.  Computed from the live config, not a
	// query, so it reflects the current held state on every load.
	data["UpgradeHeld"] = heldRows(lang, nginxconf.HeldEnforcementPresets(*h.cfg()))
	data["UpgradeVersion"] = h.Version // whose list it is (AdminUpgradeReviewApply)
	if r.URL.Query().Get("upgrade_applied") != "" {
		data["UpgradeApplied"] = true
		data["UpgradeReloadNeeded"] = r.URL.Query().Get("reload") == "1"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	h.addMeToData(r, data)
	if partial == "day" {
		w.Header().Set("Cache-Control", "no-store")
		if err := tmpl.ExecuteTemplate(w, "overview_"+partial, data); err != nil {
			log.Printf("overview %s render: %v", partial, err)
		}
		return
	}
	if err := tmpl.ExecuteTemplate(w, "overview.html", data); err != nil {
		log.Printf("overview render: %v", err)
	}
}

// AITrafficRow: per-tag aggregation for the overview's crawler funnel.
// Total = every request of that crawler tag; Served = the subset that was
// challenged (= did not pass straight through); Passed = Total - Served.
// Category names follow classify.CrawlerTagOrder (12 tags) so the overview
// + stats cards share one taxonomy.
type AITrafficRow struct {
	Category string // one of classify.CrawlerTagOrder
	Total    int
	Served   int
	Passed   int
}

// The crawler card's reads once a site is picked: that site's rows of
// unmask_crawler_site_hourly, sought through its (site, bucket_hour) index,
// so a site's view costs that site's rows and not the install's.  With no
// site picked the card reads the install-wide tables with the statements it
// always had.  Statements of their own so that a test can hold the planner
// to it (crawler_plan_test.go).
const (
	crawlerSiteDetailStmt = `SELECT category, crawler, bucket_hour, total, served FROM unmask_crawler_site_hourly
		 WHERE bucket_hour >= ? AND bucket_hour <= ? AND site = ?`
	crawlerSiteCategoryStmt = `SELECT category, SUM(total), SUM(served) FROM unmask_crawler_site_hourly
		 WHERE bucket_hour >= ? AND bucket_hour <= ? AND site = ? GROUP BY category`
	// The two of aiTrafficPreSplit: the hour the per-site rows begin at, and
	// whether the install-wide table holds a row in the window from before it.
	crawlerSiteFirstHourStmt = `SELECT MIN(bucket_hour) FROM unmask_crawler_site_hourly`
	crawlerDetailBeforeStmt  = `SELECT 1 FROM unmask_crawler_detail_hourly WHERE bucket_hour >= ? AND bucket_hour < ? LIMIT 1`
)

// crawlerWindow is the window the crawler card reads: the range the page put on
// ctx (the statistics page's custom one, and "all"), else the last `minutes`.
// It ends now at the latest.  A range picked by its days ends at the last
// second of the last one, and over the hours of today still to come the
// card's trend line fell to nothing.
func crawlerWindow(ctx context.Context, minutes int) dashboard.Window {
	now := time.Now().Unix()
	if w, ok := dashboard.WindowFrom(ctx); ok {
		w.End = min(w.End, now)
		return w
	}
	return dashboard.Window{Start: now - int64(minutes)*60, End: now}
}

// crawlerSiteFilter is the site the per-site crawler counters are read for:
// the site picker's value, with "" for no selection and for the "default"
// sentinel alike, as the dashboard's queries have it (dashboard.siteCond) --
// both mean every site.
func crawlerSiteFilter(site string) string {
	if site == "default" {
		return ""
	}
	return site
}

// aiTrafficSummary reads the crawler counters by category (fed by the nginx
// access-log pipeline) over the window of crawlerWindow: the page's range, else
// the last `minutes`.
// This is the only source that sees rescued crawlers — they are passed
// straight through and never recorded in unmask_event.
//
// With no site picked it reads unmask_crawler_minute, which is install-wide
// and minute-granular.  With one picked it sums that site's rows of
// unmask_crawler_site_hourly, the only crawler counters that carry a site:
// hour-granular, the window snapped out to the hours that hold its ends as the
// drill-down's is, so a category row and the crawlers under it add up.  The
// host picker does not narrow either (the counters have no host dimension).
//
// nil when the counters could not be read, which is logged: a row of zeros a
// category would say that no crawler came.
func aiTrafficSummary(ctx context.Context, h *Handler, minutes int, site string) []AITrafficRow {
	// Order matches the stats card so the operator's eye doesn't have to
	// re-anchor when switching between views.  Zero-row tags stay visible
	// per the feedback_zero_row_policy.
	byCat := map[string]*AITrafficRow{}
	for _, k := range classify.CrawlerTagOrder {
		byCat[k] = &AITrafficRow{Category: k}
	}
	if h.DB != nil {
		win := crawlerWindow(ctx, minutes)
		stmt := `SELECT category, SUM(total), SUM(served) FROM unmask_crawler_minute
			 WHERE bucket_min >= ? AND bucket_min <= ? GROUP BY category`
		args := []any{win.Start / 60, win.End / 60}
		if site = crawlerSiteFilter(site); site != "" {
			stmt = crawlerSiteCategoryStmt
			args = []any{win.Start / 3600, win.End / 3600, site}
		}
		rows, err := h.DB.QueryContext(ctx, stmt, args...)
		if err != nil {
			log.Printf("aiTrafficSummary: %v", err)
			return nil
		}
		defer rows.Close()
		for rows.Next() {
			var cat string
			var total, served int
			if err := rows.Scan(&cat, &total, &served); err != nil {
				continue
			}
			if r := byCat[cat]; r != nil {
				r.Total = total
				r.Served = served
				r.Passed = total - served
			}
		}
		if err := rows.Err(); err != nil {
			log.Printf("aiTrafficSummary: %v", err)
			return nil
		}
	}
	out := make([]AITrafficRow, 0, len(classify.CrawlerTagOrder))
	for _, k := range classify.CrawlerTagOrder {
		out = append(out, *byCat[k])
	}
	// Sort by Total DESC; ties keep classify.CrawlerTagOrder via stable sort.
	// Zero-row tags fall to the bottom but stay visible (feedback_zero_row_policy).
	sort.SliceStable(out, func(i, j int) bool { return out[i].Total > out[j].Total })
	return out
}

// AICrawlerRow: one individual crawler's traffic within a category, for the
// drill-down popover on the AI/crawler card's "all" tab.  Total = every
// request from that crawler; Served = the subset that was challenged; Passed =
// Total - Served.  Spark is the polyline "points" of a tiny trend sparkline
// (total volume over the window, downsampled), "" when there's nothing to draw.
type AICrawlerRow struct {
	Crawler string
	Total   int
	Served  int
	Passed  int
	Spark   string
	// RangeVerified is true when this crawler's UA-only rescue has been
	// replaced by IP-range verification (its vendor publishes ranges AND every
	// backing preset is enabled) and the operator has not stopped it.  For such
	// a crawler the genuine bot arrives from a published range and passes before
	// it can be served, so Served counts only requests from OUTSIDE the range --
	// i.e. spoofed traffic carrying the crawler's UA.  The card reads it that
	// way.
	RangeVerified bool
}

// aiTrafficDrilldown reads the per-crawler breakdown that backs the card's
// "all"-tab popover, keyed by category (= classify.CrawlerTagOrder).  Source
// is unmask_crawler_detail_hourly -- the same access-log pipeline as
// aiTrafficSummary, resolved one level finer (category -> individual crawler).
//
// It pulls the per-hour rows (not a pre-summed total) so it can also build a
// trend sparkline per crawler: the window's hours are downsampled into ~32
// equal chunks and the per-chunk volume becomes the sparkline.  The chunks are
// label-less (a shape, not dated axes), so they need no operator TZ -- an hour
// is an hour regardless of zone.  Total/Served are the series sums, so the
// popover numbers and the sparkline come from one query.  The window is
// crawlerWindow's, snapped out to the hours that hold its ends, so the totals
// never under-count vs the category row above.  Only crawlers actually seen
// produce rows.  Best-effort.
//
// site is the site picker's.  With none ("" or "default") the rows are the
// install-wide table's, read as they always were: one row per hour and
// crawler, however many sites the install has.  With one picked they are
// that site's rows of unmask_crawler_site_hourly, the same counts kept per
// site, which begin at the release that added that table.
func aiTrafficDrilldown(ctx context.Context, h *Handler, minutes int, site string) map[string][]AICrawlerRow {
	if h.DB == nil {
		return nil
	}
	// Resolve which drill-down crawler names are IP-range verified under the
	// live settings: take the range-verified UA PATTERNS and fold each to the
	// same display name the aggregation keys on.  A crawler in this set has its
	// genuine bots passed by range, so its Served figure is spoofed traffic.
	// One the operator stopped is not in it: the genuine are served too.
	rangeVerifiedNames := map[string]bool{}
	for pat := range nginxconf.PassingFromHome(h.cfg().Nginx) {
		if name := classify.CrawlerNameFromPattern(pat); name != "" && name != "other" {
			rangeVerifiedNames[name] = true
		}
	}
	win := crawlerWindow(ctx, minutes)
	sinceHour, untilHour := win.Start/3600, win.End/3600
	// Downsample the window's hours into ~32 chunks for the sparkline.
	const sparkTarget = 32
	spanHours := untilHour - sinceHour + 1
	if spanHours < 1 {
		spanHours = 1
	}
	chunkHours := (spanHours + sparkTarget - 1) / sparkTarget // ceil
	if chunkHours < 1 {
		chunkHours = 1
	}
	nBuckets := int((spanHours + chunkHours - 1) / chunkHours) // ceil

	stmt := `SELECT category, crawler, bucket_hour, total, served FROM unmask_crawler_detail_hourly
		 WHERE bucket_hour >= ? AND bucket_hour <= ?`
	args := []any{sinceHour, untilHour}
	if site = crawlerSiteFilter(site); site != "" {
		stmt, args = crawlerSiteDetailStmt, append(args, site)
	}
	rows, err := h.DB.QueryContext(ctx, stmt, args...)
	if err != nil {
		log.Printf("aiTrafficDrilldown: %v", err)
		return nil
	}
	defer rows.Close()

	type agg struct {
		total, served int
		series        []int
	}
	byKey := map[[2]string]*agg{} // {category, crawler} -> agg
	for rows.Next() {
		var cat, crawler string
		var bucketHour int64
		var total, served int
		if err := rows.Scan(&cat, &crawler, &bucketHour, &total, &served); err != nil {
			continue
		}
		if total <= 0 {
			continue
		}
		k := [2]string{cat, crawler}
		a := byKey[k]
		if a == nil {
			a = &agg{series: make([]int, nBuckets)}
			byKey[k] = a
		}
		a.total += total
		a.served += served
		if bi := int((bucketHour - sinceHour) / chunkHours); bi >= 0 && bi < nBuckets {
			a.series[bi] += total
		}
	}
	if err := rows.Err(); err != nil {
		log.Printf("aiTrafficDrilldown: %v", err)
		return nil
	}

	byCat := map[string][]AICrawlerRow{}
	for k, a := range byKey {
		byCat[k[0]] = append(byCat[k[0]], AICrawlerRow{
			Crawler: k[1], Total: a.total, Served: a.served, Passed: a.total - a.served,
			Spark:         sparkPoints(a.series),
			RangeVerified: rangeVerifiedNames[k[1]],
		})
	}
	// Per-category: Total DESC, then crawler name ASC for a stable, readable
	// order (map-scan order is otherwise non-deterministic).
	for cat := range byCat {
		list := byCat[cat]
		sort.Slice(list, func(i, j int) bool {
			if list[i].Total != list[j].Total {
				return list[i].Total > list[j].Total
			}
			return list[i].Crawler < list[j].Crawler
		})
	}
	return byCat
}

// aiTrafficPreSplit reports whether a site's view of the crawler card reads a
// window that reaches back to before the counters were kept per site: the
// install-wide table holds rows in the window that are older than the
// per-site table's first hour (any row in the window, while the per-site
// table is still empty).  Those requests were on some site, and which one is
// not recorded: they are in the all-sites figures and in no site's, so for as
// long as the window reaches back to them a site's figures run short of what
// it received, and the card says so.  On a new install the two tables begin
// together and this is never true; on an upgraded one it stops being true
// once the older rows have been pruned.  The window is the drill-down's.
// False with no site picked, and on a read that fails: the note is an aside,
// and the tables it sits under report their own failures.
func aiTrafficPreSplit(ctx context.Context, h *Handler, minutes int, site string) bool {
	if h.DB == nil || crawlerSiteFilter(site) == "" {
		return false
	}
	win := crawlerWindow(ctx, minutes)
	sinceHour, before := win.Start/3600, win.End/3600+1
	var first sql.NullInt64
	if err := h.DB.QueryRowContext(ctx, crawlerSiteFirstHourStmt).Scan(&first); err != nil {
		return false
	}
	if first.Valid {
		before = min(before, first.Int64)
	}
	if before <= sinceHour {
		return false // the per-site rows begin before the window does
	}
	var one int
	return h.DB.QueryRowContext(ctx, crawlerDetailBeforeStmt, sinceHour, before).Scan(&one) == nil
}

// sparkPoints renders a series of per-chunk counts as the "points" attribute of
// an SVG <polyline> in a 64x16 box (1px inset so the stroke stays inside).  The
// y-axis is anchored at 0 and scaled to the series max, so a crawler that ramped
// from nothing reads as a clear rise.  Returns "" when there's nothing to draw
// (fewer than 2 points, or all-zero).
func sparkPoints(series []int) string {
	n := len(series)
	if n < 2 {
		return ""
	}
	max := 0
	for _, v := range series {
		if v > max {
			max = v
		}
	}
	if max <= 0 {
		return ""
	}
	const w, h, pad = 64.0, 16.0, 1.0
	uw, uh := w-2*pad, h-2*pad
	var b strings.Builder
	for i, v := range series {
		x := pad + float64(i)/float64(n-1)*uw
		y := pad + (1-float64(v)/float64(max))*uh
		if i > 0 {
			b.WriteByte(' ')
		}
		fmt.Fprintf(&b, "%.1f,%.1f", x, y)
	}
	return b.String()
}

// sqlPlaceholders is the "?,?,...,?" list for n bound values.  A loop rather
// than strings.Repeat on the count: the count of the host filter comes from
// the request, and gosec's taint analysis (G701) takes a query text that a
// request-derived number reached, even through strings.Repeat, for text the
// request wrote -- the values are bound, the text is only as long as the
// list.  Built this way the text is constants to the analysis.
func sqlPlaceholders(n int) string {
	ph := ""
	for i := 0; i < n; i++ {
		if i > 0 {
			ph += ","
		}
		ph += "?"
	}
	return ph
}

// countEvents: count of unmask_event rows in the last `minutes`.  Empty phase
// means all rows.  Non-empty hosts narrows via IN (...) for multi-host filtering.
// An error is logged here, and returned: the count is not known then, not 0.
// countUnruledPoW: events of one phase that reached an ORDINARY visitor -- the
// transparent proof-of-work, fired by nothing in particular.
//
// The abandon rate answers "is the challenge too heavy for real people", and
// counting every abandon answers a different question badly.  A client the
// operator deliberately targeted -- a UA rule, a JA4 bot verdict, a header
// mismatch -- being shown a CAPTCHA and walking away is the configuration
// working, not a visitor lost.  Observed on a production node over a day:
// all but a handful of abandons carried force_reason=ua_target at
// captcha_only, so the tile read near-total abandonment while ordinary
// visitors walked away a few dozen times.  Red, and about nothing the
// operator would want to act on.
//
// Switching to the `abandon` beacon alone does not fix it: the residential
// browser farm sends the beacon faithfully, so that reading was still 83.6%.
// The split that works is the reason the challenge fired, which both the load
// and abandon payloads already carry.
//
// force_reason is absent or "none" for a challenge no rule forced, and the
// chain has to be pow_only -- a CAPTCHA is only ever shown to a client
// something already found suspicious, so an abandon there is not evidence
// about ordinary visitors either.
func countUnruledPoW(ctx context.Context, h *Handler, minutes int, phase, site string, hosts []string) (int, error) {
	// The hourly rollup answers this in ~24 rows.  It declines when a site or
	// host filter is on (the rollup is install-wide) or when the aggregator
	// has not finished its first pass, and the scan below then runs -- that
	// scan is the definition of the number, this is only where it is read.
	if n, ok := dashboard.UnruledPoWCount(ctx, h.DB, phase, site, hosts, minutes/60); ok {
		return n, nil
	}
	reasonExpr := `json_extract(payload_json, '$.force_reason')`
	modeExpr := `json_extract(payload_json, '$.chmode')`
	if h.DB.Driver != "sqlite" {
		reasonExpr = `JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$.force_reason'))`
		modeExpr = `JSON_UNQUOTE(JSON_EXTRACT(payload_json, '$.chmode'))`
	}
	stmt := `SELECT COUNT(*) FROM unmask_event WHERE date_created > ` + h.DB.NowMinusMinutes(minutes) +
		` AND phase = ?` +
		` AND (` + reasonExpr + ` IS NULL OR ` + reasonExpr + ` IN ('', 'none'))` +
		` AND ` + modeExpr + ` = 'pow_only'`
	args := []any{phase}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	hostCond, hostArgs := events.HostFilter(hosts)
	stmt, args = stmt+hostCond, append(args, hostArgs...)
	var n int
	if err := h.DB.QueryRowContext(ctx, stmt, args...).Scan(&n); err != nil { //nolint:gosec // the hosts are bound, hostCond is placeholders
		log.Printf("countUnruledPoW (phase=%q): %v", phase, err)
		return 0, err
	}
	return n, nil
}

func countEvents(ctx context.Context, h *Handler, minutes int, phase, site string, hosts []string) (int, error) {
	if phase != "" {
		if n, ok := dashboard.PhaseCount(ctx, h.DB, []string{phase}, site, hosts, minutes/60); ok {
			return n, nil
		}
	}
	stmt := `SELECT COUNT(*) FROM unmask_event WHERE date_created > ` + h.DB.NowMinusMinutes(minutes)
	args := []any{}
	if phase != "" {
		stmt += " AND phase = ?"
		args = append(args, phase)
	}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	hostCond, hostArgs := events.HostFilter(hosts)
	stmt, args = stmt+hostCond, append(args, hostArgs...)
	row := h.DB.QueryRowContext(ctx, stmt, args...) //nolint:gosec // the hosts are bound, hostCond is placeholders
	var n int
	if err := row.Scan(&n); err != nil {
		log.Printf("countEvents (phase=%q): %v", phase, err)
		return 0, err
	}
	return n, nil
}

// countEventsPhases: like countEvents but matches any of several phases
// (phase IN (...)).  Used for the "passed" KPIs, which span multiple terminal
// bv_* phases.
func countEventsPhases(ctx context.Context, h *Handler, minutes int, phases []string, site string, hosts []string) (int, error) {
	if n, ok := dashboard.PhaseCount(ctx, h.DB, phases, site, hosts, minutes/60); ok {
		return n, nil
	}
	stmt := `SELECT COUNT(*) FROM unmask_event WHERE date_created > ` + h.DB.NowMinusMinutes(minutes)
	args := []any{}
	if len(phases) > 0 {
		ph := sqlPlaceholders(len(phases))
		stmt += " AND phase IN (" + ph + ")"
		for _, p := range phases {
			args = append(args, p)
		}
	}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	hostCond, hostArgs := events.HostFilter(hosts)
	stmt, args = stmt+hostCond, append(args, hostArgs...)
	row := h.DB.QueryRowContext(ctx, stmt, args...) //nolint:gosec // the hosts are bound, hostCond is placeholders
	var n int
	if err := row.Scan(&n); err != nil {
		log.Printf("countEventsPhases (%v): %v", phases, err)
		return 0, err
	}
	return n, nil
}

// parseHostFilter: normalize the URL "host" query values as a multi-select.
// Accepts both "host=a&host=b" and "host=a,b".  TrimSpace + drop empties.
func parseHostFilter(raws []string) []string {
	var out []string
	for _, raw := range raws {
		for _, part := range strings.Split(raw, ",") {
			if v := strings.TrimSpace(part); v != "" {
				out = append(out, v)
			}
		}
	}
	return out
}

// resolveHostFilter: resolve the global scope of the host filter.  Precedence:
//  1. unmask_hosts cookie (= written by the shared host_picker.  comma-separated.  empty = all hosts)
//  2. ?host= query param (= deep link.  Only when the cookie is unset)
//
// The host picker uses a cookie like the TZ / language pickers, so the
// selection is preserved across navigation (= one view scope shared by every admin page).
func resolveHostFilter(r *http.Request) []string {
	if c, err := r.Cookie("unmask_hosts"); err == nil {
		if v := decodeCookieValue(c.Value); strings.TrimSpace(v) != "" {
			return parseHostFilter([]string{v})
		}
	}
	return parseHostFilter(r.URL.Query()["host"])
}

// siteFilterRE: a site filter value is a hostname-ish token.  Validate at the
// source (defense in depth) so a hostile unmask_site cookie / ?site= can never
// reach a SQL sink even if one forgets siteCond (= the 2026-06 SQLi via three
// dashboard queries that hand-rolled `site = '<raw>'`).
var siteFilterRE = regexp.MustCompile(`^[a-z0-9.:_-]+$`)

func sanitizeSiteFilter(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || !siteFilterRE.MatchString(v) {
		return ""
	}
	return v
}

// resolveSiteFilter: resolve the single-select site filter shared by every
// admin page.  Precedence mirrors resolveHostFilter: the unmask_site cookie
// (written by the site_picker), then the ?site= query param.  "" = all sites.
func resolveSiteFilter(r *http.Request) string {
	if c, err := r.Cookie("unmask_site"); err == nil {
		if v := sanitizeSiteFilter(decodeCookieValue(c.Value)); v != "" {
			return v
		}
	}
	return sanitizeSiteFilter(r.URL.Query().Get("site"))
}

// trafficUnique: unique-client figures over the last <minutes>, merged from
// the unmask_traffic_hll HLL sketches written by the nginx-log pipeline.
//
//	total   = distinct client IPs across all traffic
//	blocked = distinct IPs that were challenged or stopped, and never let in
//	          on a pass cookie  (= est(ipc ∪ ipp) − est(ipp))
//
// The overview's non-human tile counts requests (dashboard.TrafficRequests);
// this stays for the hero's "from an estimated N distinct clients", which is
// the one place a distinct count is the thing being asked for.
//
//	known   = false when there is no sketch data at all (= the access-log
//	          feed is off, or the feature was just deployed) → caller shows "—"
//
// Best-effort: on a query error returns known=false.
func trafficUnique(ctx context.Context, h *Handler, minutes int, site string) (total, blocked int, known bool) {
	// Default (all-sites) view: read the install-wide rollups instead of scanning
	// every site's per-minute sketches (the ~8-12k-sketch fan-out).  A site-scoped
	// view has no fan-out, so it reads the per-minute table directly below.
	if site == "" {
		t, b, ok, err := dashboard.TrafficUniqueAgg(ctx, h.DB, minutes)
		if err != nil {
			log.Printf("trafficUnique agg: %v", err)
			return 0, 0, false
		}
		return t, b, ok
	}
	cutoff := time.Now().Unix()/60 - int64(minutes)
	stmt := `SELECT kind, sketch FROM unmask_traffic_hll WHERE bucket_min >= ?`
	args := []any{cutoff}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	rows, err := h.DB.QueryContext(ctx, stmt, args...)
	if err != nil {
		log.Printf("trafficUnique: %v", err)
		return 0, 0, false
	}
	defer rows.Close()
	merged := map[string]*hll.Sketch{} // kind -> window-merged sketch
	for rows.Next() {
		var kind string
		var blob []byte
		if err := rows.Scan(&kind, &blob); err != nil {
			log.Printf("trafficUnique scan: %v", err)
			return 0, 0, false
		}
		s := merged[kind]
		if s == nil {
			s = &hll.Sketch{}
			merged[kind] = s
		}
		s.Merge(hll.Load(blob))
	}
	if err := rows.Err(); err != nil {
		log.Printf("trafficUnique rows: %v", err)
		return 0, 0, false
	}
	ipAll := merged["ip"]
	if ipAll == nil {
		return 0, 0, false // no sketch data
	}
	total = ipAll.Estimate()
	if ipChal := merged["ipc"]; ipChal != nil {
		// blocked = challenged minus those that ever passed.  HLL has no
		// subtraction, so est(ipc \ ipp) = est(ipc ∪ ipp) − est(ipp).
		union := &hll.Sketch{}
		union.Merge(ipChal)
		passEst := 0
		if ipPass := merged["ipp"]; ipPass != nil {
			union.Merge(ipPass)
			passEst = ipPass.Estimate()
		}
		blocked = union.Estimate() - passEst
		if blocked < 0 {
			blocked = 0
		}
	}
	return total, blocked, true
}

// Traffic-composition denominator, persisted per operator.
//
//	compScopeJudged — minus the requests a bypass rule exempted, i.e. the
//	                  traffic unmask actually evaluated.  The default since
//	                  0.1.52: the card is titled after what unmask judged,
//	                  and the bypassed requests diluted its share with
//	                  traffic unmask never looked at.  (Until then the
//	                  default was "all", kept because changing what a daily
//	                  number means without being asked is its own bug; the
//	                  operator asked.)
//	compScopeAll    — every request the access log saw, the bypassed ones too
const (
	compScopeAll      = "all"
	compScopeJudged   = "judged"
	compSegCookieName = "unmask_comp_seg"
	compSegBenign     = "benign"
	compSegBad        = "bad"
	compSegBypass     = "bypass"
	compSegHuman      = "human"
	compSegOther      = "other"
)

// compSegDef: one legend segment as the state model sees it -- its canonical
// key, its request count, and whether it sits on the non-human side of the
// headline figure.
type compSegDef struct {
	key      string
	count    int
	nonHuman bool
}

// compSegOrder is the canonical rendering and serialisation order.
var compSegOrder = []string{compSegBenign, compSegBad, compSegBypass, compSegHuman, compSegOther}

// compSegsParam names an enabled-set: the two presets keep their historical
// names ("all", "judged") so bookmarks and the preset links stay readable, and
// anything else serialises as the enabled keys in canonical order.  Empty set
// -> "" (the caller treats that as "not a state").
func compSegsParam(on map[string]bool) string {
	n := 0
	for _, k := range compSegOrder {
		if on[k] {
			n++
		}
	}
	if n == 0 {
		return ""
	}
	if n == len(compSegOrder) {
		return compScopeAll
	}
	if n == len(compSegOrder)-1 && !on[compSegBypass] {
		return compScopeJudged
	}
	// Joined with "-": unreserved in URLs, so the ?comp= link and the cookie
	// carry the state name literally instead of as %2c soup.
	out := ""
	for _, k := range compSegOrder {
		if on[k] {
			if out != "" {
				out += "-"
			}
			out += k
		}
	}
	return out
}

// parseCompSegs reads a state name back.  Unknown tokens are dropped rather
// than erroring -- this selects a view, and a malformed value is not worth a
// broken page; a value with nothing recognisable in it reports !ok so the
// caller can fall back to the default.
func parseCompSegs(v string) (map[string]bool, bool) {
	on := make(map[string]bool, len(compSegOrder))
	switch v {
	case compScopeAll:
		for _, k := range compSegOrder {
			on[k] = true
		}
		return on, true
	case compScopeJudged:
		for _, k := range compSegOrder {
			on[k] = k != compSegBypass
		}
		return on, true
	}
	valid := map[string]bool{}
	for _, k := range compSegOrder {
		valid[k] = true
	}
	any := false
	for _, tok := range strings.FieldsFunc(v, func(r rune) bool { return r == '-' || r == ',' }) {
		tok = strings.TrimSpace(tok)
		if valid[tok] {
			on[tok] = true
			any = true
		}
	}
	return on, any
}

// resolveCompSegs reads the operator's saved segment selection.  The query
// parameter is how the toggle links switch; the cookie is what makes the
// choice stick.  Query wins so a link works on the first click, before the
// cookie it sets has been read back.
func resolveCompSegs(r *http.Request) map[string]bool {
	if r != nil {
		if on, ok := parseCompSegs(r.URL.Query().Get("comp")); ok {
			return on
		}
		if c, err := r.Cookie(compSegCookieName); err == nil && c != nil {
			if on, ok := parseCompSegs(decodeCookieValue(c.Value)); ok {
				return on
			}
		}
	}
	on, _ := parseCompSegs(compScopeJudged)
	return on
}

// overviewReasonOrder is every reason a serve is recorded under, in the order
// the detections-by-reason card lists them when counts tie (and zeros, which
// collapse behind the table's toggle): the challenge axes, the deny axes, the
// site's default posture, then the operator's own test pages.  A reason the
// daemon writes that is not here still gets a row, under its raw value.
var overviewReasonOrder = []string{
	"ja4_bot", "ua_target", "custom_rule", "protected", "honeypot", "banned", "community_bans",
	"ua_tls", "header", "stale", "asn", "geo", "cloud_herd", "rate_limit", "reuse_limit",
	"ua_deny", "ja4_deny", "asn_deny", "geo_deny", "community_deny", "honeypot_deny", "posture_deny", "stale_deny", "axis_deny",
	"none", "test",
}

// overviewReasonSettings is where each reason is set: the settings tab that
// decides when a visitor is sent to a challenge or a deny page for it, and
// the card inside it where the tab holds several unrelated ones.  "banned"
// opens the ban list instead, since a ban is lifted there.  axis_deny (an
// axis the daemon could not name) and unknown have nowhere to point.  Paths
// are under <base>/admin/; name is the i18n key of the destination's title.
var overviewReasonSettings = map[string]struct{ path, name string }{
	"ja4_bot":        {"settings/ja4-verdicts/", "settings.tab.ja4_verdicts"},
	"ja4_deny":       {"settings/ja4-verdicts/", "settings.tab.ja4_verdicts"},
	"ua_target":      {"settings/ua-filter/", "settings.tab.ua_filter"},
	"ua_deny":        {"settings/ua-filter/", "settings.tab.ua_filter"},
	"header":         {"settings/ua-filter/#ua-header", "settings.tab.ua_filter"},
	"ua_tls":         {"settings/ua-filter/#ua-tls", "settings.tab.ua_filter"},
	"stale":          {"settings/ua-filter/#ua-stale", "settings.tab.ua_filter"},
	"stale_deny":     {"settings/ua-filter/#ua-stale", "settings.tab.ua_filter"},
	"custom_rule":    {"settings/custom-rules/", "settings.tab.custom_rules"},
	"protected":      {"settings/protected/", "settings.tab.protected"},
	"honeypot":       {"settings/honeypot/", "settings.tab.honeypot"},
	"honeypot_deny":  {"settings/honeypot/", "settings.tab.honeypot"},
	"banned":         {"bans/", "nav.bans"},
	"community_bans": {"settings/community-bans/", "settings.tab.community_bans"},
	"community_deny": {"settings/community-bans/", "settings.tab.community_bans"},
	"asn":            {"settings/asn/", "settings.tab.asn"},
	"asn_deny":       {"settings/asn/", "settings.tab.asn"},
	"cloud_herd":     {"settings/asn/#cloud-herd", "settings.tab.asn"},
	"geo":            {"settings/geo/", "settings.tab.geo"},
	"geo_deny":       {"settings/geo/", "settings.tab.geo"},
	"rate_limit":     {"settings/rate-limit/", "settings.tab.rate_limit"},
	"reuse_limit":    {"settings/rate-limit/#rl-reuse-h", "settings.tab.rate_limit"},
	"none":           {"settings/global/", "settings.tab.global"},
	"posture_deny":   {"settings/global/", "settings.tab.global"},
	"test":           {"settings/challenge/#ch-test-pages", "settings.tab.challenge"},
}

// reasonRow is one row of the detections-by-reason card.
type reasonRow struct {
	Reason string
	Label  string
	Count  int
	Pct    float64
	// Hunt opens bot hunt on this reason over the card's window; "" for "unknown",
	// which no filter can select (the events carry no reason at all).
	Hunt string
	// Settings opens where the reason is set (overviewReasonSettings), and
	// SettingsName is that page's title for the link's accessible name;
	// both "" where there is nowhere to point.
	Settings     string
	SettingsName string
}

// overviewReasonRows orders the counts for the card: by count, then in
// overviewReasonOrder, with every known reason present (zero included) and
// any other reason appended.  The share is of the card's own total.  hunt is
// bot hunt over the window that was counted.
func overviewReasonRows(lang i18n.Lang, base, hunt string, counts map[string]int) ([]reasonRow, int) {
	rank := make(map[string]int, len(overviewReasonOrder))
	for i, r := range overviewReasonOrder {
		rank[r] = i
	}
	keys := append([]string(nil), overviewReasonOrder...)
	for k := range counts {
		if _, ok := rank[k]; !ok {
			rank[k] = len(rank)
			keys = append(keys, k)
		}
	}
	total := 0
	for _, n := range counts {
		total += n
	}
	rows := make([]reasonRow, 0, len(keys))
	for _, k := range keys {
		row := reasonRow{Reason: k, Label: reasonLabel(lang, k), Count: counts[k]}
		if total > 0 {
			row.Pct = float64(row.Count) * 100 / float64(total)
		}
		if k != "unknown" {
			row.Hunt = hunt + "&force_reason=" + url.QueryEscape(k)
		}
		if s, ok := overviewReasonSettings[k]; ok {
			row.Settings = base + "/admin/" + s.path
			row.SettingsName = i18n.T(lang, s.name)
		}
		rows = append(rows, row)
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rank[rows[i].Reason] < rank[rows[j].Reason]
	})
	return rows, total
}

// reasonLabel names a challenge or deny reason the way the dashboard's reasons
// card does; a reason with no wording of its own shows as its key.
func reasonLabel(lang i18n.Lang, k string) string {
	key := "overview.reason." + k
	if label := i18n.T(lang, key); label != key {
		return label
	}
	return k
}

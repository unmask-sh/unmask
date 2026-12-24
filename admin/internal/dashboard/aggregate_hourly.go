package dashboard

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/classify"
	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
)

// hourlyReady is set once AggregateHourly has completed a full pass in this
// process. Until then Funnel scans raw events, so a fresh start / restart —
// whose first pass backfills the whole retained history (~10s) — never serves
// a half-filled aggregate.
var hourlyReady atomic.Bool

// DefinedSitesFn, when set, returns the operator-declared sites (Settings.Sites
// .ActiveDefined in "defined" mode) that get per-site funnel aggregates.  The
// daemon wires it to the live settings snapshot; tests and the default (nil)
// leave it unset, so no per-site funnel twins are written -- a site-filtered
// funnel then scans raw events exactly as before.  Read once per aggregation
// chunk so a settings change takes effect on the next pass (no backfill: the
// twins accumulate from when a site is declared).
var DefinedSitesFn func() map[string]bool

// unmask_aggregate_hourly bucket_kind values (plain counts). See migration
// 0006. Initially only the funnel + per-country serve count rolled up here;
// the original commit dismissed captcha-force / flags as "dominated by
// per-bucket distinct-IP work that aggregating would not speed up."  That
// predates the 0007 HLL machinery — once sketches are hour-bucketable, the
// distinct-IP argument no longer holds, and we add per-reason count + HLL
// for CaptchaForceBreakdown below (= hkCaptchaForce / hkCaptchaForceIP).
const (
	hkFunnel       = "fnl" // key '<vid>|<verdict>|<phase>'
	hkForceFunnel  = "frf" // key '<force_reason>|<phase>'  force_reason in (header,asn,geo) -- the by-axis funnel twin of hkFunnel
	hkLoadF0       = "lf0" // key '<vid>|<verdict>'   phase=load, flags=0
	hkServeRL      = "srl" // key '<vid>|<verdict>'   phase=serve, payload rl=1
	hkCountry      = "cc"  // key '<country>'         phase=serve
	hkSiteAll      = "sa"  // key '<site>'            all phases (Sites total events)
	hkSiteServe    = "ss"  // key '<site>'            phase=serve (Sites serve count)
	hkSiteBV       = "sb"  // key '<site>'            phase starts with 'bv_' (Sites passed count)
	hkServeKind    = "svk" // key '<classifyCategory>' phase=serve, payload rl != 1 (DailyServeByKind stack count)
	hkCaptchaForce = "cf"  // key '<force_reason>'    phase=load (CaptchaForceBreakdown count)
	hkFlags        = "fl"  // key '<flags>' (decimal) phase=load (FlagsDistribution count)
	// hkPhase / hkUnruledPoW exist for the landing page, which until now
	// counted its 24h KPIs by scanning raw unmask_event on every load -- the
	// one dashboard left doing that after the stats page moved to this table.
	// On a node whose database outgrew its page cache (a multi-GB database on a
	// host with less RAM than that) the scan cost 20s cold and made the page look
	// hung.  Nothing about the numbers changes; only where they are read from.
	//
	// hkPhase is deliberately its own kind rather than a sum over hkFunnel's
	// '<vid>|<verdict>|<phase>' keys: that sum is right only while every event
	// carries a verdict row, and a KPI that quietly drifts when a verdict is
	// renamed or merged is worse than one extra counter per hour.
	hkPhase = "ph" // key '<phase>'  every event, by phase (landing-page KPI counts)
	// hkUnruledPoW: the abandon rate's two halves -- visitors who reached the
	// transparent proof-of-work without a rule pointing at them.  Same filter
	// as countUnruledPoW: no force_reason, chain pow_only.  Keyed by phase so
	// 'load' and 'abandon' share one kind.
	hkUnruledPoW = "upw" // key '<phase>'  phase in (load, abandon), no force_reason, chmode=pow_only
	// hkDisabledAnswer: the passes, and the abandons hkUnruledPoW counts, on
	// the hosts that are disabled (Settings > Sites).  No other kind here
	// counts those hosts, but the access log's counters do, having no host to
	// tell them by: whoever takes the answers off the log's challenges takes
	// these off as well (DisabledHostAnswers).
	hkDisabledAnswer = "dha" // key '<phase>'  phase a pass or 'abandon', disabled hosts only
	// hkServeReason: every phase=serve event (a challenge page or a deny page),
	// by the reason that sent the visitor there -- the landing page's
	// detections-by-reason card (ServeReasons).  Its keys sum to hkPhase's
	// 'serve' over any hour folded since the kind existed, which is how the
	// read side tells a complete window from one that reaches back past it.
	hkServeReason = "svr"  // key '<force_reason>'  phase=serve, every event
	hkAITag       = "ait"  // key '<crawler-tag>'     phase=serve, payload rl != 1 (AI traffic breakdown count, install-wide)
	hkAITagSite   = "aits" // key '<site>|<crawler-tag>' phase=serve, payload rl != 1 (AI traffic per-site)
	// Per-site funnel twins, written ONLY for operator-declared sites
	// (Settings.Sites.ActiveDefined in "defined" mode; resolved via DefinedSitesFn).
	// They let a site-filtered funnel read the fixed 32-day aggregate instead of
	// scanning raw unmask_event (which is bounded by events_retention).  The
	// generic per-site funnel was left to raw scans precisely because an
	// unbounded observed-host set would blow up key cardinality here; gating on
	// the operator's declared list keeps it bounded.
	hkFunnelSite      = "fnls" // key '<site>|<vid>|<verdict>|<phase>'  per-site twin of hkFunnel
	hkLoadF0Site      = "lf0s" // key '<site>|<vid>|<verdict>'          phase=load flags=0 (per-site stealth)
	hkServeRLSite     = "srls" // key '<site>|<vid>|<verdict>'          phase=serve rl=1 (per-site ServeRL)
	hkForceFunnelSite = "frfs" // key '<site>|<force_reason>|<phase>'   per-site twin of hkForceFunnel
	// hkCookiePass is NOT written by AggregateHourly (which reads unmask_event);
	// it is folded from the nginx-log unmask_cookie_minute table by
	// RollupInstallWideHourly on its own cursor. key '<cookie kind>'
	// (total/captcha/pow/challenge_served), summed across sites, so DailyPassByDay's
	// default (unfiltered) view reads ~720 hourly rows instead of the per-minute,
	// per-site fan-out. Disjoint bucket_kind + separate cursor => no conflict with
	// AggregateHourly's "single writer" of the hk* count kinds above.
	hkCookiePass = "ckph" // key '<cookie kind>' install-wide hourly pass counts (DailyPassByDay source)
	// hkCountryPass mirrors hkCookiePass with a country dimension: folded from the
	// (already-hourly, per-site) unmask_traffic_country_hourly table by
	// RollupInstallWideCountry, summed across sites. key '<country>|<cookie kind>'
	// so DailyPassByCountry's default (unfiltered) view reads install-wide hourly
	// rows instead of the per-site country fan-out.
	hkCountryPass = "ccph" // key '<country>|<cookie kind>' install-wide hourly per-country pass counts (DailyPassByCountry source)
	// hkRateLimitFunnel is the Funnel card's rate_limit row pre-aggregated per
	// hour by RollupRateLimitFunnel, so funnelAgg reads ~counts instead of the
	// per-IP self-join raw scan of unmask_event on every load. keys:
	//   'p:<phase>'   = count of that phase's events for rate-limited IPs
	//   's:<verdict>' = count of phase=load, flags=0 events per verdict (stealth)
	// Correlation is hour-local (an IP is "rate-limited" for hour H if it had an
	// rl=1 serve in [H_start-10min, H_end)), which differs from the old
	// window-global set only for an IP rate-limited early then active later
	// without re-triggering — arguably not rate-limit behaviour anyway.
	hkRateLimitFunnel = "rlf" // key 'p:<phase>' / 's:<verdict>' hourly rate-limit funnel counts (Funnel rate_limit row source)
)

// unmask_aggregate_hll bucket_kind values (HLL sketches). See migration 0007.
const (
	hkVerdictIP         = "vdip"   // hourly bucket, key '<verdict>'  distinct IP, all phases
	hkCountryIP         = "ccip"   // daily  bucket, key '<country>'  distinct IP, phase=serve
	hkSiteIP            = "siip"   // hourly bucket, key '<site>'     distinct IP, all phases
	hkServeIP           = "svip"   // hourly bucket, key ''           distinct IP, phase=serve / payload rl != 1
	hkLoadVerdictIP     = "lvip"   // hourly bucket, key '<verdict>'  distinct IP, phase=load (Funnel)
	hkCaptchaForceIP    = "cfip"   // hourly bucket, key '<force_reason>' distinct IP, phase=load (CaptchaForceBreakdown)
	hkFlagsIP           = "flip"   // hourly bucket, key '<flags>' (decimal) distinct IP, phase=load (FlagsDistribution)
	hkAITagIP           = "atip"   // hourly bucket, key '<crawler-tag>' distinct IP, phase=serve / rl != 1 (AI traffic)
	hkAITagSiteIP       = "atsip"  // hourly bucket, key '<site>|<crawler-tag>' distinct IP, phase=serve / rl != 1 (per-site)
	hkLoadVerdictIPSite = "lvips"  // hourly bucket, key '<site>|<verdict>' distinct IP, phase=load (per-site Funnel; declared sites only)
	hkTrafficIP         = "tip"    // hourly bucket, key '<site>' distinct IP, ALL traffic — rolled up from unmask_traffic_hll(kind='ip') per-minute rows by RollupTrafficHLL (DailyUniqueIPs per-site view)
	hkTrafficIPAll      = "tipall" // hourly bucket, key '' — union of every site's tip sketch for the hour, folded by RollupInstallWideHourly (DailyUniqueIPs default/unfiltered view; avoids the ~300-site read fan-out)
	// hkTrafficBlockedAll: install-wide hourly union of the nginx-log
	// unmask_traffic_hll 'ipc' (challenged) and 'ipp' (passed) sketches, keyed by
	// that kind ('ipc'/'ipp'), folded by RollupInstallWideBlocked.  Feeds the
	// overview's non-human-% card (blocked = est(ipc∪ipp)−est(ipp)) so its
	// default view merges ~48 hourly sketches instead of the ~8k per-site rows.
	// ('ip'/total reuses hkTrafficIPAll key='' — no need to re-roll it here.)
	hkTrafficBlockedAll = "tblkall" // hourly bucket, key '<ipc|ipp>' install-wide distinct-IP sketch (overview non-human-% source)
)

// The entry behind a force reason -- the rule, preset, country, verdict
// that fired (payload force_rule): CaptchaForceRules breaks each reason's
// row on the stats card down by it.  Keyed '<force_reason>|<entry>'; a
// load beacon carries the entry only when the serve named one, and the
// beacon handler keeps only what it can vouch for, so the key space is the
// settings'.
const (
	hkCaptchaForceRule   = "cfr"   // hourly bucket, key '<force_reason>|<entry>' count, phase=load
	hkCaptchaForceRuleIP = "cfrip" // hourly bucket, key '<force_reason>|<entry>' distinct IP, the same rows
)

const (
	hourlyState = "hourly" // unmask_aggregate_state.name for this aggregator
	hourlyBatch = 20000    // unmask_event rows per backfill chunk / tx
	hourlyKeep  = 32       // days of buckets to retain (covers the 30d range)
	// cookieIPPowKeepDays: PoW rows in unmask_cookie_ip_minute expire ahead of
	// the shared window.  A PoW _bv lives 7 days by default, so a longer window
	// stops measuring one cookie's reuse and starts summing cookie generations;
	// 15 days covers two full lifetimes.  See PruneHourly for the volume side.
	cookieIPPowKeepDays = 15
	// letKeepDays: what the site answered without a challenge -- the counts
	// by ground (unmask_let_hourly) and the addresses behind them
	// (unmask_let_ip_hourly).  The page reads a week at most; a day more
	// covers the week's first hour until the prune that follows it.  The
	// counts go with the addresses, not with the 32-day window of the other
	// hourly tables: a row an hour for every site, ground and detail, each
	// with a 1 KiB sketch, is the widest of them on an install with many
	// sites, and nothing reads it past the week.
	letKeepDays = 8
	// aiKeepDays: what AI crawlers read and whom AI services sent
	// (unmask_ai_read_hourly, unmask_ai_page_daily, unmask_ai_visit_hourly).
	// The page's longest range is 90 days of its reader's calendar, and its
	// first one holds 30 days against the 30 before them; the days more are
	// for a time zone's edge and the hour between two prunes.
	aiKeepDays = 93
)

// hourColExpr formats a datetime column to a 'YYYY-MM-DD HH' bucket string.
// All timestamps are UTC by construction (sqlite stores date_created via
// datetime('now'); MariaDB's session time_zone is pinned to '+00:00' in
// db.Open), so the stored bucket is the UTC hour.  The operator's cookie TZ
// is then applied by the read-side query layer via *time.Location.
func hourColExpr(d *db.DB, col string) string {
	if d.Driver == db.DriverSQLite {
		return "strftime('%Y-%m-%d %H', " + col + ")"
	}
	return "DATE_FORMAT(" + col + ", '%Y-%m-%d %H')"
}

// dayAgoExpr is SQL for the 'YYYY-MM-DD HH' bucket n days before now.
func dayAgoExpr(d *db.DB, n int) string {
	if d.Driver == db.DriverSQLite {
		return fmt.Sprintf("strftime('%%Y-%%m-%%d %%H', 'now', '-%d days')", n)
	}
	return fmt.Sprintf("DATE_FORMAT(NOW() - INTERVAL %d DAY, '%%Y-%%m-%%d %%H')", n)
}

type hourlyKey struct{ hour, kind, key string }
type hllKey struct{ bucket, kind, key string }

// aggBatch is one chunk's worth of accumulated aggregation: plain counts and
// HLL sketches, both keyed by bucket.
type aggBatch struct {
	counts   map[hourlyKey]int64
	sketches map[hllKey]*hll
}

func newAggBatch() *aggBatch {
	return &aggBatch{counts: map[hourlyKey]int64{}, sketches: map[hllKey]*hll{}}
}

func (b *aggBatch) sketch(k hllKey) *hll {
	s := b.sketches[k]
	if s == nil {
		s = &hll{}
		b.sketches[k] = s
	}
	return s
}

// bucketKeyWidth is the width of bucket_key in the two rollup tables, in
// characters (migration 0055; 128 before it).  Every key but one is made of
// names the daemon bounds -- a site, a verdict, a phase, a reason.
// '<force_reason>|<entry>' carries an entry of the settings (an operator's
// own UA pattern, a trap's title, a protected path): the beacon keeps up to
// 200 characters of one, and a row written by other means may hold more.
const bucketKeyWidth = 255

// fitKeys cuts every key of the batch to bucketKeyWidth.  MariaDB refuses a
// value longer than its column and rolls the chunk's transaction back, the
// cursor with it, so one key too long made every later pass fold the same
// chunk into the same error.  On both drivers, so that a rollup holds the
// same keys on either.  Keys that become one are added up (counts) or
// merged (sketches).
func (b *aggBatch) fitKeys() {
	for k, c := range b.counts {
		if fk := db.FitColumn(k.key, bucketKeyWidth); fk != k.key {
			delete(b.counts, k)
			b.counts[hourlyKey{k.hour, k.kind, fk}] += c
		}
	}
	for k, s := range b.sketches {
		if fk := db.FitColumn(k.key, bucketKeyWidth); fk != k.key {
			delete(b.sketches, k)
			b.sketch(hllKey{k.bucket, k.kind, fk}).merge(s)
		}
	}
}

// AggregateHourly incrementally rolls new unmask_event rows into
// unmask_aggregate_hourly + unmask_aggregate_hll. It is the single writer of
// those tables (counts accumulate, sketches merge), driven by the admin's 60s
// ticker plus a startup run. Each call processes only rows past
// unmask_aggregate_state name='hourly'.last_id, so the first call after
// install backfills the retained history and later calls are cheap. A rebuild
// = delete that state row and truncate the tables; the next call backfills
// from id 0. gip may be nil (no IP-geo configured) — country rollups are then
// skipped.
//
// "Single writer" is one process on SQLite and has to be made true on a
// MariaDB that several nodes share: each of them runs this once a minute, the
// cursor is read here and written in each chunk's own transaction, and two
// passes that read it together fold the same events and add them twice.  So
// a pass holds the database's aggregate lock (db.LockAggregate) from before
// the cursor is read until it returns, and a pass that finds the lock taken
// returns at once, having folded nothing: the holder is folding those events.
// (The rollups that run after this one recompute their hours and overwrite,
// so two of them at once write the same thing and need no lock.)
//
// On MariaDB a pass folds only the ids that settled a while ago (hourlyFence).
func AggregateHourly(ctx context.Context, d *db.DB, gip *ipgeo.Reader) error {
	fence, ok, err := hourlyFence(ctx, d)
	if err != nil {
		return err
	}
	if !ok {
		return nil
	}
	lock, got, err := d.LockAggregate(ctx)
	if err != nil {
		return fmt.Errorf("aggregate lock: %w", err)
	}
	if !got {
		return nil
	}
	defer lock.Release()
	last, err := hourlyLastID(ctx, d)
	if err != nil {
		return err
	}
	start := last
	t0 := time.Now()
	var folded int
	for {
		c0 := time.Now()
		n, maxID, err := aggregateHourlyChunk(ctx, d, gip, last, fence)
		if err != nil {
			if ctx.Err() != nil {
				// The pass budget ran out inside a chunk: that chunk is rolled
				// back, the cursor stands where the last one left it, and the
				// next tick continues from there with a smaller chunk -- so a
				// host on which one chunk outlasts the budget still advances.
				adaptHourlyChunk(hourlyChunkSlow + time.Second)
				logHourlyProgress(d, start, last, folded, time.Since(t0), "the pass budget ran out mid-chunk")
				return nil
			}
			return err
		}
		if n == 0 {
			if !hourlyReady.Swap(true) && folded > 0 {
				log.Printf("hourly aggregate: caught up: folded %d rows in %v (cursor id %d)", folded, time.Since(t0).Round(time.Millisecond), last)
			}
			return nil
		}
		folded += n
		last = maxID
		adaptHourlyChunk(time.Since(c0))
	}
}

// On MariaDB an id is handed out when its row is inserted, and the row is
// seen once its transaction commits -- so a row can turn up behind one with
// a higher id that committed first: the batch of one node beside another
// node's, or beside a beacon the same daemon wrote on its own.  The cursor
// moves past every id it folds and never looks back, so a pass that ran in
// that moment passed the late row over, and the rollup never counted it.
// A pass therefore folds only up to MAX(id) as this process saw it
// hourlySettle or more before: a batch is one short transaction, long since
// committed by then.  A process that saw nothing that long ago -- it has
// just started -- folds nothing that pass.  SQLite takes one writer at a
// time, so its rows are seen in the order of their ids.
var (
	hourlySettle = 30 * time.Second
	hourlyNow    = time.Now // the tests' clock
	hourlySeen   seenIDs
)

// hourlyFence is the highest id a pass may fold; ok is false when the pass
// is to fold nothing yet.
func hourlyFence(ctx context.Context, d *db.DB) (fence int64, ok bool, err error) {
	if d.Driver != db.DriverMariaDB {
		return math.MaxInt64, true, nil
	}
	var maxID sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT MAX(id) FROM unmask_event`).Scan(&maxID); err != nil {
		return 0, false, err
	}
	fence, ok = hourlySeen.note(hourlyNow(), maxID.Int64, hourlySettle)
	return fence, ok, nil
}

// seenIDs remembers MAX(id) of unmask_event as the passes of this process
// saw it.
type seenIDs struct {
	mu   sync.Mutex
	seen []seenID // oldest first
}

type seenID struct {
	at time.Time
	id int64
}

// note records that MAX(id) was id at `at`, and returns the id seen last
// among the sightings at least settle old (ok false while there is none).
// Older sightings than that one are forgotten.
func (s *seenIDs) note(at time.Time, id int64, settle time.Duration) (fence int64, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seen = append(s.seen, seenID{at: at, id: id})
	cut := at.Add(-settle)
	last := -1
	for i, o := range s.seen {
		if !o.at.After(cut) {
			last = i
		}
	}
	if last < 0 {
		return 0, false
	}
	fence = s.seen[last].id
	s.seen = s.seen[last:]
	return fence, true
}

// hourlyChunkRows is the current fold chunk, adapted to the host: a chunk
// that takes long is halved for the next, one that is quick grows back toward
// hourlyBatch.  On the operator's company host (slow disk, 2026-09-12) a
// 20,000-row chunk could outlast the whole pass budget, and a chunk that
// never completes never advances the cursor.  Zero means hourlyBatch.
var hourlyChunkRows atomic.Int64

const (
	hourlyChunkMin  = 500              // never shrink below this
	hourlyChunkSlow = 30 * time.Second // a chunk this slow halves the next
	hourlyChunkFast = 5 * time.Second  // a chunk this quick doubles the next
)

func currentHourlyChunk() int {
	if n := hourlyChunkRows.Load(); n > 0 {
		return int(n)
	}
	return hourlyBatch
}

// adaptHourlyChunk sizes the next chunk from how long the last one took.
func adaptHourlyChunk(took time.Duration) {
	n := int64(currentHourlyChunk())
	switch {
	case took > hourlyChunkSlow && n > hourlyChunkMin:
		n /= 2
		if n < hourlyChunkMin {
			n = hourlyChunkMin
		}
	case took < hourlyChunkFast && n < hourlyBatch:
		n *= 2
		if n > hourlyBatch {
			n = hourlyBatch
		}
	default:
		return
	}
	hourlyChunkRows.Store(n)
}

// logHourlyProgress is the one line a pass that did not catch up leaves
// behind: what it folded, where the cursor stands, and how far behind it
// still is -- what an operator with no doctor at hand (the company host)
// needs in order to see the rollup moving.
func logHourlyProgress(d *db.DB, from, to int64, folded int, took time.Duration, why string) {
	var maxID sql.NullInt64
	_ = d.QueryRow(`SELECT MAX(id) FROM unmask_event`).Scan(&maxID)
	behind := int64(0)
	if maxID.Valid && maxID.Int64 > to {
		behind = maxID.Int64 - to
	}
	log.Printf("hourly aggregate: %s: folded %d rows in %v (cursor id %d -> %d), ~%d rows behind; continues next tick with %d-row chunks",
		why, folded, took.Round(time.Millisecond), from, to, behind, currentHourlyChunk())
}

// hourlySettledBoundary reports how far the hourly aggregate is complete: the
// cursor (highest folded id) and the first hour it does NOT fully cover --
// the hour of the first unfolded event, or the hour after now when nothing
// is pending.  Every bucket before that hour holds every event of its hour:
// ids and times advance together, and the odd straggler with an older time
// and a newer id is caught by a reader's `id > cursor` term.  ok is false
// when no pass has ever recorded a cursor: nothing is settled.
//
// This is what lets the 30-day cards read settled hours from the rollup
// while a pass is still running -- the values of a finished hour never
// change, so a restart must not throw them away (operator, 2026-09-12:
// "daily で値が確定するので毎回計算する必要無いのでは").
func hourlySettledBoundary(ctx context.Context, d *db.DB) (cursor int64, boundary time.Time, ok bool, err error) {
	err = d.QueryRowContext(ctx, `SELECT last_id FROM unmask_aggregate_state WHERE name = ?`, hourlyState).Scan(&cursor)
	if err == sql.ErrNoRows || isMissingTable(err) {
		return 0, time.Time{}, false, nil
	}
	if err != nil {
		return 0, time.Time{}, false, err
	}
	var ts any
	err = d.QueryRowContext(ctx, `SELECT date_created FROM unmask_event WHERE id > ? ORDER BY id LIMIT 1`, cursor).Scan(&ts)
	if err == sql.ErrNoRows {
		return cursor, time.Now().UTC().Truncate(time.Hour).Add(time.Hour), true, nil
	}
	if err != nil {
		return 0, time.Time{}, false, err
	}
	t, tok := normalizeEventTime(ts)
	if !tok {
		return 0, time.Time{}, false, nil
	}
	return cursor, t.UTC().Truncate(time.Hour), true, nil
}

// HourlyAggReady reports whether the hourly aggregate is safe to read — i.e.
// AggregateHourly has finished at least one full pass in this process.
func HourlyAggReady() bool { return hourlyReady.Load() }

// ResetHourlyAggReadyForTest clears the "a full pass has completed" flag.
//
// Exported only so a test in another package that drives AggregateHourly can
// leave the process as it found it.  The flag is global to the binary, so a
// test that sets it and walks away silently switches every later test onto the
// aggregate path -- which is how two unrelated settings tests started failing
// in the full run and passing alone.  Tests inside this package reset
// hourlyReady directly; this is the same thing for everyone else.
func ResetHourlyAggReadyForTest() { hourlyReady.Store(false) }

// pruneChunkRows bounds one transaction of pruneRowsInChunks.  A
// variable so a test can exercise the loop without writing tens of thousands
// of rows.
var pruneChunkRows = 20000

// pruneRowsInChunks deletes a time-keyed table's rows whose col is below
// cutoff a bounded number at a time, yielding between transactions so a
// writer waiting behind the prune gets in before the next chunk.  Steady
// state is a day of rows an hour -- one short pass; the case this exists for
// is the first pass over a backlog (months of unmask_cookie_minute and of
// unmask_traffic_country_hourly on a busy install), where a single DELETE would hold
// the write lock for as long as the whole backlog takes.
func pruneRowsInChunks(ctx context.Context, d *db.DB, table, col string, cutoff int64) error {
	stmt := `DELETE FROM ` + table + ` WHERE ` + col + ` < ? LIMIT ?`
	if d.Driver == db.DriverSQLite {
		// SQLite has no DELETE ... LIMIT unless compiled for it; the rowid
		// subquery is the portable spelling.
		stmt = `DELETE FROM ` + table + ` WHERE rowid IN (SELECT rowid FROM ` + table + ` WHERE ` + col + ` < ? LIMIT ?)`
	}
	for {
		res, err := d.ExecContext(ctx, stmt, cutoff, pruneChunkRows)
		if err != nil {
			return err
		}
		n, _ := res.RowsAffected()
		if n < int64(pruneChunkRows) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// PruneHourly drops buckets past the retention window. The aggregate tables
// only need to serve the stats page's longest (30-day) range.
//
// Every table gets its turn: one that fails is noted and the rest are still
// pruned.  Stopping at the first failure meant that a single table in trouble
// -- a lock it kept losing, a statement a schema drift broke -- quietly ended
// the pruning of every table listed after it, and those then grew without
// bound.  The run is recorded (db.MaintAggregatePrune) so that doctor can tell
// a table that is past its window because no prune has completed yet from one
// the prune runs over and does not trim.
func PruneHourly(ctx context.Context, d *db.DB) error {
	rec := db.AggregatePruneRecord{StartedAt: time.Now().Unix()}
	var prev db.AggregatePruneRecord
	if ok, _ := d.LoadMaintState(ctx, db.MaintAggregatePrune, &prev); ok {
		rec.CompletedAt = prev.CompletedAt
	}
	var failed []string
	step := func(table string, err error) {
		if err == nil {
			return
		}
		if rec.Failed == nil {
			rec.Failed = map[string]string{}
		}
		rec.Failed[table] = err.Error()
		failed = append(failed, table+": "+err.Error())
	}
	exec := func(table, query string, args ...any) {
		_, err := d.ExecContext(ctx, query, args...)
		step(table, err)
	}
	defer func() {
		if len(failed) == 0 {
			rec.CompletedAt = time.Now().Unix()
		}
		// Outside the run's context: a run that hit its deadline still has
		// to leave the note that says so.
		rctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := d.SaveMaintState(rctx, db.MaintAggregatePrune, rec); err != nil {
			log.Printf("hourly aggregate prune: record state: %v", err)
		}
	}()

	exec("unmask_aggregate_hourly",
		`DELETE FROM unmask_aggregate_hourly WHERE bucket_hour < `+dayAgoExpr(d, hourlyKeep))
	exec("unmask_aggregate_hll",
		`DELETE FROM unmask_aggregate_hll WHERE bucket < `+dayAgoExpr(d, hourlyKeep))
	// unmask_traffic_hll keys on a unix-minute integer (written by the
	// nginx-log pipeline), not a bucket-hour string, so it can't share
	// dayAgoExpr — compute the cutoff minute directly.
	minCutoff := time.Now().Unix()/60 - int64(hourlyKeep)*1440
	exec("unmask_traffic_hll",
		`DELETE FROM unmask_traffic_hll WHERE bucket_min < ?`, minCutoff)
	// unmask_crawler_minute is per-minute (keyed on bucket_min) and only feeds
	// the AI/crawler card's "all" tab, whose window never exceeds the stats
	// page's 30-day range — so cap it at the same 32-day window as the other
	// minute/hour aggregates.  (The per-hour, per-crawler drill-down table is
	// pruned at the SAME fixed window, just below — see PruneCrawlerDetailHourly.)
	exec("unmask_crawler_minute",
		`DELETE FROM unmask_crawler_minute WHERE bucket_min < ?`, minCutoff)
	// unmask_cookie_minute is the per-(minute, site, kind) request tally the
	// nginx-log pipeline writes and the 30-day cards read -- DailyPassByDay's
	// live tail, CookieStatus, the overview's composition.  It was the one
	// minute-grained aggregate this prune never touched: on the busiest node
	// it had reached 102 days and 1.09M rows (2026-09-10) against the 30-day
	// range the page ever shows, and counting its 30-day window alone took
	// two seconds -- the slowest thing on the stats page.  Same 32-day window
	// as the tables beside it; the settled hours the all-sites path reads
	// live in unmask_aggregate_hourly, which keeps the same window.  In
	// chunks: the first pass on an install that let it grow deletes most of
	// the table, and one transaction that size is the lock storm of
	// 2026-09-08 in miniature.
	step("unmask_cookie_minute", pruneRowsInChunks(ctx, d, "unmask_cookie_minute", "bucket_min", minCutoff))
	// unmask_traffic_country_hourly is the per-(hour, site, country, kind)
	// tally behind the 30-day country breakdown -- settled hours are folded
	// into unmask_aggregate_hourly (ccph) and only the live tail is read from
	// here -- and the other aggregate this prune never covered, months deep
	// on a production install when the window audit was added (2026-09-10).
	// bucket_hour is unix seconds / 3600.
	step("unmask_traffic_country_hourly", pruneRowsInChunks(ctx, d, "unmask_traffic_country_hourly", "bucket_hour",
		time.Now().Unix()/3600-int64(hourlyKeep)*24))
	// unmask_cookie_ip_minute is per-(minute, site, ip, kind) and only feeds the
	// cookie-reuse card, whose window never exceeds the stats page's 30-day
	// range — cap it at the same 32-day window.  Per-IP cardinality makes
	// pruning matter more here than for the per-kind cookie/crawler tables.
	exec("unmask_cookie_ip_minute",
		`DELETE FROM unmask_cookie_ip_minute WHERE bucket_min < ?`, minCutoff)
	// unmask_pass_ip_day is per-(day, site, ip): the passes an address
	// presented in the day and the busiest hour of one of them, for the
	// stats page's pass-count ranking.  The PoW rows' window, for the PoW
	// rows' reason: past two cookie lifetimes a day's distinct passes say
	// nothing more about any one of them.  bucket_day is unix seconds / 86400.
	exec("unmask_pass_ip_day",
		`DELETE FROM unmask_pass_ip_day WHERE bucket_day < ?`,
		time.Now().Unix()/86400-cookieIPPowKeepDays)
	// unmask_login_throttle holds the admin credential endpoints' per-address
	// counters (handlers/login_throttle_db.go): a row whose lock has run out
	// and whose last event is a day old says nothing any more -- the windows
	// are minutes long -- and an address sweep must not grow the table.
	exec("unmask_login_throttle",
		`DELETE FROM unmask_login_throttle WHERE updated_at < ? AND locked_until < ?`,
		time.Now().Unix()-86400, time.Now().Unix())
	// PoW rows go earlier than the shared window, for two reasons that point the
	// same way.  Correctness: a PoW _bv lives 7 days by default, so past two
	// lifetimes "how much was one cookie reused" stops being one cookie — a
	// 30-day row sums four generations and reads the same whether it is a
	// scraper riding a single solve or a regular visitor coming back all month.
	// Cost: PoW reuse runs several times the CAPTCHA volume, so the shared
	// 32-day window would grow this table by nearly an order of magnitude;
	// 15 days keeps it moderate while covering two full cookie lifetimes.
	exec("unmask_cookie_ip_minute (pow)",
		`DELETE FROM unmask_cookie_ip_minute WHERE kind = 'pow' AND bucket_min < ?`,
		time.Now().Unix()/60-cookieIPPowKeepDays*1440)
	// Per-hour, per-crawler drill-down that backs the AI-card trend sparkline.
	// Kept on the SAME fixed 32-day window as the other dashboard aggregates,
	// decoupled from events_retention_days: a high-volume node can lower raw-
	// event retention (for disk) without shortening the crawler trend, which now
	// tracks the dashboard's 30-day range like every other aggregate.
	_, err := PruneCrawlerDetailHourly(ctx, d, hourlyKeep)
	step("unmask_crawler_detail_hourly", err)
	// The same counts kept per site (the crawler card with a site picked, the
	// daily CSV): the drill-down's window, since the card reads the two
	// tables side by side.  A row per hour, site and crawler, so on an
	// install with many sites this is the widest of the crawler tables: in
	// chunks, for the pass that finds a backlog.  bucket_hour is unix
	// seconds / 3600.
	step("unmask_crawler_site_hourly", pruneRowsInChunks(ctx, d, "unmask_crawler_site_hourly", "bucket_hour",
		time.Now().Unix()/3600-int64(hourlyKeep)*24))
	// Name-only crawler claims: the same fixed window as the drill-down beside
	// it (the UA-filter tab reads a day, doctor a day).
	exec("unmask_crawler_named_hourly",
		`DELETE FROM unmask_crawler_named_hourly WHERE bucket_hour < ?`,
		time.Now().Unix()/3600-int64(hourlyKeep)*24)
	// What the site answered without a challenge (nginxlog/let_through.go):
	// the counts by ground and the addresses behind them keep letKeepDays --
	// the page reads a week at most, and a list of addresses and the paths
	// they asked for is not kept past its use.  Both in chunks: a row per
	// hour, site, ground and detail, and up to a hundred addresses under it.
	step("unmask_let_hourly", pruneRowsInChunks(ctx, d, "unmask_let_hourly", "bucket_hour",
		time.Now().Unix()/3600-letKeepDays*24))
	step("unmask_let_ip_hourly", pruneRowsInChunks(ctx, d, "unmask_let_ip_hourly", "bucket_hour",
		time.Now().Unix()/3600-letKeepDays*24))
	// What AI crawlers read and whom AI services sent (nginxlog/ai_reads.go):
	// aiKeepDays, which is what the page's ranges reach over.  In chunks: a
	// site's day has a few hundred pages.
	step("unmask_ai_read_hourly", pruneRowsInChunks(ctx, d, "unmask_ai_read_hourly", "bucket_hour",
		time.Now().Unix()/3600-aiKeepDays*24))
	step("unmask_ai_page_daily", pruneRowsInChunks(ctx, d, "unmask_ai_page_daily", "bucket_day",
		time.Now().Unix()/86400-aiKeepDays))
	step("unmask_ai_visit_hourly", pruneRowsInChunks(ctx, d, "unmask_ai_visit_hourly", "bucket_hour",
		time.Now().Unix()/3600-aiKeepDays*24))
	// Rebind lineages: drop rows idle past the longest plausible _bvj window.
	// The cookie windows are operator-tunable; 15 days exceeds both defaults
	// (PoW 7, CAPTCHA 14 — the old 8-day cutoff predated those and could drop
	// a lineage while its CAPTCHA cookie still lived, resetting the per-lineage
	// caps on the next rebind), and an expired _bvj never consults its row
	// again, so a generous fixed cutoff beats threading per-site settings in
	// here.
	exec("unmask_rebind_lineage",
		`DELETE FROM unmask_rebind_lineage WHERE updated_at < ?`,
		time.Now().Add(-15*24*time.Hour).Unix())
	if len(failed) > 0 {
		return fmt.Errorf("%d table(s) not pruned -- %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// PruneCrawlerDetailHourly drops per-hour, per-crawler rows older than keepDays.
// This is the source for the AI-card drill-down trend sparkline.  It is called
// from PruneHourly with the fixed 32-day aggregate window (`hourlyKeep`), NOT the
// operator's events-retention setting: the trend is derived dashboard history and
// belongs with the other aggregates, so lowering events_retention_days to reclaim
// disk on a high-volume node does not shorten it.  keepDays <= 0 is a no-op
// (= keep forever).
func PruneCrawlerDetailHourly(ctx context.Context, d *db.DB, keepDays int) (int64, error) {
	if d == nil || keepDays <= 0 {
		return 0, nil
	}
	// bucket_hour is unix-seconds/3600; cut everything before keepDays ago.
	cutoffHour := time.Now().Unix()/3600 - int64(keepDays)*24
	res, err := d.ExecContext(ctx,
		`DELETE FROM unmask_crawler_detail_hourly WHERE bucket_hour < ?`, cutoffHour)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

func hourlyLastID(ctx context.Context, d *db.DB) (int64, error) {
	var id int64
	err := d.QueryRowContext(ctx,
		`SELECT last_id FROM unmask_aggregate_state WHERE name = ?`, hourlyState).Scan(&id)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return id, err
}

// aggregateHourlyChunk folds the next chunk of rows after afterID and moves
// the cursor past it.  A disabled host's rows are passed over, not counted:
// the table has no host to leave them out by when it is read, so an hour
// keeps what was folded into it before the host was disabled, and does not get
// back what was passed over when it is enabled again.  Only what its visitors
// did with their challenges is kept, apart from the rest (hkDisabledAnswer).
func aggregateHourlyChunk(ctx context.Context, d *db.DB, gip *ipgeo.Reader, afterID, fence int64) (int, int64, error) {
	rows, err := d.QueryContext(ctx, `
        SELECT id, `+hourColExpr(d, "date_created")+`, host, site, ja4_verdict, ja4_verdict_id, phase, flags, payload_json, user_agent, ip_address
        FROM unmask_event WHERE id > ? AND id <= ? ORDER BY id LIMIT ?`, afterID, fence, currentHourlyChunk())
	if err != nil {
		return 0, 0, err
	}
	geo := gip != nil && gip.Loaded()
	disabled := events.DisabledHosts()
	batch := newAggBatch()
	// classify cache: serve-phase events feed the per-kind daily chart, so
	// every event ends up running classify.IsBot.  Memoize per-ua so backfill
	// stays cheap (ja4Action is "" here; see the serve case below for the
	// reasoning).
	classifyCache := make(map[string]classify.Category, 256)
	// tagCache mirrors classifyCache for crawler-tag lookups.  Same access
	// pattern (= the whole UA → "" when no tag matches).
	tagCache := make(map[string]string, 256)
	// Operator-declared sites that get per-site funnel twins (fnls/lf0s/frfs +
	// lvips).  Resolved once per chunk; nil / empty => write no twins.
	var definedSites map[string]bool
	if DefinedSitesFn != nil {
		definedSites = DefinedSitesFn()
	}
	var n int
	var maxID int64
	for rows.Next() {
		var (
			id      int64
			hour    string
			host    string
			site    string
			verdict sql.NullString
			vid     sql.NullInt64
			phase   string
			flags   int
			payload sql.NullString
			ua      sql.NullString
			ip      []byte
		)
		if err := rows.Scan(&id, &hour, &host, &site, &verdict, &vid, &phase, &flags, &payload, &ua, &ip); err != nil {
			rows.Close()
			return 0, 0, err
		}
		n++
		maxID = id
		if len(hour) < 13 {
			continue // unparseable date_created: skip rather than mis-bucket
		}
		if slices.Contains(disabled, host) {
			if answersChallenge(phase, payload.String) {
				batch.counts[hourlyKey{hour, hkDisabledAnswer, phase}]++
			}
			continue
		}
		day := hour[:10]
		// verdict key part mirrors Funnel's COALESCE(ja4_verdict,'(none)'); the
		// verdict id is kept so the read side can apply canon() rename-merge.
		v := "(none)"
		if verdict.Valid {
			v = verdict.String
		}
		vv := strconv.FormatInt(vid.Int64, 10) + "|" + v
		batch.counts[hourlyKey{hour, hkFunnel, vv + "|" + phase}]++
		// Per-site funnel twin, declared sites only (bounded cardinality): lets a
		// site-filtered 30d funnel read this fixed-window aggregate instead of
		// scanning raw events, so it survives a shortened events_retention.
		siteDefined := site != "" && definedSites[site]
		if siteDefined {
			batch.counts[hourlyKey{hour, hkFunnelSite, site + "|" + vv + "|" + phase}]++
		}
		// frf: per-force_reason funnel (header/asn/geo only).  The challenge JS
		// beacons force_reason on every phase, so this twin of hkFunnel lets the
		// funnel show the pass-through of a header-integrity / ASN / country
		// challenge, not just its serve count.  Parsed once; the cf (load) case
		// below reuses frRaw.
		frRaw := payloadForceReason(payload.String)
		if forceReasonFunnelKindSet[frRaw] {
			batch.counts[hourlyKey{hour, hkForceFunnel, frRaw + "|" + phase}]++
			if siteDefined {
				batch.counts[hourlyKey{hour, hkForceFunnelSite, site + "|" + frRaw + "|" + phase}]++
			}
		}
		// ph: per-phase count, every event.  The landing page's KPI counts.
		batch.counts[hourlyKey{hour, hkPhase, phase}]++
		// upw: the abandon rate's population -- an ORDINARY visitor at the
		// transparent challenge.  Both halves (arrived / left) key off phase.
		if phase == "load" || phase == "abandon" {
			if isUnruled(frRaw) && payloadChMode(payload.String) == "pow_only" {
				batch.counts[hourlyKey{hour, hkUnruledPoW, phase}]++
			}
		}
		// vdip: distinct IP per verdict, all phases (VerdictDistribution).
		batch.sketch(hllKey{hour, hkVerdictIP, v}).add(ip)
		// site dimension: feeds dashboard.Sites (= the stats-page entry list).
		// Total / serve / passed counts + distinct IP per site, all bucketed
		// hourly so 7d / 30d ranges read O(hours * sites) rows instead of
		// scanning the raw event table.
		if site != "" {
			batch.counts[hourlyKey{hour, hkSiteAll, site}]++
			batch.sketch(hllKey{hour, hkSiteIP, site}).add(ip)
		}
		switch phase {
		case "load":
			if flags == 0 {
				batch.counts[hourlyKey{hour, hkLoadF0, vv}]++
				if siteDefined {
					batch.counts[hourlyKey{hour, hkLoadF0Site, site + "|" + vv}]++
				}
			}
			// lvip: phase=load distinct IP per verdict.  Funnel needs both the
			// per-verdict count and the total (= union of sketches), so we
			// store only per-verdict and let the read side merge across keys.
			batch.sketch(hllKey{hour, hkLoadVerdictIP, v}).add(ip)
			if siteDefined {
				batch.sketch(hllKey{hour, hkLoadVerdictIPSite, site + "|" + v}).add(ip)
			}
			// CaptchaForceBreakdown: per-reason count + distinct IP.  Matches
			// the raw query's CASE-fold: any value outside the reasons the card
			// names (or no force_reason key at all) collapses to 'unknown'.
			fr := normalizeForceReason(frRaw)
			batch.counts[hourlyKey{hour, hkCaptchaForce, fr}]++
			batch.sketch(hllKey{hour, hkCaptchaForceIP, fr}).add(ip)
			// CaptchaForceRules: the entry behind the reason, under the reason.
			if fr != "unknown" {
				if rule := payloadStringField(payload.String, "force_rule"); rule != "" {
					batch.counts[hourlyKey{hour, hkCaptchaForceRule, fr + "|" + rule}]++
					batch.sketch(hllKey{hour, hkCaptchaForceRuleIP, fr + "|" + rule}).add(ip)
				}
			}
			// FlagsDistribution: per-flags count + distinct IP.  flags is a
			// small bitfield (= mostly 0..31), so key cardinality stays low.
			// Stored as a decimal string so the bucket_key column matches
			// other count keys' type.
			// The known bits only: a row written before the beacon held the
			// value to them can carry any number, and each would be a key.
			flagsKey := strconv.Itoa(flags & events.BeaconFlagsMask)
			batch.counts[hourlyKey{hour, hkFlags, flagsKey}]++
			batch.sketch(hllKey{hour, hkFlagsIP, flagsKey}).add(ip)
		case "serve":
			if site != "" {
				batch.counts[hourlyKey{hour, hkSiteServe, site}]++
			}
			// svr: every serve, rate-limited ones included, so the kind sums
			// to ph 'serve' exactly (ServeReasons checks that).
			batch.counts[hourlyKey{hour, hkServeReason, serveReasonKey(frRaw)}]++
			rl := payloadRL(payload.String)
			if rl {
				batch.counts[hourlyKey{hour, hkServeRL, vv}]++
				if siteDefined {
					batch.counts[hourlyKey{hour, hkServeRLSite, site + "|" + vv}]++
				}
			} else {
				// DailyServeByKind reads svk + svip.  Drop rate-limited
				// serves on the rl path (they have their own dashboard card)
				// to match dailyServeByKindScan's `NOT IN ('1', 1)` filter.
				//
				// classify.IsBot needs both ua and ja4Action -- ja4Action
				// requires the operator's current botVerdicts list, which is
				// settings-driven and changes at runtime.  Persisting the
				// final Category at rollup time would freeze that list to
				// whatever it was at backfill, so we save the ua-only
				// category (= ja4Action "") together with the raw verdict and
				// let the read side fold in the JA4Bot promotion via the
				// up-to-date settings.
				//
				// The whole name, as the decision reads it: a browser's
				// common beginning takes 80 bytes by itself, and what tells a
				// headless browser, an old one or a crawler comes after it.
				uaStr := ua.String
				kind, ok := classifyCache[uaStr]
				if !ok {
					kind = classify.IsBot(uaStr, "")
					classifyCache[uaStr] = kind
				}
				batch.counts[hourlyKey{hour, hkServeKind, strconv.Itoa(int(kind)) + "|" + v}]++
				batch.sketch(hllKey{hour, hkServeIP, ""}).add(ip)
				// AI traffic breakdown: only crawler-tag UAs contribute (= a
				// human visitor matches nothing and gets a zero-cost map
				// lookup).  Stored on the rl != 1 path so the rate-limit
				// pseudo-row doesn't double-count.
				tag, tok := tagCache[uaStr]
				if !tok {
					tag = classify.LookupTag(uaStr)
					tagCache[uaStr] = tag
				}
				if tag != "" {
					batch.counts[hourlyKey{hour, hkAITag, tag}]++
					batch.sketch(hllKey{hour, hkAITagIP, tag}).add(ip)
					// Per-site bucket for the site-filtered card path.  The
					// install-wide hkAITag above stays the canonical key for
					// the unfiltered card; this one duplicates the count
					// scoped to a site so the read side can answer
					// "?site=foo" without scanning unmask_event.  Skip when
					// the event has no site label (= unknown vhost).
					if site != "" {
						siteKey := site + "|" + tag
						batch.counts[hourlyKey{hour, hkAITagSite, siteKey}]++
						batch.sketch(hllKey{hour, hkAITagSiteIP, siteKey}).add(ip)
					}
				}
			}
			if geo {
				if cc := gip.LookupBytes(ip); cc != "" {
					batch.counts[hourlyKey{hour, hkCountry, cc}]++
					// ccip is daily: CountriesByServe is a fixed 30-day view, so
					// day granularity keeps the sketch table tiny.
					batch.sketch(hllKey{day, hkCountryIP, cc}).add(ip)
				}
			}
		default:
			// Any phase beginning with 'bv_' = a _bv issuance phase (= the
			// visitor passed PoW / CAPTCHA / etc.).  Counts as "passed" in
			// Sites' summary, matching the meaning in Funnel.
			if site != "" && len(phase) >= 3 && phase[:3] == "bv_" {
				batch.counts[hourlyKey{hour, hkSiteBV, site}]++
			}
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return 0, 0, err
	}
	rows.Close()
	if n == 0 {
		return 0, 0, nil
	}
	if err := hourlyFlush(ctx, d, batch, maxID); err != nil {
		return 0, 0, err
	}
	return n, maxID, nil
}

// hourlyFlush writes one chunk's counts + sketches and advances last_id in a
// single tx, so a crash mid-chunk never double-counts (counts accumulate,
// sketches merge — both idempotent only under the last_id cursor).
func hourlyFlush(ctx context.Context, d *db.DB, batch *aggBatch, maxID int64) error {
	batch.fitKeys()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	sqlite := d.Driver == db.DriverSQLite

	// plain counts: accumulate.
	upCnt := `INSERT INTO unmask_aggregate_hourly (bucket_hour, bucket_kind, bucket_key, cnt) VALUES (?, ?, ?, ?)`
	if sqlite {
		upCnt += ` ON CONFLICT(bucket_hour, bucket_kind, bucket_key) DO UPDATE SET cnt = cnt + excluded.cnt`
	} else {
		upCnt += ` ON DUPLICATE KEY UPDATE cnt = cnt + VALUES(cnt)`
	}
	cntStmt, err := tx.PrepareContext(ctx, upCnt)
	if err != nil {
		return err
	}
	defer cntStmt.Close()
	for k, c := range batch.counts {
		if _, err := cntStmt.ExecContext(ctx, k.hour, k.kind, k.key, c); err != nil {
			return err
		}
	}

	// HLL sketches: load the stored sketch, merge this chunk's, store. The
	// last_id cursor stops a re-merge of already-seen rows.
	upHLL := `INSERT INTO unmask_aggregate_hll (bucket, bucket_kind, bucket_key, sketch) VALUES (?, ?, ?, ?)`
	if sqlite {
		upHLL += ` ON CONFLICT(bucket, bucket_kind, bucket_key) DO UPDATE SET sketch = excluded.sketch`
	} else {
		upHLL += ` ON DUPLICATE KEY UPDATE sketch = VALUES(sketch)`
	}
	hllStmt, err := tx.PrepareContext(ctx, upHLL)
	if err != nil {
		return err
	}
	defer hllStmt.Close()
	for k, s := range batch.sketches {
		var stored []byte
		err := tx.QueryRowContext(ctx,
			`SELECT sketch FROM unmask_aggregate_hll WHERE bucket = ? AND bucket_kind = ? AND bucket_key = ?`,
			k.bucket, k.kind, k.key).Scan(&stored)
		if err != nil && err != sql.ErrNoRows {
			return err
		}
		if len(stored) > 0 {
			s.merge(loadHLL(stored))
		}
		if _, err := hllStmt.ExecContext(ctx, k.bucket, k.kind, k.key, s[:]); err != nil {
			return err
		}
	}

	st := `INSERT INTO unmask_aggregate_state (name, last_id, updated_at) VALUES (?, ?, CURRENT_TIMESTAMP)`
	if sqlite {
		st += ` ON CONFLICT(name) DO UPDATE SET last_id = excluded.last_id, updated_at = excluded.updated_at`
	} else {
		st += ` ON DUPLICATE KEY UPDATE last_id = VALUES(last_id), updated_at = VALUES(updated_at)`
	}
	if _, err := tx.ExecContext(ctx, st, hourlyState, maxID); err != nil {
		return err
	}
	return tx.Commit()
}

// splitFnlKey parses an 'fnl' bucket_key '<vid>|<verdict>|<phase>'. The verdict
// itself may contain '|', so vid is taken before the first separator and phase
// after the last.
func splitFnlKey(key string) (vid int, verdict, phase string, ok bool) {
	i := strings.IndexByte(key, '|')
	j := strings.LastIndexByte(key, '|')
	if i < 0 || j <= i {
		return 0, "", "", false
	}
	vid, _ = strconv.Atoi(key[:i])
	return vid, key[i+1 : j], key[j+1:], true
}

// splitVVKey parses an 'lf0' / 'srl' bucket_key '<vid>|<verdict>'.
func splitVVKey(key string) (vid int, verdict string, ok bool) {
	i := strings.IndexByte(key, '|')
	if i < 0 {
		return 0, "", false
	}
	vid, _ = strconv.Atoi(key[:i])
	return vid, key[i+1:], true
}

// payloadRL mirrors the SQL test json_extract(payload,'$.rl') IN ('1', 1).
// payloadForceReason extracts payload_json.force_reason.  Returns "" when
// payload is empty, malformed, or missing the key.  normalizeForceReason
// folds the value into the seven known buckets (or "unknown").
// isUnruled mirrors countUnruledPoW's SQL test
// `force_reason IS NULL OR force_reason IN (”, 'none')`: the visitor reached
// the challenge because of the site's posture, not because a rule named them.
func isUnruled(forceReason string) bool {
	return forceReason == "" || forceReason == "none"
}

// answersChallenge reports whether an event is one "blocked" takes off the
// challenges fired: a pass, or an ordinary visitor leaving the transparent
// proof-of-work.
func answersChallenge(phase, payload string) bool {
	switch phase {
	case "bv_pow_only", "bv_captcha_only", "bv_pow_then_captcha":
		return true
	case "abandon":
		return isUnruled(payloadForceReason(payload)) && payloadChMode(payload) == "pow_only"
	}
	return false
}

// payloadChMode reads the chain the challenge page was served with, mirroring
// json_extract(payload_json, '$.chmode').
func payloadChMode(payload string) string {
	if payload == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(payload), &m) != nil {
		return ""
	}
	s, _ := m["chmode"].(string)
	return s
}

func payloadForceReason(payload string) string {
	if payload == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(payload), &m) != nil {
		return ""
	}
	s, _ := m["force_reason"].(string)
	return s
}

// payloadStringField reads one string field of payload_json: "" when the
// payload is empty, malformed, or has no such string.
func payloadStringField(payload, key string) string {
	if payload == "" {
		return ""
	}
	var m map[string]any
	if json.Unmarshal([]byte(payload), &m) != nil {
		return ""
	}
	s, _ := m[key].(string)
	return s
}

// normalizeForceReason mirrors the raw query's CASE WHEN ... IN (...) ELSE
// 'unknown' fold: a reason the card names (queries.go's captchaForceKinds,
// which builds both) passes through; everything else (empty string included)
// becomes "unknown".
func normalizeForceReason(fr string) string {
	if captchaForceNamed[fr] {
		return fr
	}
	return "unknown"
}

func payloadRL(payload string) bool {
	if payload == "" {
		return false
	}
	var m map[string]any
	if json.Unmarshal([]byte(payload), &m) != nil {
		return false
	}
	switch v := m["rl"].(type) {
	case string:
		return v == "1"
	case float64:
		return v == 1
	}
	return false
}

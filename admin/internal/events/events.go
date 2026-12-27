// Package events provides helpers to INSERT into unmask_event and aggregate.
package events

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

type Phase string

const (
	PhaseServe Phase = "serve"
	// PhasePartRefused: a page's own part -- an image, a script, a fetch, the
	// web app manifest, a WebSocket -- that came without a pass and got the
	// JSON 403.  No challenge page was served, so it is no serve: a browser
	// whose visitor has passed asks for the manifest without cookies, and for
	// an image on another host name of the site without the pass, and as a
	// serve no script ever followed each of them read as a bot stopped.
	PhasePartRefused      Phase = "part_refused"
	PhaseLoad             Phase = "load"
	PhasePoWPass          Phase = "pow_pass"            // multi-step mode: PoW solved, handing off to the next stage (= _bv NOT yet issued; payload.next records the follow-up)
	PhaseCaptcha          Phase = "captcha"             // CAPTCHA UI displayed (= still unauthenticated)
	PhaseBVPowOnly        Phase = "bv_pow_only"         // _bv issued via challenge_mode=pow_only
	PhaseBVCaptchaOnly    Phase = "bv_captcha_only"     // _bv issued via challenge_mode=captcha_only
	PhaseBVPowThenCaptcha Phase = "bv_pow_then_captcha" // _bv issued via challenge_mode=pow_then_captcha
	PhaseVerifyNG         Phase = "verify_ng"           // /verify rejected (= CAPTCHA failed)
	PhaseError            Phase = "error"               // JS exception / external CAPTCHA provider failure (payload.kind discriminates)
	PhaseCookieErr        Phase = "cookie_err"
	PhaseCheck            Phase = "check"            // a forward-auth /api/check verdict; written up to 0.1.61, old rows still display
	PhaseBVRebind         Phase = "bv_rebind"        // _bv silently re-bound to a new IP on the challenge route (roaming client, no PoW shown)
	PhaseBVRebindReject   Phase = "bv_rebind_reject" // a silent roaming rebind was refused; payload.reason gives the cause (no_bvj / bvj_invalid / no_ja4 / ja4_mismatch / ua_mismatch / asn_mismatch / grade / cap / not_taken) and the client falls through to a real challenge
)

// allowedPhases gates which beacon phase strings the server accepts on
// /api/debug.  Authentication-completion phases follow the "bv_" + chMode
// pattern so adding a new challenge_mode in the future means adding the
// matching entry here only — no JSON_EXTRACT, no schema churn.
var allowedPhases = map[string]bool{
	"serve":               true,
	"part_refused":        true,
	"load":                true,
	"pow_pass":            true,
	"captcha":             true,
	"bv_pow_only":         true,
	"bv_captcha_only":     true,
	"bv_pow_then_captcha": true,
	"verify_ng":           true,
	"error":               true,
	"cookie_err":          true,
	// abandon: the visitor left while the challenge was still running (tab
	// closed, back, navigated away).  Without it a departure is invisible and
	// reads exactly like a bot that fetched the page and never executed the
	// JS -- the only way to tell them apart was the absence of a later phase,
	// which cannot distinguish "gave up after 3 seconds" from "never ran".
	// The payload carries the phase it left from and the elapsed ms, so the
	// question the counts cannot answer -- are we losing people to the wait,
	// and at which step -- becomes measurable.
	"abandon":          true,
	"check":            true,
	"bv_rebind":        true,
	"bv_rebind_reject": true,
}

func IsValidPhase(p string) bool { return allowedPhases[p] }

// beaconPhases is what the challenge page itself reports on /api/debug: the
// phases challenge.js sends, and no others.  serve, part_refused, check and
// the two rebind phases are the daemon's own records -- written where it
// serves a page, refuses a part of one, answers a check, re-binds a pass --
// and the statistics read them as such: a serve's reason is counted under
// whatever name it carries.  The
// endpoint took any valid phase, so a page's token was enough to write
// "serve" rows with a reason of the client's choosing, each new reason a
// rollup row kept for a month.
var beaconPhases = map[string]bool{
	"load":                true,
	"pow_pass":            true,
	"captcha":             true,
	"bv_pow_only":         true,
	"bv_captcha_only":     true,
	"bv_pow_then_captcha": true,
	"verify_ng":           true,
	"error":               true,
	"cookie_err":          true,
	"abandon":             true,
}

// IsBeaconPhase: may the challenge page report p?
func IsBeaconPhase(p string) bool { return beaconPhases[p] }

// BeaconFlagsMask is the bits challenge.js sets in a beacon's flags (the
// automation signs: webdriver, no plugins, no languages, a zero screen, and
// the retired Chrome-without-window.chrome bit).  The hourly rollup keys a
// row and a 1 KiB sketch by the flags value, so the value is held to these
// bits where it comes in and where it is counted: sent as it pleased, each
// number was a rollup key of its own.
const BeaconFlagsMask = 1 | 2 | 4 | 8 | 16

// parsePhaseList turns the hunt filter's phase value into a validated set.
// One name behaves as before; a comma-separated list lets the UI offer groups
// ("passed", "in flight", "rejected") without a second query parameter.
// Anything not a known phase is dropped -- the value is user input, and a
// silent drop keeps a typo from widening the result set instead of narrowing
// it.  Order is preserved and duplicates collapse, so the SQL placeholder
// count always matches.
func parsePhaseList(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, 4)
	for _, p := range strings.Split(v, ",") {
		p = strings.TrimSpace(p)
		if p == "" || seen[p] || !allowedPhases[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// CanonicalPhaseFilter validates a hunt phase filter value (one name, or a
// comma-separated group) and returns it in canonical form -- known names only,
// de-duplicated, original order.  Returns "" when nothing in the value is a
// known phase, which callers treat as "keep what the user typed" so the query
// returns nothing instead of everything.
func CanonicalPhaseFilter(v string) string {
	return strings.Join(parsePhaseList(v), ",")
}

// PackIP returns the binary representation of an IPv4 (4B) or IPv6 (16B)
// address, or nil if `s` is not parseable.
func PackIP(s string) []byte {
	if s == "" {
		return nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		out := make([]byte, 4)
		copy(out, v4)
		return out
	}
	out := make([]byte, 16)
	copy(out, ip.To16())
	return out
}

// ParseIPFilter reads an address filter: one address, a network with its
// length (203.0.113.0/24, 2001:db8::/32), or the first octets or groups of an
// address (203.0.113. is 203.0.113.0/24, 2001:db8: is 2001:db8::/32).  One
// address is the network that holds only it, and an IPv4-mapped one its IPv4,
// as PackIP stores it.  The error says what is accepted: the AI tools hand it
// to the model, which asks again by it.
func ParseIPFilter(s string) (netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	cidr := s
	switch {
	case strings.Contains(s, "/"):
	case strings.Contains(s, ":"):
		head := strings.TrimSuffix(s, ":")
		if n := strings.Count(head, ":") + 1; head != "" && n < 8 && !strings.Contains(s, "::") {
			cidr = fmt.Sprintf("%s::/%d", head, 16*n)
		}
	case strings.Contains(s, "."):
		head := strings.TrimSuffix(s, ".")
		if n := strings.Count(head, ".") + 1; n < 4 {
			cidr = fmt.Sprintf("%s%s/%d", head, strings.Repeat(".0", 4-n), 8*n)
		}
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("cannot read %q as an address: give one address (203.0.113.7), a network with its length (203.0.113.0/24, 2001:db8::/32), or the first octets or groups of an address (203.0.113., 2001:db8:)", s)
	}
	if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	return p.Masked(), nil
}

// CanonicalIPFilter returns an address filter in the form the rows and the
// rules write it: the address, or the network with its length.  Returns ""
// when it cannot be read, which callers treat as CanonicalPhaseFilter's "".
func CanonicalIPFilter(v string) string {
	p, err := ParseIPFilter(v)
	if err != nil {
		return ""
	}
	if p.IsSingleIP() {
		return p.Addr().String()
	}
	return p.String()
}

// packRange returns the first and the last address of a network as PackIP
// packs them.
func packRange(p netip.Prefix) (lo, hi []byte) {
	lo = p.Masked().Addr().AsSlice()
	hi = append(hi, lo...)
	for i := p.Bits(); i < 8*len(hi); i++ {
		hi[i/8] |= byte(0x80) >> (i % 8)
	}
	return lo, hi
}

// wideNetwork: a network of many sites or lines (wider than a /24, or a /48),
// which may hold a good part of all the events there are.
func wideNetwork(p netip.Prefix) bool {
	if p.Addr().Is4() {
		return p.Bits() < 24
	}
	return p.Bits() < 48
}

type Event struct {
	Site         string // "" -> "default" on INSERT
	Host         string // own host id (resolved at startup from settings.Server.HostID > os.Hostname()).  "" -> "default"
	Scheme       string // "http" / "https" — captured server-side from X-Forwarded-Proto (= the nginx-rendered config overrides any client-sent value).  "" = unknown / pre-migration row.
	Port         int    // listener port captured server-side from X-Forwarded-Port.  0 = unknown / pre-migration row.
	IPPacked     []byte
	UserAgent    string
	JA4          string
	JA4Verdict   string
	JA4VerdictID int // preset rule ID (1-99 built-in / 100+ extra).  unknown is 0 (stored as NULL)
	Phase        string
	Flags        int
	ReloadCount  int
	CookieBV     string
	CookieBR     string
	Payload      map[string]any
	// OccurredAt is the server ingest time, captured the moment the event
	// enters the persistence layer (InsertAsync / Insert).  Stored with
	// millisecond precision so same-second events keep their true order in
	// the hunt log.  A zero value is filled with time.Now().UTC() at insert.
	OccurredAt time.Time
}

// eventTimeFormat is the canonical millisecond-precision, UTC layout written
// into unmask_event.date_created.  Fixed-width and zero-padded, so lexical
// order equals chronological order (works for both the SQLite TEXT column and
// MariaDB DATETIME(3)).
const eventTimeFormat = "2006-01-02 15:04:05.000"

// globalFlusher is set at process startup via StartFlusher.  nil is safe
// (falls back to a direct synchronous INSERT).  Singleton because passing a
// flusher through many handlers is more cumbersome than one global.  Assumes
// one process per DB.
var globalFlusher atomic.Pointer[Flusher]

// StartFlusher: call once at process startup.  Subsequent InsertAsync calls
// enqueue via the flusher in batches.  An existing globalFlusher is not
// overwritten (calling twice does not start a second one).
func StartFlusher(d *db.DB, batchSize, intervalMs int) *Flusher {
	if globalFlusher.Load() != nil {
		return globalFlusher.Load()
	}
	f := NewFlusher(d, batchSize, intervalMs)
	globalFlusher.Store(f)
	return f
}

// StopFlusher: for graceful shutdown.  Drains the queue, flushes once more,
// then exits the worker.
func StopFlusher() {
	if f := globalFlusher.Load(); f != nil {
		f.Stop()
		globalFlusher.Store(nil)
	}
}

// GlobalFlusherSetConfig: hot-reload batch size / interval via the settings
// save path.  No-op if the flusher is not running yet (pre-startup).
func GlobalFlusherSetConfig(batchSize, intervalMs int) {
	if f := globalFlusher.Load(); f != nil {
		f.SetConfig(batchSize, intervalMs)
	}
}

// GlobalFlusherDropped returns the number of events let go because they could
// not be written in time: at a full queue, at the cap of what is kept while
// the database refuses writes, and by a server that gave no answer
// (unanswered).  The second kind was counted and shown nowhere, so the hours
// a full disk or a locked database cost had no trace on a page or in
// /metrics.  Used by metrics / status.
func GlobalFlusherDropped() uint64 {
	n := unanswered.Load()
	if f := globalFlusher.Load(); f != nil {
		n += f.DroppedCount() + f.DroppedOnErrorCount()
	}
	return n
}

// InsertAsync detaches event writes from the request hot path.
//   - globalFlusher present (normal operation): enqueue to the batch queue
//     (non-blocking).  Bulk INSERT after at most flushInterval (default 1s)
//     or batchSize entries.
//   - globalFlusher nil (pre-startup / CLI path / tests): single-row INSERT
//     in a fire-and-forget goroutine.
func InsertAsync(d *db.DB, e *Event) {
	if d == nil || e == nil {
		return
	}
	scrubOwnAdminURLs(e)
	// Stamp the ingest time here, before the event is buffered by the
	// flusher.  Doing it at flush time would record the flush instant
	// (up to flushInterval late) instead of when the event arrived.
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now().UTC()
	}
	if OnInsert != nil {
		OnInsert(e)
	}
	enqueue(d, e)
}

// enqueue is InsertAsync past the notice: the row goes to the flusher, or,
// where none runs, to a goroutine that writes it.  For a caller that has
// given the notice already (InsertWithin).
func enqueue(d *db.DB, e *Event) {
	if f := globalFlusher.Load(); f != nil {
		f.Submit(e)
		return
	}
	// fallback: spawn a single-row goroutine when the flusher is not running.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = insertDirect(ctx, d, e)
	}()
}

// Prune pacing knobs.  Vars rather than consts so the loop is testable with
// small numbers; the values here are what ships.
//
// Why a paced, adaptive loop: the retention prune used to delete in fixed
// 50,000-row transactions.  On a grown install (measured 2026-09-08: a 36 GB
// SQLite file, eight indexes on unmask_event, page cache long outgrown) one
// such transaction held the write lock for ~30 seconds -- six times the 5 s
// busy timeout every other writer has -- so event inserts, the hourly
// aggregate and the BAN prune all failed for as long as the prune ran; and
// the first SQLITE_BUSY the prune itself met aborted the run until the next
// day, so it deleted a few hundred thousand rows a day against an intake of
// over a million.  The deletion could never catch up and the file grew.
var (
	// pruneChunkStart / Min / Max: rows per delete transaction.  The chunk
	// grows while deletes are quick and halves when one runs long, so the
	// lock is held for a fraction of the busy timeout whatever the disk does.
	pruneChunkStart = 2000
	pruneChunkMin   = 500
	pruneChunkMax   = 20000
	// pruneChunkFast: a chunk that commits this quickly may grow.
	pruneChunkFast = 400 * time.Millisecond
	// pruneChunkSlow: a chunk that takes this long halves the next one.
	pruneChunkSlow = 1500 * time.Millisecond
	// pruneYieldMin: the floor of the pause between chunks.  The actual pause
	// is the larger of this and the chunk's own duration, so the prune never
	// holds the lock more than half the time -- inserts, the aggregate and
	// BAN lookups take it in between.
	pruneYieldMin = 200 * time.Millisecond
	// pruneBusyRetries / Backoff: a chunk refused with SQLITE_BUSY (another
	// writer got there first) is retried after a pause instead of ending the
	// run.  The hourly aggregate holds the lock for seconds at a time.
	pruneBusyRetries = 8
	pruneBusyBackoff = 1500 * time.Millisecond
	// pruneCheckpointRows: a mass delete writes every freed page into the WAL,
	// and the WAL FILE never shrinks on its own -- auto-checkpoints recycle its
	// pages but the size is a high-water mark (measured: 14 GB left behind by a
	// 7.2M-row drain, on a 200 GB volume that was 91% full before anyone
	// looked).  A passive checkpoint every this many deleted rows keeps the
	// auto-checkpoint from falling behind; a TRUNCATE checkpoint at the end of
	// a run that deleted at least this many rows resets the file.
	pruneCheckpointRows int64 = 100000
)

// pruneExec / pruneQuery are the statements the loop runs, as vars so a test
// can inject a busy error without a second writer.
var (
	pruneExec = func(ctx context.Context, d *db.DB, q string, args ...any) (sql.Result, error) {
		return d.ExecContext(ctx, q, args...)
	}
	pruneQuery = func(ctx context.Context, d *db.DB, q string, args ...any) (*sql.Rows, error) {
		return d.QueryContext(ctx, q, args...)
	}
)

// PruneResult is what one prune run did.
type PruneResult struct {
	Deleted     int64
	Chunks      int
	BusyRetries int
	Elapsed     time.Duration
	// Done: no row older than the cutoff remained when the run ended.  False
	// when the run stopped on its deadline or on an error; the next run
	// continues from where this one stopped (every chunk is its own commit).
	Done bool
}

// PruneOptions tunes a run.  The zero value is the daemon's paced run.
type PruneOptions struct {
	// Offline: nobody else writes (the daemon is stopped, `unmask db-prune`),
	// so the loop does not yield between chunks and starts at the largest
	// chunk.  Not for a running daemon: the point of the pacing is the other
	// writers.
	Offline bool
	// Progress, when set, is called after every chunk with the running totals.
	Progress func(PruneResult)
}

// PruneOldEvents deletes rows from unmask_event where date_created < (now - retentionDays).
// Aggregates (unmask_aggregate*) are not touched.  No-op if retentionDays <= 0.
// The daemon calls it hourly; `unmask db-prune` calls it offline.
func PruneOldEvents(ctx context.Context, d *db.DB, retentionDays int) (int64, error) {
	res, err := PruneOldEventsOpts(ctx, d, retentionDays, PruneOptions{})
	return res.Deleted, err
}

// isBusyErr: the write lock was held by someone else past the busy timeout
// (SQLite), or InnoDB gave up waiting for a row lock (MariaDB).  Both mean
// "try again in a moment", not "stop".
func isBusyErr(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "database is locked") || strings.Contains(s, "SQLITE_BUSY") ||
		strings.Contains(s, "Lock wait timeout") || strings.Contains(s, "Deadlock found")
}

// PruneOldEventsOpts is PruneOldEvents with options and a full result.
//
// The rows go in rowid order, oldest first, in chunks: a SELECT (no lock) picks
// the next run of old ids from the primary key, then one DELETE over exactly
// that id range commits them.  Walking the primary key rather than the date
// index means each chunk frees table pages that sit next to each other, the
// date index needs no statistics to be used correctly, and the run ends
// without scanning the rows it keeps: the upper bound is the id of the newest
// row older than the cutoff (one indexed lookup), so the walk stops there.
// Rows are inserted in time order, so anything older that lands above that
// bound (a batch flushed late) is a handful, and the next run's bound covers
// it.
func PruneOldEventsOpts(ctx context.Context, d *db.DB, retentionDays int, opt PruneOptions) (res PruneResult, err error) {
	if retentionDays <= 0 || d == nil {
		res.Done = true
		return res, nil
	}
	start := time.Now()
	defer func() { res.Elapsed = time.Since(start) }()
	// Compute the cutoff in Go so the SQL stays driver-agnostic (= no more
	// datetime('now',…) vs DATE_SUB(NOW(),…) branch).  The column is
	// DATETIME; the mysql driver parses time.Time, the glebarez/modernc
	// driver compares ISO8601-ish strings -- "<" works for both.  .UTC()
	// because rows are stored UTC-at-rest and the sqlite driver formats the
	// bind in the value's own zone.
	cutoff := time.Now().UTC().Add(-time.Duration(retentionDays) * 24 * time.Hour)

	// The newest row older than the cutoff: the run's upper bound.  The hint
	// pins the lookup to the date index so a missing sqlite_stat1 cannot turn
	// it into a table scan.
	var hi int64
	err = d.QueryRowContext(ctx, `SELECT id FROM unmask_event`+d.EventDateIndexHint("date_created < ?")+
		` WHERE date_created < ? ORDER BY date_created DESC LIMIT 1`, cutoff).Scan(&hi)
	if errors.Is(err, sql.ErrNoRows) {
		res.Done = true
		return res, nil
	}
	if err != nil {
		return res, err
	}

	chunk := pruneChunkStart
	if opt.Offline {
		chunk = pruneChunkMax
	}
	var lo int64
	var sinceCheckpoint int64
	busy := 0
	for {
		// Next run of old ids above lo, in primary-key order.  No lock: a
		// plain read.
		ids, err := pruneChunkIDs(ctx, d, lo, hi, cutoff, chunk)
		if err != nil {
			return res, err
		}
		if len(ids) == 0 {
			res.Done = true
			break
		}
		first, last := ids[0], ids[len(ids)-1]
		t0 := time.Now()
		r, err := pruneExec(ctx, d, `DELETE FROM unmask_event WHERE id >= ? AND id <= ? AND date_created < ?`, first, last, cutoff)
		if err != nil {
			if ctx.Err() != nil {
				return res, ctx.Err()
			}
			if isBusyErr(err) && busy < pruneBusyRetries {
				busy++
				res.BusyRetries++
				select {
				case <-ctx.Done():
					return res, ctx.Err()
				case <-time.After(pruneBusyBackoff):
				}
				continue // same chunk again
			}
			return res, err // chunks so far are committed
		}
		busy = 0
		took := time.Since(t0)
		n, _ := r.RowsAffected()
		res.Deleted += n
		res.Chunks++
		sinceCheckpoint += n
		lo = last
		if opt.Progress != nil {
			opt.Progress(res)
		}
		// Adapt the chunk to the disk: grow while a chunk commits well inside
		// the busy timeout, halve when one runs long.
		if !opt.Offline {
			switch {
			case took < pruneChunkFast && chunk < pruneChunkMax:
				chunk = chunk * 3 / 2
				if chunk > pruneChunkMax {
					chunk = pruneChunkMax
				}
			case took > pruneChunkSlow && chunk > pruneChunkMin:
				chunk /= 2
				if chunk < pruneChunkMin {
					chunk = pruneChunkMin
				}
			}
		}
		if d.Driver == db.DriverSQLite && sinceCheckpoint >= pruneCheckpointRows {
			sinceCheckpoint = 0
			// Passive: never blocks, never waits; keeps the WAL's pages
			// recycled while a long run is under way.
			_, _ = pruneExec(ctx, d, `PRAGMA wal_checkpoint(PASSIVE)`)
		}
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if !opt.Offline {
			// Yield: at least the floor, and at least as long as the chunk
			// held the lock, so the prune is never more than half the writes.
			pause := pruneYieldMin
			if took > pause {
				pause = took
			}
			select {
			case <-ctx.Done():
				return res, ctx.Err()
			case <-time.After(pause):
			}
		}
	}
	if d.Driver == db.DriverSQLite && res.Deleted >= pruneCheckpointRows {
		pruneCheckpointWAL(ctx, d, res.Deleted)
	}
	return res, nil
}

// pruneChunkIDs returns up to limit ids of rows older than cutoff with
// lo < id <= hi, ascending.
func pruneChunkIDs(ctx context.Context, d *db.DB, lo, hi int64, cutoff time.Time, limit int) ([]int64, error) {
	rows, err := pruneQuery(ctx, d, `SELECT id FROM unmask_event WHERE id > ? AND id <= ? AND date_created < ? ORDER BY id LIMIT ?`, lo, hi, cutoff, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0, limit)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// pruneCheckpointWAL resets the WAL file after a mass delete (see
// pruneCheckpointRows).  Best-effort: a busy checkpoint is only logged -- the
// WAL is correct either way, just not shrunk, and the next big prune retries.
func pruneCheckpointWAL(ctx context.Context, d *db.DB, deleted int64) {
	// A short wait: a TRUNCATE holds new writers off while it waits for the
	// readers, and the challenge's inserts are those writers.
	cp, err := d.CheckpointWAL(ctx, "TRUNCATE", 250*time.Millisecond)
	if err != nil {
		log.Printf("events prune: wal_checkpoint after %d deleted rows: %v", deleted, err)
		return
	}
	if cp.Busy {
		log.Printf("events prune: wal_checkpoint busy after %d deleted rows (kept; retried on the next mass prune, and by the WAL watch)", deleted)
	}
}

// The widths, in characters, of unmask_event's string columns (the schema
// in db/migrate.go).  A value is cut to its column's width before the write
// (prepareInsertArgs, fit): under MariaDB's default sql_mode
// (STRICT_TRANS_TABLES) a longer value is an error (1406), and so is one
// with invalid UTF-8 (1366) -- and either rolled back the whole batch the
// row was in, which was then kept and retried with the row still in it
// (batch.go).  SQLite enforces no width; the cut is the same on both, so a
// row reads the same whichever holds it.  These values come from the client
// -- a header, a cookie -- not from an operator's form: the rule that
// operator input is validated rather than cut short does not apply.
const (
	widthSite      = 64
	widthHost      = 64
	widthUserAgent = 255
	widthJA4       = 40
	widthVerdict   = 40
	widthCookieBR  = 8

	// CookieBVWidth is cookie_bv's width since migration 0048: the most
	// the beacon reads of the cookie (handlers.readCookieMax).
	CookieBVWidth = 1024
	// cookieBVWidthShipped is the width the column had before 0048, which
	// a MariaDB database may still have: the migration may be left for
	// the operator (db/migrator.go).
	cookieBVWidthShipped = 80
)

// cookieBVWidth is cookie_bv's width in the database this process writes:
// the catalog's on MariaDB (LoadColumnWidths), CookieBVWidth otherwise.
// cookieBVWidthRead: a read of the catalog has succeeded, so the width is
// the database's own and a read that fails later does not replace it.
var (
	cookieBVWidth     atomic.Int32
	cookieBVWidthRead atomic.Bool
)

func init() { cookieBVWidth.Store(CookieBVWidth) }

// LoadColumnWidths reads the width the database enforces on cookie_bv, the
// one column whose width differs between a MariaDB database that has
// applied migration 0048 and one where it waits for the operator.  Read at
// the flusher's start and again now and then while it runs, so that an
// applied 0048 is noticed without a restart.  A catalog that has never been
// read puts the shipped width in force: a cut too short loses the tail of a
// cookie's record; one too long loses the row.
func LoadColumnWidths(ctx context.Context, d *db.DB) {
	if d == nil || d.Driver != db.DriverMariaDB {
		cookieBVWidth.Store(CookieBVWidth)
		return
	}
	n, ok, err := d.ColumnCharLength(ctx, "unmask_event", "cookie_bv")
	switch {
	case err != nil:
		if !cookieBVWidthRead.Load() && cookieBVWidth.Swap(cookieBVWidthShipped) != cookieBVWidthShipped {
			log.Printf("events: could not read cookie_bv's width (%v); values are cut to %d characters until it can be read", err, cookieBVWidthShipped)
		}
	case !ok:
		cookieBVWidth.Store(CookieBVWidth) // no width enforced: nothing to cut to
		cookieBVWidthRead.Store(true)
	default:
		cookieBVWidth.Store(int32(min(n, CookieBVWidth)))
		cookieBVWidthRead.Store(true)
	}
}

// fit makes s fit a column of n characters: bytes that are not valid UTF-8
// are dropped (a utf8mb4 column refuses them) and what lies past n runes
// is cut.  n <= 0 means no width.
func fit(s string, n int) string { return db.FitColumn(s, n) }

// insertStmt is shared between batch and single-row inserts.
const insertStmt = `INSERT INTO unmask_event
        (site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict, ja4_verdict_id, phase, flags, reload_count,
         cookie_bv, cookie_br, payload_json, ref_id, date_created)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`

// prepareInsertArgs expands an Event into a SQL bind args slice.  Shared
// between batch and single-row paths.  Returns nil for an invalid phase
// (caller skips the row).
func prepareInsertArgs(e *Event) []any {
	if e == nil || !IsValidPhase(e.Phase) {
		return nil
	}
	// Every string column is cut to its width (see the widths above): the
	// user agent and the verdict come from headers, the cookies from the
	// request, and a value past the column rolled back the batch.
	ua := fit(e.UserAgent, widthUserAgent)
	ja4 := nullIfEmpty(fit(e.JA4, widthJA4))
	verdict := nullIfEmpty(fit(e.JA4Verdict, widthVerdict))
	cookieBV := nullIfEmpty(fit(e.CookieBV, int(cookieBVWidth.Load())))
	cookieBR := nullIfEmpty(fit(e.CookieBR, widthCookieBR))

	var payloadText sql.NullString
	// ref_id is a plain column the writer fills, indexed so the support lookup
	// ("a visitor is on the phone quoting the code from the block page") seeks
	// instead of scanning.  Filled from the serialized payload with the same
	// extractRef the read path uses, so there is one definition of what the ref
	// is -- and reading it back costs nothing, unlike a computed column.
	var refID sql.NullString
	if e.Payload != nil {
		buf, err := json.Marshal(e.Payload)
		if err == nil {
			s := string(buf)
			if len(s) > payloadMax {
				// A byte-truncation here would cut mid-token and produce invalid
				// JSON, which breaks every dashboard card that JSON-parses
				// payload_json.  Keep the keys the hunt groups and attributes
				// by, under a mark that says the rest is gone.
				s = truncatedPayload(e.Payload)
			}
			payloadText = sql.NullString{String: s, Valid: true}
			refID = nullIfEmpty(extractRef(s))
		}
	}

	site := e.Site
	if site == "" {
		site = "default"
	}
	// Safety net: site is the visitor Host (handler-normalized), but cap it at
	// the unmask_event.site column width in case an unnormalized value slips in.
	site = fit(site, widthSite)
	host := e.Host
	if host == "" {
		host = "default"
	}
	host = fit(host, widthHost)

	var verdictID sql.NullInt64
	if e.JA4VerdictID > 0 {
		verdictID = sql.NullInt64{Int64: int64(e.JA4VerdictID), Valid: true}
	}
	occurred := e.OccurredAt
	if occurred.IsZero() {
		occurred = time.Now().UTC() // UTC-at-rest, matching the OccurredAt fill in InsertAsync
	}
	scheme := strings.ToLower(strings.TrimSpace(e.Scheme))
	if scheme != "http" && scheme != "https" {
		scheme = "" // stored as empty string for unknown / pre-X-Forwarded-Proto setups
	}
	port := e.Port
	if port < 0 || port > 65535 {
		port = 0
	}
	return []any{
		site, host, scheme, port, e.IPPacked, sqlStr(ua), ja4, verdict, verdictID, e.Phase,
		e.Flags, e.ReloadCount, cookieBV, cookieBR, payloadText, refID,
		occurred.UTC().Format(eventTimeFormat),
	}
}

// OnInsert, when set, sees every event as it is handed to the persistence
// layer -- once, whether it goes through Insert or InsertAsync, and before it
// is written, so a reader of the moment (the dashboard's live strip) is not a
// flush interval behind.  Set at startup, before any request is served; never
// swapped at runtime.  Must be quick and must not touch the database.
var OnInsert func(*Event)

// payloadMax is the size of payload_json a row may carry.
const payloadMax = 4000

// truncatedPayloadKeys: what is kept of a payload past payloadMax -- the keys
// the hunt groups a session by (bt), attributes it with (force_reason,
// force_rule, orig_path, ref) and orders it by (seq, elapsed_ms), and the
// short words a phase carries.  Everything else, the device attributes and
// the user agent among them, is what made the record big.
var truncatedPayloadKeys = []string{"bt", "force_reason", "force_rule", "force_default", "orig_path", "ref", "seq", "elapsed_ms", "ch_mode", "chmode", "kind", "method", "http_status", "cap_reason", "abandon_phase", "pass_verified", "pass_kind", "pass_refused", "verify_refused", "herd", "req_origin", "rl", "test"}

// truncatedPayload is the payload_json stored for a payload past
// payloadMax.  The whole payload used to be replaced by the mark alone,
// which took the beacon token with it: the row then belonged to no session
// and the reason to no rule.
func truncatedPayload(p map[string]any) string {
	kept := map[string]any{"_truncated": true}
	for _, k := range truncatedPayloadKeys {
		if v, ok := p[k]; ok {
			kept[k] = v
		}
	}
	b, err := json.Marshal(kept)
	if err != nil || len(b) > payloadMax {
		return `{"_truncated":true}`
	}
	return string(b)
}

// Insert writes one row into unmask_event.  Best-effort: failures only log.
func Insert(ctx context.Context, d *db.DB, e *Event) error {
	if d == nil {
		// A daemon without its database: the event goes unrecorded, as
		// InsertAsync lets it go, and before the notice.  The beacon of a
		// challenge page served meanwhile used to end here in a nil
		// dereference -- one stack trace in the log per page.
		return db.ErrNoDatabase
	}
	scrubOwnAdminURLs(e)
	if e != nil && OnInsert != nil {
		OnInsert(e)
	}
	return insertDirect(ctx, d, e)
}

// insertDirect is Insert without the OnInsert notice: the path InsertAsync
// falls back to when no flusher runs, after it has already given notice.
func insertDirect(ctx context.Context, d *db.DB, e *Event) error {
	if e != nil && e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now().UTC()
	}
	args := prepareInsertArgs(e)
	if args == nil {
		return errors.New("invalid event")
	}
	if _, err := d.ExecContext(ctx, insertStmt, args...); err != nil {
		// A canceled / expired request context -- the client disconnected before
		// this async insert finished, or the daemon is shutting down -- is
		// expected on a busy node and aborts the insert ("context canceled" or
		// the SQLite "interrupted" it maps to).  That is not an error worth a log
		// line (a small fraction of a busy node's inserts); real insert
		// failures, where the context is still live, still log.
		if ctx.Err() == nil {
			log.Printf("unmask_event insert failed: %v", err)
		}
		return err
	}
	written.add(writtenKeyOf(e), 1)
	return nil
}

// InsertWithin writes one row now when the database takes it within the
// given time, and leaves it with the flusher when it does not: the row is
// written a moment later, at the time it carries.  It reports whether the
// row was written directly.
//
// For a writer on a visitor's request (the challenge page's beacon) that
// wants its row readable at once and must not wait for it.  Against another
// writer's lock -- a prune chunk, the hourly aggregate, a backlog being
// written -- Insert waits out SQLite's busy timeout, five seconds, with one
// of the pool's few connections in hand.  Beacons arriving meanwhile each
// waited for a connection and then for their own five seconds, one after
// the other: in a test, eight sent together behind a held lock were answered
// after 11 to 54 seconds, and whatever else needed a connection waited with
// them.  The rows went to the flusher at the end of that wait all the same.
//
// The notice (OnInsert) is given once, whichever way the row goes; Insert
// followed by InsertAsync gave it twice.  While the writes are held
// (db.HoldWrites) the direct write is not tried: the lock is another
// process's for minutes, and the flusher keeps the rows until it is free.
//
// The direct write does not end with ctx: a statement nothing interrupts has
// either written the row or not, so a row is neither lost to a client that
// hung up meanwhile nor written twice.  MariaDB's writers do not wait on one
// another the way SQLite's do, and there within is for the connection alone
// (insertOnServer).
func InsertWithin(ctx context.Context, d *db.DB, e *Event, within time.Duration) bool {
	if d == nil || e == nil {
		return false
	}
	scrubOwnAdminURLs(e)
	if e.OccurredAt.IsZero() {
		e.OccurredAt = time.Now().UTC()
	}
	if OnInsert != nil {
		OnInsert(e)
	}
	if d.WritesHeld() {
		enqueue(d, e)
		return false
	}
	args := prepareInsertArgs(e)
	if args == nil {
		return false // a row no writer takes (insertDirect, the flusher's insertArgs)
	}
	ctx = context.WithoutCancel(ctx)
	if d.Driver != db.DriverSQLite {
		return insertOnServer(ctx, d, e, within, args)
	}
	if _, err := d.ExecWithin(ctx, within, insertStmt, args...); err != nil {
		// A lock that outlasted the wait, or no connection free in time, is
		// the case this is for, and the flusher reports what it cannot
		// write.  Anything else is worth a line here.
		if !db.IsTransientWriteErr(err) && !errors.Is(err, context.DeadlineExceeded) {
			log.Printf("unmask_event insert failed: %v", err)
		}
		enqueue(d, e)
		return false
	}
	written.add(writtenKeyOf(e), 1)
	return true
}

// serverInsertMax is how long a row InsertWithin sends to a MariaDB may stay
// without an answer: longer than the server itself waits for a lock (50
// seconds), so that a row which met one comes back refused, for the flusher.
var serverInsertMax = time.Minute

// unanswered counts the rows sent to a MariaDB that gave no answer within
// serverInsertMax.  They may be in the table or not, so nothing writes them
// again, and GlobalFlusherDropped has them among the events let go.
var unanswered atomic.Uint64

// insertOnServer is InsertWithin on a MariaDB.  The row goes to the flusher
// while nothing of it has been sent (no connection free within the time
// given) and when the server refused it.
//
// It ran under the request's context, and while the database was slow a
// closed tab or a lost connection ended the statement: the row was then in no
// table, in no queue, in no count and in no log.
func insertOnServer(ctx context.Context, d *db.DB, e *Event, within time.Duration, args []any) bool {
	cctx, cancel := context.WithTimeout(ctx, within)
	conn, err := d.Conn(cctx)
	cancel()
	if err != nil {
		enqueue(d, e)
		return false
	}
	defer conn.Close()
	wctx, cancel := context.WithTimeout(ctx, serverInsertMax)
	defer cancel()
	if _, err = conn.ExecContext(wctx, insertStmt, args...); err == nil {
		written.add(writtenKeyOf(e), 1)
		return true
	}
	if wctx.Err() != nil {
		log.Printf("unmask_event insert: no answer from the database in %v; the row may be missing (%d such rows since the start)", serverInsertMax, unanswered.Add(1))
		return false
	}
	// A connection the server had closed while it was idle was not sent
	// anything either; that is no failure.
	if !errors.Is(err, driver.ErrBadConn) {
		log.Printf("unmask_event insert failed: %v", err)
	}
	enqueue(d, e)
	return false
}

// Row is one row produced by tail / SSE.  Distinct from Event used for Insert
// (this is the output-side struct).
//
// Date is a UTC string ("2006-01-02 15:04:05.000").  Clients that want to
// reformat in the picker's TZ should use TsMs (unix millis) with the JS Date
// API; Ts (unix sec) is kept for callers that do not need sub-second precision.
type Row struct {
	ID          int64  `json:"id"`
	Date        string `json:"date"`
	Ts          int64  `json:"ts"`    // unix sec (0 if parse failed / not retrieved)
	TsMs        int64  `json:"ts_ms"` // unix millis; sub-second precision for the hunt log
	Site        string `json:"site"`
	Host        string `json:"host,omitempty"`   // identifies "which machine produced this row" on a shared DB.  Omitted on single-host installs.
	Scheme      string `json:"scheme,omitempty"` // "http" / "https" -- server-side captured from X-Forwarded-Proto so the URL popover can build a real address.  Empty for rows ingested before migration 0010.
	Port        int    `json:"port,omitempty"`   // listener port captured server-side from X-Forwarded-Port.  0 = unknown / pre-migration.
	IP          string `json:"ip"`
	UA          string `json:"ua,omitempty"`
	JA4         string `json:"ja4,omitempty"`
	Verdict     string `json:"verdict,omitempty"`
	Phase       string `json:"phase"`
	Flags       int    `json:"flags"`
	ReloadCount int    `json:"reload_count"`
	// CookieBV / CookieBR: the pass cookie and the reload counter as the
	// request carried them, for the server's own readers.  Never serialized:
	// a _bv value is a live credential for the visitor it was minted for,
	// and the live tail's stream sent it to every signed-in role.
	CookieBV string `json:"-"`
	CookieBR string `json:"-"`
	Payload  string `json:"payload,omitempty"`
	// Action: sub-decision extracted from payload_json ("pass" / "block" etc).
	// Primarily meaningful for phase=check (the auth_request action value).
	// Used by the UI to display "check(pass)" / "check(block)".
	Action string `json:"action,omitempty"`
	// RLZone: zone name hit by rate-limit.  Sourced from payload "rl_zone".
	// Empty for normal requests (not a rate-limit hit).
	RLZone string `json:"rl_zone,omitempty"`
	// Path: original URL path the client requested.  Sourced from payload_json
	// "orig_path" (the path before challenge HTML was returned / the
	// auth_request origin URI).  Query string included.  Shown in the URL
	// column of the raw hunt log table.
	Path string `json:"path,omitempty"`
	// Referer: the page the visitor came from, captured server-side from the
	// Referer header at challenge-serve / forward-auth-check time.  Display-only
	// context for the hunt log ("did a human navigating from our own pages get
	// challenged?"); empty on most rows (bots omit it, and native passes never
	// reach the daemon).  Sourced from payload_json "referer".
	Referer string `json:"referer,omitempty"`
	// LocalPort: the port this nginx accepted the request on, recorded ONLY when
	// it disagrees with Port -- which happens exactly when a load balancer
	// forwarded a proto but no port, making Port an inference from the scheme.
	// 0 on every unproxied install (and on rows written before this shipped).
	// The hunt popover shows it beside Port so that inference can be checked.
	LocalPort int `json:"local_port,omitempty"`
	// BeaconToken: identifier minted per challenge HTML serve and echoed by
	// every subsequent beacon from that challenge session.  Used by the hunt
	// UI's "session view" to collapse 3-5 rows of one challenge fire into a
	// single row.  Different challenge serves get different tokens, so a bot
	// reloading repeatedly is never accidentally merged.
	BeaconToken string `json:"bt,omitempty"`
	// Ref: the short human-readable correlation id shown at the bottom of the
	// challenge / deny / ban page (the "Ref" a blocked visitor quotes when they
	// contact support).  Sourced from payload "ref".  Lets an operator tie that
	// report back to this exact serve event + its decision context via
	// `unmask events --ref`.  Empty on phases that never render a page.
	Ref string `json:"ref,omitempty"`
	// LBWarning: operator-misconfiguration / spoof signal sourced from payload
	// "lb_warning".  Non-empty on a phase=check row (forward-auth, up to
	// 0.1.61) whose request carried an LB-forwarded header (X-Client-JA4 /
	// X-Unmask-Site) the admin's trust settings rejected -- almost always an
	// operator setup gap, occasionally a visitor probing whether the header
	// is honored.  Nothing writes it now; old rows keep it.
	LBWarning string `json:"lb_warning,omitempty"`
	// Reason: roaming-rebind decision sourced from payload "reason".  On
	// phase=bv_rebind_reject it is the refusal cause (PhaseBVRebindReject lists
	// them); on phase=bv_rebind it is how the rebind passed (ja4_relaxed / asn /
	// match).  Lets the hunt log render "bv_rebind_reject(ja4_mismatch)" /
	// "bv_rebind(ja4_relaxed)" so an operator sees WHY/HOW a roaming rebind went
	// the way it did.
	Reason string `json:"reason,omitempty"`
	// ForceReason: why a challenge was forced, sourced from payload
	// "force_reason" (rate_limit / ja4_bot / honeypot / banned / protected /
	// ua_target / cloud_herd / test / none).  Present on phase=serve rows.  Distinct from Reason above
	// (the roaming-rebind cause); notably surfaces rate_limit so a rate-limit
	// block is greppable / countable from `unmask events`.
	ForceReason string `json:"force_reason,omitempty"`
	// Rule: the operator's rule that decided the row, when one did -- a
	// custom rule's id from payload "force_rule" (a challenge the rule
	// raised; every beacon echoes it like force_reason) or "deny_rule" (the
	// entry a deny axis matched: an AS number, a country code, a rule id).
	Rule string `json:"rule,omitempty"`
	// ByDefault: no rule did, but the default action of the ASN or the country
	// filter (payload "force_default").  Rule is what it goes by there: the
	// visitor's country, or "(default)" for a network or an address of no known
	// country.  Of a challenge; a refusal does not say.
	ByDefault bool `json:"by_default,omitempty"`
	// RuleNote: the popover behind the reason badge -- Rule by the name the
	// page gives it, linking to where it is set; filled by the handler that
	// knows the rules; not part of the record.
	RuleNote template.HTML `json:"-"`
	// ServeJA4: the JA4 the challenge was SERVED to, echoed back by every
	// beacon (payload "serve_ja4") the way force_reason travels.  Beacons
	// arrive on their own TLS connection, and the same device can present a
	// different fingerprint there -- so a beacon row's JA4 column and its
	// serve-time force_reason can honestly disagree.  This field lets the UI
	// say so on the one row, which matters exactly when the operator filters
	// to a beacon phase and the sibling serve row is not on screen.  Empty on
	// serve/check rows and on events recorded before the field existed.
	ServeJA4 string `json:"serve_ja4,omitempty"`
	// ChMode: the chain the serve offered (pow_only / captcha_only /
	// pow_then_captcha / deny).  Present on phase=serve rows.  What actually
	// happened is a separate row -- a phase=captcha beacon means the CAPTCHA
	// was really shown -- but this answers the question at the point of the
	// decision, without correlating a session.
	ChMode string `json:"ch_mode,omitempty"`
	// Seq / ElapsedMs: the browser's account of when it sent this beacon --
	// which number in the page's own sequence, and how long after the page
	// started.  -1 means the beacon carried neither (a server-side row such as
	// serve, or a page from before the counter shipped).
	//
	// These exist because date_created answers a different question: it is
	// arrival, and beacons leaving in one JS tick arrive in whichever order the
	// network settled on.  Ordering a session by arrival therefore prints a
	// route the visitor never walked.  Untrusted input, so their reach stops at
	// arranging the rows of the session that supplied them.
	// CapReason: present on phase=captcha rows; empty elsewhere and on rows
	// recorded before the field shipped.
	CapReason string `json:"cap_reason,omitempty"`
	Seq       int    `json:"seq,omitempty"`
	ElapsedMs int    `json:"elapsed_ms,omitempty"`
	// AbandonPhase / LeftAtMs / NoticeDelayMs: departure detail, sourced from
	// the abandon beacon.  AbandonPhase is the step the visitor was on when
	// they left; LeftAtMs is when they actually left (the browser's own event
	// timestamp) and NoticeDelayMs how much later the page was able to run the
	// handler, so only the first answers "how long did they wait".  Empty /
	// zero off abandon rows.
	AbandonPhase string `json:"abandon_phase,omitempty"`
	// AbandonVia: "pagehide" (left the page -- navigated away or closed) or
	// "hidden" (only backgrounded the tab, so they may still come back).  The
	// distinction browsers DO let us make, unlike Back-vs-close.
	AbandonVia    string `json:"abandon_via,omitempty"`
	LeftAtMs      int    `json:"left_at_ms,omitempty"`
	NoticeDelayMs int    `json:"notice_delay_ms,omitempty"`
	// PassedAfter: on phase=abandon rows, whether the same address obtained a
	// pass within the next 30 seconds -- i.e. whether leaving this attempt was
	// the end of it, or just a detour on the way in.
	//
	// It used to count ANY later event from the address, on the theory that
	// pressing Back lands the visitor somewhere and produces a request while
	// closing the tab produces silence.  That reads a bot's next attempt as a
	// human going back: a client challenged, abandoning, and being challenged
	// again three seconds later produced a "they stayed" on the first abandon
	// and again on the second, having never once been let in.  Seen on a
	// production node, and it is the common case -- a bot that loops is exactly
	// the client that abandons most.
	//
	// So the bar is a pass (bv_*), which is the one event that means the gate
	// opened.  bv_rebind counts (a silently re-bound cookie IS entry);
	// bv_rebind_reject does not, being a refusal.  0 means no pass was seen --
	// honest about what is knowable, since a visitor who already holds a cookie
	// and browses on produces no event at all in native mode.
	PassedAfter int `json:"passed_after,omitempty"`
}

// extractAction is a lightweight parser that pulls "action" out of payload_json.
// Faster than calling a JSON parser (phase=check only, but high-volume).
// Returns "" on failure / missing / malformed input.
func extractAction(payload string) string {
	return extractStringField(payload, "action", 32)
}

// extractRLZone pulls "rl_zone" out of payload_json.  Requests that are not
// rate-limit hits do not carry it (returns "").  Zone names are alnum + "_"
// up to 32 chars.
func extractRLZone(payload string) string {
	return extractStringField(payload, "rl_zone", 32)
}

// extractLBWarning pulls "lb_warning" out of payload_json.  Only the
// forward-auth check wrote it (phase=check rows, up to 0.1.61), when the
// request carried an LB-forwarded header the admin's trust config rejected;
// read on so those rows keep displaying.  Cap at 256 chars; the writer
// concatenated at most a couple of short fixed strings, so anything longer is
// malformed.
func extractLBWarning(payload string) string {
	return extractStringField(payload, "lb_warning", 256)
}

// extractBeaconToken pulls "bt" out of payload_json.  The token is generated
// per challenge HTML serve and carried by every subsequent beacon from that
// challenge session (load / pow / captcha / verify_ok / etc.), so it is the
// natural primary key for collapsing the hunt-log table into one row per
// challenge session.  Empty for `phase=check` rows (= the auth_request
// subrequest never opens a challenge), in which case the hunt UI falls back
// to "no grouping" for that row.
func extractBeaconToken(payload string) string {
	return extractStringField(payload, "bt", 64)
}

// extractRef pulls "ref" out of payload_json -- the 16-hex-char correlation id
// shown on the challenge / deny / ban page.
func extractRef(payload string) string {
	return extractStringField(payload, "ref", 16)
}

// extractReason pulls "reason" out of payload_json -- the rebind-refusal cause
// on phase=bv_rebind_reject (PhaseBVRebindReject lists them).  Empty on phases
// that don't carry it.
func extractReason(payload string) string {
	return extractStringField(payload, "reason", 24)
}

// decorateRowFromPayload fills every payload-derived Row field.  ONE function on
// purpose: FetchSince, FetchPaged and scanEventRows each decorate rows, and
// maintaining the extract list per-site is how force_reason ended up populated
// on one path and missing on the other two (partial-row-shape bug).  Path is
// phase-independent (load / serve / check); BeaconToken rides every
// challenge-flow phase and is absent on phase=check.
func decorateRowFromPayload(row *Row, payload string) {
	row.Path = extractPath(payload)
	row.Referer = unescapeJSONText(extractStringField(payload, "referer", 300))
	row.LocalPort = extractIntField(payload, "local_port")
	row.BeaconToken = extractBeaconToken(payload)
	row.Ref = extractRef(payload)
	row.Reason = extractReason(payload)
	row.ForceReason = extractForceReason(payload)
	row.Rule = extractRule(payload)
	row.ByDefault = extractIntField(payload, "force_default") == 1
	row.ServeJA4 = extractStringField(payload, "serve_ja4", 40)
	row.ChMode = extractStringField(payload, "ch_mode", 24)
	// What the browser said about its own timing, kept beside what the server
	// measured.  date_created is when the beacon ARRIVED, and arrival order is
	// not emission order: phases sent in one JS tick race each other over the
	// wire.  Seq is the emission order the page counted, ElapsedMs the interval
	// it measured; the hunt log orders on those and spaces the timeline by
	// them, while every filter and rollup keeps using the server's clock.
	// Both are client-supplied and thus untrusted -- deliberately confined to
	// arranging one session's own rows, where a lie costs the liar only.
	// Why a CAPTCHA was put on screen, as the page recorded it rather than as
	// the timeline implies: "chain" (the operator asked for captcha_only),
	// "pow_then_captcha" (the configured chain's second leg) or "flags_retry"
	// (the client tripped the bot-flag threshold after a retry -- a page-side
	// escalation the server cannot know at serve time).  Only the last is a
	// departure from what was served, and reading it here is what keeps the
	// hunt log from having to guess.
	row.CapReason = extractStringField(payload, "cap_reason", 24)
	row.Seq = extractIntFieldOr(payload, "seq", -1)
	row.ElapsedMs = extractIntFieldOr(payload, "elapsed_ms", -1)
	if row.Phase == "abandon" {
		row.AbandonPhase = extractStringField(payload, "abandon_phase", 32)
		row.AbandonVia = extractStringField(payload, "abandon_via", 16)
		row.LeftAtMs = extractIntField(payload, "left_at_ms")
		row.NoticeDelayMs = extractIntField(payload, "notice_delay_ms")
	}
}

// extractIntField pulls a bare (unquoted) numeric field out of payload_json,
// reading an absent field as zero.
func extractIntField(payload, key string) int {
	return extractIntFieldOr(payload, key, 0)
}

// extractIntFieldOr is extractIntField for fields where zero is a real value
// and so cannot double as "absent" -- seq counts from 0, and a load beacon can
// genuinely report elapsed_ms 0.  Callers pass a sentinel they can test for.
//
// Same hand-rolled approach as extractStringField: these run on every hunt row,
// and a full JSON parse per row costs more than the field is worth.  Only
// unsigned digits are accepted, so a negative or oversized client value reads
// as absent rather than as a number that could reorder a timeline.
func extractIntFieldOr(payload, key string, missing int) int {
	needle := `"` + key + `":`
	i := strings.Index(payload, needle)
	if i < 0 {
		return missing
	}
	rest := payload[i+len(needle):]
	j := 0
	for j < len(rest) && (rest[j] == ' ') {
		j++
	}
	start := j
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j == start || j-start > 12 {
		return missing
	}
	n, err := strconv.Atoi(rest[start:j])
	if err != nil {
		return missing
	}
	return n
}

// extractForceReason pulls "force_reason" out of payload_json -- why a challenge
// was forced (rate_limit / ja4_bot / honeypot / banned / protected / ua_target / test /
// none).  Recorded on phase=serve rows; empty elsewhere.
func extractForceReason(payload string) string {
	return extractStringField(payload, "force_reason", 24)
}

// extractRule pulls the rule that decided the row out of payload_json:
// "force_rule" (the custom rule behind a custom_rule challenge) or, on a
// deny row, "deny_rule" (the entry the axis matched).
func extractRule(payload string) string {
	if s := extractStringField(payload, "force_rule", 40); s != "" {
		return s
	}
	return extractStringField(payload, "deny_rule", 40)
}

// extractPath pulls a URL path out of payload_json.  Field names vary by phase:
//   - phase=check (forward-auth mode): "uri" (X-Original-URI or RequestURI)
//   - phase=serve (challenge HTML served, e.g. via rate-limit hit): "orig_path"
//   - phase=load / pow / captcha / verify_ok / verify_ng / etc: "url" sent by
//     the client (location.href).  In forward-auth mode nginx dispatches
//     internally via error_page, so the original URL stays in the URL bar
//     and challenge.js sends it through.  Native mode rewrites to
//     /unmask/challenge/..., so we prefer "orig_path" sent via
//     window.UNMASK.orig_path embedded in challenge.html.
//
// Used by the URL column in the raw hunt log table.
func extractPath(payload string) string {
	if p := extractStringField(payload, "orig_path", 1024); p != "" {
		return unescapeJSONText(p)
	}
	if p := extractStringField(payload, "uri", 1024); p != "" {
		return unescapeJSONText(p)
	}
	// "url" field (location.href sent by challenge.js).  If full URL, strip
	// the host and return path + query only.
	if u := extractStringField(payload, "url", 1024); u != "" {
		return urlToPath(unescapeJSONText(u))
	}
	return ""
}

// unescapeJSONText turns a value as it sits inside payload_json back into the
// text it encodes.  extractStringField hands back the stored bytes, and the
// writer's serializer stores "&", "<" and ">" as \u0026 / \u003c / \u003e --
// so a URL with two query parameters, or a referer from a search engine, used
// to reach the operator with the escapes in it.  The enum-like fields (phase
// names, reasons, tokens) never hold such a character and skip this; it is
// for the two free-text fields an operator reads, the path and the referer.
//
// A value without a backslash is returned as is, which is nearly all of them.
// One that does not decode (cut at the extractor's cap, mid-escape) is also
// returned as is: a slightly raw string is worth more than an empty cell.
func unescapeJSONText(v string) string {
	if !strings.Contains(v, `\`) {
		return v
	}
	var out string
	if err := json.Unmarshal([]byte(`"`+v+`"`), &out); err != nil {
		return v
	}
	return out
}

// urlToPath: "https://example.com/foo?bar=1" -> "/foo?bar=1".
// If there is no scheme/host (already a path), return as-is.  The challenge
// HTML URL itself (/unmask/challenge/...) is expected to be excluded by the
// caller (relevant phases prefer orig_path, so this only fires under
// forward-auth mode where the URL bar still holds the original URL).
func urlToPath(u string) string {
	if u == "" {
		return ""
	}
	if u[0] == '/' {
		return u
	}
	i := strings.Index(u, "://")
	if i < 0 {
		return ""
	}
	rest := u[i+3:]
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		return rest[j:]
	}
	return "/"
}

// extractStringField is the shared string-field extractor.  maxLen caps the
// expected upper bound.
func extractStringField(payload, key string, maxLen int) string {
	if payload == "" {
		return ""
	}
	needle := `"` + key + `":"`
	idx := strings.Index(payload, needle)
	if idx < 0 {
		return ""
	}
	rest := payload[idx+len(needle):]
	// Find the closing quote, skipping \" (and any other \x) escapes so a value
	// containing an escaped quote isn't truncated early (L-C2).  The returned
	// slice keeps the JSON escaping; a caller needing literal text unescapes it.
	end := -1
	for i := 0; i < len(rest) && i <= maxLen; i++ {
		if rest[i] == '\\' {
			i++ // skip the escaped character
			continue
		}
		if rest[i] == '"' {
			end = i
			break
		}
	}
	if end < 0 {
		return ""
	}
	return rest[:end]
}

// eventTimeLayouts lists the layouts admin writes into date_created.
// The millisecond format is canonical; the ISO-8601 variant is what
// modernc/sqlite returns to Go for the same value.
//
// The bare-second layouts are the robust fallback: Go's time.Parse
// auto-absorbs a fractional second after the seconds field when the
// layout itself carries no fractional specifier, so they match ANY
// precision (.35 / .350 / .350000 / none).  Without them a value with
// other than exactly 3 fractional digits (= e.g. a DATETIME(2) column,
// or a trailing-zero-trimmed store) fails every strict layout, falls
// through to the raw-string branch with ts=0, and the operator sees an
// un-reformatted UTC string (= no operator-TZ, no JST) on the hunt log.
// Keep in sync with dashboard.parseDateTimeToUnix.
var eventTimeLayouts = []string{
	"2006-01-02 15:04:05.000",
	"2006-01-02T15:04:05.000Z",
	"2006-01-02 15:04:05",
	"2006-01-02T15:04:05Z",
}

// normalizeEventTime unifies a driver-returned date_created (SQLite hands back
// TEXT, MariaDB a time.Time) into a UTC display string, unix seconds and unix
// millis.  An unparseable value surfaces as the cleaned raw string with ts 0.
func normalizeEventTime(date sql.NullTime, dateStr sql.NullString) (display string, tsSec, tsMs int64) {
	var t time.Time
	switch {
	case date.Valid:
		t = date.Time.UTC()
	case dateStr.Valid:
		for _, layout := range eventTimeLayouts {
			if parsed, err := time.Parse(layout, dateStr.String); err == nil {
				t = parsed.UTC()
				break
			}
		}
		if t.IsZero() {
			s := strings.TrimSuffix(strings.ReplaceAll(dateStr.String, "T", " "), "Z")
			return s, 0, 0
		}
	default:
		return "", 0, 0
	}
	return t.Format(eventTimeFormat), t.Unix(), t.UnixMilli()
}

// fetchSinceSQL is FetchSince's statement.
//
// A bounded range on SQLite is read NOT INDEXED.  SQLite plans without
// statistics here, and takes a site, phase or host filter's own index as soon
// as the filter is there: every row of that site, phase or host, sorted into
// id order, to answer for the few rows past sinceID -- on each poll of each
// open live tail, the cost of the site's whole history.  The bounded range is
// the rows that arrived since the last poll; NOT INDEXED pins the walk along
// it by rowid (the rowid is no index, so it is still used) and the filters
// are checked row by row.  An open range keeps the planner's choice: its walk
// could run the length of the table.  MariaDB's planner weighs the id range
// against the filter's index itself.
func fetchSinceSQL(driver db.Driver, sinceID, upTo int64, site, phase string, hosts []string, limit int) (string, []any) {
	from := "unmask_event"
	if upTo > 0 && driver == db.DriverSQLite {
		from += " NOT INDEXED"
	}
	stmt := `SELECT id, date_created, site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict,
	         phase, flags, reload_count, cookie_bv, cookie_br, payload_json
	         FROM ` + from + ` WHERE id > ?`
	args := []any{sinceID}
	if upTo > 0 {
		stmt += " AND id <= ?"
		args = append(args, upTo)
	}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	if phase != "" {
		stmt += " AND phase = ?"
		args = append(args, phase)
	}
	if hf, hargs := HostFilter(hosts); hf != "" {
		stmt += hf
		args = append(args, hargs...)
	}
	stmt += " ORDER BY id ASC LIMIT ?"
	args = append(args, limit)
	return stmt, args
}

// FetchSince returns rows with id > sinceID, optionally filtered by site / phase / hosts.
// Ordered by id ASC.  Limit is capped to 1..500.  Called by both CLI tail and SSE.
//
// upTo > 0 bounds the range to id <= upTo: a poller reads MaxID first and
// reads no further, so that it can move past the rows its filters skipped
// (the admin's live tail).  0 leaves the range open (the CLI tail).
//
// hosts: nil / empty means all hosts.  Non-empty narrows with IN (...) (for
// the dashboard's multi-select filter).  "All hosts" is the default; non-empty
// is used only when a host filter is requested.
func FetchSince(ctx context.Context, d *db.DB, sinceID, upTo int64, site, phase string, hosts []string, limit int) ([]Row, error) {
	if limit < 1 {
		limit = 1
	} else if limit > 500 {
		limit = 500
	}
	stmt, args := fetchSinceSQL(d.Driver, sinceID, upTo, site, phase, hosts, limit)

	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Row, 0, 32)
	for rows.Next() {
		var (
			id, flags, rcount    int64
			date                 sql.NullTime
			dateStr              sql.NullString
			site_, host_, phase_ string
			scheme_              sql.NullString
			port_                sql.NullInt64
			ipBytes              []byte
			ua, ja4, verdict     sql.NullString
			cBV, cBR, payload    sql.NullString
		)
		// SQLite returns TEXT as string; MariaDB returns DATETIME as time.Time.  Handle both.
		if d.Driver == db.DriverSQLite {
			if err := rows.Scan(&id, &dateStr, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		} else {
			if err := rows.Scan(&id, &date, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		}
		dStr, ts, tsMs := normalizeEventTime(date, dateStr)
		r := Row{
			ID:          id,
			Date:        dStr,
			Ts:          ts,
			TsMs:        tsMs,
			Site:        site_,
			Host:        host_,
			Scheme:      scheme_.String,
			Port:        int(port_.Int64),
			IP:          unpackIP(ipBytes),
			UA:          ua.String,
			JA4:         ja4.String,
			Verdict:     verdict.String,
			Phase:       phase_,
			Flags:       int(flags),
			ReloadCount: int(rcount),
			CookieBV:    cBV.String,
			CookieBR:    cBR.String,
			Payload:     payload.String,
		}
		if r.Phase == "check" {
			r.Action = extractAction(payload.String)
			r.RLZone = extractRLZone(payload.String)
			r.LBWarning = extractLBWarning(payload.String)
		}
		decorateRowFromPayload(&r, payload.String)
		out = append(out, r)
	}
	return out, rows.Err()
}

// huntWindowKey carries a custom [from,to] range (unix sec UTC) through ctx so
// the hunt queries can bound to an operator-chosen period instead of only the
// trailing `sinceMin`.  Kept local to the events package (a tiny mirror of
// dashboard's Window plumbing) to avoid an events->dashboard import cycle.
type huntWindowKey struct{}

// WithHuntWindow attaches a custom [fromTS,toTS] window to ctx.  The hunt
// handler calls this once for range=custom, the statistics page for a range of
// its own that is not a preset; FetchPaged / RankBy* then bound to it.  A zero /
// inverted pair is ignored (the trailing sinceMin applies).
func WithHuntWindow(ctx context.Context, fromTS, toTS int64) context.Context {
	return context.WithValue(ctx, huntWindowKey{}, [2]int64{fromTS, toTS})
}

// huntFreezeKey carries the id the hunt page froze its result set at.
type huntFreezeKey struct{}

// WithHuntFreeze bounds every subsequent hunt query to rows that already
// existed when the operator started paging.
//
// Without it, offset paging over a log that is still being written double-shows
// rows: `?offset=100` means "skip the newest 100", and by the time the operator
// clicks it, events have arrived and pushed the rows they just read down past
// that mark, so the next page opens with rows from the previous one.  A busy
// node writes fast enough for the whole page to be rows already seen.
//
// The bound is an id rather than a timestamp because ids are assigned at INSERT
// while date_created is captured earlier, when the event enters the write
// queue: a row flushed after the freeze can still carry a timestamp from before
// it, and a timestamp bound would let exactly those rows shift the paging it is
// meant to hold still.
func WithHuntFreeze(ctx context.Context, maxID int64) context.Context {
	return context.WithValue(ctx, huntFreezeKey{}, maxID)
}

// huntFreeze returns the frozen upper-bound id, or 0 when the view is live.
func huntFreeze(ctx context.Context) int64 {
	id, _ := ctx.Value(huntFreezeKey{}).(int64)
	return id
}

// MaxEventID is the freeze point the hunt page pins its paging to: the newest
// row that exists right now.  Filters are deliberately not applied -- the id
// only has to separate "already stored" from "arrived while the operator was
// reading", and an unfiltered MAX(id) is an index lookup.
func MaxEventID(ctx context.Context, d *db.DB) (int64, error) {
	var id sql.NullInt64
	if err := d.QueryRowContext(ctx, `SELECT MAX(id) FROM unmask_event`).Scan(&id); err != nil {
		return 0, err
	}
	return id.Int64, nil
}

// dateCreatedWindow returns the date_created predicate for a hunt query: the ctx
// custom window when present, else the trailing `date_created > now-sinceMin`,
// else "" when sinceMin<=0 (the "0 = unlimited" contract FetchPaged relies on).
func dateCreatedWindow(ctx context.Context, d *db.DB, sinceMin int) string {
	if w, ok := ctx.Value(huntWindowKey{}).([2]int64); ok && w[0] > 0 && w[1] > w[0] {
		lo := time.Unix(w[0], 0).UTC().Format("2006-01-02 15:04:05")
		hi := time.Unix(w[1], 0).UTC().Format("2006-01-02 15:04:05")
		return "date_created >= '" + lo + "' AND date_created <= '" + hi + "'"
	}
	if sinceMin > 0 {
		return "date_created > " + d.NowMinusMinutes(sinceMin)
	}
	return ""
}

// FetchPaged fetches the most recent rows id DESC, limit per page from offset.  Used by the hunt tab UI.
//
//	filter: ipSubstr (one address or a network, ParseIPFilter), ja4Substr (LIKE on JA4), phase, sinceMin (now - sinceMin minutes; 0 for unlimited)
//	site  : "" for all sites; non-empty narrows to that one site (single-select filter).
//	hosts : nil/empty for all hosts; non-empty narrows via IN (...) (multi-select filter).
//
// Sits on the shared SQLite / MariaDB driver abstraction.  Caps at limit 1000 / offset 100000.
// SessionBleed is how many rows FetchPagedWithBleed reads on each side of the
// page window so a session split by the page boundary can still be shown
// whole.  What matters is not how many rows a session HAS (3-4 in practice)
// but how far they SPREAD once interleaved with concurrent traffic -- a
// 4-row session that takes a minute to finish can span hundreds of row
// positions on a busy install.  Sampled from a production log: a few percent
// of sessions spread past 8 rows (the old value, which left orphan fragments
// on page boundaries), and the tail past 200 is a rounding error.  200 covers
// all but a sliver for a worst-case read of pageSize+400 rows -- the bleed is
// fetched and scanned but never enriched, so the cost is a few ms of extra
// SQLite scan.  The residual tail still degrades to the fragment marker the
// UI draws.
const SessionBleed = 200

// FetchPagedWithBleed returns the page window plus SessionBleed rows on each
// side, and reports where the window starts within the returned slice.
//
// The log is ordered newest-first and paginated by ROW, while the hunt UI
// groups rows into sessions -- so a page boundary lands in the middle of a
// session roughly twice per page (measured: 2 of 41 sessions at offset 200),
// and the operator sees a chain with its head or tail missing.  Reading a
// little past both edges lets the UI complete those chains; the caller decides
// which sessions the page owns, so the extra rows never add sessions of their
// own (see the handler).
func FetchPagedWithBleed(ctx context.Context, d *db.DB, ipSubstr, ja4Substr, uaSubstr, ref, phase, forceReason, site string, hosts []string, sinceMin int, limit, offset int) (rows []Row, windowStart int, err error) {
	if limit < 1 || limit > 1000 {
		limit = 100
	}
	if offset < 0 || offset > 100000 {
		offset = 0
	}
	lead := SessionBleed
	if lead > offset {
		lead = offset // first page: nothing newer to read
	}
	rows, err = FetchPaged(ctx, d, ipSubstr, ja4Substr, uaSubstr, ref, phase, forceReason, site,
		hosts, sinceMin, limit+lead+SessionBleed, offset-lead)
	return rows, lead, err
}

// maxFetchRows caps a single FetchPaged read: the largest page (1000) plus a
// full bleed on both sides.  Out-of-range limits CLAMP to the nearest bound --
// resetting to 100 (the old behaviour) silently shrank the n=1000 page the
// moment the bleed pushed the request to 1016 rows.
const maxFetchRows = 1000 + 2*SessionBleed

// filterClause is the hunt's view of the event table as a WHERE clause: the
// filters FetchPaged reads by, so that a count over the same window
// (CountHourly) and a page of its rows agree on what "the window" holds.  It
// starts at "1=1" and returns the date predicate on its own as well, for the
// callers that pin a query to the date index with it.
func filterClause(ctx context.Context, d *db.DB, ipSubstr, ja4Substr, uaSubstr, ref, phase, forceReason, site string, hosts []string, sinceMin int) (where string, args []any, win string) {
	win = dateCreatedWindow(ctx, d, sinceMin)
	stmt := "1=1"
	args = []any{}
	// phase accepts a comma-separated list so the UI can offer meaningful
	// groups -- "everything that passed", "everything still in flight" -- which
	// is what an operator actually asks the log, rather than forcing one
	// concrete phase at a time and re-running the query for each.  Unknown
	// names are dropped instead of being passed to SQL: the value reaches here
	// from a query string.
	if phases := parsePhaseList(phase); len(phases) > 0 {
		stmt += " AND phase IN (" + strings.TrimSuffix(strings.Repeat("?,", len(phases)), ",") + ")"
		for _, p := range phases {
			args = append(args, p)
		}
	} else if strings.TrimSpace(phase) != "" {
		// Asked to filter, but nothing in the value is a real phase.  Return
		// nothing rather than everything: a typo must not silently hand back
		// the whole log while the form still shows a filter as applied.
		stmt += " AND 1=0"
	}
	// force_reason: the axis that raised the challenge, matched exactly against
	// payload "force_reason" (header / stale / asn / geo / honeypot / banned /
	// protected / rate_limit / ...).  Lets the hunt filter to "all challenges a
	// given axis forced".
	if forceReason != "" {
		stmt += " AND payload_json LIKE ?"
		args = append(args, `%"force_reason":"`+forceReason+`"%`)
	}
	if ja4Substr != "" {
		stmt += " AND ja4 LIKE ?"
		args = append(args, "%"+ja4Substr+"%")
	}
	// ua: case-insensitive substring over the stored User-Agent -- the hunt box
	// uses it to pull every request carrying a given crawler UA (e.g. the fake
	// "Googlebot" flood, whose source IPs the operator then wants to see).
	// LIKE is ASCII-case-insensitive on both engines here (SQLite default
	// NOCASE-less LIKE folds ASCII; MariaDB LIKE folds by the column collation),
	// which is what a UA search wants.  Same escaping posture as ja4 above --
	// the value rides a ? placeholder, so % / _ only widen the match, never
	// inject; the caller trims and length-caps it.
	if uaSubstr != "" {
		stmt += " AND user_agent LIKE ?"
		args = append(args, "%"+uaSubstr+"%")
	}
	// ref: the support correlation id, matched exactly against the indexed
	// ref_id column (migration 0025).  This used to be a LIKE over
	// payload_json, which read every row in the table -- 53 seconds on a
	// 3.4M-row production database, on the path an operator takes while a
	// blocked visitor is waiting for an answer.
	if ref != "" {
		stmt += " AND ref_id = ?"
		args = append(args, ref)
	}
	// IP is packed binary ([]byte 4 / 16 bytes), so LIKE cannot narrow it: a
	// network is the range from its first packed address to its last, which
	// the address index reads as it does one address.  The length is part of
	// it, because the two families sort into each other byte by byte
	// (2001:db8::1 lies between 32.1.13.0 and 32.1.13.255).
	if ipSubstr != "" {
		if p, err := ParseIPFilter(ipSubstr); err != nil {
			// Nothing, as for a phase that is none: the filter still shows.
			stmt += " AND 1=0"
		} else if lo, hi := packRange(p); p.IsSingleIP() {
			stmt += " AND ip_address = ?"
			args = append(args, lo)
		} else {
			col := "ip_address"
			if win != "" && wideNetwork(p) {
				// By the date: past a range of addresses the index is in no
				// order of time, so every row of the network was read and
				// sorted, however short the period.  The plus is what keeps
				// SQLite off that index; to MariaDB it is nothing, and its
				// planner goes by the number of rows.
				col = "+ip_address"
			}
			stmt += " AND " + col + " >= ? AND " + col + " <= ? AND LENGTH(ip_address) = ?"
			args = append(args, lo, hi, len(lo))
		}
	}
	// An ASN drill-down arrives as the set of addresses that resolved to the
	// network (see WithIPSet).  The event row carries no ASN column -- the
	// network is derived from the mmdb at display time -- so naming the
	// addresses is the only way to express "requests from this network".
	// An empty set means the network had no addresses in the window, which
	// must return nothing rather than everything.
	if set, ok := ipSetFrom(ctx); ok {
		packed := make([]any, 0, len(set))
		for _, ip := range set {
			if p := PackIP(ip); p != nil {
				packed = append(packed, p)
			}
		}
		if len(packed) == 0 {
			stmt += " AND 1=0"
		} else {
			stmt += " AND ip_address IN (" + strings.TrimSuffix(strings.Repeat("?,", len(packed)), ",") + ")"
			args = append(args, packed...)
		}
	}
	if site != "" {
		stmt += " AND site = ?"
		args = append(args, site)
	}
	hf, hargs := HostFilter(hosts)
	if ref != "" {
		// A ref names the one page a visitor was shown, whatever became of
		// the host that showed it.
		hf, hargs = hostInList(" AND host IN (", hosts)
	}
	stmt += hf
	args = append(args, hargs...)
	if win != "" {
		stmt += " AND " + win
	}
	// Hold the result set still while the operator pages through it (see
	// WithHuntFreeze).  Live views leave this unset.
	if maxID := huntFreeze(ctx); maxID > 0 {
		stmt += " AND id <= ?"
		args = append(args, maxID)
	}
	return stmt, args, win
}

func FetchPaged(ctx context.Context, d *db.DB, ipSubstr, ja4Substr, uaSubstr, ref, phase, forceReason, site string, hosts []string, sinceMin int, limit, offset int) ([]Row, error) {
	if limit < 1 {
		limit = 100
	}
	if limit > maxFetchRows {
		limit = maxFetchRows
	}
	if offset < 0 || offset > 100000 {
		offset = 0
	}
	where, args, _ := filterClause(ctx, d, ipSubstr, ja4Substr, uaSubstr, ref, phase, forceReason, site, hosts, sinceMin)
	stmt := `SELECT id, date_created, site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict,
	         phase, flags, reload_count, cookie_bv, cookie_br, payload_json
	         FROM unmask_event WHERE ` + where
	// Order by the millisecond ingest timestamp so same-second events keep
	// their true arrival order; id is the deterministic tie-breaker for the
	// rare case of two events sharing an identical millisecond.
	stmt += " ORDER BY date_created DESC, id DESC LIMIT ? OFFSET ?"
	args = append(args, limit, offset)

	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]Row, 0, limit)
	for rows.Next() {
		var (
			id, flags, rcount    int64
			date                 sql.NullTime
			dateStr              sql.NullString
			site_, host_, phase_ string
			scheme_              sql.NullString
			port_                sql.NullInt64
			ipBytes              []byte
			ua, ja4, verdict     sql.NullString
			cBV, cBR, payload    sql.NullString
		)
		if d.Driver == db.DriverSQLite {
			if err := rows.Scan(&id, &dateStr, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		} else {
			if err := rows.Scan(&id, &date, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		}
		dStr, ts, tsMs := normalizeEventTime(date, dateStr)
		row := Row{
			ID: id, Date: dStr, Ts: ts, TsMs: tsMs, Site: site_, Host: host_, Scheme: scheme_.String, Port: int(port_.Int64), IP: unpackIP(ipBytes),
			UA: ua.String, JA4: ja4.String, Verdict: verdict.String,
			Phase: phase_, Flags: int(flags), ReloadCount: int(rcount),
			CookieBV: cBV.String, CookieBR: cBR.String, Payload: payload.String,
		}
		if row.Phase == "check" {
			row.Action = extractAction(payload.String)
			row.RLZone = extractRLZone(payload.String)
			row.LBWarning = extractLBWarning(payload.String)
		}
		decorateRowFromPayload(&row, payload.String)
		out = append(out, row)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	fillAbandonPassedAfter(ctx, d, out)
	return out, nil
}

// PassedBefore reports whether an abandon row's visitor had passed when they
// left: the page is held open for a moment after the solve, and the cookie is
// written before that.
func (r Row) PassedBefore() bool {
	return r.Phase == "abandon" && strings.HasPrefix(r.AbandonPhase, "bv_")
}

// fillAbandonPassedAfter answers, for each abandon row on the page, whether
// that address got in during the next 30 seconds.
//
// The useful question is not "did they make another request" -- a bot looping
// on the challenge makes one every few seconds -- but "did the gate ever open
// for them".  A pass is the event that says so.
//
// One query per abandon row, and only for abandon rows -- a page of the hunt
// log holds a handful at most, so this costs nothing on the common path and
// nothing at all on pages with none.  A failing lookup leaves the field at 0
// rather than failing the page: this is a hint beside the row, not the row.
// Not asked of a visitor who had passed already (PassedBefore).
func fillAbandonPassedAfter(ctx context.Context, d *db.DB, rows []Row) {
	for i := range rows {
		if rows[i].Phase != "abandon" || rows[i].IP == "" || rows[i].PassedBefore() {
			continue
		}
		ipb := PackIP(rows[i].IP)
		if ipb == nil {
			continue
		}
		// The window bound is computed here rather than in SQL: SQLite spells
		// it datetime(x,'+30 seconds') and MariaDB DATE_ADD(x, INTERVAL 30
		// SECOND), and a formatted literal needs neither.
		if rows[i].TsMs == 0 {
			continue
		}
		until := time.UnixMilli(rows[i].TsMs).UTC().Add(30 * time.Second).Format(eventTimeFormat)
		var n sql.NullInt64
		// substr rather than LIKE 'bv_%': _ is a LIKE wildcard, and the escape
		// syntax differs between SQLite and MariaDB.  bv_rebind_reject is
		// excluded by name -- it is the one bv_ phase that means refused.
		err := d.QueryRowContext(ctx, `
            SELECT COUNT(*) FROM unmask_event
            WHERE ip_address = ? AND id <> ?
              AND date_created > ? AND date_created <= ?
              AND substr(phase, 1, 3) = 'bv_' AND phase <> 'bv_rebind_reject'`,
			ipb, rows[i].ID, rows[i].Date, until).Scan(&n)
		if err != nil {
			continue
		}
		rows[i].PassedAfter = int(n.Int64)
	}
}

// FetchByRef returns events whose payload carries the given correlation ref (the
// id shown on the challenge / deny / ban page).  Backs `unmask events --ref` so
// an operator can tie a blocked visitor's reported id to the exact serve event
// and its decision context (verdict / flags / ip / ja4 / time).  The ref is
// base32 + a dash, so it carries no SQL/LIKE metacharacters and the pattern is
// safe to assemble directly; callers still validate the charset before this.
func FetchByRef(ctx context.Context, d *db.DB, ref string, limit int) ([]Row, error) {
	if limit < 1 || limit > 500 {
		limit = 50
	}
	stmt := `SELECT id, date_created, site, host, scheme, port, ip_address, user_agent, ja4, ja4_verdict,
	         phase, flags, reload_count, cookie_bv, cookie_br, payload_json
	         FROM unmask_event WHERE ref_id = ? ORDER BY id DESC LIMIT ?`
	rows, err := d.QueryContext(ctx, stmt, ref, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanEventRows(d, rows)
}

// scanEventRows materializes Rows from a result set selecting the standard event
// column list (the same 16 columns FetchSince / FetchPaged select, in order).
func scanEventRows(d *db.DB, rows *sql.Rows) ([]Row, error) {
	out := make([]Row, 0, 32)
	for rows.Next() {
		var (
			id, flags, rcount    int64
			date                 sql.NullTime
			dateStr              sql.NullString
			site_, host_, phase_ string
			scheme_              sql.NullString
			port_                sql.NullInt64
			ipBytes              []byte
			ua, ja4, verdict     sql.NullString
			cBV, cBR, payload    sql.NullString
		)
		if d.Driver == db.DriverSQLite {
			if err := rows.Scan(&id, &dateStr, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		} else {
			if err := rows.Scan(&id, &date, &site_, &host_, &scheme_, &port_, &ipBytes, &ua, &ja4, &verdict,
				&phase_, &flags, &rcount, &cBV, &cBR, &payload); err != nil {
				return nil, err
			}
		}
		dStr, ts, tsMs := normalizeEventTime(date, dateStr)
		row := Row{
			ID: id, Date: dStr, Ts: ts, TsMs: tsMs, Site: site_, Host: host_, Scheme: scheme_.String, Port: int(port_.Int64), IP: unpackIP(ipBytes),
			UA: ua.String, JA4: ja4.String, Verdict: verdict.String,
			Phase: phase_, Flags: int(flags), ReloadCount: int(rcount),
			CookieBV: cBV.String, CookieBR: cBR.String, Payload: payload.String,
		}
		if row.Phase == "check" {
			row.Action = extractAction(payload.String)
			row.RLZone = extractRLZone(payload.String)
			row.LBWarning = extractLBWarning(payload.String)
		}
		decorateRowFromPayload(&row, payload.String)
		out = append(out, row)
	}
	return out, rows.Err()
}

// RankRow is one row of a ranking aggregate (used by the bot hunt tab for IP/UA/JA4 rankings).
type RankRow struct {
	Key   string // one of IP / UA / JA4
	Count int
}

// rankScope builds the optional site and hosts predicate of the hunt rankings,
// the same choice filterClause applies to the log under them.  Bound rather
// than interpolated: these take caller-supplied strings, and a site id is not
// something to trust into a statement.  Empty = every site, every host.
func rankScope(site string, hosts []string) (string, []any) {
	cond, args := "", []any{}
	if site != "" {
		cond, args = " AND site = ?", append(args, site)
	}
	hostCond, hostArgs := HostFilter(hosts)
	return cond + hostCond, append(args, hostArgs...)
}

// RankByIP aggregates unmask_event from the last sinceMin minutes by IP.  Top limit entries.
func RankByIP(ctx context.Context, d *db.DB, sinceMin, limit int, site string, hosts []string) ([]RankRow, error) {
	if limit < 1 || limit > 200 {
		limit = 30
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	cond, args := rankScope(site, hosts)
	args = append(args, limit)
	stmt := `SELECT ip_address, COUNT(*) AS c FROM unmask_event` + d.EventDateIndexHint(win) + `
	         WHERE ` + win + cond + `
	         GROUP BY ip_address ORDER BY c DESC LIMIT ?`
	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		// INDEXED BY turns a MISSING index into a hard error rather than a slow
		// plan (failed/blocked migrate, hand-rebuilt schema).  Degrade to the
		// unhinted slow-but-correct query instead of an empty hunt ranking.
		rows, err = d.QueryContext(ctx, `SELECT ip_address, COUNT(*) AS c FROM unmask_event
	         WHERE `+win+cond+`
	         GROUP BY ip_address ORDER BY c DESC LIMIT ?`, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RankRow{}
	for rows.Next() {
		var ipBytes []byte
		var c int
		if err := rows.Scan(&ipBytes, &c); err != nil {
			return nil, err
		}
		out = append(out, RankRow{Key: unpackIP(ipBytes), Count: c})
	}
	return out, rows.Err()
}

// RankByJA4 aggregates unmask_event from the last sinceMin minutes by JA4.
func RankByJA4(ctx context.Context, d *db.DB, sinceMin, limit int, site string, hosts []string) ([]RankRow, error) {
	if limit < 1 || limit > 200 {
		limit = 30
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	cond, args := rankScope(site, hosts)
	args = append(args, limit)
	// Pinned to the date index for the same reason as RankByIP: with no
	// equality on ja4, SQLite walks the whole (ja4, phase, date_created)
	// covering index to get the GROUP BY order for free, so the cost follows
	// the table, not the window -- and ANALYZE does not change its mind.
	// Measured on an 8M-row database: 678 MB read for a ONE HOUR window, 61-86 s
	// cold / 1.4-3 s warm; pinned, 14-40 MB and 0.5-2.7 s cold / 0.04-0.24 s warm.
	// This was the hunt page's first load after an idle spell, and every
	// page of it, since the rankings are recomputed per page.
	stmt := `SELECT COALESCE(ja4, ''), COUNT(*) AS c FROM unmask_event` + d.EventDateIndexHint(win) + `
	         WHERE ` + win + cond + `
	         GROUP BY ja4 ORDER BY c DESC LIMIT ?`
	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		// Same degradation as RankByIP: INDEXED BY makes a missing index a hard
		// error, and a slow ranking beats an empty one.
		rows, err = d.QueryContext(ctx, `SELECT COALESCE(ja4, ''), COUNT(*) AS c FROM unmask_event
	         WHERE `+win+cond+`
	         GROUP BY ja4 ORDER BY c DESC LIMIT ?`, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RankRow{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out = append(out, RankRow{Key: k, Count: c})
	}
	return out, rows.Err()
}

// SampleIPForJA4 returns the IP that appears the most often with the given
// JA4 fingerprint inside the last sinceMin minutes.  Used by the hunt page
// to surface a representative IP next to each JA4 ranking row so the
// operator can open the IP BAN dialog and report (ip, ja4) to community.
// Returns "" when no IP is found (= the JA4 only appears in events without
// an IP, or no events match).
func SampleIPForJA4(ctx context.Context, d *db.DB, sinceMin int, ja4 string) (string, error) {
	if ja4 == "" {
		return "", nil
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	stmt := `SELECT ip_address FROM unmask_event` + d.EventDateIndexHint(win) + `
	         WHERE ` + win + `
	           AND COALESCE(ja4, '') = ?
	           AND COALESCE(ip_address, '') <> ''
	         GROUP BY ip_address ORDER BY COUNT(*) DESC LIMIT 1`
	var ip []byte // packed, as the column keeps it
	row := d.QueryRowContext(ctx, stmt, ja4)
	err := row.Scan(&ip)
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		// Same missing-index degradation as RankByIP.
		row = d.QueryRowContext(ctx, `SELECT ip_address FROM unmask_event
	         WHERE `+win+`
	           AND COALESCE(ja4, '') = ?
	           AND COALESCE(ip_address, '') <> ''
	         GROUP BY ip_address ORDER BY COUNT(*) DESC LIMIT 1`, ja4)
		err = row.Scan(&ip)
	}
	if err != nil {
		if err == sql.ErrNoRows {
			return "", nil
		}
		return "", err
	}
	return unpackIP(ip), nil
}

// RankServes ranks the window's challenge serves (phase 'serve') by address
// ("ip"), fingerprint ("ja4") or user agent ("ua").  RankByIP and its kin
// count every event, which for a browser that runs the challenge page is
// several per challenge (served, loaded, solved or abandoned); "served the
// most challenges" is this one.  Pinned to the date index as RankByIP is.
func RankServes(ctx context.Context, d *db.DB, kind string, sinceMin, limit int) ([]RankRow, error) {
	var col string
	switch kind {
	case "ip":
		col = "ip_address"
	case "ja4":
		col = "COALESCE(ja4, '')"
	case "ua":
		col = "COALESCE(user_agent, '')"
	default:
		return nil, fmt.Errorf("kind must be ip, ja4 or ua, not %q", kind)
	}
	if limit < 1 || limit > 200 {
		limit = 30
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	cond, args := rankScope("", nil)
	args = append(args, limit)
	query := func(hint string) (*sql.Rows, error) {
		return d.QueryContext(ctx, `SELECT `+col+`, COUNT(*) AS c FROM unmask_event`+hint+`
		         WHERE `+win+` AND phase = 'serve'`+cond+`
		         GROUP BY `+col+` ORDER BY c DESC LIMIT ?`, args...)
	}
	rows, err := query(d.EventDateIndexHint(win))
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		rows, err = query("") // the missing-index degradation of RankByIP
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RankRow{}
	for rows.Next() {
		var key []byte
		var c int
		if err := rows.Scan(&key, &c); err != nil {
			return nil, err
		}
		k := string(key)
		if kind == "ip" {
			k = unpackIP(key)
		}
		out = append(out, RankRow{Key: k, Count: c})
	}
	return out, rows.Err()
}

// RankByUA aggregates unmask_event from the last sinceMin minutes by UA.
func RankByUA(ctx context.Context, d *db.DB, sinceMin, limit int, site string, hosts []string) ([]RankRow, error) {
	if limit < 1 || limit > 200 {
		limit = 30
	}
	cond, args := rankScope(site, hosts)
	args = append(args, limit)
	stmt := `SELECT COALESCE(user_agent, ''), COUNT(*) AS c FROM unmask_event
	         WHERE ` + dateCreatedWindow(ctx, d, sinceMin) + cond + `
	         GROUP BY user_agent ORDER BY c DESC LIMIT ?`
	rows, err := d.QueryContext(ctx, stmt, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RankRow{}
	for rows.Next() {
		var k string
		var c int
		if err := rows.Scan(&k, &c); err != nil {
			return nil, err
		}
		out = append(out, RankRow{Key: k, Count: c})
	}
	return out, rows.Err()
}

// ASNRankRow: one network in the hunt ASN ranking.
type ASNRankRow struct {
	ASN   uint   // Autonomous System Number (0 = the mmdb had no answer)
	Org   string // ASN organization, as the mmdb spells it
	IPs   int    // distinct client IPs seen from this network in the window
	Count int    // events from this network in the window
}

// RankByASN aggregates the window by client network.  Top `limit` rows, ordered
// by distinct IPs (not events): a botnet spread thin across a network is exactly
// what the IP ranking cannot show, since every one of its addresses sits near
// the bottom with a handful of requests each.  Ordering by distinct IPs puts
// that shape first, which is the reason this ranking exists.
//
// The ASN is not stored on the event -- it is resolved from the IP against the
// mmdb, so the caller injects `resolve` (the handler owns the reader; this
// package must not depend on it).  A nil resolver, or one that answers 0,
// folds into a single "unknown" row rather than vanishing, so the ranking's
// totals stay honest when the mmdb is missing.
//
// Cost: this reads EVERY distinct IP in the window (no LIMIT can be pushed into
// SQL -- the ranking key is computed after the query), so the date-index hint is
// load-bearing.  Measured on a multi-million-row production DB over a busy 24h
// window: 0.36s with the hint, 48s without it, because the unhinted planner walks
// the whole (ip_address, date_created) index instead of seeking the window.
func RankByASN(ctx context.Context, d *db.DB, sinceMin, limit int, site string, hosts []string, resolve func(ip string) (uint, string)) ([]ASNRankRow, error) {
	if limit < 1 || limit > 200 {
		limit = 30
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	cond, args := rankScope(site, hosts)
	const cols = `SELECT ip_address, COUNT(*) AS c FROM unmask_event`
	rows, err := d.QueryContext(ctx, cols+d.EventDateIndexHint(win)+` WHERE `+win+cond+` GROUP BY ip_address`, args...)
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		// Same degradation as RankByIP: INDEXED BY makes a missing index a hard
		// error, and a slow ranking beats an empty one.
		rows, err = d.QueryContext(ctx, cols+` WHERE `+win+cond+` GROUP BY ip_address`, args...)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type agg struct {
		org   string
		ips   int
		count int
	}
	byASN := map[uint]*agg{}
	for rows.Next() {
		var ipBytes []byte
		var c int
		if err := rows.Scan(&ipBytes, &c); err != nil {
			return nil, err
		}
		var asn uint
		var org string
		if ip := unpackIP(ipBytes); ip != "" && resolve != nil {
			asn, org = resolve(ip)
		}
		a := byASN[asn]
		if a == nil {
			a = &agg{}
			byASN[asn] = a
		}
		// Keep the first non-empty spelling: an mmdb can carry blank org rows
		// for some prefixes of a network that is named on others.
		if a.org == "" {
			a.org = org
		}
		a.ips++
		a.count += c
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	out := make([]ASNRankRow, 0, len(byASN))
	for asn, a := range byASN {
		out = append(out, ASNRankRow{ASN: asn, Org: a.org, IPs: a.ips, Count: a.count})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IPs != out[j].IPs {
			return out[i].IPs > out[j].IPs
		}
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ASN < out[j].ASN // stable order for equal rows
	})
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// distinctColSQL builds the "distinct non-empty values of an indexed column"
// query used by the host / site pickers on every admin page.
//
// A plain `SELECT DISTINCT <col> ... ORDER BY <col> LIMIT n` scans the ENTIRE
// (<col>, date_created) covering index because SQLite cannot early-terminate a
// DISTINCT — on a multi-million-row production DB with ONE distinct host that measured ~34s cold
// / ~1s warm, paid on every admin page load.  For SQLite we emulate a loose
// index scan with a recursive CTE: each step seeks the next value with
// MIN(<col>) WHERE <col> > prev, i.e. one index seek per DISTINCT value, so the
// cost is O(k·log n) in the number of distinct values, not O(n) rows (measured
// ~4ms).  The recursion yields values ascending, matching the old ORDER BY.
// `<col> > ”` excludes both NULL and ” (empty sorts first).
//
// MariaDB keeps the plain DISTINCT: InnoDB already does a loose index scan for
// DISTINCT on an indexed-prefix column, so the rewrite would add nothing.
//
// col is a fixed internal identifier ("host"/"site"), never user input.
func distinctColSQL(d *db.DB, col string, limit int) string {
	if d.Driver == "sqlite" {
		return fmt.Sprintf(`WITH RECURSIVE d(v) AS (
    SELECT (SELECT MIN(%[1]s) FROM unmask_event WHERE %[1]s > '')
    UNION ALL
    SELECT (SELECT MIN(%[1]s) FROM unmask_event WHERE %[1]s > d.v) FROM d WHERE d.v IS NOT NULL
)
SELECT v FROM d WHERE v IS NOT NULL LIMIT %[2]d`, col, limit)
	}
	return fmt.Sprintf(
		`SELECT DISTINCT %[1]s FROM unmask_event WHERE %[1]s IS NOT NULL AND %[1]s != '' ORDER BY %[1]s LIMIT %[2]d`,
		col, limit)
}

// DistinctSites lists the distinct site values observed in unmask_event.
// Used by site dropdown / datalist suggestions.  Capped at 100 entries.
func DistinctSites(ctx context.Context, d *db.DB) ([]string, error) {
	rows, err := d.QueryContext(ctx, distinctColSQL(d, "site", 100))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DistinctHosts lists the distinct host values observed in unmask_event.
// Used by the host multi-select filter.  Capped at 200 entries.
//
// On a shared DB this returns "every host that ever wrote here" (retired
// machines linger).  A separate endpoint with a date_created filter could
// exclude retired hosts, but the shotgun list is sufficient for now.
func DistinctHosts(ctx context.Context, d *db.DB) ([]string, error) {
	rows, err := d.QueryContext(ctx, distinctColSQL(d, "host", 200))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// disabledHosts are the host ids an operator took out of the figures (a
// retired machine, an instance that wrote to the shared database by mistake:
// settings.Hosts.Disabled).
var disabledHosts atomic.Pointer[[]string]

// SetDisabledHosts hot-swaps the hosts left out of what is read from the event
// log.  Called on startup and after the host inventory's toggle saves; the
// next query applies it.
func SetDisabledHosts(hosts []string) {
	off := slices.Clone(hosts)
	disabledHosts.Store(&off)
}

// DisabledHosts is the list SetDisabledHosts holds.
func DisabledHosts() []string {
	if off := disabledHosts.Load(); off != nil {
		return *off
	}
	return nil
}

// HostFilter converts a hosts slice into " AND host IN (?, ?, ...)" plus args,
// followed by the disabled hosts as " AND host NOT IN (...)": those stay out
// whatever is picked.
func HostFilter(hosts []string) (string, []any) {
	cond, args := hostInList(" AND host IN (", hosts)
	off, offArgs := hostInList(" AND host NOT IN (", DisabledHosts())
	return cond + off, append(args, offArgs...)
}

// hostInList is one IN list of HostFilter.  nil / empty returns empty (no
// filter).  Duplicates and empty strings are dropped.  Capped at 64 entries as
// a safety guard (the dashboard never generates that many choices).
func hostInList(op string, hosts []string) (string, []any) {
	if len(hosts) == 0 {
		return "", nil
	}
	seen := make(map[string]bool, len(hosts))
	args := make([]any, 0, len(hosts))
	for _, h := range hosts {
		h = strings.TrimSpace(h)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		args = append(args, h)
		if len(args) >= 64 {
			break
		}
	}
	if len(args) == 0 {
		return "", nil
	}
	placeholders := strings.Repeat("?,", len(args))
	placeholders = placeholders[:len(placeholders)-1]
	return op + placeholders + ")", args
}

// MaxID returns the largest id currently in unmask_event (= start point for
// "tail from now").  Returns 0 if table is empty.
func MaxID(ctx context.Context, d *db.DB) (int64, error) {
	row := d.QueryRowContext(ctx, `SELECT COALESCE(MAX(id), 0) FROM unmask_event`)
	var n int64
	if err := row.Scan(&n); err != nil {
		return 0, err
	}
	return n, nil
}

func unpackIP(b []byte) string {
	switch len(b) {
	case 4:
		return net.IP(b).To4().String()
	case 16:
		return net.IP(b).To16().String()
	}
	return ""
}

func nullIfEmpty(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

// sqlStr is like nullIfEmpty but for UA where empty string is also allowed.
func sqlStr(s string) sql.NullString { return nullIfEmpty(s) }

type ipSetKey struct{}

// WithIPSet narrows a fetch to an explicit set of addresses.
//
// The hunt page's other rankings filter on a column the event actually carries
// (ip / ja4 / user_agent).  A network does not exist on the row -- it is
// resolved from the mmdb when the page renders -- so the only way to ask the
// log for "requests from this network" is to work out which addresses those
// are and name them.  IPsInASN produces that set.
func WithIPSet(ctx context.Context, ips []string) context.Context {
	return context.WithValue(ctx, ipSetKey{}, ips)
}

func ipSetFrom(ctx context.Context) ([]string, bool) {
	v, ok := ctx.Value(ipSetKey{}).([]string)
	return v, ok
}

// MaxASNDrillIPs caps how many addresses an ASN drill-down will name.  A
// hosting AS can contribute tens of thousands in a wide window, and every one
// becomes a bound parameter.  IPsInASN reports the true count alongside the
// capped set so the caller can say the view is partial rather than present a
// truncated answer as the whole one.
const MaxASNDrillIPs = 5000

// IPsInASN: the distinct addresses seen in the window that resolve to asn,
// most-active first, plus how many there were in total and the network's name
// (the operator recognises "Leaseweb", not 55286).
//
// Same scan as RankByASN -- every distinct address in the window, resolved
// through the mmdb -- so it carries the same cost and the same index pin, and
// the same site and hosts: the cap keeps the busiest of what the log shows.
func IPsInASN(ctx context.Context, d *db.DB, sinceMin int, asn uint, site string, hosts []string, resolve func(ip string) (uint, string)) (ips []string, total int, org string, err error) {
	if d == nil || resolve == nil {
		return nil, 0, "", nil
	}
	win := dateCreatedWindow(ctx, d, sinceMin)
	cond, args := rankScope(site, hosts)
	const cols = `SELECT ip_address, COUNT(*) AS c FROM unmask_event`
	rows, err := d.QueryContext(ctx, cols+d.EventDateIndexHint(win)+` WHERE `+win+cond+` GROUP BY ip_address ORDER BY c DESC`, args...)
	if err != nil && strings.Contains(err.Error(), "idx_unmask_event_date") {
		rows, err = d.QueryContext(ctx, cols+` WHERE `+win+cond+` GROUP BY ip_address ORDER BY c DESC`, args...)
	}
	if err != nil {
		return nil, 0, "", err
	}
	defer rows.Close()
	for rows.Next() {
		var ipBytes []byte
		var c int
		if err := rows.Scan(&ipBytes, &c); err != nil {
			return nil, 0, "", err
		}
		ip := unpackIP(ipBytes)
		if ip == "" {
			continue
		}
		got, name := resolve(ip)
		if got != asn {
			continue
		}
		if org == "" {
			org = name
		}
		total++
		if len(ips) < MaxASNDrillIPs {
			ips = append(ips, ip)
		}
	}
	return ips, total, org, rows.Err()
}

package handlers

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Schema updates the daemon left for the operator.
//
// A migration that only builds an index is not applied at startup when the
// build is expected to take long (internal/db/migrator.go): the daemon would
// be gone for that time, unannounced.  This file is the daemon's side of
// what happens instead -- it knows what is waiting, shows it on every admin
// page, starts the update when an administrator asks for it, and keeps its own
// writers out of the way while it runs.
//
// The update itself is `unmask migrate`, run as a child process: the same code
// an operator runs from a shell, and a process of its own so that minutes of
// sorting cannot take the challenge down with them.  The two sides meet in one
// row of unmask_maint_state (db.SchemaUpdateRecord), which is also how a run
// started from a shell shows up here.

// schemaUpdater is the daemon's knowledge of the schema updates: what is
// waiting, and the run in progress.  The zero value is ready to use.
type schemaUpdater struct {
	// refreshMu makes one refresh at a time: the watch, the status poll of
	// every open page and the end of a child all refresh, and a slower one
	// finishing last would put back what it read before the others.
	refreshMu sync.Mutex
	// poke asks the watch for a refresh now (a page's status poll); the
	// watch takes it at most once a second.  Made by RunSchemaWatch.
	poke chan struct{}

	mu sync.Mutex
	// waiting: the deferrable migrations not applied -- the ones the daemon
	// left for the operator at startup.  Not estimated afresh against the
	// threshold: an estimate that has since dropped under it (a smaller
	// table, a host rate recorded) does not apply anything either.
	waiting []db.PendingMigration
	// required: the ones the daemon applies by itself when it starts, and has
	// not: the pass failed (no right to alter a table, a full disk), so
	// whatever reads what they add fails.  Only `unmask doctor` and the log
	// said so.  They wait for the operator like the others once the daemon
	// has stopped trying (open).
	required []db.PendingMigration
	// rec: the last run's record as last read; hasRec false when there is none.
	rec    db.SchemaUpdateRecord
	hasRec bool
	// running: the record describes a run that is going (db.SchemaUpdateAlive
	// at the last look).
	running bool
	// starting: a run is being started (the button's request is between its
	// checks and the child's start), or the watch makes the start's own pass
	// again (retryStartMigrations).  child: the run this daemon started, from
	// the moment it is started until its process has been reaped; childPID
	// and childStarted are its id and when.  A run is going when any of
	// these or running says so: the child is there before its record is,
	// and for a moment after the record says it ended.
	starting     bool
	child        *exec.Cmd
	childPID     int
	childStarted time.Time
	// startFailure: this daemon's last child ended in error without writing
	// a record of its own -- it could not open the database, found another
	// run, could not even start.  Shown until a record says otherwise.
	startFailure   string
	startFailureAt time.Time
	// wasGoing: a run was in progress at the last refresh.  The refresh that
	// finds it over is the one that re-reads the index list and writes what
	// was kept while writes were held.  lastEnded: the end of the last run
	// seen, for a run over before any refresh saw it going -- one from a
	// shell that builds in less than the watch's two seconds.
	wasGoing  bool
	lastEnded int64
	// startPass: the pass over the migrations that this daemon's start could
	// not make, because another process held the database
	// (RetryStartMigrations); nil when it could, and once it has been made.
	// startPassAt: when the next try is due; startPassWait: the wait that was.
	startPass     func() error
	startPassAt   time.Time
	startPassWait time.Duration
}

// going reports whether a run is in progress.  Call with mu held.
func (u *schemaUpdater) going() bool { return u.running || u.child != nil || u.starting }

// open is what waits for the operator: the updates the daemon leaves to them,
// and those it needs and could not apply -- the latter unless it is still to
// try them again by itself (startPass).  Call with mu held.
func (u *schemaUpdater) open() (all []db.PendingMigration, required int) {
	all = append(all, u.waiting...)
	if u.startPass != nil {
		return all, 0
	}
	return append(all, u.required...), len(u.required)
}

// SchemaUpdateView is what the admin UI shows about the schema updates.  The
// notice template renders it, and GET /admin/api/schema-update returns it.
type SchemaUpdateView struct {
	// State: "pending", "running", "done" or "failed".  There is no view at
	// all (nil) when there is nothing to say.
	State string `json:"state"`
	// Required: among what is pending is a change this version needs, which
	// the daemon could not apply when it started: the notice says what fails
	// without it, not how long it takes.
	Required bool `json:"required,omitempty"`
	// Count is how many migrations wait; Est how long applying them is
	// expected to take, in the reader's language.
	Count int    `json:"count"`
	Est   string `json:"est,omitempty"`
	// CanRun: this session may start the run (a superadmin).  Cancellable:
	// it may stop the run going -- a superadmin, and the run is this
	// daemon's own or a `migrate` from a shell that this daemon may signal
	// (runSignalable).  CanCancel: and the run's step allows it (not the
	// checkpoint: the update is applied by then, and stopping the copy only
	// leaves it to the daemon's next write).  CancelNote: what stopping it
	// now does; StopHint: how else it is stopped, where this session cannot;
	// StopNote: the two as the notice puts them.
	CanRun      bool   `json:"can_run"`
	Cancellable bool   `json:"cancellable"`
	CanCancel   bool   `json:"can_cancel"`
	CancelNote  string `json:"cancel_note,omitempty"`
	StopHint    string `json:"stop_hint,omitempty"`
	StopNote    string `json:"stop_note,omitempty"`
	// HoldsWrites: the run keeps every other write out for as long as it
	// takes (SQLite, which has one writer), so the notice has to say what
	// waits.  False where the index is built online (MariaDB) and nothing
	// does.
	HoldsWrites bool `json:"holds_writes"`
	// StartedAt / EndedAt: unix seconds.  Seconds is how long an ended run
	// took, and Took the same in the reader's language.
	StartedAt int64  `json:"started_at,omitempty"`
	EndedAt   int64  `json:"ended_at,omitempty"`
	Seconds   int    `json:"seconds,omitempty"`
	Took      string `json:"took,omitempty"`
	// By / Host: who started the run, and where.
	By   string `json:"by,omitempty"`
	Host string `json:"host,omitempty"`
	// Err: why the last run failed.  Cancelled: the last run was stopped (the
	// update is pending again).
	Err       string `json:"err,omitempty"`
	Cancelled bool   `json:"cancelled,omitempty"`
	// Now is the server's clock, so the page counts elapsed time from
	// StartedAt without trusting the browser's.
	Now int64 `json:"now"`
	// Stage: what a running update is doing now, in the reader's language --
	// which migration it is building and how far through the list it is, or
	// what follows the builds ("" for a run that keeps no stage).  Without
	// it the notice said only how long the run had taken (2026-10-06).
	Stage string `json:"stage,omitempty"`
	// Held / HeldLimit: the events this daemon keeps in memory while the
	// update holds the database's writes, and how many it can keep before
	// the oldest go.  HeldLimit is 0 where nothing is held (MariaDB).
	// HeldText says so with how long the rest lasts at the rate they come,
	// as the compaction card does (heldText); HeldNear: close to the limit.
	Held      int    `json:"held"`
	HeldLimit int    `json:"held_limit,omitempty"`
	HeldText  string `json:"held_text,omitempty"`
	HeldNear  bool   `json:"held_near,omitempty"`
	// Phase: the step a running update is on -- db.SchemaStageIndex (also
	// before the run has recorded a stage), SchemaStageCheckpoint (SQLite)
	// and SchemaStageFinish -- drawn as Bars.  No step has a figure: SQLite
	// says nothing of an index build while it runs, so the notice keeps the
	// estimate where the compaction card gives the time left.
	Phase string    `json:"phase,omitempty"`
	Bars  []StepBar `json:"-"`
	// Over: the run has gone past the long end of its estimate.
	Over bool `json:"over,omitempty"`
}

// doneShownFor is how long a finished run stays on the page.
const doneShownFor = 24 * time.Hour

// SchemaRefresh re-reads what is waiting and the last run's record, and sets
// the database's write hold to match.  Cheap: the list of applied versions,
// two seeks for the table's size, one row by key and a look at the run lock.
func (h *Handler) SchemaRefresh(ctx context.Context) {
	if h == nil || h.DB == nil {
		return
	}
	u := &h.schema
	u.refreshMu.Lock()
	defer u.refreshMu.Unlock()
	// The run's lock first.  It needs no read of the database, and it is
	// what says a run is going: a run started from a shell takes it the
	// moment it starts building, and under its build on a slow disk the
	// reads below can take minutes each -- the daemon's writers must stand
	// back before then, not after.  (2026-10-17, a table of seventeen
	// million rows on a busy disk: a daemon that read first never held, and
	// its writers waited out the busy timeout, over and over, for hours.)
	lockHeld, lockKnown := h.DB.SchemaRunLockHeld(ctx)
	if lockKnown {
		u.mu.Lock()
		u.running = lockHeld
		h.DB.HoldWrites(u.going() && h.DB.SchemaUpdateHoldsWrites())
		u.mu.Unlock()
	}
	// Then what waits and the run's record, within the time given.  A
	// database that cannot be read now (locked, restarting, busy) says
	// nothing new: the last answer stands, and so does the hold above.
	pending, err := db.PendingMigrationsContext(ctx, h.DB)
	if err != nil {
		return
	}
	var waiting, required []db.PendingMigration
	for _, m := range pending {
		if m.Deferrable {
			waiting = append(waiting, m)
		} else {
			required = append(required, m)
		}
	}
	rec, ok, err := h.DB.LoadSchemaUpdate(ctx)
	if err != nil {
		return
	}
	running := lockHeld
	if !lockKnown {
		running = ok && h.DB.SchemaUpdateAlive(ctx, rec, time.Now())
	}

	u.mu.Lock()
	u.waiting, u.required, u.rec, u.hasRec, u.running = waiting, required, rec, ok, running
	if ok && rec.EndedAt > 0 && !u.startFailureAt.IsZero() && time.Unix(rec.EndedAt, 0).After(u.startFailureAt) {
		u.startFailure, u.startFailureAt = "", time.Time{} // a run since has its own record
	}
	going := u.going()
	wasGoing := u.wasGoing
	u.wasGoing = going
	ended := ok && rec.EndedAt > 0 && rec.EndedAt != u.lastEnded
	if ok {
		u.lastEnded = rec.EndedAt
	}
	// Under mu, with the state it follows: a refresh that read the state
	// before a child was started must not lift the hold schemaStart has
	// just set.
	h.DB.HoldWrites(going && h.DB.SchemaUpdateHoldsWrites())
	u.mu.Unlock()

	if !going && (wasGoing || ended) {
		// The run ended (here or in a shell): the index it built is there
		// now, and the hints that name it can come back; what was kept
		// while writes were held can be written.
		if err := h.DB.RefreshIndexes(ctx); err != nil {
			log.Printf("schema update: re-reading the index list: %v", err)
		}
		if h.UserRepo != nil {
			h.UserRepo.FlushHeld(ctx)
		}
		h.BanMgr.FlushHeld() // the bans placed and lifted meanwhile (nil-safe)
	}
}

// startPassWaitMax is the longest wait between two tries of the start's
// migrations: how long after the lock is free, at the most, what they add is
// still missing.
const startPassWaitMax = time.Minute

// RetryStartMigrations hands the watch the pass over the migrations that this
// daemon's start could not make: another process held the database's write
// lock past the busy timeout -- a compaction, an index build or an
// `unmask db-analyze` from a shell or a cron job, while a package upgrade
// restarted the daemon.  The daemon runs on the schema of the version before,
// so whatever reads a new column fails (a sign-in needs one since migration
// 0056) for as long as nobody restarts it or runs `unmask migrate`.
//
// Call before RunSchemaWatch.  An error of pass that is not a lock's ends the
// tries: it would fail the same way again, and a migration that fails at its
// last statement has run the ones before it over the table each time.
func (h *Handler) RetryStartMigrations(pass func() error) {
	h.schema.mu.Lock()
	h.schema.startPass = pass
	h.schema.mu.Unlock()
}

// retryStartMigrations makes the start's pass when it is due and no run holds
// the write lock.  A schema update and a compaction are told by their run
// locks, so the pass follows their end within one turn of the watch; any other
// holder is only met by trying, at waits that double up to startPassWaitMax.
//
// It counts as a run while it lasts: the page starts none beside it, and the
// daemon's writers keep what they have instead of waiting for the same lock.
func (h *Handler) retryStartMigrations(ctx context.Context) {
	u := &h.schema
	u.mu.Lock()
	pass, due := u.startPass, u.startPassAt
	u.mu.Unlock()
	if pass == nil {
		return
	}
	lctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	held, _ := h.DB.SchemaRunLockHeld(lctx)
	cancel()
	if !held {
		held, _ = h.DB.VacuumRunLockHeld()
	}
	if held || h.VacuumGoing() {
		u.mu.Lock()
		u.startPassAt, u.startPassWait = time.Time{}, 0 // due as soon as the run is over
		u.mu.Unlock()
		return
	}
	if time.Now().Before(due) {
		return
	}
	u.mu.Lock()
	if u.going() {
		u.mu.Unlock()
		return
	}
	u.starting, u.childStarted = true, time.Now()
	u.startPass = nil // put back below when the lock is still someone's
	h.DB.HoldWrites(h.DB.SchemaUpdateHoldsWrites())
	u.mu.Unlock()
	defer func() {
		// Whatever the pass did, a panic included: a claim left behind would
		// hold the daemon's writes for good.  wasGoing has the refresh that
		// follows write what was kept.
		u.mu.Lock()
		defer u.mu.Unlock()
		u.starting, u.childStarted, u.wasGoing = false, time.Time{}, true
		h.DB.HoldWrites(false)
	}()
	err := pass()
	switch {
	case err == nil:
		log.Printf("db: the database is free again, and the migrations the start could not apply are applied")
	case db.IsTransientWriteErr(err):
		u.mu.Lock()
		u.startPass = pass
		u.startPassWait = min(max(2*u.startPassWait, 2*time.Second), startPassWaitMax)
		u.startPassAt = time.Now().Add(u.startPassWait)
		next := u.startPassWait
		u.mu.Unlock()
		log.Printf("db: the migrations the start could not apply still wait for the database; next try in %s: %v", next, err)
	default:
		log.Printf("db: the migrations the start could not apply failed, and are not tried again (run `unmask migrate` when the cause is gone): %v", err)
	}
}

// RunSchemaWatch keeps SchemaRefresh current.  Every two seconds while an
// update waits or runs on SQLite: a run started from a shell takes the write
// lock the moment it starts building, and the daemon's writers should stand
// back as soon as they can.  On MariaDB nothing is held, so a run is followed
// every few seconds and a waiting update barely at all; with nothing waiting,
// rarely.  Migrations the start could not apply are looked after here too,
// every two seconds on either.
func (h *Handler) RunSchemaWatch(ctx context.Context) {
	h.schema.mu.Lock()
	if h.schema.poke == nil {
		h.schema.poke = make(chan struct{}, 1)
	}
	poke := h.schema.poke
	h.schema.mu.Unlock()
	for {
		last := time.Now()
		func() {
			// Per turn: a panic in one refresh must not end the watch.
			defer safe.Recover("schema-watch")
			h.retryStartMigrations(ctx)
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			defer cancel()
			h.SchemaRefresh(rctx)
		}()
		wait := 5 * time.Minute
		h.schema.mu.Lock()
		open, _ := h.schema.open()
		waiting, going, missed := len(open) > 0, h.schema.going(), h.schema.startPass != nil
		h.schema.mu.Unlock()
		switch {
		case missed, h.DB != nil && h.DB.SchemaUpdateHoldsWrites() && (waiting || going):
			wait = 2 * time.Second
		case going:
			wait = 5 * time.Second
		case waiting:
			wait = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		case <-poke:
			// A page asked.  Not more than once a second under a page that
			// polls: the refresh reads the database.
			if d := time.Since(last); d < time.Second {
				select {
				case <-ctx.Done():
					return
				case <-time.After(time.Second - d):
				}
			}
		}
	}
}

// schemaPoke asks the watch to refresh soon.  Never waits: a page's poll
// must answer from what the daemon knows, not stand in line for a read of
// a database that a build may be keeping busy for hours.
func (h *Handler) schemaPoke() {
	h.schema.mu.Lock()
	poke := h.schema.poke
	h.schema.mu.Unlock()
	if poke == nil {
		return
	}
	select {
	case poke <- struct{}{}:
	default:
	}
}

// SchemaWaiting is how many schema updates wait for the operator, and
// whether one is running.  For /metrics and the startup log.
func (h *Handler) SchemaWaiting() (waiting int, running bool) {
	h.schema.mu.Lock()
	defer h.schema.mu.Unlock()
	open, _ := h.schema.open()
	return len(open), h.schema.going()
}

// schemaView builds the view for a session of the given role, in lang.
// nil when there is nothing to show.
func (h *Handler) schemaView(role string, lang i18n.Lang) *SchemaUpdateView {
	if h == nil {
		return nil
	}
	u := &h.schema
	u.mu.Lock()
	waiting, required := u.open()
	rec, hasRec, running := u.rec, u.hasRec, u.running
	ours := u.child != nil || u.starting
	childPID, startedAt := u.childPID, u.childStarted
	failure, failureAt := u.startFailure, u.startFailureAt
	u.mu.Unlock()

	super := roleAtLeast(role, user.RoleSuperadmin)
	now := time.Now()
	v := &SchemaUpdateView{Now: now.Unix(), Count: len(waiting), HoldsWrites: h.DB.SchemaUpdateHoldsWrites()}
	var low, high time.Duration
	for _, m := range waiting {
		low, high = low+m.EstLow, high+m.EstHigh
	}
	v.Est = estimateText(lang, low, high)
	fromRecord := func() {
		v.StartedAt, v.By, v.Host = rec.StartedAt, rec.By, rec.Host
		v.Count = len(rec.Items)
		v.Est = estimateText(lang, time.Duration(rec.EstLowSec)*time.Second, time.Duration(rec.EstHighSec)*time.Second)
		if rec.State == db.SchemaUpdateRunning {
			v.Stage = stageText(lang, rec)
			if rec.Stage != "" {
				v.Phase = rec.Stage
			}
			v.Over = rec.EstHighSec > 0 && now.Unix()-rec.StartedAt > int64(rec.EstHighSec)
		}
	}

	if v.HoldsWrites {
		v.HeldLimit = db.HeldEventsLimit()
	}
	switch {
	case running:
		v.State, v.Phase = "running", db.SchemaStageIndex
		if hasRec && rec.State == db.SchemaUpdateRunning {
			fromRecord()
		} else {
			// Known from its lock alone: the record comes a moment after
			// the lock, or the database could not be read for it yet.
			v.StartedAt = now.Unix()
		}
		v.Held = int(events.HeldEvents())
		// This daemon's child can be stopped from its first moment, whether
		// or not its record is on hand yet (the run is known from its lock
		// before the record is read); a shell's run, when it can be
		// signalled.
		shell := childPID == 0 && super && runSignalable(rec.PID, "migrate")
		v.Cancellable = super && (childPID != 0 || shell)
		h.schemaRunningView(v, lang, super, rec.PID, now)
	case ours:
		// This daemon's run with no record of it under way: it is being
		// started, or its record already says how it ended and the process
		// is finishing.
		v.State, v.Phase = "running", db.SchemaStageIndex
		v.Held = int(events.HeldEvents())
		if hasRec && childPID != 0 && rec.PID == childPID {
			fromRecord()
		} else if !startedAt.IsZero() {
			v.StartedAt = startedAt.Unix()
		} else {
			v.StartedAt = now.Unix()
		}
		v.Cancellable = super && childPID != 0
		h.schemaRunningView(v, lang, super, 0, now)
	case len(waiting) > 0:
		v.State, v.Required = "pending", required > 0
		v.CanRun = super
		switch {
		case failure != "" && now.Sub(failureAt) < doneShownFor:
			// The last run this daemon started ended before it could keep
			// a record: its own words are all there is.
			v.State, v.Err, v.EndedAt = "failed", failure, failureAt.Unix()
		case hasRec && rec.EndedAt > 0 && now.Sub(time.Unix(rec.EndedAt, 0)) < doneShownFor:
			switch rec.State {
			case db.SchemaUpdateFailed:
				v.State, v.Err, v.EndedAt = "failed", rec.Reason(), rec.EndedAt
			case db.SchemaUpdateCancelled:
				v.Cancelled = true
			}
		case hasRec && rec.State == db.SchemaUpdateRunning && stillWaiting(rec.Items, waiting):
			// Marked running, its lock free, and what it was applying still
			// waits: it was killed.  One whose migrations are all applied
			// finished without recording its end -- up to 0.1.49 a run whose
			// work after the builds outlasted the end record's deadline did
			// (2026-10-06) -- and is no news: called interrupted, it would
			// stand over the next update for good.
			v.State, v.Err, v.EndedAt = "failed", i18n.T(lang, "schema_update.err_interrupted"), rec.StartedAt
		}
	case hasRec && rec.State == db.SchemaUpdateDone && now.Sub(time.Unix(rec.EndedAt, 0)) < doneShownFor &&
		(rec.Seconds >= 1 || rec.By != db.SchemaUpdateByCLI):
		// A run from a shell that took no time at all is not news: that is
		// a new install's first migrate.  One started with the button is
		// always answered, however quick it was -- the notice the
		// administrator pressed it on must not just vanish.
		v.State = "done"
		v.EndedAt, v.Seconds, v.By, v.Host = rec.EndedAt, int(rec.Seconds+0.5), rec.By, rec.Host
		v.Took = durationText(lang, v.Seconds)
		v.Count = len(rec.Items)
	default:
		return nil
	}
	return v
}

// schemaRunningView fills in what the notice of a running update says beyond
// its record: the steps, the held events, and what stopping it does -- the
// way the compaction card says them.  pid: the run's process, for the hint
// to stop it where it runs (0 when unknown).
func (h *Handler) schemaRunningView(v *SchemaUpdateView, lang i18n.Lang, super bool, pid int, now time.Time) {
	phases := []string{db.SchemaStageIndex}
	if v.HoldsWrites {
		phases = append(phases, db.SchemaStageCheckpoint) // SQLite copies the new index out of its log
	}
	phases = append(phases, db.SchemaStageFinish)
	v.Bars = stepBars(phases, v.Phase, -1)
	if v.HoldsWrites {
		v.HeldText, v.HeldNear = heldText(lang, v.Held, v.HeldLimit, now.Sub(time.Unix(v.StartedAt, 0)))
	}
	v.CanCancel = v.Cancellable && v.Phase != db.SchemaStageCheckpoint
	switch {
	case v.Phase == db.SchemaStageCheckpoint:
		v.CancelNote = i18n.T(lang, "schema_update.cancel_note_ckpt")
	case v.Phase == db.SchemaStageFinish:
		v.CancelNote = i18n.T(lang, "schema_update.cancel_note_finish")
	case v.HoldsWrites:
		v.CancelNote = i18n.T(lang, "schema_update.cancel_note")
	default:
		v.CancelNote = i18n.T(lang, "schema_update.cancel_note_online")
	}
	switch {
	case v.Cancellable || v.Phase == db.SchemaStageCheckpoint:
	case !super:
		v.StopHint = i18n.T(lang, "schema_update.stop_hint_role")
	case pid > 0:
		v.StopHint = i18n.Tf(lang, "schema_update.stop_hint_shell", pid)
	}
	v.StopNote = v.CancelNote
	if v.StopHint != "" {
		sep := " "
		if lang == i18n.LangJA {
			sep = "" // sentences run on after "。"
		}
		v.StopNote = v.StopHint + sep + v.CancelNote
	}
}

// stillWaiting reports whether any of a run's migrations is among those that
// wait.
func stillWaiting(items []string, waiting []db.PendingMigration) bool {
	for _, m := range waiting {
		if slices.Contains(items, m.Name) {
			return true
		}
	}
	return false
}

// stageText words what a running update is doing now: the migration it is
// building and where it is in the list, or what follows the builds.  "" for
// a record that keeps no stage.
func stageText(lang i18n.Lang, rec db.SchemaUpdateRecord) string {
	switch rec.Stage {
	case db.SchemaStageIndex:
		if rec.Current == "" {
			return ""
		}
		return i18n.Tf(lang, "schema_update.stage_index", rec.Current, rec.Done+1, len(rec.Items))
	case db.SchemaStageCheckpoint:
		return i18n.T(lang, "schema_update.stage_checkpoint")
	case db.SchemaStageFinish:
		return i18n.T(lang, "schema_update.stage_finish")
	}
	return ""
}

// estimateText words a build-time estimate in the reader's language; the
// English is db.EstimateRange.
func estimateText(lang i18n.Lang, low, high time.Duration) string {
	en := db.EstimateRange(low, high)
	if lang != i18n.LangJA {
		return en
	}
	// "under 10 s" / "about 30 s" / "20-50 s" / "about 4 min" / "4-10 min"
	r := strings.NewReplacer("under ", "", "about ", "", " s", " 秒", " min", " 分", "-", "〜")
	switch {
	case en == "no time":
		return "ほぼ 0 秒"
	case strings.HasPrefix(en, "under "):
		return r.Replace(en) + "未満"
	case strings.HasPrefix(en, "about "):
		return "約 " + r.Replace(en)
	}
	return r.Replace(en)
}

// durationText words a number of seconds: "under 1 s", "52 s", "3 min 52 s".
func durationText(lang i18n.Lang, sec int) string {
	m, s := sec/60, sec%60
	if sec <= 0 {
		if lang == i18n.LangJA {
			return "1 秒未満"
		}
		return "under 1 s"
	}
	if lang == i18n.LangJA {
		if m == 0 {
			return fmt.Sprintf("%d 秒", s)
		}
		return fmt.Sprintf("%d 分 %d 秒", m, s)
	}
	if m == 0 {
		return fmt.Sprintf("%d s", s)
	}
	return fmt.Sprintf("%d min %d s", m, s)
}

// AdminSchemaUpdateStatus: GET /admin/api/schema-update -- the view, or
// {"state":"none"}.  Any signed-in role: the notice is for everyone who
// opens the admin UI, the buttons are not.
func (h *Handler) AdminSchemaUpdateStatus(w http.ResponseWriter, r *http.Request) {
	// From what the daemon knows, at once; the watch is asked to look again.
	// A poll that read the database itself stood in line behind the build's
	// reads for minutes, and every open page polled (2026-10-17).
	h.schemaPoke()
	role := ""
	if pay := SessionFromContext(r); pay != nil {
		role = pay.Role
	}
	v := h.schemaView(role, i18n.Resolve(r))
	if v == nil {
		writeJSON(w, http.StatusOK, map[string]any{"state": "none", "now": time.Now().Unix()})
		return
	}
	writeJSON(w, http.StatusOK, v)
}

// AdminSchemaUpdateRun: POST /admin/api/schema-update/run (superadmin).
func (h *Handler) AdminSchemaUpdateRun(w http.ResponseWriter, r *http.Request) {
	pay := SessionFromContext(r)
	by := "admin"
	if pay != nil && h.UserRepo != nil {
		if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil && u != nil {
			by = u.Username
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	h.SchemaRefresh(ctx)
	// Reserved first, so that of two presses at once one starts the run and
	// the other is told it is running -- and only one is written down.
	if err := h.schemaReserve(); err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	// A claim that never reaches the start (a panic on the way) must not
	// stay: it counts as a run going, and holds the writes.
	started := false
	defer func() {
		if !started {
			h.schema.mu.Lock()
			h.schema.starting = false
			h.schema.mu.Unlock()
		}
	}()
	// The audit row before the start: it is a write, and from the moment the
	// run is started the write lock may be its own.
	if h.UserRepo != nil && pay != nil {
		h.UserRepo.Record(r.Context(), pay.UserID, by, "schema_update.run", "", "")
	}
	started = true // schemaStart takes the claim over, whatever it returns
	if err := h.schemaStart(by); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

// AdminSchemaUpdateCancel: POST /admin/api/schema-update/cancel (superadmin).
func (h *Handler) AdminSchemaUpdateCancel(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	h.SchemaRefresh(ctx)
	by, err := h.schemaCancel()
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": 0, "error": err.Error()})
		return
	}
	// Held with the other writes until the run has ended, on SQLite.  The
	// target is who started the run: a superadmin may stop one typed into a
	// shell.
	if pay := SessionFromContext(r); pay != nil && h.UserRepo != nil {
		name := "admin"
		if u, err := h.UserRepo.GetByID(r.Context(), pay.UserID); err == nil && u != nil {
			name = u.Username
		}
		h.UserRepo.Record(r.Context(), pay.UserID, name, "schema_update.cancel", by, "")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

var (
	errSchemaNothing   = errors.New("no schema update is waiting")
	errSchemaNotOurs   = errors.New("the running schema update cannot be stopped from here (it runs as another user, or is not a migrate process of this host); stop it where it runs: Ctrl-C, or kill -INT with its process id")
	errSchemaCommitted = errors.New("the update is applied and its index is being copied into the database file; that cannot be stopped")
)

// schemaReserve claims the start of a run: nothing may be going, something
// must be waiting.  schemaStart takes the claim over; a failed start gives it
// back.
func (h *Handler) schemaReserve() error {
	// A compaction holds the same write lock (vacuum.go).  Read before
	// taking this lock: the two runners' locks are never held together.
	if h.VacuumGoing() {
		return db.ErrVacuumRunning
	}
	u := &h.schema
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.going() {
		return db.ErrSchemaUpdateRunning
	}
	if open, _ := u.open(); len(open) == 0 {
		return errSchemaNothing
	}
	u.starting = true
	return nil
}

// schemaStart starts the reserved run as a child process.
func (h *Handler) schemaStart(by string) error {
	u := &h.schema
	u.mu.Lock()
	defer u.mu.Unlock()
	u.starting = false
	cmd, err := h.schemaCommand(by)
	if err != nil {
		return err
	}
	out, _ := cmd.Stdout.(*logLines)
	// From here the run may take the write lock at any moment: hold the
	// daemon's writers before it does, not when the record is first seen.
	if h.DB.SchemaUpdateHoldsWrites() {
		h.DB.HoldWrites(true)
	}
	if err := cmd.Start(); err != nil {
		h.DB.HoldWrites(false)
		return fmt.Errorf("start the schema update: %w", err)
	}
	pid := cmd.Process.Pid
	u.child, u.childPID, u.childStarted = cmd, pid, time.Now()
	u.startFailure, u.startFailureAt = "", time.Time{}
	log.Printf("schema update: started by %s (pid %d)", LogSafe(by), pid)
	go func() {
		defer safe.Recover("schema-update-wait")
		err := cmd.Wait()
		u.mu.Lock()
		u.child = nil
		u.mu.Unlock()
		if err != nil {
			log.Printf("schema update: ended with %v", err)
		} else {
			log.Printf("schema update: finished")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		h.SchemaRefresh(ctx)
		u.mu.Lock()
		if err != nil && !(u.hasRec && u.rec.PID == pid) {
			// It ended in error and never recorded itself: say why here,
			// in its own last words, or the notice would return to
			// "waiting" as if the button had not been pressed.
			msg := err.Error()
			if out != nil {
				if tail := out.tail(); tail != "" {
					msg = tail
				}
			}
			u.startFailure, u.startFailureAt = msg, time.Now()
		}
		u.childPID, u.childStarted = 0, time.Time{}
		u.mu.Unlock()
	}()
	return nil
}

// schemaCancel stops the run going -- the one this daemon started, or one
// typed into a shell that it may signal (runSignalable) -- with SIGTERM,
// which `unmask migrate` takes as Ctrl-C: the build is rolled back and the
// update waits again.  After the builds, only what follows them is given up.
// by: who started the run, as its record says.
func (h *Handler) schemaCancel() (by string, err error) {
	u := &h.schema
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.hasRec && u.rec.State == db.SchemaUpdateRunning {
		by = u.rec.By
		if u.rec.Stage == db.SchemaStageCheckpoint {
			return by, errSchemaCommitted
		}
	}
	if u.child != nil && u.child.Process != nil {
		log.Printf("schema update: cancel requested (pid %d)", u.child.Process.Pid)
		return by, u.child.Process.Signal(syscall.SIGTERM)
	}
	if !u.running {
		return "", errSchemaNothing
	}
	pid := 0
	if u.hasRec && u.rec.State == db.SchemaUpdateRunning {
		pid = u.rec.PID
	}
	if !runSignalable(pid, "migrate") {
		return by, errSchemaNotOurs
	}
	log.Printf("schema update: cancel requested for the run started from a shell (pid %d)", pid)
	return by, syscall.Kill(pid, syscall.SIGTERM)
}

// StopSchemaRun stops the run this daemon started, if one is going, and waits
// for it to end, until ctx is done.  For the daemon's shutdown: a run left
// behind would lose its output pipe and die on its next line without saying
// how it ended, and it holds the write lock the last flush of the kept events
// needs.  A stopped run records itself as cancelled; the update waits again.
func (h *Handler) StopSchemaRun(ctx context.Context) {
	if h == nil {
		return
	}
	u := &h.schema
	u.mu.Lock()
	child := u.child
	u.mu.Unlock()
	if child == nil || child.Process == nil {
		return
	}
	log.Printf("schema update: stopping the run this daemon started (pid %d) before shutting down", child.Process.Pid)
	_ = child.Process.Signal(syscall.SIGTERM)
	for {
		u.mu.Lock()
		gone := u.child == nil
		u.mu.Unlock()
		if gone {
			return
		}
		select {
		case <-ctx.Done():
			log.Printf("schema update: the run did not stop in time; leaving it")
			return
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// schemaCommand builds the child: this binary, `migrate`.
func (h *Handler) schemaCommand(by string) (*exec.Cmd, error) {
	if h.SchemaCommand != nil {
		return h.SchemaCommand(by)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, fmt.Errorf("find this binary: %w", err)
	}
	args := []string{"migrate", "-by", by}
	if h.ConfigPath != "" {
		args = append(args, "-config", h.ConfigPath)
	}
	exe, args = lowPriority(exe, args, exec.LookPath)
	cmd := exec.Command(exe, args...)
	cmd.Env = os.Environ()
	out := &logLines{prefix: "schema update: "}
	cmd.Stdout, cmd.Stderr = out, out
	return cmd, nil
}

// lowPriority puts the child behind the daemon's own work: nice 10 for the
// CPU and the lowest level of the best-effort I/O class, through the
// system's nice and ionice when they are there (coreutils and util-linux, or
// busybox on Alpine), which exec the binary in place, so the child's pid stays
// the run's.  The build takes longer on a busy node; the pages stay quick.
// look is exec.LookPath, a parameter for the test.
func lowPriority(exe string, args []string, look func(string) (string, error)) (string, []string) {
	argv := append([]string{exe}, args...)
	if p, err := look("ionice"); err == nil {
		argv = append([]string{p, "-c", "2", "-n", "7"}, argv...)
	}
	if p, err := look("nice"); err == nil {
		argv = append([]string{p, "-n", "10"}, argv...)
	}
	return argv[0], argv[1:]
}

// logLines writes what it is given to the log, a line at a time, and keeps
// the last line for when the run ends without a record of its own.  The
// statement an update failed on, which stands below the reason, is no last
// word.
type logLines struct {
	prefix  string
	mu      sync.Mutex
	buf     []byte
	last    string
	quoting bool // from db.StatementMark on
}

func (l *logLines) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := strings.IndexByte(string(l.buf), '\n')
		if i < 0 {
			break
		}
		if line := strings.TrimSpace(string(l.buf[:i])); line != "" {
			log.Print(l.prefix + line)
			if l.quoting = l.quoting || line == db.StatementMark; !l.quoting {
				l.last = line
			}
		}
		l.buf = l.buf[i+1:]
	}
	return len(p), nil
}

// logStampRE is the date and time the standard logger puts before a line
// (the run's last words, when it ends in error, are written that way).
var logStampRE = regexp.MustCompile(`^\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2} `)

// tail is the last line the run wrote, with the logger's date and the
// "unmask: " and "migrate: " taken off.
func (l *logLines) tail() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	line := l.last
	if rest := strings.TrimSpace(string(l.buf)); rest != "" && !l.quoting {
		line = rest
	}
	line = logStampRE.ReplaceAllString(line, "")
	for _, p := range []string{"unmask: ", "migrate: ", "db-vacuum: "} {
		line = strings.TrimPrefix(line, p)
	}
	return line
}

// schemaWriteRefused: the changes that cannot be made while the database's
// writes are held, judged by what the change does, not by where it is made
// from.  Refused is what rewrites rows and has nothing to keep for later: the
// accounts (users, the profile), the advisor's dismissals and its AI run, the
// AI chat's history edits; and the bans page's edit, which its handler refuses
// the same way.  Everything else goes through: the settings pages (config.yml
// and the rendered nginx files, where an attack is answered), the bans placed
// and lifted (kept in memory, in force at once, written when the lock is
// free), the hunt page's rules, the map's position, asking the AI (the answer
// comes; its turn is not kept), the tests that send a mail or a notification,
// the hub's votes and comments, the feeds and the downloads.  A write this
// list does not know is refused where it is made, at once and with the reason
// (db.DB's gorm guard), not left to wait out the busy timeout.
func (h *Handler) schemaWriteRefused(r *http.Request) bool {
	p := strings.TrimPrefix(r.URL.Path, h.basePath())
	for _, prefix := range []string{
		"/admin/users/",       // create, update, delete, passwords, locks
		"/admin/profile/save", // the account's own password and profile
		"/admin/advisor/dismiss",
		"/admin/advisor/undismiss",
		"/admin/advisor/ai-run", // stores its result
		"/admin/ask/clear",
		"/admin/ask/delete",
	} {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// respondWritesHeld answers a change that cannot be made now, because a schema
// update holds the database's write lock.  Waiting out the lock would be a
// request that hangs and then fails with a driver error; this says what is
// going on and when to come back.
func (h *Handler) respondWritesHeld(w http.ResponseWriter, r *http.Request) {
	lang := i18n.Resolve(r)
	msg := i18n.T(lang, "schema_update.writes_held")
	if h.DB.WritesHeldForVacuum() {
		msg = i18n.T(lang, "vacuum.writes_held")
	}
	w.Header().Set("Retry-After", "60")
	if strings.HasPrefix(r.URL.Path, h.basePath()+"/admin/api/") {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": 0, "error": "schema_update_running", "message": msg})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	// Back to the page the change was made from, when that is one of ours.
	back := h.basePath() + "/admin/"
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && strings.HasPrefix(ref.Path, h.basePath()+"/admin/") {
		back = ref.RequestURI()
	}
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="%s"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex, nofollow"><title>unmask</title></head>`+
		`<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f1f5f9;color:#0f172a;margin:0;padding:3rem 1.5rem">`+
		`<div style="max-width:36rem;margin:0 auto;background:#fff;border:1px solid #e2e8f0;border-radius:.4rem;padding:1.25rem 1.5rem;line-height:1.6">`+
		`<p style="margin:0 0 1rem">%s</p><p style="margin:0"><a href="%s">%s</a></p></div></body></html>`,
		html.EscapeString(string(lang)), html.EscapeString(msg), html.EscapeString(back), html.EscapeString(i18n.T(lang, "schema_update.back")))
}

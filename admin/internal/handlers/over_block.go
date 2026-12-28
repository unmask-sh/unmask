package handlers

import (
	"context"
	"log"
	"regexp"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/safe"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// RunOverBlockMonitor samples the challenge funnel on a ticker and trips the
// over-block circuit breaker when visitors are stuck at the challenge -- the
// shape of the 2026-06-08 production incident, which over-blocked real users
// for ~14h before anyone noticed.  On a trip it alerts (and, with
// AutoPassthrough set and visitors stuck at a proof of work, has ServeChallenge
// let them through); it clears and alerts again when the signal recovers.
//
// Config is read live each tick, so thresholds can be tuned (or the breaker
// disabled) without a restart.  Blocks until ctx is cancelled.
func (h *Handler) RunOverBlockMonitor(ctx context.Context) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for tick := 0; ; tick++ {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			func() {
				defer safe.Recover("over-block-monitor") // a panic here must not kill the daemon
				h.checkOverBlock(ctx, tick%longWindowEvery == 0)
			}()
		}
	}
}

// longWindowEvery: the long window is read every this many ticks (minutes).
// It is there for a quiet site, where minutes do not matter, and reading an
// hour of the log every minute does not pay.
const longWindowEvery = 5

// longReadingFor: how long the long window's last reading stands where it
// cannot be renewed (an hour of a log too large to read in time).  One that
// showed visitors stuck had kept the alert out, and the pass-through open, for
// as long as the reads after it failed.
const longReadingFor = 3 * longWindowEvery * time.Minute

// overBlockReading is a window's reading and when it was made.
type overBlockReading struct {
	events.StuckReport
	at time.Time
}

// checkOverBlock performs one sample-and-transition of the breaker.  readLong
// also reads the long window; otherwise its last reading stands.
func (h *Handler) checkOverBlock(ctx context.Context, readLong bool) {
	st := h.snapshotSettings()
	cfg := st.OverBlock
	if cfg.Disabled {
		// Operator opted out: drop any tripped state so it doesn't latch (and
		// auto-passthrough recovers on the next request).
		if h.overBlockTripped.Swap(false) {
			log.Printf("over-block breaker disabled; cleared tripped state")
		}
		h.overBlockPassing.Store(false)
		return
	}

	qctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	short, err := events.StuckVisitors(qctx, h.DB, cfg.WindowMinutesResolved(), true)
	if err != nil {
		log.Printf("over-block monitor: %v", err)
		return
	}
	var long *events.StuckReport
	if lw := cfg.LongWindowMinutesResolved(); lw > short.Minutes {
		last := h.overBlockLong.Load()
		if readLong || last == nil {
			r, err := events.StuckVisitors(qctx, h.DB, lw, false)
			if err != nil {
				log.Printf("over-block monitor (%dm): %v", lw, err)
			} else {
				last = &overBlockReading{r, time.Now()}
				h.overBlockLong.Store(last)
			}
		}
		if last != nil && time.Since(last.at) < longReadingFor {
			long = &last.StuckReport
		}
	}

	report := short
	overBlocking := evalOverBlock(cfg, short)
	if !overBlocking && long != nil && evalOverBlock(cfg, *long) {
		overBlocking, report = true, *long
	}
	// The pass-through is open while the alert is out and visitors are stuck at
	// a proof of work, which is where it helps.  Nobody it lets in runs one, so
	// those it opened for leave both windows, after an hour or so at the
	// latest.  It closes then, and opens again if the next ones are stuck too.
	//
	// Who fails a CAPTCHA has no part in it.  Those pages stay as they are, and
	// with everyone else let in, three scripts an hour that fail there are all
	// who run a challenge: they would hold it open.
	atProof := short.AtProof()
	if long != nil && !evalOverBlock(cfg, atProof) && evalOverBlock(cfg, long.AtProof()) {
		atProof = long.AtProof()
	}
	passing := overBlocking && cfg.AutoPassthrough && evalOverBlock(cfg, atProof)
	wasPassing := h.overBlockPassing.Swap(passing)
	if wasPassing != passing {
		log.Printf("over-block pass-through %s: %d of %d addresses that ran a proof of work alone are stuck (%d%%) over %dm",
			map[bool]string{true: "on", false: "off"}[passing], atProof.Stuck, atProof.Loaders, atProof.StuckShare(), atProof.Minutes)
	}
	if !h.overBlockAsked.Load() {
		// Asked again at the next pass when the list could not be read.
		out, open, err := h.overBlockWasOut(ctx)
		if err != nil {
			log.Printf("over-block monitor: the last alert: %v", err)
		}
		h.overBlockAsked.Store(err == nil)
		if out {
			h.overBlockTripped.Store(true)
			wasPassing = wasPassing || open
		}
	}
	tripped := h.overBlockTripped.Load()
	tell := func(out, open bool, r events.StuckReport) {
		h.Notifier.OverBlock(overBlockReport(out, open, r, cfg, adminURL(st)))
	}
	switch {
	case overBlocking && (!tripped || passing && !wasPassing):
		// Told a second time where the pass-through opens later than the alert
		// began: scripts that fail a CAPTCHA can have it out for days, and
		// nobody would learn that the proof of work is off.
		if report.Minutes != short.Minutes {
			// Tripped on the long window, read without the volume: the mail
			// says how many challenges the hour saw, so count them now.
			if r, err := events.StuckVisitors(qctx, h.DB, report.Minutes, true); err == nil {
				report = r
			}
		}
		if !tripped {
			h.overBlockTripped.Store(true)
			log.Printf("over-block TRIPPED: %d of %d addresses that ran the challenge are stuck (%d%%; %d re-challenged after passing, %d failing verification) over %dm (auto_passthrough=%v)",
				report.Stuck, report.Loaders, report.StuckShare(), report.Rechallenged, report.VerifyFailed, report.Minutes, cfg.AutoPassthrough)
		}
		tell(true, passing, report)
	case !overBlocking && tripped:
		h.overBlockTripped.Store(false)
		log.Printf("over-block cleared: %d of %d addresses that ran the challenge are stuck (%d%%) over %dm",
			short.Stuck, short.Loaders, short.StuckShare(), short.Minutes)
		tell(false, wasPassing, short)
	}
}

// overBlockOutFor: an alert older than this whose end was never told is not one
// the daemon was stopped in the middle of.
const overBlockOutFor = 24 * time.Hour

// overBlockWasOut reports whether the breaker's alert was out when the daemon
// was stopped, and its pass-through open, by the last row of it on the
// notification list.  The alert's own advice after an update is to restart the
// daemon, which then knew of no alert: nobody was told that visitors get
// through again, and where they did not, the alert came a second time.
func (h *Handler) overBlockWasOut(ctx context.Context) (out, open bool, err error) {
	if h.Notices == nil {
		return false, false, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := h.Notices.List(rctx, 0, notice.KindOverBlock, 1, 0)
	if err != nil || len(rows) == 0 {
		return false, false, err
	}
	out = rows[0].Bool("tripped") && time.Since(time.Unix(rows[0].CreatedAt, 0)) < overBlockOutFor
	return out, out && passThroughOpen(rows[0]), nil
}

// passThroughOpen: the pass-through was open when this row of the breaker's was
// written; for the row of an alert's end, until then.  A row from before that
// was recorded is of a version that had it open from the alert's start to its
// end.
func passThroughOpen(e notice.Entry) bool {
	if open, ok := e.Detail["passthrough_open"].(bool); ok {
		return open
	}
	return e.Bool("auto_passthrough")
}

// evalOverBlock is the pure decision: are visitors stuck in this window?  At
// least MinStuckIPs addresses, and at least StuckPercent of those that ran the
// challenge.
//
// Both, because each alone fires on an ordinary day.  A busy site has a
// handful of stuck addresses in any ten minutes (a browser that drops
// cookies, a crawler that runs the script but keeps no cookie jar) -- a few
// percent of those that ran the challenge; a quiet one can have one stuck
// visitor in three.  A loop makes nearly all of them stuck.
func evalOverBlock(cfg overBlockThresholds, r events.StuckReport) bool {
	return r.Stuck >= cfg.MinStuckIPsResolved() && r.StuckShare() >= cfg.StuckPercentResolved()
}

// overBlockThresholds is the slice of OverBlockConfig evalOverBlock needs (an
// interface keeps the test from importing the full settings type).
type overBlockThresholds interface {
	MinStuckIPsResolved() int
	StuckPercentResolved() int
}

// overBlockReport turns a window's reading into the notifier's report.
func overBlockReport(tripped, passOpen bool, r events.StuckReport, cfg settings.OverBlockConfig, admin string) notifier.OverBlockReport {
	out := notifier.OverBlockReport{
		Tripped: tripped, Minutes: r.Minutes,
		Stuck: r.Stuck, Loaders: r.Loaders, StuckPct: r.StuckShare(),
		Rechallenged: r.Rechallenged, VerifyFailed: r.VerifyFailed,
		Passed: r.Passed, Serves: r.Serves, ServeIPs: r.ServeIPs, Loads: r.Loads,
		MinStuck: cfg.MinStuckIPsResolved(), MinPct: cfg.StuckPercentResolved(),
		AutoPassthrough: cfg.AutoPassthrough, PassOpen: passOpen, AdminURL: admin,
	}
	for _, e := range r.Examples {
		out.Examples = append(out.Examples, notifier.OverBlockExample{
			IP: e.IP, Site: e.Site, Path: e.Path, Rechallenged: e.Rechallenged, VerifyFailed: e.VerifyFailed,
		})
	}
	return out
}

// adminURL is the admin's address for the links an alert carries:
// nginx.admin_public_url, else the first host nginx.admin_allowed_hosts
// names with the base path.  "" when neither names a host -- the mail then
// says where to look.  Never a request's Host header: there is no request
// behind an alert.
func adminURL(s settings.Settings) string {
	if u := strings.TrimSpace(s.Nginx.AdminPublicURL); u != "" {
		return u
	}
	for _, e := range settings.EnabledValues(s.Nginx.AdminAllowedHosts, s.Nginx.AdminAllowedHostsDisabled) {
		// literalHost reads the entry the way the reset link's fallback does
		// (forgot_password.go); the extra match here keeps a host:port or a
		// single-label name out of an alert's link.
		if host := literalHost(strings.TrimSpace(e)); plainHostRE.MatchString(host) {
			return "https://" + strings.ToLower(host) + s.Server.BasePath
		}
	}
	return ""
}

// plainHostRE: a dotted host name and nothing else -- no port, no regex
// metacharacter.  Shared with literalHost (forgot_password.go).
var plainHostRE = regexp.MustCompile(`^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$`)

// overBlockPassthrough reports whether the breaker lets visitors in where a
// proof of work would be asked for (checkOverBlock), to cap the blast radius of
// a challenge loop.  Switched off in the configuration it ends with the next
// request.  Read on the challenge hot path.
func (h *Handler) overBlockPassthrough() bool {
	return h.overBlockPassing.Load() && h.snapshotSettings().OverBlock.AutoPassthrough
}

// OverBlockHealth is the breaker's live signal for the overview's trip banner
// (only rendered when Tripped).
type OverBlockHealth struct {
	Tripped bool
	// Stuck of Loaders (StuckPct percent) could not get through over WindowMin.
	Stuck, Loaders, StuckPct int
	WindowMin                int
	// AutoPass: auto_passthrough is set; PassOpen: its pass-through is open.
	AutoPass, PassOpen bool
}

// OverBlockHealth samples the breaker's current signal for the overview banner.
// It uses the breaker's own global, fixed-window view (not the dashboard's site
// / time filter), so the banner matches what the monitor acts on.  Read only
// when the breaker is tripped: the banner is not shown otherwise.
func (h *Handler) OverBlockHealth(ctx context.Context) (OverBlockHealth, error) {
	cfg := h.snapshotSettings().OverBlock
	hh := OverBlockHealth{
		Tripped:   h.overBlockTripped.Load(),
		WindowMin: cfg.WindowMinutesResolved(),
		AutoPass:  cfg.AutoPassthrough,
		PassOpen:  h.overBlockPassthrough(),
	}
	if !hh.Tripped {
		return hh, nil
	}
	r, err := events.StuckVisitors(ctx, h.DB, hh.WindowMin, false)
	if err != nil {
		return hh, err
	}
	if !evalOverBlock(cfg, r) {
		// Tripped on the long window: show that one.
		if lr := h.overBlockLong.Load(); lr != nil {
			r = lr.StuckReport
		}
	}
	hh.Stuck, hh.Loaders, hh.StuckPct, hh.WindowMin = r.Stuck, r.Loaders, r.StuckShare(), r.Minutes
	return hh, nil
}

package main

// Detection of "the conf is rendered but nginx has not loaded it".
//
// Saving settings in the admin UI renders the nginx conf immediately -- and
// deliberately does not reload nginx (the operator owns that step).  Between
// the two, doctor's freshness check reads as healthy: config.yml matches the
// rendered .inc, which is true, while the running nginx still enforces the
// previous render.  A field report measured the gap directly: http.inc
// written at 12:24:56, workers started 11:17:21, twelve minutes of "the
// setting is saved and not live" with every check green.
//
// The reload moment is recoverable from /proc: a reload re-forks every worker
// (the master survives, so the master's start time says nothing), which makes
// the start of the oldest worker that takes requests the last time nginx
// actually read its config.  A config change after that means the running
// nginx predates it.
// Same trap family as the stale-libs check, opposite direction: that one
// catches files replaced UNDER a running nginx, this one catches nginx never
// picking the new files up.
//
// "A config change" is the marker Render writes, not the .inc mtimes -- see
// lastSubstantiveRender for why the obvious signal is the wrong one.

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/handlers"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// lastSubstantiveRender: when the rendered config last actually changed, from
// the marker Render writes.  Zero when there is none.
//
// Deliberately NOT the newest .inc mtime.  Every render rewrites every file,
// and a package upgrade renders on install, so mtimes answer "when did a
// render run" -- which after any upgrade is "just now" on a config that did
// not move. Measured: against mtimes this check called all seven fleet nodes
// stale minutes after an upgrade that changed nothing, and a warning that is
// always lit is a warning nobody reads. The marker only advances when a file's
// content changed, which is the only thing that can make nginx out of date.
func lastSubstantiveRender(dir string) time.Time {
	fi, err := os.Stat(filepath.Join(dir, nginxconf.SubstantiveRenderMarker))
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// procBootTime: the kernel boot moment (epoch sec), from /proc/stat's btime.
func procBootTime() int64 {
	b, err := os.ReadFile(filepath.Join(procRoot, "stat"))
	if err != nil {
		return 0
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(ln, "btime "); ok {
			n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			return n
		}
	}
	return 0
}

// procStart: when pid started, as epoch seconds, and its parent.  Field 22 of
// /proc/<pid>/stat counts clock ticks since boot; USER_HZ is 100 on every
// Linux ABI (the constant the proc(5) fields are defined against, independent
// of the kernel's actual HZ).
func procStart(pid int, btime int64) (time.Time, int) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "stat"))
	if err != nil {
		return time.Time{}, 0
	}
	// comm (field 2) may contain spaces; fields count from after its ')'.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return time.Time{}, 0
	}
	f := strings.Fields(s[i+1:])
	// f[0] is field 3 (state), f[1] the parent; starttime is field 22 -> f[19].
	if len(f) < 20 {
		return time.Time{}, 0
	}
	parent, _ := strconv.Atoi(f[1])
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil || btime == 0 {
		return time.Time{}, parent
	}
	return time.Unix(btime+ticks/100, 0), parent
}

// procInChildPIDNS: pid runs in a PID namespace below this process's own --
// a container on this host, whose processes the host's /proc lists with the
// host's own.  /proc/<pid>/status says so in NSpid (Linux 4.1): one id for a
// process in the reader's namespace, and one more for each namespace below
// it.  false where the line is missing (an older kernel) or the file cannot
// be read: nothing says the process is anywhere else.
func procInChildPIDNS(pid int) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "status"))
	if err != nil {
		return false
	}
	for _, ln := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(ln, "NSpid:"); ok {
			return len(strings.Fields(rest)) > 1
		}
	}
	return false
}

// drainingWorker is what nginx adds to the title of a worker that a reload has
// replaced and that finishes the requests it has.
const drainingWorker = "nginx: worker process is shutting down"

// nginxLastReload: when the running nginx last read its config = the start of
// the oldest worker its master started for it.  ok=false when no worker can be
// inspected -- not running, or /proc unreadable -- and callers must stay
// silent then, not report fresh.
//
// The oldest and not the newest: a worker that died (a signal, the kernel's
// OOM killer) is started again by the master from the configuration in the
// master's memory.  That is no reload, and its start came after a render that
// still waited.  The one started again loses to its siblings.  With one
// worker, or with every worker started again, the log has to tell
// (checkNginxReloadLag).
//
// Which processes are this nginx's workers took three corrections: either kind
// of process, started after a render, read as the reload, and the check
// called an nginx current that still ran the configuration from before.
//
//   - A worker's command line IS "nginx: worker process" (nginx rewrites its
//     own), from the first byte.  A process that only names the phrase among
//     its arguments -- the shell of a monitoring `pgrep -f`, a `watch` on a
//     `ps | grep` -- counted as one.
//   - The workers of an nginx in a container on the same host are in the
//     host's /proc too, and they are not this nginx.  They are left out while
//     the host has a worker of its own.  Where every worker is in a namespace
//     below -- nginx in a container and unmask beside it on the host, or a
//     unit that gives nginx its own -- they are all there is to go by, and
//     count as they did.
//   - Of two masters side by side each has workers of its own, and which of
//     the two reads this configuration is not known: the one that read its
//     configuration last counts, as it did.
func nginxLastReload() (time.Time, bool) {
	ents, err := os.ReadDir(procRoot)
	if err != nil {
		return time.Time{}, false
	}
	btime := procBootTime()
	type nginx struct {
		loaded   time.Time // the oldest worker that takes requests
		draining time.Time // the newest that does not, where none does
		own      bool
	}
	masters := map[int]*nginx{}
	foundOwn := false
	for _, e := range ents {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		title := procCmdline(pid)
		if !strings.HasPrefix(title, "nginx: worker process") {
			continue
		}
		st, parent := procStart(pid, btime)
		if st.IsZero() {
			continue
		}
		m := masters[parent]
		if m == nil {
			m = &nginx{own: !procInChildPIDNS(pid)}
			masters[parent] = m
			foundOwn = foundOwn || m.own
		}
		switch {
		case strings.HasPrefix(title, drainingWorker):
			if st.After(m.draining) {
				m.draining = st
			}
		case m.loaded.IsZero() || st.Before(m.loaded):
			m.loaded = st
		}
	}
	var newest time.Time
	for _, m := range masters {
		at := m.loaded
		if at.IsZero() {
			at = m.draining
		}
		if m.own == foundOwn && at.After(newest) {
			newest = at
		}
	}
	return newest, !newest.IsZero()
}

// reloadLagStaleTitle is the title of checkNginxReloadLag's verdict that nginx
// runs on an older render -- the one renderWaitsForReload reads it by.
const reloadLagStaleTitle = "nginx running on an older render"

// renderWaitsForReload: whether nginx has yet to load the configuration
// rendered into s's output directory, by checkNginxReloadLag's verdict.
// known is false where the check cannot tell -- no render marker, no nginx
// worker to see, a /proc that hides other processes and no log line to go
// by -- and a caller then says what it would have said without asking.
//
// A verdict of "loaded" is held against nginx's own word where there is one.
// The check goes by when the newest nginx worker on the host started, and any
// nginx counts: one in a container beside this one, started since the render,
// reads as this one's reload.  The render id in this nginx's own log lines is
// not mistaken that way, and while they name another configuration than the
// one on disk (renderwatch's Pending) the render waits.  It can only add a
// reload to what is said, never take one away: after a reload, the lines of
// workers still finishing their connections say the same until one comes in
// from the new ones.  No line at all says nothing, and the verdict stands.
func renderWaitsForReload(s settings.Settings) (waiting, known bool) {
	checkNginxReloadLag(s,
		func(_, _ string) { known = true },
		func(_, _ string) {},
		func(title, _ string) {
			if title == reloadLagStaleTitle {
				waiting, known = true, true
			}
		})
	if known && !waiting {
		if st, ok := renderStateFromLog(strings.TrimSpace(s.Nginx.OutputDir)); ok && st.Pending {
			waiting = true
		}
	}
	return waiting, known
}

// failsafeHoldsNginx: whether nginx is to be left as it is because the
// plugin's fail-safe has the module out of the configuration in dir, and
// nginx's own log lines do not say that it runs without the module already.
// What waits there is the render without the module, and an nginx that has it
// loaded still would lose it by a reload.
func failsafeHoldsNginx(dir string) bool {
	active, _, since := nginxconf.FailsafeState(dir)
	if !active {
		return false
	}
	after, _ := moduleSinceFailsafe(dir, since)
	return after != renderwatch.ModuleGone
}

// moduleSinceFailsafe: what the daemon has heard from nginx about the module
// since the fail-safe took it out (renderwatch.ModuleSince), and when.
func moduleSinceFailsafe(dir string, since time.Time) (renderwatch.ModuleAfter, time.Time) {
	seen, err := renderwatch.LoadModuleSeen(dir)
	if err != nil {
		return renderwatch.ModuleUnheard, time.Time{}
	}
	return renderwatch.ModuleSince(seen, since)
}

// checkNginxReloadLag: WARN when the rendered conf postdates the last reload.
func checkNginxReloadLag(s settings.Settings, addOK, addSkip, addWarn func(t, m string)) {
	dir := strings.TrimSpace(s.Nginx.OutputDir)
	if dir == "" {
		return
	}
	if _, building := nginxconf.FailsafeBuilding(dir); building || failsafeHoldsNginx(dir) {
		return // not a render to load: checkNativeFailsafe says what it is for
	}
	// The container gateway loads what is written by itself, and says when
	// nginx did not take it.  When its workers started says nothing then: a
	// start since was with the configuration from before.
	if words := handlers.GatewayNginxStatus()["refused"]; words != "" {
		addWarn(reloadLagStaleTitle, fmt.Sprintf(
			"nginx does not accept the configuration rendered last and runs on the one it accepted before: %s. "+
				"Those changes are written but NOT live. "+
				"Correct the setting and save it again: the container loads it by itself, no restart is needed.", words))
		return
	}
	rendered := lastSubstantiveRender(dir)
	if rendered.IsZero() {
		return // no marker (never rendered, or last rendered by an older build)
	}
	loaded, ok := nginxLastReload()
	if !ok {
		// Inside the service the unit hides other users' processes
		// (ProtectProc=invisible, ProcSubset=pid): no worker is visible, and
		// pid 1 neither.  The access log can still tell (reloadLagFromLog);
		// when it cannot either, say so rather than stay silent -- silence
		// read as fresh on the admin's doctor page and to the assistant, which
		// never saw a render waiting for its reload.
		if _, err := os.Stat(filepath.Join(procRoot, "1")); err != nil {
			if reloadLagFromLog(dir, addOK, addWarn) {
				return
			}
			addSkip("nginx reload freshness", fmt.Sprintf(
				"cannot be told from inside the service (the unit hides other processes: ProtectProc); "+
					"the rendered config last CHANGED %s -- run `unmask doctor` in a shell to see whether nginx has loaded it.",
				rendered.Format("2006-01-02 15:04:05")))
		}
		return // no nginx runs: checkNginxRuns says so
	}
	// A render finishing in the same second as a reload must not flap.
	if rendered.After(loaded.Add(2 * time.Second)) {
		// Written since, and still what nginx runs on: changed and changed
		// back, by the operator, or for a build of nginx that came to nothing
		// (place-module's build_watch).  The moment cannot tell; the render
		// id in nginx's own log lines can.
		if st, ok := renderStateFromLog(dir); ok && st.Fresh() {
			addOK("nginx reload freshness", fmt.Sprintf(
				"nginx's access log names the current render %s (last request %s)%s",
				st.Current, st.LastCurrent.Local().Format("2006-01-02 15:04:05"), sharedBansWaitNote(s)))
			return
		}
		addWarn(reloadLagStaleTitle, fmt.Sprintf(
			"the rendered config last CHANGED %s; nginx last loaded its config %s. "+
				"Those changes are written but NOT live "+
				"(saving in the admin UI renders and deliberately does not reload). "+
				"Apply with: `sudo nginx -t && sudo nginx -s reload`.",
			rendered.Format("2006-01-02 15:04:05"), loaded.Format("2006-01-02 15:04:05")))
		return
	}
	// A worker that died is started again on the configuration the master has
	// in memory, and one that has no sibling is all nginxLastReload can go by.
	// A request nginx took since, and still under another configuration, says
	// that its start was no reload.
	if st, ok := renderStateFromLog(dir); ok && st.Pending && st.LastStale.After(loaded.Add(renderwatch.Grace)) {
		reloadLagFromLog(dir, addOK, addWarn)
		return
	}
	addOK("nginx reload freshness", "running config is newer than the last render"+sharedBansWaitNote(s))
}

// sharedBansWaitNote is what the check adds where the list of shared bans has
// changed since nginx loaded its configuration: no render waits, those rows do.
func sharedBansWaitNote(s settings.Settings) string {
	loaded := sharedBansSinceReload(s)
	if loaded.IsZero() {
		return ""
	}
	return fmt.Sprintf("; shared bans fetched since nginx last loaded its config (%s) apply from its next reload", loaded.Format("2006-01-02 15:04:05"))
}

// reloadLagFromLog: the same verdict from the access log, for a doctor run
// inside the service.  Every rendered log line carries the render id of the
// configuration nginx loaded; the daemon keeps the ids it saw beside the
// rendered files (renderwatch), and the http.inc there names the one written
// last.  false when the log cannot tell -- no state file, no line since the
// configuration was written, or an http.inc from before render ids -- and the
// caller then says it cannot tell.
func reloadLagFromLog(dir string, addOK, addWarn func(t, m string)) bool {
	st, ok := renderStateFromLog(dir)
	if !ok {
		return false
	}
	switch {
	case st.Pending:
		running := "an id from before render ids"
		if st.Running != "" {
			running = st.Running
		}
		addWarn(reloadLagStaleTitle, fmt.Sprintf(
			"the rendered config last CHANGED %s (render %s); nginx's access log still names %s (last request %s). "+
				"Those changes are written but NOT live "+
				"(saving in the admin UI renders and deliberately does not reload). "+
				"Apply with: `sudo nginx -t && sudo nginx -s reload`.",
			st.Written.Format("2006-01-02 15:04:05"), st.Current, running, st.LastStale.Local().Format("2006-01-02 15:04:05")))
		return true
	case st.Fresh():
		addOK("nginx reload freshness", fmt.Sprintf(
			"nginx's access log names the current render %s (last request %s)",
			st.Current, st.LastCurrent.Local().Format("2006-01-02 15:04:05")))
		return true
	}
	return false
}

// renderStateFromLog: the configuration on disk against the render ids the
// daemon saw in nginx's log lines; false when there is nothing to compare.
func renderStateFromLog(dir string) (renderwatch.State, bool) {
	cur, written := nginxconf.RenderIDOnDisk(dir)
	if cur == "" {
		return renderwatch.State{}, false
	}
	seen, err := renderwatch.LoadSeen(dir)
	if err != nil {
		return renderwatch.State{}, false
	}
	return renderwatch.Evaluate(cur, written, seen), true
}

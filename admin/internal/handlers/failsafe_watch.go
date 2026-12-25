package handlers

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/notifier"
	"github.com/unmask-sh/unmask/admin/internal/renderwatch"
	"github.com/unmask-sh/unmask/admin/internal/safe"
)

// failsafeWatchEvery is how often the daemon looks at the markers beside the
// rendered files: the plugin's fail-safe marker, and the render's own
// "nginx has not loaded this yet".
const failsafeWatchEvery = 30 * time.Second

// failsafeHearFor is how long the alert waits for nginx's own word on
// whether it still has the module: a line of its access log, which an nginx
// with visitors writes in that time.  Without one there is nobody the alert
// comes late for, and it then goes out without that word.
const failsafeHearFor = 2 * time.Minute

// failsafeSeen is the last look at the fail-safe marker, so a notice is
// written when it comes and when it goes, not on every look.  off: the notice
// said that protection is off, and not that it ends with nginx's next reload
// or restart; where it did, the end is one more to write.
type failsafeSeen struct {
	mu     sync.Mutex
	known  bool // looked at least once since the daemon started
	active bool
	off    bool
}

// RunNativeFailsafeWatch keeps three things current until ctx ends.  The reload
// marker: once the access log shows nginx running the render on disk, the
// marker the render left for it goes (renderwatch.Settle), without waiting
// for an admin page to ask.  And the alert: when the plugin's fail-safe
// strips the nginx module (place-module.sh leaves nginxconf.FailsafeMarker
// and the configuration is rendered without the module), a row in the
// notification list, the webhook and the mail say protection is off -- or,
// where nginx was running and has the module loaded still, that it ends with
// nginx's next reload or restart, and then that it has.  When the marker
// goes, they say it is back.  The first look after a start compares with the
// list's last word on this host, so a restart in either state repeats
// nothing, and says nothing of the module of another node.  And the row for
// nginx's access log, when it stops arriving while bans need it
// (noticeLogFeed).
func (h *Handler) RunNativeFailsafeWatch(ctx context.Context) {
	for {
		func() {
			defer safe.Recover("native-failsafe-watch")
			h.failsafeTick(ctx)
		}()
		select {
		case <-ctx.Done():
			return
		case <-time.After(failsafeWatchEvery):
		}
	}
}

// failsafeTick is one look: settle the reload marker, let the published lists
// go that waited for a reload, notice the fail-safe and the access log's feed.
func (h *Handler) failsafeTick(ctx context.Context) {
	if h.RenderWatch != nil {
		h.RenderWatch.Settle()
		h.releaseBypassLists(time.Now())
	}
	h.noticeFailsafe(ctx, h.renderOutDir())
	h.noticeLogFeed(ctx)
}

// noticeFailsafe writes the row for a change in the fail-safe marker in dir.
// A marker that is there for a build (nginxconf.FailsafeBuilding) is none:
// nginx runs on with the module, and the marker goes when the build is over.
func (h *Handler) noticeFailsafe(ctx context.Context, dir string) {
	if _, building := nginxconf.FailsafeBuilding(dir); building {
		return
	}
	active, reason, since := nginxconf.FailsafeState(dir)
	protection := ""
	if active {
		switch after, _ := h.RenderWatch.ModuleSince(since); after {
		case renderwatch.ModuleGone:
			protection = notifier.ProtectionOff
		case renderwatch.ModuleKept:
			protection = notifier.ProtectionUntilReload
		default:
			protection = notifier.ProtectionUnknown
		}
	}

	// What was said last: by this watch, or, at its first look since the
	// daemon started, by the list's newest row on the subject.  No row is
	// the usual install, with nothing to say.
	h.failsafe.mu.Lock()
	known, said, off := h.failsafe.known, h.failsafe.active, h.failsafe.off
	h.failsafe.mu.Unlock()
	if !known {
		said, off = h.lastFailsafeNotice(ctx)
	}
	if !said && protection == notifier.ProtectionUnknown && h.RenderWatch != nil && time.Since(since) < failsafeHearFor {
		return // the next look has heard more
	}
	ended := said && !off && protection == notifier.ProtectionOff
	h.failsafe.mu.Lock()
	h.failsafe.known, h.failsafe.active = true, active
	h.failsafe.off = active && (off || protection == notifier.ProtectionOff)
	h.failsafe.mu.Unlock()
	if active == said && !ended {
		return
	}
	e := notice.Entry{Kind: notice.KindFailsafe, Severity: notice.SeverityInfo, Detail: map[string]any{"active": active}}
	if h.HostID != "" {
		e.Detail["host"] = h.HostID
	}
	if active {
		e.Severity = notice.SeverityCrit
		e.Detail["protection"] = protection
		if reason != "" {
			e.Detail["reason"] = reason
		}
		if !since.IsZero() {
			e.Detail["since"] = since.Unix()
		}
		log.Printf("native fail-safe: the nginx module is stripped and the configuration is rendered without it (protection: %s); run `unmask doctor`. %s", protection, reason)
	} else {
		log.Printf("native fail-safe cleared: the nginx module is wired again and the full configuration is rendered; reload nginx")
	}
	// The webhook and the mail (notifier.NativeFailsafe): the loudest alert
	// the daemon has, critical while the module is out.  The row for the
	// list is this watch's own, below.
	if h.Notifier != nil {
		h.Notifier.NativeFailsafe(notifier.FailsafeReport{Active: active, Protection: protection, Reason: reason, Since: since, Host: h.HostID})
	}
	h.Notices.Write(e)
}

// lastFailsafeNotice is what the list last said of this node's module
// (failsafeWord).  Nothing when there is no list.
func (h *Handler) lastFailsafeNotice(ctx context.Context) (active, off bool) {
	if h.Notices == nil {
		return false, false
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := h.Notices.List(rctx, 0, notice.KindFailsafe, failsafeRowsRead, 0)
	if err != nil {
		return false, false
	}
	return failsafeWord(rows, h.HostID, h.DB != nil && h.DB.Driver == db.DriverMariaDB)
}

// failsafeRowsRead is how many of the list's fail-safe rows are looked through
// for the last one of this host: a few for each of many nodes.
const failsafeRowsRead = 200

// failsafeWord is what rows, the newest first, said last of the module of
// host: whether it is out, and whether protection was said to be off -- which
// every row said before the rows told the difference.
//
// shared: several nodes may write into the list.  Each has an nginx of its
// own, so a row counts for the node it names and for no other.  A node whose
// module was in place read another's "taken out" as its own, and told
// everyone at its start that the module was back, while that other nginx
// still ran without it; and one that had just lost its own read the same row
// as said, and said nothing.  Where the database is one daemon's own, the
// newest row counts whatever host it names: a container has another name
// after each new start.
func failsafeWord(rows []notice.Entry, host string, shared bool) (active, off bool) {
	for _, e := range rows {
		if shared && e.Str("host") != host {
			continue
		}
		if !e.Bool("active") {
			return false, false
		}
		p := e.Str("protection")
		return true, p != notifier.ProtectionUntilReload && p != notifier.ProtectionUnknown
	}
	return false, false
}

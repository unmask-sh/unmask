package handlers

import (
	"context"
	"fmt"
	"html"
	"html/template"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/notice"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// What counts on nginx's access log besides the charts.
//
// nginx sends the daemon one line per request (nginx_log).  Most of the
// statistics are made of them, and so are the bans of the honeypot and of
// forged crawlers, the automatic bans' rule for missing paths, and the pass
// budget's count of the clients that report nothing.  Without the lines all
// of that stops, and the setting said that only charts would: the tabs those
// are set on showed them as on.  So the daemon says it on each of those tabs,
// in the notification list and in doctor.

// Why no line arrives.
const (
	logFeedOff      = "off"     // switched off in the settings
	logFeedRestart  = "restart" // switched on since the daemon started, which opens the socket
	logFeedNoSocket = "socket"  // the socket could not be opened
)

// logFeedMissing says why no line of nginx's access log arrives ("" while they
// do), and for a socket that could not be opened, what the system said.
func (h *Handler) logFeedMissing() (why, reason string) {
	switch {
	case !h.cfg().NginxLog.On():
		return logFeedOff, "" // nginx sends none from its next reload on
	case h.NginxLog == nil || h.NginxLog.Loaded():
		return "", ""
	case h.NginxLog.Failed() != "":
		return logFeedNoSocket, h.NginxLog.Failed()
	}
	return logFeedRestart, ""
}

// What needs the lines, by the end of its i18n key (logfeed.use.*).
const (
	logFeedHoneypot    = "honeypot"
	logFeedCrawler     = "crawler"
	logFeedAutoBan     = "autoban"
	logFeedAutoBanPass = "autoban_pass" // in part: the clients that report nothing
	logFeedPassBudget  = "pass_budget"  // likewise
)

// logFeedNeeds is what of s is on and stops without the lines, in the order it
// is named in.
func logFeedNeeds(s settings.Settings) (needs []string) {
	add := func(on bool, key string) {
		if on {
			needs = append(needs, key)
		}
	}
	add(nginxconf.HoneypotOn(s.Nginx), logFeedHoneypot)
	add(s.Nginx.CrawlerVerify.Enabled, logFeedCrawler)
	add(s.AutoBan.Probe4xx.Running(), logFeedAutoBan)
	add(s.AutoBan.PassNoPage.Running() || s.AutoBan.PassRate.Running(), logFeedAutoBanPass)
	add(nginxconf.PassBudgetActive(s), logFeedPassBudget)
	return needs
}

// LogFeedNeeds is logFeedNeeds in words, for doctor and the log.
func LogFeedNeeds(s settings.Settings) []string { return logFeedNames(i18n.LangEN, logFeedNeeds(s)) }

func logFeedNames(lang i18n.Lang, needs []string) []string {
	out := make([]string, len(needs))
	for i, key := range needs {
		out[i] = i18n.T(lang, "logfeed.use."+key)
	}
	return out
}

// logFeedView is what a page says while no line arrives.
type logFeedView struct {
	// Why, as a sentence, with the way to the setting.
	Why template.HTML
	// Off: switched off, as against on and not working.
	Off bool
	// Needs: what is on and stopped, by key; Stopped the same in words.
	Needs   map[string]bool
	Stopped string
}

// logFeedView: nil while the lines arrive.
func (h *Handler) logFeedView(lang i18n.Lang) *logFeedView {
	why, reason := h.logFeedMissing()
	if why == "" {
		return nil
	}
	cfg := *h.cfg()
	needs := logFeedNeeds(cfg)
	v := &logFeedView{Off: why == logFeedOff, Needs: map[string]bool{}, Stopped: strings.Join(logFeedNames(lang, needs), i18n.T(lang, "logfeed.sep"))}
	for _, key := range needs {
		v.Needs[key] = true
	}
	arg := cfg.Server.BasePath + "/admin/settings/retention/#nginx-log"
	if why == logFeedNoSocket {
		arg = html.EscapeString(reason)
	}
	v.Why = template.HTML(i18n.Tf(lang, "logfeed.why."+why, arg)) //nolint:gosec // the catalog's text; the reason is escaped
	return v
}

// logFeedSeen is the last look at the feed, so that the list has a row when it
// stops and when it is back, and not one for every look.
type logFeedSeen struct {
	mu    sync.Mutex
	known bool // looked at least once since the daemon started
	out   bool
}

// noticeLogFeed writes the row for a change: the lines stopped arriving while
// something that is on needs them, or arrive again.  The first look after a
// start compares with the list's last word on this node, so that a restart in
// either state repeats nothing.
func (h *Handler) noticeLogFeed(ctx context.Context) {
	if h.Notices == nil || h.NginxLog == nil {
		return
	}
	why, reason := h.logFeedMissing()
	needs := logFeedNeeds(*h.cfg())
	out := why != "" && len(needs) > 0
	seen := &h.logFeed
	seen.mu.Lock()
	defer seen.mu.Unlock()
	if !seen.known {
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		rows, err := h.Notices.List(rctx, 0, notice.KindLogFeed, failsafeRowsRead, 0)
		if err != nil {
			return // the next look asks again
		}
		seen.known, seen.out = true, logFeedWord(rows, h.HostID, h.DB != nil && h.DB.Driver == db.DriverMariaDB)
	}
	if seen.out == out || !out && why != "" {
		return // no change; or nothing needs the lines any more, which is not their return
	}
	seen.out = out
	e := notice.Entry{Kind: notice.KindLogFeed, Severity: notice.SeverityInfo, Detail: map[string]any{"active": out}}
	if h.HostID != "" {
		e.Detail["host"] = h.HostID
	}
	if out {
		e.Severity = notice.SeverityWarn
		e.Detail["why"], e.Detail["stopped"] = why, needs
		if reason != "" {
			e.Detail["reason"] = reason
		}
		cause := map[string]string{
			logFeedOff:      "it is switched off in the settings",
			logFeedRestart:  "it was switched on after unmask started, and needs a restart of unmask",
			logFeedNoSocket: "its socket could not be opened: " + reason,
		}[why]
		log.Printf("unmask does not receive nginx's access log (%s).  Stopped until it does: %s", cause, strings.Join(logFeedNames(i18n.LangEN, needs), "; "))
	} else {
		log.Printf("unmask receives nginx's access log again")
	}
	h.Notices.Write(e)
}

// logFeedWord is whether rows, the newest first, last said of host that no line
// arrives.  Whose row counts is failsafeWord's rule: in a list several nodes
// write into, the node's own; in one daemon's own, any.
func logFeedWord(rows []notice.Entry, host string, shared bool) bool {
	for _, e := range rows {
		if !shared || e.Str("host") == host {
			return e.Bool("active")
		}
	}
	return false
}

// logFeedNoticeText is a row's title and body.
func logFeedNoticeText(lang i18n.Lang, e notice.Entry) (title, body string) {
	if !e.Bool("active") {
		return i18n.T(lang, "notice.logfeed.title_back"), i18n.T(lang, "notice.logfeed.body_back")
	}
	var needs []string
	if list, ok := e.Detail["stopped"].([]any); ok {
		for _, v := range list {
			needs = append(needs, fmt.Sprint(v))
		}
	}
	body = i18n.Tf(lang, "notice.logfeed.body", strings.Join(logFeedNames(lang, needs), i18n.T(lang, "logfeed.sep")))
	switch why := e.Str("why"); why {
	case logFeedNoSocket:
		body += " " + i18n.Tf(lang, "notice.logfeed.why.socket", e.Str("reason"))
	case logFeedOff, logFeedRestart:
		body += " " + i18n.T(lang, "notice.logfeed.why."+why)
	}
	return i18n.T(lang, "notice.logfeed.title"), body
}

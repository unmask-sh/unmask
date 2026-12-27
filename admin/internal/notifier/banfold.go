package notifier

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// A ban is an event an outside client can cause -- a request to a trap path,
// or with auto-ban on a run of refusals -- once for every address it holds.
// Each ban was a webhook post and an SMTP session per recipient, on their own
// goroutines, with nothing to bound them: a client with a pool of addresses
// could fill the operator's channel and mailbox, spend the relay's sending
// quota that password-reset mail shares, and pile up connections in the
// daemon.  So a clock hour's first banSentEach bans still go out one by one,
// and the hour's other bans are counted and go out as one summary when the
// hour ends.  The admin's list folds an hour's bans into one row the same way
// (internal/notice), and gets every ban whatever this count says.
const (
	EventBanSummary = "ban_summary"

	banSentEach  = 5 // bans of one clock hour sent one by one
	banNamedMax  = 5 // held addresses a summary names
	banSourceMax = 8 // sources a summary counts by name; the rest count as "other"
)

// banFold is the current clock hour's count.  hour is the hour (unix seconds
// / 3600) the counts are of; sent says how many of its bans went out one by
// one, held how many wait for the summary, with the count per source and the
// first banNamedMax addresses.  stop cancels the summary's timer; nil while
// nothing is held.
type banFold struct {
	hour     int64
	sent     int
	held     int64
	bySource map[string]int64
	named    []string
	stop     func() bool
}

// banSummary is one hour's held bans, taken off the fold to be sent.
type banSummary struct {
	hour     int64
	count    int64
	bySource map[string]int64
	named    []string
}

// take moves the held bans into a summary and cancels the timer that would
// have sent them.
func (f *banFold) take() banSummary {
	s := banSummary{hour: f.hour, count: f.held, bySource: f.bySource, named: f.named}
	if f.stop != nil {
		f.stop()
	}
	f.held, f.bySource, f.named, f.stop = 0, nil, nil, nil
	return s
}

// banOneByOne counts a ban into its clock hour and says whether it goes out
// on its own.  The hour's first banSentEach do; the rest are held for the
// hour's summary, which a timer sends when the hour ends.  A ban in a new
// hour sends the summary of the hour before at once, if the timer has not.
// what is the ban's address or fingerprint, as BanTarget names it.
func (n *Notifier) banOneByOne(what, source string) bool {
	now := n.clock()
	hour := now.Unix() / 3600
	n.mu.Lock()
	f := &n.bans
	var due *banSummary
	if hour != f.hour {
		if f.held > 0 {
			s := f.take()
			due = &s
		}
		f.hour, f.sent = hour, 0
	}
	one := f.sent < banSentEach
	if one {
		f.sent++
	} else {
		f.held++
		if f.bySource == nil {
			f.bySource = map[string]int64{}
		}
		if _, ok := f.bySource[source]; !ok && len(f.bySource) >= banSourceMax {
			source = "other"
		}
		f.bySource[source]++
		if len(f.named) < banNamedMax {
			f.named = append(f.named, what)
		}
		if f.stop == nil {
			end := time.Unix((hour+1)*3600, 0)
			f.stop = n.afterFunc(end.Sub(now), func() { n.banHourEnded(hour) })
		}
	}
	n.mu.Unlock()
	if due != nil {
		n.sendBanSummary(*due)
	}
	return one
}

// banHourEnded sends the summary of hour, when its bans are still held (a
// ban of the next hour may have sent it already).
func (n *Notifier) banHourEnded(hour int64) {
	n.mu.Lock()
	f := &n.bans
	if f.hour != hour || f.held == 0 {
		n.mu.Unlock()
		return
	}
	s := f.take()
	n.mu.Unlock()
	n.sendBanSummary(s)
}

// afterFunc runs f once d has passed and returns what cancels it:
// time.AfterFunc, unless a test set schedule.
func (n *Notifier) afterFunc(d time.Duration, f func()) func() bool {
	if n.schedule != nil {
		return n.schedule(d, f)
	}
	return time.AfterFunc(d, f).Stop
}

// sendBanSummary sends an hour's held bans as one alert, under the same
// switches as a ban: when they were turned off after the bans were held, the
// summary is dropped.  The admin's list does not get it -- it has every ban.
func (n *Notifier) sendBanSummary(s banSummary) {
	cfg := n.currentCfg()
	if s.count == 0 || cfg.Disabled || !cfg.BanEvents {
		return
	}
	from := time.Unix(s.hour*3600, 0).UTC()
	fields := map[string]any{
		"event":   EventBanSummary,
		"count":   s.count,
		"sources": s.bySource,
		"ips":     s.named,
		"hour":    from.Unix(),
		"site":    cfg.Sites,
		"ts":      n.clock().Unix(),
	}
	fields["severity"] = Severity(EventBanSummary, fields)
	text := formatBanSummaryText(s, cfg.Sites)
	if u, f := cfg.hookFor(EventBanSummary, fields); u != "" {
		go n.send(u, f, EventBanSummary, fields, text)
	}
	span := from.Format("15:04") + "-" + from.Add(time.Hour).Format("15:04") + " UTC"
	subject := fmt.Sprintf("[unmask] BAN: %d more, %s", s.count, span)
	if cfg.Sites != "" {
		subject = fmt.Sprintf("[unmask:%s] BAN: %d more, %s", cfg.Sites, s.count, span)
	}
	go n.sendMail(subject, text)
}

// formatBanSummaryText is the summary's text: how many bans the hour held,
// by source, and the first few addresses.
func formatBanSummaryText(s banSummary, site string) string {
	from := time.Unix(s.hour*3600, 0).UTC()
	var b strings.Builder
	fmt.Fprintf(&b, "[BLOCK] unmask: %d more bans between %s and %s UTC%s",
		s.count, from.Format("15:04"), from.Add(time.Hour).Format("15:04"), siteSuffix(site))
	sources := make([]string, 0, len(s.bySource))
	for src := range s.bySource {
		sources = append(sources, src)
	}
	sort.Slice(sources, func(i, j int) bool {
		if s.bySource[sources[i]] != s.bySource[sources[j]] {
			return s.bySource[sources[i]] > s.bySource[sources[j]]
		}
		return sources[i] < sources[j]
	})
	parts := make([]string, 0, len(sources))
	for _, src := range sources {
		parts = append(parts, fmt.Sprintf("%s %d", src, s.bySource[src]))
	}
	b.WriteString("\n• by source: ")
	b.WriteString(strings.Join(parts, " / "))
	if len(s.named) > 0 {
		b.WriteString("\n• first: `")
		b.WriteString(strings.Join(s.named, "`, `"))
		b.WriteString("`")
	}
	fmt.Fprintf(&b, "\n• the hour's first %d bans were sent one by one; the ban list has every one", banSentEach)
	return b.String()
}

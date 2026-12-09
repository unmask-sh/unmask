package handlers

import (
	"fmt"
	"html/template"
	"log"
	"net/http"
	"sync"
	"time"
)

// A forward-auth configuration left behind: nginx's auth_request to
// /_unmask/check, or Apache's Lua hook, still asking /unmask/api/check about
// every request it guards.  Forward-auth was removed in 0.1.62 and the
// endpoint answers those calls with a pass, so that site runs unprotected,
// and nothing on the site shows it.  The admin does: a bar under the header
// on every signed-in page (partial_forward_auth_notice.html, part of
// header_tools like the reload notice), and a log line at most once an hour.
//
// Held in memory only: the calls come on every request such a site serves,
// so a restart learns of them again within moments, and a site that was
// moved off forward-auth drops out of the bar a day after its last call.

// forwardAuthNoticeFor: how long after the last call the bar stays up.
const forwardAuthNoticeFor = 24 * time.Hour

// forwardAuthLogEvery: the most often the log says it again.
const forwardAuthLogEvery = time.Hour

// forwardAuthCalls remembers the last forward-auth call.
type forwardAuthCalls struct {
	mu     sync.Mutex
	last   time.Time
	host   string // the host the call asked about (X-Original-Host)
	logged time.Time
}

// ForwardAuthNotice: what the bar says -- the site the last call was for,
// and when it came.
type ForwardAuthNotice struct {
	Host     string
	SeenHTML template.HTML // a <time> the page's script shows in the operator's time zone
}

// noteForwardAuthCall records a call from a forward-auth configuration.
func (h *Handler) noteForwardAuthCall(r *http.Request) {
	host := truncateAt(requestHost(r), 100)
	now := time.Now()
	c := &h.forwardAuth
	c.mu.Lock()
	c.last, c.host = now, host
	say := c.logged.IsZero() || now.Sub(c.logged) >= forwardAuthLogEvery
	if say {
		c.logged = now
	}
	c.mu.Unlock()
	if say {
		log.Printf("unmask: forward-auth: a web server still sends its checks here (last for host %q); forward-auth was removed in 0.1.62, so every request that configuration guards now passes unchecked -- move the site to the nginx module or the gateway container (UPGRADING.md, 0.1.62; unmask doctor names the configuration)",
			LogSafe(host))
	}
}

// forwardAuthNotice: the bar for this render, nil when no forward-auth call
// came in the last forwardAuthNoticeFor.
func (h *Handler) forwardAuthNotice() *ForwardAuthNotice {
	if h == nil {
		return nil
	}
	c := &h.forwardAuth
	c.mu.Lock()
	last, host := c.last, c.host
	c.mu.Unlock()
	if last.IsZero() || time.Since(last) > forwardAuthNoticeFor {
		return nil
	}
	t := last.UTC()
	return &ForwardAuthNotice{
		Host: host,
		SeenHTML: template.HTML(fmt.Sprintf(`<time class="js-datetime" data-ts="%d">%s</time>`,
			t.Unix(), t.Format(time.DateTime+" UTC"))),
	}
}

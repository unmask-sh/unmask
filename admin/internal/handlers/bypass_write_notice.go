package handlers

import (
	"fmt"
	"html/template"
	"sync"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// BypassWriteNotice: the bar under the header that says the daemon could
// not write the bypass list nginx's module reads as it runs
// (partial_bypass_write_notice.html, part of header_tools like the ban list
// notice).  The module goes on with the list it read last, whose answer wins
// over the ranges in http.inc: a range taken out of the settings is still
// let through, one put in is not yet.  The render succeeded otherwise, and a
// change to the list is no reason to reload, so nothing else says so but the
// daemon log.  nil once a render writes the list, while the file holds what
// the failed one would have written, and where there is no file at all (the
// module then takes the ranges in http.inc): nginxconf.LastBypassWriteFault.
type BypassWriteNotice struct {
	Path   string
	Err    string
	AtHTML template.HTML // a <time> the page's script shows in the operator's time zone
}

// bypassWriteNoticeTTL: how long one answer stands -- it reads the file, on
// every page render.
const bypassWriteNoticeTTL = 30 * time.Second

type bypassWriteCache struct {
	mu   sync.Mutex
	at   time.Time
	last *BypassWriteNotice
}

// bypassWriteNotice: the bar for this render, from an answer at most
// bypassWriteNoticeTTL old.
func (h *Handler) bypassWriteNotice() *BypassWriteNotice {
	if h == nil {
		return nil
	}
	c := &h.bypassWrite
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.at.IsZero() && time.Since(c.at) < bypassWriteNoticeTTL {
		return c.last
	}
	fault := h.BypassWriteFault
	if fault == nil {
		fault = nginxconf.LastBypassWriteFault
	}
	var n *BypassWriteNotice
	if f := fault(); f != nil {
		t := f.At.UTC()
		n = &BypassWriteNotice{
			Path: f.Path,
			Err:  truncateAt(f.Err, 300),
			AtHTML: template.HTML(fmt.Sprintf(`<time class="js-datetime" data-ts="%d">%s</time>`,
				t.Unix(), t.Format(time.DateTime+" UTC"))),
		}
	}
	c.last, c.at = n, time.Now()
	return n
}

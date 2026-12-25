package handlers

import (
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
)

// renderHeader carries $unmask_render_id from server.inc: the render nginx
// runs, on every request it passes on.
const renderHeader = "X-Unmask-Render"

// WithRenderWatch tells the render watch which render nginx runs, from the
// requests it passes on.  The access log says the same of every request
// (nlog.SetRenderSeen) where nginx sends the daemon one; this is what an
// install without it goes by (renderwatch.Watch.Loaded).
func (h *Handler) WithRenderWatch(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id := r.Header.Get(renderHeader); id != "" && throughModule(r) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			h.RenderWatch.SawProxied(id, time.Now())
		}
		next.ServeHTTP(w, r)
	})
}

// listReleaseRetry: how long after a render that could not let the lists go
// the next one is tried: the file cannot be written, say, and a render every
// half minute changes nothing about that.
const listReleaseRetry = 10 * time.Minute

// releaseBypassLists takes the published lists that were turned off out of the
// run-time bypass list, where they stay until nginx runs the configuration
// without them (nginxconf/bypass_hold.go).  That it does is known some time
// after its reload, and nothing else renders then; so this does, once.
func (h *Handler) releaseBypassLists(now time.Time) {
	held := nginxconf.HeldBypassLists(*h.cfg())
	if len(held) == 0 || h.RenderWatch.Loaded(now) == "" || now.Before(h.listReleaseAfter) {
		return
	}
	var err error
	for range 3 {
		s := h.cfg()
		if err = nginxconf.RenderFor(*s, "", h.Version, nginxconf.RenderCause{}); err != nil || h.cfg() == s {
			break
		}
		// Settings saved while this rendered the ones before: the last
		// render has to be of the last settings, as everywhere.
	}
	switch {
	case err != nil:
		log.Printf("bypass list: the render to take out %s, turned off, failed: %v", strings.Join(held, ", "), err)
		h.listReleaseAfter = now.Add(listReleaseRetry)
	case len(nginxconf.HeldBypassLists(*h.cfg())) == 0:
		log.Printf("bypass list: nginx runs the configuration without %s; their addresses are out of the list", strings.Join(held, ", "))
	case h.RenderWatch.Loaded(now) != "":
		h.listReleaseAfter = now.Add(listReleaseRetry) // the render has said why
	}
}

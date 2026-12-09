package handlers

import (
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/nginxconf"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// A bypass list the render could not write is on every signed-in page: the
// file, why, and when, escaped like anything else a page shows.  With the
// list written there is no bar.
func TestBypassWriteNoticeOnEveryPage(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	var fault *nginxconf.BypassWriteFault
	h.BypassWriteFault = func() *nginxconf.BypassWriteFault { return fault }
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "bwnote") {
			t.Fatalf("%s: carries the bypass list notice with the list written", path)
		}
	}

	fault = &nginxconf.BypassWriteFault{
		Path: "/var/lib/unmask/nginx/bypass-ip.txt",
		Err:  "open /var/lib/unmask/nginx/<x>: no space left on device",
		At:   time.Date(2026, 12, 9, 13, 0, 0, 0, time.UTC),
	}
	h.bypassWrite.mu.Lock()
	h.bypassWrite.at = time.Time{} // the cached answer is from before
	h.bypassWrite.mu.Unlock()
	for path, fn := range pagesWithTheHeader(h) {
		body := renderAs(t, fn, path, user.RoleViewer, "en")
		at := strings.Index(body, `id="bwnote"`)
		if at < 0 {
			t.Errorf("%s: the bypass list notice is missing", path)
			continue
		}
		notice := body[at:]
		if end := strings.Index(notice, "</div>"); end >= 0 {
			notice = notice[:end]
		}
		for _, want := range []string{
			"The bypass list nginx's module reads, /var/lib/unmask/nginx/bypass-ip.txt, could not be written",
			"no space left on device", "&lt;x&gt;",
			`<time class="js-datetime" data-ts="1796821200">`,
			"goes on with the list it read before",
			`data-pin-title="Bypass list not written"`, "render-nginx",
		} {
			if !strings.Contains(notice, want) {
				t.Errorf("%s: the notice lacks %q", path, want)
			}
		}
		if strings.Contains(notice, "<x>") || strings.Contains(notice, "bypass_write_notice.") {
			t.Errorf("%s: the notice shows a raw value or key:\n%s", path, notice)
		}
	}
	if ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja"); !strings.Contains(ja, "素通しの一覧") {
		t.Error("ja: the notice is not in Japanese")
	}
}

package handlers

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/user"
)

// An automatic ban withheld from a proxy's own address is on every signed-in
// page: nginx takes that address for every visitor's, and nothing else on the
// site shows it.
func TestProxyBanNoticeOnEveryPage(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	pages := pagesWithTheHeader(h)
	for path, fn := range pages {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "pbnote") {
			t.Fatalf("%s: carries the notice with no ban withheld", path)
		}
	}
	h.BanMgr.Add("10.0.0.7", "") // behind a load balancer that ends TLS
	if len(h.BanMgr.Snapshot()) != 0 {
		t.Fatal("the load balancer's address is banned")
	}
	for path, fn := range pages {
		body := renderAs(t, fn, path, user.RoleViewer, "en")
		at := strings.Index(body, `id="pbnote"`)
		if at < 0 {
			t.Errorf("%s: the notice is missing", path)
			continue
		}
		notice := body[at:]
		if end := strings.Index(notice, "</div>"); end >= 0 {
			notice = notice[:end]
		}
		for _, want := range []string{
			"due on 10.0.0.7 and was not placed", `<time class="js-datetime" data-ts="`,
			"Take the visitor&#39;s address from X-Forwarded-For (realip)", "<code>set_real_ip_from</code>",
			`data-pin-title="Visitors&#39; addresses are not seen"`,
		} {
			if !strings.Contains(notice, want) && !strings.Contains(notice, strings.ReplaceAll(want, "&#39;", "'")) {
				t.Errorf("%s: the notice lacks %q:\n%s", path, want, notice)
			}
		}
		if strings.Contains(notice, "proxy_ban_notice.") || strings.Contains(notice, "%!") {
			t.Errorf("%s: the notice shows a raw key or a missing value:\n%s", path, notice)
		}
	}
	if ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja"); !strings.Contains(ja, "自動の BAN を 10.0.0.7 に置くところでしたが") {
		t.Error("ja: the notice is not in Japanese")
	}
}

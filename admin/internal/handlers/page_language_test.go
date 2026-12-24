package handlers

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// The scripts and the shared parts of these pages take their words from the
// dictionary: a Japanese page said "looking up", "lookup failed" and "no
// data", and offered to "sort by likes".
func TestJapanesePagesSayItInJapanese(t *testing.T) {
	h := pickedHostHandler(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
	english := []string{"looking up ", "lookup failed", "(unavailable)", "dropped by the limit",
		"no data", "click to show / hide", "sort by ", "mute-toggle failed", "collecting…", "(no hosts)"}
	for _, p := range []struct {
		serve http.HandlerFunc
		url   string
		want  []string
	}{
		{h.AdminStats, "/unmask/admin/stats/default/", []string{"を調べています…", "データなし", "クリックで表示 / 非表示"}},
		{h.AdminCommunityBansIndex, "/unmask/admin/community-bans/", []string{"を調べています…", "👍 の数で並べ替え"}},
		{h.AdminBansIndex, "/unmask/admin/bans/", []string{"を調べています…"}},
		{h.AdminHuntIndex, "/unmask/admin/hunt/", []string{"を調べています…", "上限で %s 件を間引き"}},
	} {
		rr := httptest.NewRecorder()
		p.serve(rr, asRole(jaRequest(http.MethodGet, p.url, nil), "admin"))
		body := rr.Body.String()
		for _, w := range append(p.want, `data-txt-pop-close="閉じる"`) {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %q", p.url, w)
			}
		}
		for _, w := range english {
			for _, l := range strings.Split(body, "\n") {
				if code, _, _ := strings.Cut(l, "//"); strings.Contains(code, w) {
					t.Errorf("%s says %q: %s", p.url, w, strings.TrimSpace(l))
				}
			}
		}
	}
}

package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/banfile"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// TestBanFileNoticeOnEveryPage: while nginx's worker cannot read the ban
// list, every page says so -- who cannot read what -- in the operator's
// language, with the cause and the commands that fix it behind the pages'
// shared help tip, each command with its copy button; and once the worker
// reads it, no page does.
func TestBanFileNoticeOnEveryPage(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Nginx.Honeypot.BanFilePath = "/var/lib/unmask/nginx/banned.txt"
	h.SetSettings(s)
	h.BanFileCheck = func() banfile.Verdict {
		return banfile.Verdict{User: "nginx", Source: "nginx.conf", Blocker: "/var/lib/unmask", Need: "x"}
	}
	for path, fn := range pagesWithTheHeader(h) {
		body := renderAs(t, fn, path, user.RoleViewer, "en")
		at := strings.Index(body, `id="bfnote"`)
		if at < 0 || !strings.Contains(body, "nginx's worker (user nginx) cannot read the ban list /var/lib/unmask/nginx/banned.txt, so nginx enforces no ban.") {
			t.Errorf("%s: the ban-list notice is missing", path)
			continue
		}
		notice := body[at:]
		if end := strings.Index(notice, "</div>"); end >= 0 {
			notice = notice[:end]
		}
		for _, want := range []string{
			"cannot pass through /var/lib/unmask (no x for others)",
			// html/template writes + as &#43; in text; the copy button reads it back as +.
			`<code class="cmd">sudo chmod o&#43;x /var/lib/unmask</code>`,
			"on the next request (no reload)",
			`class="info-tip"`, `class="info-popup"`, `data-pin-title="nginx enforces no ban"`,
		} {
			if !strings.Contains(notice, want) {
				t.Errorf("%s: the notice lacks %q", path, want)
			}
		}
		if strings.Contains(notice, "ban_file_notice.") {
			t.Errorf("%s: the notice shows a raw key", path)
		}
	}
	ja := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "ja")
	if !strings.Contains(ja, "nginx では BAN が効いていません") {
		t.Error("ja: the notice is not in Japanese")
	}

	// A file the worker cannot read names the file and asks for r.
	h.BanFileCheck = func() banfile.Verdict {
		return banfile.Verdict{User: "www-data", Source: "nginx.conf", Blocker: "/var/lib/unmask/nginx/banned.txt", Need: "r"}
	}
	h.banFileAt = time.Time{}
	body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if !strings.Contains(body, "cannot read /var/lib/unmask/nginx/banned.txt (no r for others)") ||
		!strings.Contains(body, `<code class="cmd">sudo chmod o&#43;r /var/lib/unmask/nginx/banned.txt</code>`) {
		t.Error("a file the worker cannot read must be named with the r fix")
	}

	// The worker reads the list: no page says anything.
	h.BanFileCheck = func() banfile.Verdict { return banfile.Verdict{OK: true, User: "nginx"} }
	h.banFileAt = time.Time{}
	for path, fn := range pagesWithTheHeader(h) {
		if body := renderAs(t, fn, path, user.RoleSuperadmin, "en"); strings.Contains(body, "bfnote") {
			t.Errorf("%s: carries the ban-list notice although the worker reads the list", path)
		}
	}
}

// While the daemon cannot write the ban list -- a full disk, a directory that
// is not its own -- nginx goes on with the one from before, and every page
// says that a ban placed or lifted since has not reached it, and why.  Not at
// the first failure, and no more once the list is written.
func TestTheNoticeOfABanListThatIsNotWritten(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	// A file where the directory belongs: nobody writes there, root included.
	inTheWay := filepath.Join(t.TempDir(), "nginx")
	if err := os.WriteFile(inTheWay, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	s.Nginx.Honeypot.BanFilePath = filepath.Join(inTheWay, "banned.txt")
	h.SetSettings(s)
	h.BanMgr = ban.New(h.DB, s.Nginx.Honeypot.BanFilePath, 24*time.Hour)
	notice := func(lang string) string {
		t.Helper()
		body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleViewer, lang)
		at := strings.Index(body, `id="bfnote"`)
		if at < 0 {
			return ""
		}
		return body[at : at+strings.Index(body[at:], "</div>")]
	}
	h.BanMgr.Add("203.0.113.60", "t13d_x")
	if _, why := h.BanMgr.FlushFailing(); why == "" {
		t.Fatal("the write into a directory that is a file did not fail")
	}
	if n := notice("en"); n != "" {
		t.Errorf("the notice is there at the first failure: %s", n)
	}
	was := banFileFailsAfter
	banFileFailsAfter = 0
	t.Cleanup(func() { banFileFailsAfter = was })
	n := notice("en")
	if !strings.Contains(n, "The ban list "+s.Nginx.Honeypot.BanFilePath+" cannot be written") || !strings.Contains(n, "have not reached nginx") {
		t.Errorf("the notice does not name the list, or what follows from it: %s", n)
	}
	if _, why := h.BanMgr.FlushFailing(); !strings.Contains(html.UnescapeString(n), why) || !strings.Contains(n, `class="info-tip"`) {
		t.Errorf("the notice does not give the reason (%s): %s", why, n)
	}
	if n := notice("ja"); !strings.Contains(n, "書けていません") || strings.Contains(n, "ban_file_notice.") {
		t.Errorf("ja: %s", n)
	}
	// Two alerts of their own: nginx reads the list from before here, and the
	// one for a list its worker cannot read says that no ban is enforced.
	metrics := func(lines ...string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/unmask/metrics", nil)
		r.RemoteAddr = "127.0.0.1:5555"
		rr := httptest.NewRecorder()
		h.Metrics(rr, r)
		for _, l := range lines {
			if !strings.Contains(rr.Body.String(), l+"\n") {
				t.Errorf("metrics lack %q", l)
			}
		}
	}
	metrics("unmask_ban_file_write_failing 1", "unmask_ban_file_worker_readable 1")
	if err := os.Remove(inTheWay); err != nil {
		t.Fatal(err)
	}
	h.BanMgr.Start() // writes the list
	defer h.BanMgr.Close()
	if n := notice("en"); n != "" {
		t.Errorf("the notice stays although the list is written: %s", n)
	}
	metrics("unmask_ban_file_write_failing 0")
}

// TestNoBanFileNoticeWithoutAList: an install with no ban list written (no
// ban yet, a test instance) says nothing, whatever nginx.conf says.
func TestNoBanFileNoticeWithoutAList(t *testing.T) {
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	s.Nginx.Honeypot.BanFilePath = "/nonexistent/unmask/banned.txt"
	h.SetSettings(s)
	body := renderAs(t, h.AdminTopOverview, "/unmask/admin/", user.RoleSuperadmin, "en")
	if strings.Contains(body, "bfnote") {
		t.Error("a notice without a list to read")
	}
}

package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

const listJA4 = "t13d230900_bfd000000000_000000000000"

// seedBans writes n bans of a trap to the table, 198.18.x.y, the first the
// oldest.
func seedBans(t *testing.T, h *Handler, n int, reason string) {
	t.Helper()
	tx, err := h.DB.Begin()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		if _, err := tx.Exec(`INSERT INTO unmask_ban (ip, ja4, source, reason, banned_at, expires_at, action, scope) VALUES (?, ?, 'honeypot', ?, ?, 0, '', 'ip_ja4')`,
			fmt.Sprintf("198.18.%d.%d", i/250, i%250), listJA4, reason, 1_700_000_000+i); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

var listedBan = regexp.MustCompile(`class="mono ipclick" data-ip="([^"]*)"`)

// bansOn is the addresses the page lists, top to bottom.
func bansOn(page string) (ips []string) {
	for _, m := range listedBan.FindAllStringSubmatch(page, -1) {
		ips = append(ips, m[1])
	}
	return ips
}

// The list comes a page at a time, the newest first, and can be narrowed.
// Every ban on one page was some 90 MB at the limit of the table: it did not
// open when there was most to look at.
func TestTheBanListComesInPages(t *testing.T) {
	h := bansPageHandler(t)
	seedBans(t, h, 2*bansPageSize+3, "custom: /search")
	if err := h.BanMgr.AddManualWithScope(t.Context(), "203.0.113.5", listJA4, ban.ScopeIPJA4, "by hand: /search", "alice", "deny", 0); err != nil {
		t.Fatal(err)
	}
	h.BanMgr.AddWithSource(t.Context(), "203.0.113.6", listJA4, ban.SourceHoneypot, "wp: /wp-login.php", "")
	get := func(query string) string {
		t.Helper()
		return renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/"+query, user.RoleAdmin, "en")
	}
	for _, c := range []struct {
		query, first, last string
		rows               int
	}{
		{"", "203.0.113.6", "198.18.0.205", bansPageSize},
		{"?page=2", "198.18.0.204", "198.18.0.5", bansPageSize},
		{"?page=3", "198.18.0.4", "198.18.0.0", 5},
		{"?page=99", "198.18.0.4", "198.18.0.0", 5}, // the page after the last one is gone
		{"?page=x", "203.0.113.6", "198.18.0.205", bansPageSize},
		{"?source=manual", "203.0.113.5", "203.0.113.5", 1},
		{"?q=ALICE", "203.0.113.5", "203.0.113.5", 1},
		{"?q=wp-login", "203.0.113.6", "203.0.113.6", 1},
		{"?q=%2Fsearch&source=honeypot&page=3", "198.18.0.2", "198.18.0.0", 3},
	} {
		ips := bansOn(get(c.query))
		if len(ips) != c.rows || ips[0] != c.first || ips[len(ips)-1] != c.last {
			t.Errorf("%q lists %d bans, %v ... %v; want %d, %s ... %s", c.query, len(ips), ips[:min(1, len(ips))], ips[max(0, len(ips)-1):], c.rows, c.first, c.last)
		}
	}
	// The pager keeps the filter; the count says how much of the list it is.
	page := get("?q=%2Fsearch&source=honeypot")
	if !strings.Contains(page, `href="?q=%2Fsearch&amp;source=honeypot&amp;page=2"`) || !strings.Contains(page, "(403 / 405)") {
		t.Error("a narrowed list has no pager that keeps the filter, or no count of it")
	}
	if page := get("?q=nobody"); len(bansOn(page)) != 0 || !strings.Contains(page, "No ban matches.") {
		t.Error("a filter that matches nothing does not say so")
	}
}

// What the list is narrowed to can be lifted together: the automatic bans of
// it, those on its other pages too, and none that came after the page.
func TestBansAreLiftedTogether(t *testing.T) {
	h := bansPageHandler(t)
	seedBans(t, h, bansPageSize+40, "custom: /search")
	if err := h.BanMgr.AddManualWithScope(t.Context(), "203.0.113.5", listJA4, ban.ScopeIPJA4, "by hand: /search", "alice", "deny", 0); err != nil {
		t.Fatal(err)
	}
	h.BanMgr.AddWithSource(t.Context(), "203.0.113.6", listJA4, ban.SourceHoneypot, "wp: /wp-login.php", "")
	lift := func(page string) url.Values {
		for _, f := range parseFormsWhere(page, func(string) bool { return true }) {
			if v := f.values(); v.Get("op") == "lift-matching" {
				return v
			}
		}
		return nil
	}
	if v := lift(renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/", user.RoleAdmin, "en")); v != nil {
		t.Errorf("the whole list can be lifted in one press: %v", v)
	}
	if v := lift(renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/?q=alice", user.RoleAdmin, "en")); v != nil {
		t.Errorf("an operator's ban can be lifted with the automatic ones: %v", v)
	}
	const at = "/unmask/admin/bans/?q=%2Fsearch"
	page := renderAs(t, h.AdminBansIndex, at, user.RoleAdmin, "en")
	form := lift(page)
	if form == nil || !strings.Contains(page, "Lift these 240 automatic bans") {
		t.Fatalf("no button that lifts the 240 bans: %v", form)
	}
	h.BanMgr.AddWithSource(t.Context(), "203.0.113.7", listJA4, ban.SourceHoneypot, "custom: /search", "")

	post := func(form url.Values, from string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Referer", "https://www.example.com"+from)
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		return rr
	}
	rr := post(form, at)
	if loc := rr.Header().Get("Location"); rr.Code != http.StatusFound || loc != "/unmask/admin/bans/?q=%2Fsearch&lifted=240" {
		t.Fatalf("lifting: %d %s", rr.Code, loc)
	}
	if page := renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/?q=%2Fsearch&lifted=240", user.RoleAdmin, "en"); !strings.Contains(page, "240 bans lifted") {
		t.Error("the page does not say what was lifted")
	}
	var left []string
	for _, e := range h.BanMgr.Snapshot() {
		left = append(left, e.IP)
	}
	if got := strings.Join(left, " "); got != "203.0.113.5 203.0.113.6 203.0.113.7" {
		t.Errorf("left on the list: %s", got)
	}
	var detail string
	if err := h.DB.QueryRow(`SELECT detail FROM unmask_user_audit WHERE action = 'ban_remove_many'`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if d := auditDetailText(detail, false); !strings.HasPrefix(d, `count: 240, text: /search, clients: [198.18.`) || strings.Count(d, "198.18.") != 20 {
		t.Errorf("the audit log says: %s", d)
	}

	// The same press again: nothing is left of it, and the page says that.
	if rr := post(form, at); rr.Code != http.StatusFound || strings.Contains(rr.Header().Get("Location"), "lifted") {
		t.Errorf("lifted twice: %d %s", rr.Code, rr.Header().Get("Location"))
	}
	// Without a filter it is no request the page makes.
	form.Del("q")
	if rr := post(form, "/unmask/admin/bans/"); strings.Contains(rr.Header().Get("Location"), "lifted") || len(h.BanMgr.Snapshot()) != 3 {
		t.Errorf("a lift of everything: %d %s", rr.Code, rr.Header().Get("Location"))
	}
}

// The bans kept during a schema update have no ID until it is over.  Those the
// page listed are lifted with the others, whether they are rows by then or not;
// one placed since the page was drawn stays.
func TestKeptBansAreLiftedTogetherToo(t *testing.T) {
	for _, over := range []bool{false, true} {
		h := bansPageHandler(t)
		seedBans(t, h, 2, "custom: /search")
		h.DB.HoldWrites(true)
		h.BanMgr.AddWithSource(t.Context(), "203.0.113.8", listJA4, ban.SourceHoneypot, "custom: /search", "")
		const at = "/unmask/admin/bans/?q=%2Fsearch"
		var form url.Values
		for _, f := range parseFormsWhere(renderAs(t, h.AdminBansIndex, at, user.RoleAdmin, "en"), func(string) bool { return true }) {
			if v := f.values(); v.Get("op") == "lift-matching" {
				form = v
			}
		}
		if form == nil {
			t.Fatal("no button that lifts them")
		}
		// The next second, as far as the bans can tell.
		drawn, err := strconv.ParseInt(form.Get("placed_by"), 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		for time.Now().Unix() <= drawn {
			time.Sleep(20 * time.Millisecond)
		}
		h.BanMgr.AddWithSource(t.Context(), "203.0.113.9", listJA4, ban.SourceHoneypot, "custom: /search", "")
		if over {
			h.DB.HoldWrites(false)
			h.BanMgr.FlushHeld()
		}
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		if loc := rr.Header().Get("Location"); !strings.Contains(loc, "lifted=3") {
			t.Errorf("the update over %v: lifting ends at %s", over, loc)
		}
		h.DB.HoldWrites(false)
		h.BanMgr.FlushHeld()
		if left := h.BanMgr.Snapshot(); len(left) != 1 || left[0].IP != "203.0.113.9" {
			t.Errorf("the update over %v: left on the list: %+v", over, left)
		}
	}
}

// After a lift of one ban the page is where it was, not back at its top; and
// only the list's own address says where that is.
func TestALiftComesBackToItsPlaceInTheList(t *testing.T) {
	h := bansPageHandler(t)
	seedBans(t, h, 3, "custom: /search")
	for _, c := range []struct{ from, want string }{
		{"https://www.example.com/unmask/admin/bans/?q=%2Fsearch&source=honeypot&page=2&saved=1", "/unmask/admin/bans/?q=%2Fsearch&source=honeypot&page=2&saved=1"},
		{"https://www.example.com/unmask/admin/bans/", "/unmask/admin/bans/?saved=1"},
		{"https://www.example.com/unmask/admin/hunt/?q=x&page=7", "/unmask/admin/bans/?saved=1"},
	} {
		form := url.Values{"op": {"delete"}, "id": {fmt.Sprint(h.BanMgr.Snapshot()[0].ID)}}
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.Header.Set("Referer", c.from)
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		if loc := rr.Header().Get("Location"); loc != c.want {
			t.Errorf("a lift on %s goes to %s, want %s", c.from, loc, c.want)
		}
	}
}

// A list that could not be read is not an empty one.
func TestTheBansPageSaysWhenTheListCannotBeRead(t *testing.T) {
	h := bansPageHandler(t)
	seedBans(t, h, 1, "custom: /search")
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest(http.MethodGet, "/unmask/admin/bans/", nil)
	r.Header.Set("Accept-Language", "en")
	r = asRole(r, "admin")
	rr := httptest.NewRecorder()
	h.AdminBansIndex(rr, r.WithContext(context.WithValue(gone, sessionCtxKey{}, SessionFromContext(r))))
	if body := rr.Body.String(); rr.Code != 200 || !strings.Contains(body, "The ban list could not be read") || strings.Contains(body, "(ban list is empty)") {
		t.Errorf("a list that was not read: %d, %d bytes", rr.Code, rr.Body.Len())
	}
}

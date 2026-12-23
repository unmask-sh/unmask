package handlers

import (
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Only nodes on one MariaDB have rows of another's in their log.
func TestWhoseSettingsAnAuditRowHolds(t *testing.T) {
	for _, c := range []struct {
		driver    db.Driver
		row, want string
	}{
		{db.DriverMariaDB, "web-2", "web-2"},
		{db.DriverMariaDB, "web-1", ""},
		{db.DriverMariaDB, "", ""},     // from before the name was kept
		{db.DriverSQLite, "web-2", ""}, // the one node, under an earlier name
	} {
		h := &Handler{DB: &db.DB{Driver: c.driver}, HostID: "web-1"}
		if got := h.otherNode(AuditSettingsDetail{Host: c.row}); got != c.want {
			t.Errorf("%s, a row of %q: %q, want %q", c.driver, c.row, got, c.want)
		}
	}
}

// Two nodes on one MariaDB write into one audit log.  A row says which node it
// is of, the question before a restore names that node, and the restore leaves
// this one its name, what it listens on, its connection to the database and the
// place its nginx reads: with the other's it came up as that node, or not at
// all, or rendered where its nginx does not look.
func TestMariaDB_ARowOfAnotherNodesSettings(t *testing.T) {
	shared := openMariaDB(t)
	node := func(name, bind string) (*Handler, settings.Settings) {
		h, path, _ := auditHandler(t)
		h.DB, h.UserRepo, h.HostID = shared, &user.Repository{DB: shared}, name
		s := h.snapshotSettings()
		s.Server.HostID, s.Server.Bind = name, bind
		s.Nginx.UpstreamAddr, s.Nginx.ConfPath, s.Nginx.RateComposeMode = bind+":9477", "/opt/"+name+"/nginx.conf", map[string]string{"192.0.2.1": "never", "192.0.2.2": "always"}[bind]
		s.Nginx.Honeypot.BanFilePath, s.NginxLog.SocketPath = "/opt/"+name+"/banned.txt", "/opt/"+name+"/log.sock"
		s.DB.MariaDB.Host = "db-as-seen-from-" + name
		s.SMTP.Host = "smtp." + name + ".example"
		if err := settings.Save(s, path); err != nil {
			t.Fatal(err)
		}
		h.SetSettings(s)
		return h, s
	}
	const one, two = "audit-web-1", "audit-web-2"
	a, was := node(one, "192.0.2.1")
	b, _ := node(two, "192.0.2.2")

	form := url.Values{"url": {"https://hooks.example.com/x"}, "format": {"discord"}}
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/settings/save?section=notifications", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	b.AdminSettingsSave(httptest.NewRecorder(), asRole(r, user.RoleSuperadmin))
	row, d := latestAudit(t, a, "settings_save")
	if d.Host != two {
		t.Fatalf("the row of the save on %s is of %q", two, d.Host)
	}

	restore := "/unmask/admin/audit/restore?id=" + strconv.FormatInt(row.ID, 10)
	page := func(h *Handler) string {
		r := httptest.NewRequest(http.MethodGet, "/unmask/admin/audit/", nil)
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: "en"})
		rr := httptest.NewRecorder()
		h.AdminAuditIndex(rr, asRole(r, user.RoleSuperadmin))
		_, p, ok := strings.Cut(html.UnescapeString(rr.Body.String()), restore+`"`)
		if !ok {
			t.Fatalf("%s: the log does not offer the row (%d)", h.HostID, rr.Code)
		}
		p, _, _ = strings.Cut(p, "</form>")
		return p
	}
	if q := page(a); !strings.Contains(q, `the settings of another server, "`+two+`"`) {
		t.Errorf("%s asks before the restore: %s", one, q)
	}
	if q := page(b); strings.Contains(q, "another server") {
		t.Errorf("%s calls its own settings another server's: %s", two, q)
	}

	rr := httptest.NewRecorder()
	a.AdminAuditRestore(rr, asRole(httptest.NewRequest(http.MethodPost, restore, nil), user.RoleSuperadmin))
	if loc := rr.Header().Get("Location"); !strings.Contains(loc, "saved=1") || strings.Contains(loc, "restart=1") {
		t.Errorf("the restore went to %q: %s", loc, flashOf(t, rr))
	}
	now := a.cfg()
	if now.Server != was.Server || now.DB != was.DB {
		t.Errorf("%s listens and connects as %+v, %+v; before the restore %+v, %+v", one, now.Server, now.DB, was.Server, was.DB)
	}
	place := func(s settings.Settings) [6]string {
		n := s.Nginx
		return [6]string{n.OutputDir, n.UpstreamAddr, n.ConfPath, n.RateComposeMode, n.Honeypot.BanFilePath, s.NginxLog.SocketPath}
	}
	if place(*now) != place(was) || was.Nginx.OutputDir == "" {
		t.Errorf("%s renders for the nginx at %q; before the restore %q", one, place(*now), place(was))
	}
	if now.SMTP.Host != "smtp."+two+".example" {
		t.Errorf("the rest of the settings is not the row's: the mail server is %q", now.SMTP.Host)
	}
	if _, d := latestAudit(t, a, "settings_save"); d.Section != "_restore" || d.Host != one {
		t.Errorf("the restore is recorded as %q's (%s)", d.Host, d.Section)
	}
}

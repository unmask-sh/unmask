package handlers

import (
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

// A request without a session is answered by who asks.  A page somebody opened
// goes to the login form and back to the page.  A form's post goes there too,
// but the way back is the page the form was on, and the form says that nothing
// was done.  A page's script gets no page at all: it put the login form into
// the dashboard, or took the redirect for a save.
func TestARequestWithoutASessionIsAnsweredByWhoAsks(t *testing.T) {
	h := sessionStampHandler(t)
	stampOf(t, h, 1) // the account has a stamp, and it is not the one below
	revoked := signedSession(h.adminSecret(), 1, "superadmin", time.Now().Add(time.Hour), false, testSessionStamp)

	const html = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
	opened := map[string]string{"Sec-Fetch-Mode": "navigate", "Accept": html}
	fetched := map[string]string{"Sec-Fetch-Mode": "cors", "Accept": "*/*"}
	from := func(m map[string]string, page string) map[string]string {
		m = maps.Clone(m)
		m["Referer"] = page
		return m
	}
	login := func(q, back string) string { return "/unmask/admin/login?" + q + "return=" + url.QueryEscape(back) }
	for _, c := range []struct {
		what, method, path string
		header             map[string]string
		to                 string // "" = a 401
	}{
		{"a page opened", "GET", "/unmask/admin/bans/?q=1", opened, login("", "/unmask/admin/bans/?q=1")},
		{"a page opened over http", "GET", "/unmask/admin/bans/", map[string]string{"Accept": html}, login("", "/unmask/admin/bans/")},
		{"a probe", "GET", "/unmask/admin/", nil, login("", "/unmask/admin/")},
		{"a form", "POST", "/unmask/admin/hunt/action", from(opened, "https://example.com/unmask/admin/hunt/?range=6h"), login("err=undone&", "/unmask/admin/hunt/?range=6h")},
		{"a form over http", "POST", "/unmask/admin/bans/save", from(map[string]string{"Accept": html}, "http://example.com/unmask/admin/bans/"), login("err=undone&", "/unmask/admin/bans/")},
		{"a form of somebody else's", "POST", "/unmask/admin/bans/save", from(opened, "https://other.example/page"), login("err=undone&", "")},
		{"a part of a page", "GET", "/unmask/admin/?partial=day", fetched, ""},
		{"a part of a page over http", "GET", "/unmask/admin/?partial=day", map[string]string{"Accept": "*/*"}, ""},
		{"the bell", "POST", "/unmask/admin/notices/panel", fetched, ""},
		{"the bell over http", "POST", "/unmask/admin/notices/panel", map[string]string{"Accept": "*/*"}, ""},
		{"a save in the page over http", "POST", "/unmask/admin/settings/save", map[string]string{"Accept": "application/json"}, ""},
		{"the admin's API", "GET", "/unmask/admin/api/hosts", opened, ""},
	} {
		for name, cookie := range map[string]*http.Cookie{"no session": nil, "a session that was ended": revoked} {
			req := httptest.NewRequest(c.method, "https://example.com"+c.path, nil)
			for k, v := range c.header {
				req.Header.Set(k, v)
			}
			if cookie != nil {
				req.AddCookie(cookie)
			}
			rr := httptest.NewRecorder()
			h.AuthMiddleware(func(http.ResponseWriter, *http.Request) { t.Errorf("%s with %s went through", c.what, name) })(rr, req)
			if c.to != "" {
				if to := rr.Header().Get("Location"); rr.Code != http.StatusFound || to != c.to {
					t.Errorf("%s with %s: %d to %q, want the login form at %q", c.what, name, rr.Code, to, c.to)
				}
				continue
			}
			var said struct{ Error string }
			if err := json.Unmarshal(rr.Body.Bytes(), &said); rr.Code != http.StatusUnauthorized || err != nil || said.Error == "" {
				t.Errorf("%s with %s: %d %.120q, want a 401 that says why", c.what, name, rr.Code, rr.Body.String())
			}
		}
	}
	for _, lang := range []string{"ja", "en"} {
		if page := renderAs(t, h.AdminLoginGet, "/unmask/admin/login?err=undone&return=x", "viewer", lang); !strings.Contains(page, i18n.T(i18n.Lang(lang), "login.undone")) {
			t.Errorf("%s: the login form does not say that nothing was done", lang)
		}
	}
}

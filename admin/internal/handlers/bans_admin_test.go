package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// bansPageHandler is a handler with the ban manager the daemon gives it.
func bansPageHandler(t *testing.T) *Handler {
	t.Helper()
	h := installedHandler(t)
	s := *h.cfg()
	s.Server.BasePath = "/unmask"
	h.SetSettings(s)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 24*time.Hour)
	return h
}

// The parts of the ban page's script the edit dialog is filled by.
var (
	banDialogVar  = regexp.MustCompile(`var (\w+)\s*=\s*document\.getElementById\('(ban-edit-[a-z0-9-]+)'\)`)
	banDialogFill = regexp.MustCompile(`(\w+)\.value\s*=\s*(?:btn\.getAttribute\('(data-[a-z0-9-]+)'\)\s*\|\|\s*)?'([^']*)'`)
)

// pressBanEdit plays what the page's own script does when the edit button of
// ban id is pressed, and returns the form as the browser would post it from
// there.  It fails the test on an attribute the script reads and the button
// does not carry: the dialog would open with that field empty, and saving it
// would write the emptiness back.
func pressBanEdit(t *testing.T, page string, id int64) url.Values {
	t.Helper()
	var button map[string]string
	for pos := 0; button == nil; {
		body, start, end := scanTag(page, "button", pos)
		if start < 0 {
			t.Fatalf("no edit button for ban %d", id)
		}
		if a := parseAttrs(body); strings.Contains(a["class"], "js-ban-edit") && a["data-id"] == fmt.Sprint(id) {
			button = a
		}
		pos = end
	}
	forms := parseFormsWhere(page, func(string) bool { return true })
	form, nameOf := url.Values{}, map[string]string{}
	for _, f := range forms {
		if v := f.values(); v.Has("ban_action") {
			form = v
		}
	}
	if len(form) == 0 {
		t.Fatal("no dialog form on the page")
	}
	for _, tag := range []string{"input", "select"} {
		for pos := 0; ; {
			body, start, end := scanTag(page, tag, pos)
			if start < 0 {
				break
			}
			if a := parseAttrs(body); a["id"] != "" {
				nameOf[a["id"]] = a["name"]
			}
			pos = end
		}
	}
	idOf := map[string]string{}
	for _, m := range banDialogVar.FindAllStringSubmatch(page, -1) {
		idOf[m[1]] = m[2]
	}
	_, script, found := strings.Cut(page, "document.querySelectorAll('.js-ban-edit')")
	script, _, found2 := strings.Cut(script, "showModal()")
	fills := banDialogFill.FindAllStringSubmatch(script, -1)
	if !found || !found2 || len(fills) < 7 {
		t.Fatalf("the script that fills the dialog is not the one this test reads (%d fields found)", len(fills))
	}
	for _, m := range fills {
		value := m[3]
		if attr := m[2]; attr != "" {
			v, ok := button[attr]
			if !ok {
				t.Errorf("the script fills the dialog from %s, which the edit button does not carry", attr)
			}
			if v != "" {
				value = v
			}
		}
		name := nameOf[idOf[m[1]]]
		if name == "" {
			t.Fatalf("the script fills %q, which is no field of the dialog", m[1])
		}
		form.Set(name, value)
	}
	return form
}

// saveBan posts the dialog's form and returns the message the page shows when
// it was refused, "" when it was saved.
func saveBan(t *testing.T, h *Handler, form url.Values) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.AdminBansSave(rr, asRole(r, "admin"))
	if rr.Code != http.StatusFound {
		t.Fatalf("saving: %d %s", rr.Code, rr.Body.String())
	}
	if strings.Contains(rr.Header().Get("Location"), "saved=1") {
		return ""
	}
	for _, c := range rr.Result().Cookies() {
		if msg, err := url.QueryUnescape(c.Value); err == nil && msg != "" {
			return msg
		}
	}
	return "refused"
}

// The edit dialog opens with the ban as it is, so that a change of one field
// changes that field alone.
func TestEditingABanStartsFromTheBan(t *testing.T) {
	const ja4 = "t13d230800_bfd000000000_000000000000"
	for _, c := range []struct {
		name, ip, ja4, scope, reason, action string
		seconds                              int64
	}{
		{"an address, denied for five days", "203.0.113.50", "", ban.ScopeIPOnly, `scraper of "/news" & feeds`, "deny", 5 * 86400},
		{"an address with its fingerprint kept as context", "203.0.113.51", ja4, ban.ScopeIPOnly, "", "captcha_only", 0},
		{"a fingerprint, denied for good", "", ja4, ban.ScopeJA4Only, "herd", "deny", 0},
		{"a pair on the default action", "203.0.113.52", ja4, ban.ScopeIPJA4, "", "", 3600},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := bansPageHandler(t)
			if err := h.BanMgr.AddManualWithScope(t.Context(), c.ip, c.ja4, c.scope, c.reason, "op", c.action, c.seconds); err != nil {
				t.Fatal(err)
			}
			before := h.BanMgr.Snapshot()[0]
			page := renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/", user.RoleAdmin, "en")

			form := pressBanEdit(t, page, before.ID)
			if msg := saveBan(t, h, form); msg != "" {
				t.Fatalf("saving the dialog as it opened was refused: %s", msg)
			}
			if after := h.BanMgr.Snapshot()[0]; after != before {
				t.Errorf("saving the dialog as it opened changed the ban:\n before %+v\n after  %+v", before, after)
			}

			// One field changed: that field, and no other.
			form.Set("reason", "looked at again")
			if msg := saveBan(t, h, form); msg != "" {
				t.Fatalf("a new reason was refused: %s", msg)
			}
			want := before
			want.Reason = "looked at again"
			if after := h.BanMgr.Snapshot()[0]; after != want {
				t.Errorf("a new reason changed more than the reason:\n want %+v\n got  %+v", want, after)
			}
		})
	}
}

// The duration on edit: empty leaves the end as it is, 0 takes it away, a
// number counts from now, and anything else is refused rather than read as
// "no end".
func TestEditingABansDuration(t *testing.T) {
	h := bansPageHandler(t)
	if err := h.BanMgr.AddManualWithScope(t.Context(), "203.0.113.60", "", ban.ScopeIPOnly, "x", "op", "deny", 5*86400); err != nil {
		t.Fatal(err)
	}
	five := h.BanMgr.Snapshot()[0]
	form := pressBanEdit(t, renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/", user.RoleAdmin, "ja"), five.ID)
	ends := func() time.Time { return h.BanMgr.Snapshot()[0].ExpiresAt }

	for _, bad := range []string{"3d", "-1", "1.5"} {
		form.Set("duration_sec", bad)
		if msg := saveBan(t, h, form); msg == "" {
			t.Errorf("a duration of %q was saved", bad)
		}
		if !ends().Equal(five.ExpiresAt) {
			t.Fatalf("a duration of %q moved the end to %v", bad, ends())
		}
	}
	form.Set("duration_sec", "3600")
	if msg := saveBan(t, h, form); msg != "" {
		t.Fatal(msg)
	}
	if left := time.Until(ends()); left < 58*time.Minute || left > time.Hour {
		t.Errorf("an hour from now ends in %v", left)
	}
	form.Set("duration_sec", "0")
	if msg := saveBan(t, h, form); msg != "" {
		t.Fatal(msg)
	}
	if !ends().IsZero() {
		t.Errorf("a duration of 0 left an end: %v", ends())
	}
	// And with no end, leaving the field empty keeps it that way.
	form.Set("duration_sec", "")
	if msg := saveBan(t, h, form); msg != "" {
		t.Fatal(msg)
	}
	if !ends().IsZero() {
		t.Errorf("an empty duration gave a permanent ban an end: %v", ends())
	}
}

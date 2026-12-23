package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
)

// The ban dialog takes what bans someone.  An address with its port, a "*" for
// a range, two addresses at once, a part of a fingerprint went into the list
// as bans in force and into nginx's file as lines that match no request.  Each
// is refused with what was typed and what to type instead, for a new ban and
// an edited one alike; the part the ban does not match on is left as it is.
func TestABanOnWhatNamesNobodyIsRefused(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	h := bansPageHandler(t)
	post := func(lang i18n.Lang, v url.Values) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(&http.Cookie{Name: i18n.CookieName, Value: string(lang)})
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		if strings.Contains(rr.Header().Get("Location"), "saved=1") {
			return ""
		}
		return flashOf(t, rr)
	}
	add := func(ip, ja4, scope string) url.Values {
		return url.Values{"op": {"add"}, "ip": {ip}, "ja4": {ja4}, "scope": {scope}, "reason": {"typed"}, "ban_action": {"deny"}, "duration_sec": {"0"}}
	}
	for _, ip := range []string{"203.0.113.*", "203.0.113.5-203.0.113.9", "203.0.113.", "203.0.113.5:443", "[2001:db8::5]",
		"203.0.113.5 203.0.113.6", "bot.example.com", "203.0.113.0/33", "fe80::1%eth0"} {
		for _, scope := range []string{ban.ScopeIPOnly, ban.ScopeIPJA4} {
			if msg := post("en", add(ip, ja4, scope)); !strings.Contains(msg, `"`+ip+`" is neither an address nor a range`) {
				t.Errorf("%s, a ban on %q: %q", scope, ip, msg)
			}
		}
	}
	for _, j := range []string{"t13d1516h2", "chrome", "771,4865-4866,0-23,29,0", ja4 + "0"} {
		if msg := post("ja", add("", j, ban.ScopeJA4Only)); !strings.Contains(msg, "「"+j+"」は JA4 指紋の全体ではない") {
			t.Errorf("a ban on the fingerprint %q: %q", j, msg)
		}
	}
	// A whole list pasted into the field: the answer is a cookie, which has
	// room for the beginning of it.
	if msg := post("ja", add(strings.Repeat("203.0.113.5 ", 1000), ja4, ban.ScopeIPOnly)); !strings.Contains(msg, "「203.0.113.5 203.0.113.5") ||
		!strings.Contains(msg, "範囲でもない") || len(url.QueryEscape(msg)) > 3000 {
		t.Errorf("a pasted list: %d bytes, %.200s", len(url.QueryEscape(msg)), msg)
	}
	if rows := h.BanMgr.Snapshot(); len(rows) != 0 {
		t.Fatalf("the list holds %+v", rows)
	}

	// What names somebody is taken: a fingerprint in capitals as the one it
	// is, and beside a ban on the address whatever the other field holds.
	for _, v := range []url.Values{add("", strings.ToUpper(ja4), ban.ScopeJA4Only), add(" 203.0.113.7 ", "", ban.ScopeIPOnly),
		add("203.0.113.8", "seen with curl", ban.ScopeIPOnly), add("198.51.100.0/24", "", ban.ScopeIPOnly), add("2001:DB8::5", ja4, "")} {
		if msg := post("en", v); msg != "" {
			t.Errorf("%v: refused: %s", v, msg)
		}
	}
	if !h.BanMgr.IsBanned(t.Context(), "192.0.2.1", ja4) || !h.BanMgr.IsBanned(t.Context(), "203.0.113.7", "x") {
		t.Error("a ban that was taken does not hold")
	}

	// The same for an edit, and the ban stays as it was.
	var id int64
	for _, e := range h.BanMgr.Snapshot() {
		if e.IP == "203.0.113.7" {
			id = e.ID
		}
	}
	v := add("203.0.113.7:8443", "", ban.ScopeIPOnly)
	v.Set("op", "edit")
	v.Set("id", strconv.FormatInt(id, 10))
	if msg := post("en", v); !strings.Contains(msg, "neither an address nor a range") || !h.BanMgr.IsBanned(t.Context(), "203.0.113.7", "x") {
		t.Errorf("the edit to an address with its port: %q", msg)
	}
}

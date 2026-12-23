package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// A page says "banned" of a client that nginx stops, and offers the button
// for every other.  A trap's ban is on an address with one fingerprint: the
// requests from there with another go on, and the page that lists them said
// the address was banned and had no button.  A fingerprint banned everywhere
// was the other way round: the button was there, and pressed it put a
// challenge in front of the operator's 403.
func TestThePagesSayBannedOfWhatIsBanned(t *testing.T) {
	const (
		going   = "203.0.113.41"    // banned with another fingerprint than its requests here show
		trapped = "203.0.113.42"    // banned with the one they show
		inside  = "2001:db8:1:2::5" // in a prefix an operator banned
	)
	h := banDialogHandler(t, going, trapped, inside)
	h.BanMgr.Add(going, "t13d_another")
	h.BanMgr.Add(trapped, banDialogJA4)
	if err := h.BanMgr.AddManualWithScope(t.Context(), "2001:db8:1:2::/64", "", ban.ScopeIPOnly, "by hand", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	offered := func(place int, ip string) bool {
		t.Helper()
		p := banDialogPlaces[place]
		for _, b := range banButtons(t, renderAs(t, p.page(h), p.url, user.RoleAdmin, "en"), ip) {
			if (b.attrs["data-ja4"] != "") == p.pair {
				return true
			}
		}
		return false
	}
	const ranking, log, letThrough = 0, 1, 2
	for _, c := range []struct {
		place int
		ip    string
		want  bool
		why   string
	}{
		{log, going, true, "its requests are not the banned ones"},
		{log, trapped, false, "it is banned"},
		{log, inside, false, "its /64 is banned"},
		{letThrough, going, true, "its requests are not the banned ones"},
		{letThrough, trapped, false, "it is banned"},
		{letThrough, inside, false, "its /64 is banned"},
		// The ranking's button bans the address, whatever it shows.
		{ranking, going, true, "the address goes on with other fingerprints"},
		{ranking, trapped, true, "the address goes on with other fingerprints"},
		{ranking, inside, false, "its /64 is banned"},
	} {
		if got := offered(c.place, c.ip); got != c.want {
			t.Errorf("%s: the button beside %s: %v, want %v: %s", banDialogPlaces[c.place].name, c.ip, got, c.want, c.why)
		}
	}
	hunt := func() string {
		return renderAs(t, h.AdminHuntIndex, "/unmask/admin/hunt/?range=1h", user.RoleAdmin, "en")
	}
	if n := strings.Count(hunt(), ">partly banned<"); n != 2 {
		t.Errorf("the address ranking marks %d addresses as banned in part, want the two a trap's ban is on", n)
	}

	// The same question on the realtime page.
	recent, err := h.recentDetections(t.Context(), "", nil)
	if err != nil || len(recent) == 0 {
		t.Fatalf("the realtime rows: %d, %v", len(recent), err)
	}
	for _, r := range recent {
		if want := r.IP != going; r.Banned != want {
			t.Errorf("the realtime page: %s banned=%v, want %v", r.IP, r.Banned, want)
		}
	}

	// The fingerprint, banned everywhere: every client that shows it is, and
	// the ranking says so in place of its button.
	if len(banButtons(t, hunt(), "")) == 0 {
		t.Fatal("the fingerprint ranking has no button before the ban")
	}
	if err := h.BanMgr.AddManualWithScope(t.Context(), "", banDialogJA4, ban.ScopeJA4Only, "a tool", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	if n := len(banButtons(t, hunt(), "")); n != 0 {
		t.Errorf("the fingerprint ranking offers to ban a fingerprint that is banned (%d buttons)", n)
	}
	for _, place := range []int{log, letThrough} {
		if offered(place, going) {
			t.Errorf("%s: a client whose fingerprint is banned still has the button", banDialogPlaces[place].name)
		}
	}
	// The record behind the mark names what the ban is on.
	if body := hunt(); !strings.Contains(body, `<span class="banpop-v">`+banDialogJA4+`</span>`) || !strings.Contains(body, "a tool") {
		t.Error("the record of a ban on the fingerprint does not name it, or its reason")
	}
}

// A ban button does not undo what an operator has placed: the ban on the same
// client, whose action, end and reason it would write anew, nor the wider one
// a new row would be looked up before.  It says who placed it and where to
// change it.  An automatic ban is the operator's to take over, and the form of
// the ban page writes what it says.
func TestABanButtonLeavesAnOperatorsBanAlone(t *testing.T) {
	const ip, tool = "203.0.113.50", "t13d1517h2_8daaf6152772_02713d6af863"
	h := bansPageHandler(t)
	ctx := t.Context()
	for _, b := range []struct{ ip, ja4, scope, reason string }{
		{ip, "", ban.ScopeIPOnly, "the address"},
		{"2001:db8:1:2::/64", "", ban.ScopeIPOnly, "the prefix"},
		{"", tool, ban.ScopeJA4Only, "the tool"},
	} {
		if err := h.BanMgr.AddManualWithScope(ctx, b.ip, b.ja4, b.scope, b.reason, "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
	}
	h.BanMgr.Add("203.0.113.51", banDialogJA4)
	for _, c := range []struct {
		name string
		form url.Values
	}{
		{"the address", url.Values{"ip": {ip}, "scope": {"ip_only"}}},
		{"the address, with a fingerprint kept beside it", url.Values{"ip": {ip}, "ja4": {banDialogJA4}, "scope": {"ip_only"}}},
		{"an address of the prefix", url.Values{"ip": {"2001:db8:1:2::7"}, "scope": {"ip_only"}, "address_only": {""}}},
		{"the fingerprint", url.Values{"ja4": {tool}, "scope": {"ja4_only"}}},
		{"a client of the fingerprint", url.Values{"ip": {"203.0.113.52"}, "ja4": {tool}}},
	} {
		c.form.Set("op", "ban")
		c.form.Set("duration_sec", "600")
		if msg := pressBan(t, h, c.form); !strings.Contains(msg, "op has banned this client already (deny)") {
			t.Errorf("%s: the page says %q, want who banned it and how", c.name, msg)
		}
	}
	rows := h.BanMgr.Snapshot()
	if len(rows) != 4 {
		t.Errorf("the list has %d bans, want the four from before: %+v", len(rows), rows)
	}
	for _, e := range rows {
		if e.BannedBy == "op" && (e.Action != "deny" || !e.ExpiresAt.IsZero() || !strings.HasPrefix(e.Reason, "the ")) {
			t.Errorf("a button wrote over the operator's ban: %+v", e)
		}
	}

	// A trap's ban is taken over.
	if msg := pressBan(t, h, url.Values{"op": {"ban"}, "ip": {"203.0.113.51"}, "ja4": {banDialogJA4}, "duration_sec": {"0"}, "reason": {"mine"}}); msg != "" {
		t.Errorf("a ban over a trap's: %q", msg)
	}
	if e, ok := h.BanMgr.On("203.0.113.51", banDialogJA4); !ok || e.BannedBy == "" || e.Reason != "mine" {
		t.Errorf("after the button, the ban on the client is %+v", e)
	}

	// The ban page's own form replaces a row, as it says.
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(url.Values{
		"op": {"add"}, "ip": {ip}, "scope": {"ip_only"}, "ban_action": {"captcha_only"}, "reason": {"milder"}}.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.AdminBansSave(httptest.NewRecorder(), asRole(r, "admin"))
	if e, _ := h.BanMgr.On(ip, banDialogJA4); e.Action != "captcha_only" {
		t.Errorf("the ban page's form left the ban as %+v", e)
	}
}

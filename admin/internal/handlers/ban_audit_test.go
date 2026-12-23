package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// The audit log says whose ban was lifted, what the ban was, and with what
// action and width one was placed.  A lift deletes the row, so the row's
// number, which is all the log had, named nothing any more.
func TestTheAuditLogNamesTheBan(t *testing.T) {
	const ip, moved, ja4 = "203.0.113.90", "203.0.113.91", "t13d230900_bfd000000000_000000000000"
	h := bansPageHandler(t)
	post := func(v url.Values) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, "/unmask/admin/bans/save", strings.NewReader(v.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rr := httptest.NewRecorder()
		h.AdminBansSave(rr, asRole(r, "admin"))
		if loc := rr.Header().Get("Location"); rr.Code != http.StatusFound || strings.Contains(loc, "err") {
			t.Fatalf("%s: %d %s", v.Get("op"), rr.Code, loc)
		}
	}
	// last is the newest record of an action: its target, and its detail as
	// the audit page lists it.
	last := func(action string) string {
		t.Helper()
		var target, detail string
		if err := h.DB.QueryRow(`SELECT target, detail FROM unmask_user_audit WHERE action = ? ORDER BY id DESC LIMIT 1`, action).Scan(&target, &detail); err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return target + "  " + auditDetailText(detail, false)
	}
	row := func() ban.Entry {
		t.Helper()
		rows := h.BanMgr.Snapshot()
		if len(rows) != 1 {
			t.Fatalf("the list holds %+v, want one ban", rows)
		}
		return rows[0]
	}
	id := func() string { return strconv.FormatInt(row().ID, 10) }
	expect := func(what, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s is recorded as\n  %s\nwant\n  %s", what, got, want)
		}
	}

	post(url.Values{"op": {"add"}, "ip": {ip}, "scope": {ban.ScopeIPOnly}, "reason": {`a "scraper"`}, "ban_action": {"deny"}, "duration_sec": {"3600"}})
	expect("a ban placed", last("ban_add"), ip+`|  scope: ip_only, action: deny, reason: a "scraper", duration_sec: 3600`)

	first := id()
	post(url.Values{"op": {"edit"}, "id": {first}, "ip": {moved}, "ja4": {ja4}, "scope": {ban.ScopeIPJA4}, "reason": {`a "scraper"`}, "ban_action": {"captcha_only"}, "duration_sec": {"0"}})
	expect("an edit", last("ban_edit"), first+"|"+moved+"|"+ja4+"  client: "+ip+"| → "+moved+"|"+ja4+
		`, scope: ip_only → ip_ja4, action: deny → captcha_only, reason: a "scraper", duration_sec: 0`)
	post(url.Values{"op": {"edit"}, "id": {first}, "ip": {moved}, "ja4": {ja4}, "scope": {ban.ScopeIPJA4}, "reason": {"noisy"}, "ban_action": {"captcha_only"}, "duration_sec": {""}})
	expect("an edit of the reason", last("ban_edit"), first+"|"+moved+"|"+ja4+`  scope: ip_ja4, action: captcha_only, reason: a "scraper" → noisy`)

	by := row().BannedBy
	post(url.Values{"op": {"delete"}, "id": {first}})
	expect("a lift", last("ban_remove"), moved+"|"+ja4+"  id: "+first+", scope: ip_ja4, action: captcha_only, source: manual, reason: noisy, banned_by: "+by+", ends: never")

	// A trap's: its action is the settings'.
	h.BanMgr.Add(ip, ja4)
	e := row()
	post(url.Values{"op": {"delete"}, "id": {id()}})
	if got := last("ban_remove"); !strings.HasPrefix(got, ip+"|"+ja4+"  ") || !strings.Contains(got, "source: honeypot") ||
		!strings.Contains(got, "action: default ("+h.BanMgr.EffectiveAction("", ban.SourceHoneypot)+")") ||
		!strings.Contains(got, "ends: "+e.ExpiresAt.UTC().Format("2006-01-02T15:04:05Z")) {
		t.Errorf("the lift of a trap's ban is recorded as %s", got)
	}

	// One a schema update keeps out of the table, and one from a BAN button.
	h.DB.HoldWrites(true)
	if err := h.BanMgr.AddManualWithScope(t.Context(), ip, "", ban.ScopeIPOnly, "meanwhile", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	post(url.Values{"op": {"delete"}, "held": {"1"}, "ip": {ip}, "ja4": {""}, "scope": {ban.ScopeIPOnly}})
	h.DB.HoldWrites(false)
	h.UserRepo.FlushHeld(t.Context())
	expect("a lift during an update", last("ban_remove"), ip+"|  scope: ip_only, action: deny, source: manual, reason: meanwhile, banned_by: op, ends: never, held: true")

	if msg := pressBan(t, h, url.Values{"op": {"ban"}, "ip": {ip}, "scope": {"ip_only"}, "duration_sec": {"60"}}); msg != "" {
		t.Fatal(msg)
	}
	expect("the BAN button", last("hunt_ban"), ip+"|  scope: ip_only, action: default ("+h.BanMgr.EffectiveAction("", ban.SourceManual)+"), reason: bot hunt, duration_sec: 60")
}

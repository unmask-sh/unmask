package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/advisor"
	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/relay"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// banButton is a BAN button's form as a page carries it: the attributes the
// dialog reads off the tag, and what the browser posts.
type banButton struct {
	attrs map[string]string
	form  url.Values
}

// banButtons finds the BAN forms for ip on a page.
func banButtons(t *testing.T, page, ip string) []banButton {
	t.Helper()
	var out []banButton
	for pos := 0; ; {
		tag, start, end := scanTag(page, "form", pos)
		if start < 0 {
			return out
		}
		pos = end
		attrs := parseAttrs(tag)
		if !strings.Contains(attrs["class"], "js-ban-form") || attrs["data-ip"] != ip {
			continue
		}
		stop := strings.Index(page[end:], "</form>")
		if stop < 0 {
			t.Fatal("a BAN form without an end")
		}
		forms := parseFormsWhere(page[start:end+stop+len("</form>")], func(string) bool { return true })
		out = append(out, banButton{attrs, forms[0].values()})
	}
}

// pressBan posts a BAN form as the dialog hands it over and returns the
// message the page then shows, "" when the ban was placed.
func pressBan(t *testing.T, h *Handler, form url.Values) string {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/unmask/admin/hunt/action", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Accept-Language", "en")
	rr := httptest.NewRecorder()
	h.AdminHuntAction(rr, asRole(r, "admin"))
	if rr.Code != http.StatusFound {
		t.Fatalf("the ban answered %d: %s", rr.Code, rr.Body.String())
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

const banDialogJA4 = "t13d_x"

// banDialogHandler is a handler whose three pages with a BAN button -- bot
// hunt, "Let through", the ban candidates -- each list every address given.
func banDialogHandler(t *testing.T, ips ...string) *Handler {
	t.Helper()
	advisor.ResetCandidateCache()
	h := bansPageHandler(t)
	now := time.Now().Unix()
	at := time.Unix(now-120, 0).UTC().Format("2006-01-02 15:04:05.000")
	if _, err := h.DB.Exec(`INSERT INTO unmask_let_hourly (bucket_hour, site, reason, detail, cnt, ips) VALUES (?, 'default', 'name', 'ExampleBot', 9, NULL)`, now/3600); err != nil {
		t.Fatal(err)
	}
	for _, ip := range ips {
		// Enough challenges with no JavaScript run to be a candidate.
		seedEvents(t, h, ip, "curl/8", "serve", `{"bt":"s","orig_path":"/news/"}`, 30)
		if _, err := h.DB.Exec(`INSERT INTO unmask_let_ip_hourly (bucket_hour, site, reason, detail, ip, cnt, first_seen, last_seen, ja4, ua, path)
			VALUES (?, 'default', 'name', 'ExampleBot', ?, 9, ?, ?, ?, 'curl/8', '/news/')`, now/3600, events.PackIP(ip), at, at, banDialogJA4); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

// banDialogPlaces: every button that opens the BAN dialog on an address.
// pair: the button bans the address with the fingerprint of its row.
var banDialogPlaces = []struct {
	name, url string
	page      func(*Handler) http.HandlerFunc
	pair      bool
}{
	{"bot hunt's address ranking", "/unmask/admin/hunt/?range=1h", func(h *Handler) http.HandlerFunc { return h.AdminHuntIndex }, false},
	{"bot hunt's event log", "/unmask/admin/hunt/?range=1h", func(h *Handler) http.HandlerFunc { return h.AdminHuntIndex }, true},
	{"let through", "/unmask/admin/let-through/", func(h *Handler) http.HandlerFunc { return h.AdminLetThroughIndex }, false},
	{"ban candidates", "/unmask/admin/advisor/?window=24&min=all", func(h *Handler) http.HandlerFunc { return h.AdminAdvisorIndex }, false},
}

// An IPv6 client goes on from another address of its /64, its pass along, so
// a BAN button beside an IPv6 address bans the /64: the dialog names it, the
// ban list and the audit record hold it, and every address in it reads as
// banned.  "This address only" bans what the button banned for an IPv4
// address, which is unchanged: the address, or the pair of the event's row.
func TestBanButtonBansTheSlash64(t *testing.T) {
	const (
		seen, next, beside = "2001:db8:1:2::5", "2001:db8:1:2:aaaa::6", "2001:db8:1:3::5"
		net64              = "2001:db8:1:2::/64"
		v4                 = "203.0.113.41"
	)
	for _, place := range banDialogPlaces {
		t.Run(place.name, func(t *testing.T) {
			h := banDialogHandler(t, seen, next, v4)
			page := func() string { return renderAs(t, place.page(h), place.url, user.RoleAdmin, "en") }
			button := func(body, ip string) *banButton {
				for _, b := range banButtons(t, body, ip) {
					if (b.attrs["data-ja4"] != "") == place.pair {
						return &b
					}
				}
				return nil
			}
			banned := func(ip, ja4 string) bool { return h.BanMgr.IsBanned(t.Context(), ip, ja4) }
			unban := func() {
				t.Helper()
				for _, e := range h.BanMgr.Snapshot() {
					if _, err := h.BanMgr.Remove(t.Context(), e.ID); err != nil {
						t.Fatal(err)
					}
				}
			}

			// As the dialog opens: the /64.
			body := page()
			b := button(body, seen)
			if b == nil {
				t.Fatal("no BAN button beside the IPv6 address")
			}
			if b.attrs["data-net64"] != net64 {
				t.Errorf("the button tells the dialog the /64 is %q, want %q", b.attrs["data-net64"], net64)
			}
			for _, id := range []string{"ban-dialog-width-net64", "ban-dialog-width-address"} {
				if !strings.Contains(body, `id="`+id+`"`) {
					t.Errorf("the dialog has no choice %s", id)
				}
			}
			if msg := pressBan(t, h, b.form); msg != "" {
				t.Fatalf("the ban was refused: %s", msg)
			}
			if !banned(seen, "another") || !banned(next, "another") || banned(beside, banDialogJA4) {
				t.Errorf("banned: the address %v, the next of its /64 %v, one of the /64 beside it %v; want true true false",
					banned(seen, "another"), banned(next, "another"), banned(beside, banDialogJA4))
			}
			rows := h.BanMgr.Snapshot()
			if len(rows) != 1 || rows[0].IP != net64 || rows[0].JA4 != "" || rows[0].Scope != ban.ScopeIPOnly {
				t.Errorf("the ban list holds %+v, want one address-wide row on %s", rows, net64)
			}
			var target, detail string
			if err := h.DB.QueryRow(`SELECT target, detail FROM unmask_user_audit WHERE action = 'hunt_ban' ORDER BY id DESC LIMIT 1`).Scan(&target, &detail); err != nil {
				t.Fatal(err)
			}
			if target != net64+"|" || !strings.Contains(detail, `"address":"`+seen+`"`) {
				t.Errorf("the audit record names %q with %s, want the /64, and the address it was asked for beside", target, detail)
			}
			body = page()
			for _, ip := range []string{seen, next} {
				if button(body, ip) != nil {
					t.Errorf("%s is in the banned /64 and still offers the BAN button", ip)
				}
			}

			// "This address only", and an IPv4 address: what the row shows.
			for _, ip := range []string{seen, v4} {
				unban()
				b := button(page(), ip)
				if b == nil {
					t.Fatalf("no BAN button beside %s", ip)
				}
				if ip == v4 {
					if n := b.attrs["data-net64"]; n != "" {
						t.Errorf("an IPv4 address is offered the range %q", n)
					}
				} else {
					if !b.form.Has("address_only") {
						t.Fatal("the form takes no answer to how wide the ban is")
					}
					b.form.Set("address_only", "1")
				}
				if msg := pressBan(t, h, b.form); msg != "" {
					t.Fatalf("%s: the ban was refused: %s", ip, msg)
				}
				rows := h.BanMgr.Snapshot()
				if len(rows) != 1 || rows[0].IP != ip {
					t.Fatalf("%s: the ban list holds %+v, want one row on the address", ip, rows)
				}
				if banned(next, banDialogJA4) {
					t.Errorf("a ban on %s alone took another address with it", ip)
				}
				if !banned(ip, banDialogJA4) || banned(ip, "another") == place.pair {
					t.Errorf("%s: banned with the row's fingerprint %v, with another %v; a pair is %v", ip, banned(ip, banDialogJA4), banned(ip, "another"), place.pair)
				}
			}
		})
	}
}

// liftAll takes every ban off the list.
func liftAll(t *testing.T, h *Handler) {
	t.Helper()
	for _, e := range h.BanMgr.Snapshot() {
		if _, err := h.BanMgr.Remove(t.Context(), e.ID); err != nil {
			t.Fatal(err)
		}
	}
}

// A /64 that holds an address of the bypass list is not banned -- the ban is
// read before the bypass, and would take that address along -- and the page
// says what to choose instead.  An address that is on the list itself is
// refused as before.
func TestBanButtonLeavesABypassedAddressAlone(t *testing.T) {
	const seen, own = "2001:db8:1:2::5", "2001:db8:1:2:ffff::1"
	h := bansPageHandler(t)
	s := *h.cfg()
	s.Nginx.BypassIPs = []string{own}
	h.SetSettings(s)
	h.BanMgr.SetWhitelist(h.BanBypassMatch)
	form := url.Values{"op": {"ban"}, "ip": {seen}, "scope": {"ip_only"}, "duration_sec": {"0"}, "address_only": {""}}
	if msg := pressBan(t, h, form); !strings.Contains(msg, "2001:db8:1:2::/64") || !strings.Contains(msg, "This address only") {
		t.Errorf("the refusal reads %q, want the /64 named and the other choice", msg)
	}
	if n := len(h.BanMgr.Snapshot()); n != 0 {
		t.Fatalf("%d ban(s) placed over a bypassed address", n)
	}
	form.Set("address_only", "1")
	if msg := pressBan(t, h, form); msg != "" {
		t.Errorf("the address alone was refused: %s", msg)
	}
	form.Set("ip", own)
	form.Set("address_only", "")
	if msg := pressBan(t, h, form); msg == "" || strings.Contains(msg, "This address only") {
		t.Errorf("a ban on the bypassed address itself: %q, want it refused without the advice to ban it alone", msg)
	}
}

// A relay's exit is everybody the relay sends out in that town, on every
// address of its /64: an automatic ban keeps off it, and the BAN button bans
// the address it is beside, with the fingerprint of the row, as it does for an
// IPv4 one.  It offered the /64 first, and every visitor of the town was
// banned with one click.
func TestBanButtonKeepsOffASharedSlash64(t *testing.T) {
	const (
		seen    = "2a02:26f7:b3c0:4000::1"
		another = "2a02:26f7:b3c0:4000:1234::9"
	)
	table, err := relay.Parse([]byte(`{"schemaVersion":1,"generatedAt":"2026-10-13T00:00:00Z","relays":{"apple-private-relay":{"countries":{"JP":["2a02:26f7:b3c0:4000::/64"]}}}}`))
	if err != nil {
		t.Fatal(err)
	}
	relay.Set(table)
	t.Cleanup(func() { relay.Set(nil); relay.SetOff(nil) })
	for _, place := range banDialogPlaces {
		t.Run(place.name, func(t *testing.T) {
			h := banDialogHandler(t, seen)
			h.BanMgr.SetSharedExit(h.BanSharedExit)
			pressed := false
			for _, b := range banButtons(t, renderAs(t, place.page(h), place.url, user.RoleAdmin, "en"), seen) {
				if (b.attrs["data-ja4"] != "") != place.pair {
					continue
				}
				pressed = true
				if n := b.attrs["data-net64"]; n != "" {
					t.Errorf("the dialog offers %s, a whole exit of the relay", n)
				}
				if msg := pressBan(t, h, b.form); msg != "" {
					t.Errorf("the ban was refused: %s", msg)
				}
				if !h.BanMgr.IsBanned(t.Context(), seen, banDialogJA4) || h.BanMgr.IsBanned(t.Context(), another, banDialogJA4) {
					t.Errorf("the ban list holds %+v, want the address alone", h.BanMgr.Snapshot())
				}
				liftAll(t, h) // the next button of the row is the first one pressed
			}
			if !pressed {
				t.Fatal("no BAN button beside the address")
			}
		})
	}
}

// The log's "banned" mark opens the ban's record for an address inside a
// banned prefix too, and names the prefix: the row's own address is not on
// the list.
func TestHuntBanRecordOfAPrefix(t *testing.T) {
	const seen = "2001:db8:1:2::5"
	h := banDialogHandler(t, seen, "203.0.113.41")
	for _, c := range []struct{ key, reason string }{
		{"2001:db8:1::/48", "the wider one"}, {"2001:db8:1:2::/64", "the narrowest one"}, {"203.0.113.41", "by its address"},
	} {
		if err := h.BanMgr.AddManualWithScope(t.Context(), c.key, "", ban.ScopeIPOnly, c.reason, "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
	}
	body := renderAs(t, h.AdminHuntIndex, "/unmask/admin/hunt/?range=1h", user.RoleAdmin, "en")
	if !strings.Contains(body, "the narrowest one") || strings.Contains(body, "the wider one") {
		t.Error("the record shown for an address in two banned prefixes is not the narrower one's")
	}
	if !strings.Contains(body, `<span class="banpop-v">2001:db8:1:2::/64</span>`) {
		t.Error("the record does not name the prefix the ban is on")
	}
	if !strings.Contains(body, "by its address") || strings.Contains(body, `<span class="banpop-v">203.0.113.41</span>`) {
		t.Error("the record of a ban on the address itself is missing, or names a range")
	}
}

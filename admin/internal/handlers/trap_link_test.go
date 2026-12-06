package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// On the forward-auth wire, as on the native one, a honeypot trip bans its
// client only when the request says nothing of where it came from
// (nginxlog.TripBannable, read off the request itself).  A trap URL behind a
// link someone was sent -- opened from a mail or chat app, so the browser
// says Sec-Fetch-Site: none -- is answered as the trap says and bans nobody,
// as is a trip a page caused (a WebSocket it opened among them: Origin and
// nothing else) and any over plain HTTP; a scanner's bare
// request is banned as before.
func TestForwardAuthTrapBansOnlyARequestThatSaysNothingOfWhereItCameFrom(t *testing.T) {
	h := installedHandler(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), time.Hour)
	s := *h.cfg()
	s.Nginx.Honeypot.URLs = []settings.HoneypotURL{{Path: "/trap-for-the-test"}}
	h.SetSettings(s)
	const chrome = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	for _, c := range []struct {
		name   string
		ip     string
		hdr    map[string]string
		banned bool
	}{
		{"a scanner's bare request", "203.0.113.10", nil, true},
		{"a link opened from a mail or chat app", "203.0.113.11", map[string]string{
			"Sec-Fetch-Site": "none", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Sec-Fetch-User": "?1"}, false},
		{"a link followed from another site", "203.0.113.12", map[string]string{
			"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document", "Referer": "https://elsewhere.example/"}, false},
		{"an <img> on another site's page", "203.0.113.13", map[string]string{
			"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, false},
		{"a Referer and no Sec-Fetch-*: an old browser on somebody's page", "203.0.113.14", map[string]string{
			"Referer": "https://elsewhere.example/"}, false},
		// Over plain HTTP a browser sends no Sec-Fetch-* at all, so a link
		// opened there says as little as a scanner does.
		{"a bare request over plain HTTP", "203.0.113.15", map[string]string{"X-Original-Scheme": "http"}, false},
		{"a bare request over HTTPS", "203.0.113.16", map[string]string{"X-Original-Scheme": "https"}, true},
		// A WebSocket a page opened to the trap: Chrome's handshake carries
		// no Sec-Fetch-* and no Referer, only Origin -- "null" from an
		// opaque origin.
		{"a WebSocket handshake from another site's page", "203.0.113.17", map[string]string{
			"Origin": "https://elsewhere.example", "Upgrade": "websocket", "Connection": "Upgrade"}, false},
		{"a WebSocket handshake with Origin: null", "203.0.113.18", map[string]string{"Origin": "null"}, false},
	} {
		r := httptest.NewRequest(http.MethodGet, "/unmask/api/check", nil)
		r.Header.Set("X-Original-URI", "/trap-for-the-test")
		r.Header.Set("X-Original-IP", c.ip)
		r.Header.Set("X-Original-Host", "shop.example.com")
		r.Header.Set("User-Agent", chrome)
		for k, v := range c.hdr {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.AuthCheck(w, r)
		if w.Code == http.StatusOK {
			t.Errorf("%s: the trap let the request through (200)", c.name)
		}
		src, banned := h.BanMgr.IsBannedSource(context.Background(), c.ip, "")
		if banned != c.banned || (banned && src != "honeypot") {
			t.Errorf("%s: banned = %v (source %q), want %v", c.name, banned, src, c.banned)
		}
	}
}

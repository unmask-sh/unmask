package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// TestABansActionPicksThePageItShows: the bans page says that an action other
// than deny decides the page a banned client is shown.  nginx sends every
// such ban to the challenge with X-Banned: 1 and no action, and the page it
// got was the rate limit's default, whichever action was picked.
func TestABansActionPicksThePageItShows(t *testing.T) {
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	h := newTestHandler(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 0)
	h.BanMgr.SetActionResolver(func(source string) string {
		if source == ban.SourceHoneypot {
			return "captcha_only"
		}
		return "pow_then_captcha"
	})
	chain := regexp.MustCompile(`challenge_mode: /\*__CHMODE__\*/"([a-z_]+)"`)
	page := func(ip, uri string) string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/challenge/", nil)
		for k, v := range map[string]string{
			"X-Original-Host": "shop.example.com", "X-Original-URI": uri, "X-Real-IP": ip, "X-Client-JA4": ja4,
			"X-Banned": "1", "Accept": "text/html", "User-Agent": chainTestChrome,
		} {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		m := chain.FindStringSubmatch(w.Body.String())
		if m == nil {
			t.Fatalf("no challenge page for %s (status %d)", ip, w.Code)
		}
		return m[1]
	}
	for _, tc := range []struct{ ip, source, action, want string }{
		{"203.0.113.11", ban.SourceManual, "captcha_only", "captcha_only"},
		// The proof of work alone would solve and reload for good.
		{"203.0.113.12", ban.SourceManual, "pow_only", "pow_then_captcha"},
		{"203.0.113.13", ban.SourceManual, "pow_then_captcha", "pow_then_captcha"},
		{"203.0.113.14", ban.SourceHoneypot, "", "captcha_only"}, // no action of its own: its source's
	} {
		h.BanMgr.AddWithSourceAction(context.Background(), tc.ip, ja4, tc.source, "test", "op", tc.action)
		if got := page(tc.ip, "/"); got != tc.want {
			t.Errorf("a %s ban with the action %q shows %s, want %s", tc.source, tc.action, got, tc.want)
		}
	}
	// The admin, which nginx keeps open to a banned client behind its own
	// protected path: the page of that one, whose pass lets them in.
	h.BanMgr.AddWithSourceAction(context.Background(), "203.0.113.16", ja4, ban.SourceManual, "test", "op", "captcha_only")
	if got := page("203.0.113.16", "/unmask/admin/"); got != "pow_then_captcha" {
		t.Errorf("a banned client is shown %s for the admin, want the protected path's pow_then_captcha", got)
	}
	// nginx still has a ban the daemon does not know any more: the page the
	// request would get without one, and no error.
	if got := page("203.0.113.15", "/"); got == "" {
		t.Error("a ban the daemon does not know leaves the page without a chain")
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The chain-mode hint in the query (?chm=) came from forward-auth's
// server.inc, which routed a request here with the mode its check had
// chosen.  It was honoured on a direct hit of the public route before 0.1.54,
// so a visitor could pick a lighter chain than the posture; then only on a
// request nginx routed from another URI; and since 0.1.63, which stopped
// shipping that server.inc, not at all.  A leftover copy that still sends it
// gets the chain the posture gives.
func TestChmHintIgnored(t *testing.T) {
	h := newTestHandler(t)
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	cur.Global.KnownBrowserAction = settings.RateChallengePoWOnly
	h.SetSettings(cur)
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/151.0.0.0 Safari/537.36"
	serve := func(orig string) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/unmask/challenge/?chm=captcha_only", nil)
		req.Header.Set("User-Agent", ua)
		if orig != "" {
			req.Header.Set("X-Original-URI", orig)
		}
		rr := httptest.NewRecorder()
		h.ServeChallenge(rr, req)
		return chModeFromChallengeHTML(rr.Body.String())
	}
	for _, orig := range []string{"", "/unmask/challenge/?chm=captcha_only", "/account/settings"} {
		if got := serve(orig); got != settings.RateChallengePoWOnly {
			t.Errorf("?chm=captcha_only (X-Original-URI %q) was served %q, want the posture's pow_only", orig, got)
		}
	}
}

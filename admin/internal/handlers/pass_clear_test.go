package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The page cannot write over a _bv a proxy before the site marked HttpOnly; it
// asks the daemon to take it away.  Another site's page cannot ask that of a
// visitor's browser.
func TestThePageHasAPassTakenAway(t *testing.T) {
	h := newTestHandler(t)
	ask := func(proto, contentType, fetchSite string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/unmask/api/bv-clear", strings.NewReader("{}"))
		r.Header.Set("X-Forwarded-Proto", proto)
		r.Header.Set("Content-Type", contentType)
		r.Header.Set("Sec-Fetch-Site", fetchSite)
		rr := httptest.NewRecorder()
		h.ClearPass(rr, r)
		return rr
	}
	for proto, secure := range map[string]bool{"https": true, "http": false} {
		rr := ask(proto, "application/json", "same-origin")
		cookies := rr.Result().Cookies()
		if rr.Code != http.StatusOK || len(cookies) != 1 {
			t.Fatalf("%s: %d, cookies %v", proto, rr.Code, cookies)
		}
		// The same name and path as the one that is set, or the browser keeps it.
		if c := cookies[0]; c.Name != "_bv" || c.Path != "/" || c.Value != "" || c.MaxAge >= 0 || c.Secure != secure {
			t.Errorf("%s: %s", proto, rr.Header().Get("Set-Cookie"))
		}
	}
	for _, refused := range [][2]string{{"text/plain", "same-origin"}, {"application/json", "cross-site"}} {
		if rr := ask("https", refused[0], refused[1]); rr.Code < 400 || rr.Header().Get("Set-Cookie") != "" {
			t.Errorf("a POST the page does not send (%s, %s): %d, Set-Cookie %q", refused[0], refused[1], rr.Code, rr.Header().Get("Set-Cookie"))
		}
	}
}

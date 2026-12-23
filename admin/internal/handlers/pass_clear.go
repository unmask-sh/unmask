package handlers

import "net/http"

// ClearPass: POST {base}/api/bv-clear
//
// Takes the visitor's _bv away.  After a proof of work the challenge page
// writes that cookie itself, over the one that is there -- unless that one is
// HttpOnly, which no script may replace.  The daemon sets _bv without the
// mark, but some load balancers and proxies put it on every cookie of an
// answer.  A visitor who had solved a CAPTCHA, or whose pass had been carried
// to a new address, was then told to enable cookies at the next proof of work,
// for the year the cookie lives.  The page asks for this first and writes
// again.
func (h *Handler) ClearPass(w http.ResponseWriter, r *http.Request) {
	if !pagePOST(w, r) {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: "_bv", Path: "/", MaxAge: -1, SameSite: http.SameSiteLaxMode,
		Secure: r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": 1})
}

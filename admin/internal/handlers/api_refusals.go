package handlers

import (
	"net/http"
	"strings"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
)

// The calls to the challenge page's endpoints that no page of it sends.
//
// The answer's endpoint (VerifyJSON) takes its per-address budget only once
// the page's token has checked out -- taken first, a request with no page
// behind it spent the budget of everyone at its address.  That left the
// calls refused before it free: a body that is not the page's JSON, a token
// that is missing, forged, run out or another client's cost nothing however
// many were sent, and a script feeling its way to a working call could try
// without end, unseen -- the refusals are in no event and under no token.
//
// So those refusals are counted on their own, per address, in the same
// window and to the same number as the budget: past it the answer's and the
// question's endpoints answer such a call 429, and no longer say what was
// wrong with it, until the window is over (refusalsOver).  A page that works
// sends none of them, and one answered after its token ran out, or after its
// visitor's address moved, sends one and starts over, so the count is
// reached by nobody who is answering a challenge.
//
// A call with a page behind it is not braked: a token that checks out, or a
// provider's answer, goes on to the budget as it did.  The address may be an
// office's or a carrier's, and asked before the token the brake let a few
// calls with no page behind them keep everyone there from answering -- what
// taking the budget after the token was for.  The beacon's and the
// credential's endpoints are left out of it for the same reason.
//
// And they are told to the automatic bans (autoban.ProbeAPIID), which is
// where an operator sees who made them -- the rule's list, and a ban when
// the rule is set to place one.  The rule hears of the beacon's bodies that
// are not the page's as well (no JSON, a phase no page reports).
//
// A wrong answer, a low score and an answer sent too soon are a person's,
// and are not in it; nor is a call a limit answered, a read that broke off,
// or a beacon under a token that has run out -- a page left open keeps
// reporting under the one it has.
//
// Nothing counted is a call another site's page can have a visitor's
// browser send: every one is a POST behind pagePOST, which lets in only a
// JSON body from a request no browser calls cross-site.  That is why the
// question's endpoint (CaptchaNew) counts none of its refusals, for the
// brake or for the rule.  It answers a GET, and an <img> on anyone's page,
// or in a mail, is refused there like any call with no token.  What a
// browser says of such a request -- a Sec-Fetch-Site, a Referer -- an older
// one does not say and a page can tell it to leave off, so no reading of
// the headers keeps a visitor's address out of a count that a stranger can
// run up.

// The endpoints, as a finding's samples name them.
const (
	apiVerify = "verify"
	apiBeacon = "debug"
)

// refusedKey is the refusals' budget of the address ip counts under.
func refusedKey(ip string) string { return "refused|" + limitAddr(ip) }

// refusalsOver reports whether the address has had as many calls to the
// answer's endpoint refused in this window as the site's budget allows it
// answers: that endpoint and the question's then answer the next one they
// refuse 429.
func (h *Handler) refusalsOver(ip, site string, now time.Time) bool {
	return h.passTrace.over(refusedKey(ip), h.cfg().Challenge.Resolve(site).DebugRateLimitPer5Min, now)
}

// refusedCall records a call to endpoint that the daemon refused on ground,
// one a working page does not give it.  brake says whether the call counts
// against the address's refusals (the answer's endpoint).  Only for a call
// pagePOST let in: see above.  The caller answers the request.
func (h *Handler) refusedCall(r *http.Request, site, endpoint, ground string, brake bool) {
	ip := clientIP(r)
	if ip == "" || r.Method != http.MethodPost {
		return
	}
	if brake {
		h.passTrace.bump(refusedKey(ip), time.Now())
	}
	if h.AutoBan.Running(autoban.ProbeAPIID) {
		h.AutoBan.Count(autoban.ProbeAPIID, autoban.Client{
			IP: ip, JA4: safeJA4(strings.TrimSpace(r.Header.Get("X-Client-JA4"))),
			Site: site, UA: r.Header.Get("User-Agent"),
		}, "", endpoint+":"+ground)
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The tests in this file are about one thing: a value a client sent, repeated
// in a header of the daemon's answer.  nginx reads that answer's whole header
// into proxy_buffer_size -- 4096 bytes as shipped -- and one that does not fit
// is a 502 of nginx's own, which the rendered configuration took for a daemon
// that is down and answered by replaying the request to the site, with no
// challenge.  nginx takes a request line or a header line of 8 KiB as
// shipped, so each of these was the client's to make too long.

const (
	hdrTestUA  = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140 Safari/537.36"
	hdrTestJA4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
)

// headerLines is the size of an answer's header lines on the wire: what the
// handler set, as cmd/unmask's guard counts it.
func headerLines(h http.Header) int {
	n := 0
	for name, values := range h {
		for _, v := range values {
			n += len(name) + 2 + len(v) + 2
		}
	}
	return n
}

// bodyPost sends a form post with a stale pass to the challenge route, as
// nginx hands it over: _orig names the page asked for.  withBVJ adds the
// credential that lets the roaming gates re-bind it.
func bodyPost(t *testing.T, orig string, withBVJ bool, hdr map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	h := newRebindTestHandler(t)
	h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret"}, Server: settings.Server{BasePath: "/unmask"}})
	req := httptest.NewRequest(http.MethodPost, "https://example.com/unmask/challenge/?_orig="+url.QueryEscape(orig), strings.NewReader("name=a&qty=1"))
	req.Host = "example.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Real-IP", "203.0.113.5")
	req.Header.Set("User-Agent", hdrTestUA)
	req.Header.Set("X-Client-JA4", hdrTestJA4)
	// What server.inc's proxy sets from $request_uri: the address as sent.
	req.Header.Set("X-Original-URI", orig)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.AddCookie(&http.Cookie{Name: "_bv", Value: "stale"})
	if withBVJ {
		req.AddCookie(&http.Cookie{Name: "_bvj", Value: cookies.IssueJValue("test-secret", cookies.FingerprintHash(hdrTestJA4),
			cookies.FingerprintHash(hdrTestUA), "linbody00000000000000000", 0, "example.com", "pow")})
	}
	rr := httptest.NewRecorder()
	h.ServeChallengeOrJSON(rr, req)
	return rr
}

func setCookieNamed(rr *httptest.ResponseRecorder, name string) string {
	for _, c := range rr.Result().Cookies() {
		if c.Name == name {
			return c.Value
		}
	}
	return ""
}

// A form post the gates refuse is sent back to the page it was posted from
// -- the Referer -- with a 303.  A Referer of 4 KB made that answer's header
// too long for nginx, and the post went through to the site instead: any
// client could send one.  Past locationMax the Referer is no page to go back
// to, and the post gets the challenge it would have had without one.
func TestARefusedPostIsNotSentBackToARefererTooLongToName(t *testing.T) {
	nav := func(referer string) map[string]string {
		return map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Referer": referer}
	}
	page := func(n int) string { return "/order/form?" + strings.Repeat("a", n-len("/order/form?")) }

	// Up to the limit: back to the form, as before.
	for _, n := range []int{30, 1024, locationMax} {
		rr := bodyPost(t, "/order/check", false, nav("https://example.com"+page(n)))
		if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != page(n) {
			t.Errorf("a Referer path of %d bytes: status %d, Location of %d bytes; want the 303 back to it", n, rr.Code, len(rr.Header().Get("Location")))
		}
	}
	// Past it: no redirect, and nothing of the Referer in the answer's header.
	for _, n := range []int{locationMax + 1, 4096, 5000, 8000, 60000} {
		rr := bodyPost(t, "/order/check", false, nav("https://example.com"+page(n)))
		if rr.Code != http.StatusForbidden || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") {
			t.Errorf("a Referer path of %d bytes: status %d type %q, want the challenge page", n, rr.Code, rr.Header().Get("Content-Type"))
		}
		if loc := rr.Header().Get("Location"); loc != "" {
			t.Errorf("a Referer path of %d bytes: Location of %d bytes", n, len(loc))
		}
		if got := headerLines(rr.Header()); got > 1500 {
			t.Errorf("a Referer path of %d bytes: the answer's header lines come to %d bytes", n, got)
		}
		if setCookieNamed(rr, "_bv") != "" {
			t.Errorf("a Referer path of %d bytes: a refused post was given a _bv", n)
		}
	}
	// The same from a caller that reads JSON: the refusal it always had.
	rr := bodyPost(t, "/api/items", false, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors",
		"Accept": "application/json", "Referer": "https://example.com" + page(6000)})
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		t.Errorf("a fetch with a long Referer: status %d type %q, want the 403 JSON", rr.Code, rr.Header().Get("Content-Type"))
	}
}

// A post whose pass is bound to another address is re-bound and sent again
// with a 307 to the address it was posted to.  That address is the request
// line's, up to 8 KiB of it, beside the two cookies the re-bind sets: too
// long, and nginx could not read the answer.  Past locationMax there is no
// 307 -- tested before the gates run, so none of the lineage's budget is
// spent and no cookie is set for an answer that cannot be given -- and the
// post is answered as one was before a body could be re-bound at all.
func TestABodyIsNotReboundToAnAddressTooLongToName(t *testing.T) {
	nav := map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Referer": "https://example.com/order/form?step=2"}
	target := func(n int) string { return "/order/check?" + strings.Repeat("q", n-len("/order/check?")) }

	for _, n := range []int{40, locationMax} {
		rr := bodyPost(t, target(n), true, nav)
		if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != target(n) {
			t.Errorf("an address of %d bytes: status %d, Location of %d bytes; want the 307 to it", n, rr.Code, len(rr.Header().Get("Location")))
		}
		if !strings.HasSuffix(strings.SplitN(setCookieNamed(rr, "_bv"), "~", 2)[0], ".rebind") {
			t.Errorf("an address of %d bytes: the 307 carries no re-bound entry", n)
		}
		// With both cookies, the header stays well inside nginx's page.
		if got := headerLines(rr.Header()); got > 3000 {
			t.Errorf("an address of %d bytes: the 307's header lines come to %d bytes", n, got)
		}
	}
	for _, n := range []int{locationMax + 1, 5000, 8000} {
		rr := bodyPost(t, target(n), true, nav)
		// Back to the form it was posted from: the refused post's answer.
		if rr.Code != http.StatusSeeOther || rr.Header().Get("Location") != "/order/form?step=2" {
			t.Errorf("an address of %d bytes: status %d Location %q, want the 303 back to the form", n, rr.Code, rr.Header().Get("Location"))
		}
		if setCookieNamed(rr, "_bv") != "" || setCookieNamed(rr, "_bvj") != "" {
			t.Errorf("an address of %d bytes: a re-bind that was not answered set a cookie", n)
		}
		// ...and with no page to go back to, what a post of that kind had
		// before a body could be re-bound at all: the page's own re-bind,
		// whose bounce names the address in its body (the browser comes
		// back with a GET; the input is lost, the visitor is not asked to
		// prove anything).
		rr = bodyPost(t, target(n), true, map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"})
		if rr.Code != http.StatusOK || rr.Header().Get("X-Unmask-Mode") != "rebind" || rr.Header().Get("Location") != "" {
			t.Errorf("an address of %d bytes, no Referer: status %d mode %q Location %d bytes, want the bounce page",
				n, rr.Code, rr.Header().Get("X-Unmask-Mode"), len(rr.Header().Get("Location")))
		}
		if !strings.Contains(rr.Body.String(), target(n)) {
			t.Errorf("an address of %d bytes, no Referer: the bounce page does not name it", n)
		}
		if got := headerLines(rr.Header()); got > 1000 {
			t.Errorf("an address of %d bytes, no Referer: the bounce's header lines come to %d bytes", n, got)
		}
		// A fetch has neither: the JSON refusal.
		rr = bodyPost(t, target(n), true, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "application/json"})
		if rr.Code != http.StatusForbidden || !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") || setCookieNamed(rr, "_bv") != "" {
			t.Errorf("an address of %d bytes, a fetch: status %d type %q, want the 403 JSON and no cookie", n, rr.Code, rr.Header().Get("Content-Type"))
		}
	}
}

// While the over-block breaker lets visitors through, the challenge route
// sets a pass and sends the visitor on to the page asked for.  A 302 names
// that page in a header; a page whose address is too long for one is named
// in a bounce page's body instead, as a re-bind's is.
func TestBreakerPassthroughNamesALongAddressInTheBody(t *testing.T) {
	h := breakerHandler(t)
	serve := func(orig string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig="+url.QueryEscape(orig), nil)
		req.Header.Set("X-Real-IP", "203.0.113.6")
		req.Header.Set("X-Original-Host", "shop.example.com")
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		return w
	}
	page := func(n int) string { return "/search?q=" + strings.Repeat("k", n-len("/search?q=")) }

	for _, n := range []int{20, locationMax} {
		w := serve(page(n))
		if w.Code != http.StatusFound || w.Header().Get("Location") != page(n) {
			t.Errorf("a page of %d bytes: status %d, Location of %d bytes; want the 302 to it", n, w.Code, len(w.Header().Get("Location")))
		}
	}
	for _, n := range []int{locationMax + 1, 5000, rebindOrigMax} {
		w := serve(page(n))
		if w.Code != http.StatusOK || w.Header().Get("X-Unmask-Mode") != "passthrough" || w.Header().Get("Location") != "" {
			t.Fatalf("a page of %d bytes: status %d mode %q Location %d bytes, want the bounce page", n, w.Code, w.Header().Get("X-Unmask-Mode"), len(w.Header().Get("Location")))
		}
		if !strings.Contains(w.Body.String(), `url=`+page(n)+`"`) {
			t.Errorf("a page of %d bytes: the bounce page does not name it", n)
		}
		bv := setCookieNamed(w, "_bv")
		if !cookies.Verify(bv, h.cfg().Secret.BVSecret, "203.0.113.6", "shop.example.com", 604800, 1209600, 18) {
			t.Errorf("a page of %d bytes: the bounce carries no pass that verifies (%q)", n, bv)
		}
		if got := headerLines(w.Header()); got > 1000 {
			t.Errorf("a page of %d bytes: the bounce's header lines come to %d bytes", n, got)
		}
	}
	// Longer than a request line nginx takes: no target at all, and the page
	// asks again for the address the browser is at.
	w := serve(page(rebindOrigMax + 1))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "/search?q=") || !strings.Contains(w.Body.String(), `content="0"`) {
		t.Errorf("a page past the request line's limit: status %d, want the bounce that reloads in place", w.Code)
	}
}

// With Privacy Pass on, the challenge page's answer offers a PrivateToken
// challenge bound to the Host, once per issuer, and answers 401.  A Host of
// some 3 KB made that header too long for nginx -- any request could carry
// one, a GET included.  A Host longer than a name can be gets the page
// without the offer, under the status the page has without Privacy Pass.
func TestThePrivacyPassOfferIsNotMadeForAHostTooLongToBeOne(t *testing.T) {
	h := newTestHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.Nginx.AdvancedEnabled = true
		s.Nginx.PrivacyPass.Enabled = true
		s.Nginx.PrivacyPass.EnabledIssuerPresets = []string{"cloudflare", "fastly", "cloudflare-prod"}
	})
	serve := func(host string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig=%2F", nil)
		req.Header.Set("X-Real-IP", "203.0.113.9")
		req.Header.Set("X-Original-Host", host)
		req.Header.Set("Accept", "text/html")
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, req)
		return w
	}
	longest := strings.Repeat(strings.Repeat("a", 63)+".", 3) + strings.Repeat("b", 61) // 253 bytes

	for _, host := range []string{"shop.example.com", longest} {
		w := serve(host)
		if w.Code != http.StatusUnauthorized || strings.Count(w.Header().Get("WWW-Authenticate"), "PrivateToken challenge=") != 3 {
			t.Errorf("a host of %d bytes: status %d, %d challenges offered; want 401 and one per issuer",
				len(host), w.Code, strings.Count(w.Header().Get("WWW-Authenticate"), "PrivateToken challenge="))
		}
		// The whole header -- the offer, the page's policy, the rest -- with
		// room to spare in nginx's 4096 bytes.
		if got := headerLines(w.Header()); got > 3200 {
			t.Errorf("a host of %d bytes: the page's header lines come to %d bytes", len(host), got)
		}
	}
	for _, n := range []int{254, 2900, 6000, 60000} {
		w := serve(strings.Repeat("h", n))
		if w.Code != http.StatusForbidden || w.Header().Get("WWW-Authenticate") != "" {
			t.Errorf("a Host of %d bytes: status %d, an offer of %d bytes; want the page's own 403 and no offer",
				n, w.Code, len(w.Header().Get("WWW-Authenticate")))
		}
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "text/html") || w.Body.Len() < 1000 {
			t.Errorf("a Host of %d bytes: the challenge page did not go out (%d bytes of %q)", n, w.Body.Len(), w.Header().Get("Content-Type"))
		}
		if got := headerLines(w.Header()); got > 1500 {
			t.Errorf("a Host of %d bytes: the page's header lines come to %d bytes", n, got)
		}
	}
}

// A pass is set by adding its entry to the _bv the client sent.  What is
// kept of that cookie is the client's text going back in a Set-Cookie: one
// of several KB came back whole.  No entry longer than a verifier takes is
// kept, so the cookie set is short whatever was sent.
func TestThePassCookieSetIsShortWhateverCookieWasSent(t *testing.T) {
	h := breakerHandler(t)
	for _, sent := range []string{
		strings.Repeat("A", 7000),
		strings.Repeat("A", 3500) + "~" + strings.Repeat("B", 3500),
		strings.Repeat(strings.Repeat("c", 300)+"~", 20),
		// Entries of a size a verifier takes are kept: sixteen at most.
		strings.Repeat(strings.Repeat("d", 80)+"~", 40),
	} {
		req := httptest.NewRequest("GET", "/unmask/challenge/?_orig=%2Fdocs%2F", nil)
		req.Header.Set("X-Real-IP", "203.0.113.5")
		req.Header.Set("X-Original-Host", "shop.example.com")
		req.Header.Set("Cookie", "_bv="+sent)
		w := httptest.NewRecorder()
		h.ServeChallenge(w, req)
		bv := setCookieNamed(w, "_bv")
		if w.Code != http.StatusFound || bv == "" {
			t.Fatalf("a cookie of %d bytes: status %d, no pass set", len(sent), w.Code)
		}
		if len(bv) > 16*81 {
			t.Errorf("a cookie of %d bytes: the pass cookie set is %d bytes", len(sent), len(bv))
		}
		if !cookies.Verify(bv, h.cfg().Secret.BVSecret, "203.0.113.5", "shop.example.com", 604800, 1209600, 18) {
			t.Errorf("a cookie of %d bytes: the pass set does not verify", len(sent))
		}
		if got := headerLines(w.Header()); got > 1600 {
			t.Errorf("a cookie of %d bytes: the answer's header lines come to %d bytes", len(sent), got)
		}
	}
}

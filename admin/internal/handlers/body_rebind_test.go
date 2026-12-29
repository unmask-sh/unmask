package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// What the challenge page says of a form it answers (window.UNMASK): 1, and a
// pass leads back to the page the form is on; 0, and it opens the address the
// page is at.
const (
	formBackOn  = "form_back: /*__FORM_BACK__*/1,"
	formBackOff = "form_back: /*__FORM_BACK__*/0,"
)

// A request carrying a body whose _bv is bound to another address, with a
// _bvj that vouches for the solve: re-bound in place and sent again (307),
// not answered with a page or a JSON body.
func TestBodyRebind(t *testing.T) {
	const ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/140 Safari/537.36"
	const ja4 = "t13d1516h2_8daaf6152771_d8a2da3f94cd"
	bvj := cookies.IssueJValue("test-secret", cookies.FingerprintHash(ja4), cookies.FingerprintHash(ua),
		"linbody00000000000000000", 0, "example.com", "pow")

	post := func(target string, withBVJ bool, hdr map[string]string) (*Handler, *httptest.ResponseRecorder) {
		h := newRebindTestHandler(t)
		// The base path the challenge route lives under, as an install has
		// it: a Referer pointing at the route itself is no form's page.
		h.SetSettings(settings.Settings{Secret: settings.Secret{BVSecret: "test-secret"}, Server: settings.Server{BasePath: "/unmask"}})
		req := httptest.NewRequest(http.MethodPost, target, strings.NewReader("name=a&qty=1"))
		req.Host = "example.com"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Real-IP", "203.0.113.5")
		req.Header.Set("User-Agent", ua)
		req.Header.Set("X-Client-JA4", ja4)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		req.AddCookie(&http.Cookie{Name: "_bv", Value: "stale"})
		if withBVJ {
			req.AddCookie(&http.Cookie{Name: "_bvj", Value: bvj})
		}
		rr := httptest.NewRecorder()
		h.ServeChallengeOrJSON(rr, req)
		return h, rr
	}
	newBV := func(rr *httptest.ResponseRecorder) string {
		for _, c := range rr.Result().Cookies() {
			if c.Name == "_bv" {
				return c.Value
			}
		}
		return ""
	}
	nav := map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Referer": "https://example.com/order/form?step=2"}

	// The gates pass: 307 back to the original URL, query and all, with the
	// re-bound entry first in the cookie.
	_, rr := post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck%3Fx%3D1", true, nav)
	if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != "/order/check?x=1" || rr.Header().Get("X-Unmask-Mode") != "rebind" {
		t.Fatalf("status %d location %q mode %q, want 307 to /order/check?x=1 as a rebind", rr.Code, rr.Header().Get("Location"), rr.Header().Get("X-Unmask-Mode"))
	}
	if bv := newBV(rr); !strings.HasSuffix(strings.SplitN(bv, "~", 2)[0], ".rebind") {
		t.Errorf("the 307 carries no re-bound _bv entry: %q", bv)
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("Cache-Control = %q", rr.Header().Get("Cache-Control"))
	}
	// The classic rewrite's _orig ends at the first '&' -- nginx writes
	// $request_uri there unescaped and appends the request's own args -- while
	// X-Original-URI, which nginx sets from $request_uri, carries the query
	// whole, its escapes as sent.  The 307 goes back to that.
	classic := map[string]string{"X-Original-URI": "/order/check?x=1&y=a%26b"}
	for k, v := range nav {
		classic[k] = v
	}
	_, rr = post("https://example.com/unmask/challenge/?_orig=/order/check?x=1&y=a%26b&x=1&y=a%26b", true, classic)
	if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != "/order/check?x=1&y=a%26b" {
		t.Errorf("the classic rewrite's shape: status %d location %q, want 307 to /order/check?x=1&y=a%%26b", rr.Code, rr.Header().Get("Location"))
	}

	// A fetch is re-bound the same way: the browser follows a 307 with the
	// body and the cookie, whatever the caller.
	_, rr = post("https://example.com/unmask/challenge/?_orig=%2Fapi%2Fitems", true, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "application/json"})
	if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("Location") != "/api/items" {
		t.Errorf("fetch: status %d location %q, want 307 to /api/items", rr.Code, rr.Header().Get("Location"))
	}

	// The gates refuse (no _bvj): a browser's form post gets the challenge
	// page where it was sent, and the page is told to go back to the form; a
	// fetch gets the JSON refusal as before.
	_, rr = post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck", false, nav)
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(rr.Header().Get("Content-Type"), "text/html") || rr.Header().Get("Location") != "" {
		t.Errorf("refused form: status %d type %q location %q, want the 403 challenge page", rr.Code, rr.Header().Get("Content-Type"), rr.Header().Get("Location"))
	}
	if !strings.Contains(rr.Body.String(), formBackOn) {
		t.Error("refused form: the page does not go back to the form")
	}
	if !strings.Contains(rr.Body.String(), `form_page: /*__FORM_PAGE__*/"/order/form?step=2",`) {
		t.Error("refused form: the page is not told where the form is")
	}
	if newBV(rr) != "" {
		t.Error("a refused post was given a _bv")
	}
	_, rr = post("https://example.com/unmask/challenge/?_orig=%2Fapi%2Fitems", false, map[string]string{"Sec-Fetch-Dest": "empty", "Sec-Fetch-Mode": "cors", "Accept": "application/json"})
	if rr.Code != http.StatusForbidden || !strings.HasPrefix(rr.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("refused fetch: status %d type %q, want the 403 JSON", rr.Code, rr.Header().Get("Content-Type"))
	}
	var body map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &body); err != nil || body["error"] != "challenge_required" {
		t.Errorf("refused fetch body: %s (%v)", rr.Body.String(), err)
	}

	// A Referer on another host, or none: no form's page to go back to, so the
	// refusal falls through to the ordinary answer.
	for _, ref := range []string{"https://evil.example/order/form", "", "https://example.com/unmask/challenge/?_orig=%2Fx"} {
		hdr := map[string]string{"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate"}
		if ref != "" {
			hdr["Referer"] = ref
		}
		_, rr = post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck", false, hdr)
		if rr.Code == http.StatusSeeOther || rr.Code == http.StatusTemporaryRedirect {
			t.Errorf("referer %q: status %d, must not redirect", ref, rr.Code)
		}
		if !strings.Contains(rr.Body.String(), formBackOff) {
			t.Errorf("referer %q: the page is told to go back to a form that is not this host's", ref)
		}
	}

	// A forced reason keeps its challenge even with a good _bvj: a trap, a
	// ban, a protected path, the rate path, an off-site _orig.
	for name, hdr := range map[string]map[string]string{
		"honeypot":  {"X-Honeypot-Hit": "1"},
		"banned":    {"X-Banned": "1"},
		"protected": {"X-Protected-Mode": "captcha"},
		"bot":       {"X-JA4-Action": "bot"},
	} {
		_, rr = post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck", true, hdr)
		if rr.Code == http.StatusTemporaryRedirect || rr.Code == http.StatusSeeOther {
			t.Errorf("%s: status %d, a forced challenge must not be re-bound", name, rr.Code)
		}
		if strings.Contains(rr.Body.String(), formBackOn) {
			t.Errorf("%s: a forced challenge is served as before, not on the way back to a form", name)
		}
	}
	// A custom rule is no such reason.  Under one that asks for the proof of
	// work the pass handed over is what it asks for -- a page of the same visitor
	// is sent on there -- and under one that only watches, or limits a rate
	// (nginx names it too, with no action), nothing is asked.
	for name, hdr := range map[string]map[string]string{
		"watches":                    {"X-Unmask-Rule": "r1"},
		"asks for the proof of work": {"X-Unmask-Rule": "r1", "X-Unmask-Rule-Action": "pow_only"},
	} {
		_, rr = post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck", true, hdr)
		if rr.Code != http.StatusTemporaryRedirect || newBV(rr) == "" {
			t.Errorf("under a rule that %s: status %d, want the post sent on with its new pass", name, rr.Code)
		}
	}
	// Under one that ends in a CAPTCHA (nginx says so) it takes one solved here,
	// and without a credential a form has no other way under any of them: the
	// page, and from there back to the form, as without a rule.
	for _, c := range []struct {
		action, needs string
		held          bool
	}{{"captcha_only", "1", true}, {"pow_then_captcha", "1", true}, {"pow_only", "0", false}} {
		_, rr = post("https://example.com/unmask/challenge/?_orig=%2Forder%2Fcheck", c.held, map[string]string{
			"Sec-Fetch-Dest": "document", "Sec-Fetch-Mode": "navigate", "Referer": "https://example.com/order/form",
			"X-Unmask-Rule": "r1", "X-Unmask-Rule-Action": c.action, "X-Unmask-Needs-Captcha": c.needs})
		if rr.Code != http.StatusForbidden || newBV(rr) != "" {
			t.Errorf("under a rule of %s: status %d, _bv %q; want its page and no pass", c.action, rr.Code, newBV(rr))
		}
		if !strings.Contains(rr.Body.String(), formBackOn) {
			t.Errorf("under a rule of %s: the page does not go back to the form", c.action)
		}
	}
	_, rr = post("https://example.com/unmask/_rl/order/check", true, nav)
	if rr.Code == http.StatusTemporaryRedirect || rr.Code == http.StatusSeeOther {
		t.Errorf("rate path: status %d, must not be re-bound", rr.Code)
	}
	_, rr = post("https://example.com/unmask/challenge/?_orig=%2F%2Fevil.example%2F", true, nav)
	if rr.Code == http.StatusTemporaryRedirect {
		t.Errorf("off-site _orig: status %d, must not redirect", rr.Code)
	}

	// A page asked for is sent again the same way, by the page's own gates.
	h := newRebindTestHandler(t)
	req := httptest.NewRequest(http.MethodGet, "https://example.com/unmask/challenge/?_orig=%2Forder%2Fform", nil)
	req.Host = "example.com"
	req.Header.Set("X-Real-IP", "203.0.113.5")
	req.Header.Set("User-Agent", ua)
	req.Header.Set("X-Client-JA4", ja4)
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.AddCookie(&http.Cookie{Name: "_bv", Value: "stale"})
	req.AddCookie(&http.Cookie{Name: "_bvj", Value: bvj})
	rr = httptest.NewRecorder()
	h.ServeChallengeOrJSON(rr, req)
	if rr.Code != http.StatusTemporaryRedirect || rr.Header().Get("X-Unmask-Mode") != "rebind" || rr.Header().Get("Location") != "/order/form" {
		t.Errorf("GET: status %d mode %q location %q, want the 307 to /order/form", rr.Code, rr.Header().Get("X-Unmask-Mode"), rr.Header().Get("Location"))
	}
}

// sentFromThisHost: the Referer names a page of this host; not another host's,
// not a bare word, and not the challenge route.  The page comes back as an
// address of this host to open, or as none.
func TestSentFromThisHost(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "https://example.com/unmask/challenge/", nil)
	req.Host = "example.com"
	type page struct {
		addr string
		ok   bool
	}
	for ref, want := range map[string]page{
		"https://example.com/order/form?step=2":                 {"/order/form?step=2", true},
		"https://EXAMPLE.com:443/":                              {"/", true},
		"https://example.com":                                   {"/", true},
		"http://example.com/a%20b":                              {"/a%20b", true},
		"https://example.com/form?" + strings.Repeat("a", 9000): {"", true},
		"https://example.com//evil.example/order":               {"", true},
		"https://example.com/form?a=</script><b>":               {"/form?a=</script><b>", true},
		"https://evil.example/order/form":                       {"", false},
		"https://example.com.evil.example/":                     {"", false},
		"ftp://example.com/x":                                   {"", false},
		"https://example.com/unmask/challenge/?":                {"", false},
		"https://example.com/unmask/_rl/x":                      {"", false},
		"/relative":                                             {"", false},
		"":                                                      {"", false},
	} {
		req.Header.Set("Referer", ref)
		if addr, ok := sentFromThisHost(req, "/unmask"); (page{addr, ok}) != want {
			t.Errorf("%.80q -> %.80q %v, want %.80q %v", ref, addr, ok, want.addr, want.ok)
		}
	}
}

// A form is challenged where it was sent, whatever its own page is.  That one
// may be a page no challenge is asked for -- a location without protect.inc, a
// bypass path, a CDN's copy -- and a visitor with no pass who is only sent
// back to it never gets one, however often they send the form.  The serve is
// recorded as the form's, in one session with the refusal of the pass the
// visitor brought.
func TestAFormIsChallengedWhereItWasSent(t *testing.T) {
	h := newTestHandler(t)
	send := func(method, ip, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "http://shop.example.com/unmask/challenge/?_orig=%2Forder", strings.NewReader("n=hello"))
		r.Header.Set("X-Original-Host", "shop.example.com")
		r.Header.Set("X-Original-URI", "/order")
		r.Header.Set("X-Real-IP", ip)
		r.Header.Set("User-Agent", hdrTestUA)
		r.Header.Set("Referer", "http://shop.example.com/contact")
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		return w
	}
	// recorded waits for the row of a phase and gives back what it says.
	recorded := func(ip, phase string) map[string]any {
		t.Helper()
		var payload map[string]any
		waitFor(t, "the "+phase+" event of "+ip, 3*time.Second, func() bool {
			var raw string
			err := h.DB.QueryRowContext(context.Background(),
				`SELECT COALESCE(payload_json, '') FROM unmask_event
				  WHERE phase = ? AND ip_address = ? ORDER BY id DESC LIMIT 1`, phase, events.PackIP(ip)).Scan(&raw)
			payload = nil
			return err == nil && json.Unmarshal([]byte(raw), &payload) == nil
		})
		return payload
	}

	// No pass at all: the page, at the first try, and the row that says so.
	const newcomer = "203.0.113.41"
	w := send(http.MethodPost, newcomer, "")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), formBackOn) {
		t.Fatalf("a form with no pass: status %d, want the challenge page that goes back to the form", w.Code)
	}
	if p := recorded(newcomer, "serve"); p["method"] != "POST" || p["orig_path"] != "/order" || p["referer"] == nil {
		t.Errorf("the serve is recorded as %v; want method POST, orig_path /order, and the page it came from", p)
	}

	// A pass that is not good here: the refusal and the page are one session.
	const returning = "203.0.113.42"
	w = send(http.MethodPost, returning, "_bv=stale")
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), formBackOn) {
		t.Fatalf("a form with a stale pass: status %d, want the challenge page that goes back to the form", w.Code)
	}
	refusal, serve := recorded(returning, "bv_rebind_reject"), recorded(returning, "serve")
	if bt, _ := serve["bt"].(string); bt == "" || refusal["bt"] != bt || !strings.Contains(w.Body.String(), bt) {
		t.Errorf("the refusal has the token %q, the serve %q: want the page's own on both", refusal["bt"], serve["bt"])
	}
	var refusals int
	if err := h.DB.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM unmask_event WHERE phase = 'bv_rebind_reject' AND ip_address = ?`, events.PackIP(returning)).Scan(&refusals); err != nil || refusals != 1 {
		t.Errorf("the refusal is recorded %d times (%v), want once", refusals, err)
	}

	// A page asked for with a GET is no form, and its row names no method.
	const reader = "203.0.113.43"
	w = send(http.MethodGet, reader, "")
	if !strings.Contains(w.Body.String(), formBackOff) {
		t.Error("the challenge for a page is told to go back to a form")
	}
	if p := recorded(reader, "serve"); p["method"] != nil {
		t.Errorf("the serve for a page is recorded as %v; want no method", p)
	}
}

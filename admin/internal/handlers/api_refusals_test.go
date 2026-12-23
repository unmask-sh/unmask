package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/autoban"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// apiCall sends one request to an endpoint of the challenge page's as ip.
// A POST is named application/json, as the page names its own.
func apiCall(fn http.HandlerFunc, method, path, body, ip string, hdr map[string]string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("X-Real-IP", ip)
	req.Header.Set("X-Client-JA4", signJA4)
	req.Header.Set("User-Agent", "script/1.0")
	if method == http.MethodPost {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	rr := httptest.NewRecorder()
	fn(rr, req)
	return rr
}

// refusedCalls is one call of each kind the daemon counts: what a working
// page does not send to the answer's endpoint.
func refusedCalls(h *Handler, ip string) []func() *httptest.ResponseRecorder {
	verify := func(body string) func() *httptest.ResponseRecorder {
		return func() *httptest.ResponseRecorder {
			return apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", body, ip, nil)
		}
	}
	return []func() *httptest.ResponseRecorder{
		verify(`{"token":`),                        // no JSON
		verify(`{"token":"x","ct":"x","sig":{}}`),  // a token that is no page's
		verify(`{"ct":"x","sig":{}}`),              // no question's token
		verify(`{"token":"t","ct":"x"}`),           // nothing for an answer
		verify(`{"token":"t","ct":"","answer":5}`), // no page token
		verify(`{"token":"t","ct":"` + agedCT("test-base", "203.0.113.250") + `","answer":5}`), // another client's
	}
}

func pageLimit(h *Handler) int {
	if n := h.cfg().Challenge.Resolve("").DebugRateLimitPer5Min; n > 0 {
		return n
	}
	return passTraceDefaultLimit
}

// The calls to the answer's endpoint that are refused on a ground no working
// page gives are counted per address, to the number of the address's budget.
// From then on that endpoint and the question's answer such a call 429 and
// say no more, until the window is over; a page's own question and answer
// from the address, another address, the beacon and the credential's
// endpoint are left alone.  What another site's page can make a visitor's
// browser send is not counted -- no question asked under no token is,
// whatever the request says of itself or leaves unsaid -- and neither is
// what a person gets.
func TestRefusedCallsAreBraked(t *testing.T) {
	h := newTestHandler(t)
	const ip, other = "203.0.113.70", "203.0.113.71"
	limit := pageLimit(h)
	answer := func(from string) *httptest.ResponseRecorder {
		return postSignal(t, h, from, agedCT("test-base", from), "", nil)
	}
	question := func(from string) *httptest.ResponseRecorder {
		return apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct="+agedCT("test-base", from), "", from, nil)
	}

	// Not counted, however many: a cross-site post and a form-safe one
	// (refused before anything), and a question asked under a token that is
	// no page's -- as a browser of today sends it, as an older one does (no
	// header says where it came from), and by the method a page's script can
	// use as well as an image can.
	for i := 0; i < limit+5; i++ {
		apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":`, ip, map[string]string{"Sec-Fetch-Site": "cross-site"})
		apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":`, ip, map[string]string{"Content-Type": "text/plain"})
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			for _, hdr := range []map[string]string{
				nil, {"Sec-Fetch-Site": "same-origin"}, {"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"},
				{"Referer": "https://example.com/"}, {"Origin": "https://example.com"}, {"Sec-Fetch-Site": "none"},
			} {
				if rr := apiCall(h.CaptchaNew, method, "/unmask/api/captcha/new?ct=x", "", ip, hdr); rr.Code != http.StatusForbidden {
					t.Fatalf("%s for a question under no token, sent with %v: %d %s, want 403", method, hdr, rr.Code, rr.Body.String())
				}
			}
		}
	}
	if h.refusalsOver(ip, "", time.Now()) {
		t.Fatal("what a browser can be made to send was counted against the address")
	}

	// Counted, to the number, each answered on its own ground.
	calls := refusedCalls(h, ip)
	for i := 0; i < limit; i++ {
		if rr := calls[i%len(calls)](); rr.Code != http.StatusBadRequest && rr.Code != http.StatusForbidden {
			t.Fatalf("refused call %d (kind %d): %d %s, want its own 400 or 403", i+1, i%len(calls), rr.Code, rr.Body.String())
		}
	}
	// The number is reached: both endpoints answer 429 to more of the kind.
	past := func(when string) {
		t.Helper()
		for i, call := range append(calls, func() *httptest.ResponseRecorder {
			return apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct=x", "", ip, nil)
		}) {
			if rr := call(); rr.Code != http.StatusTooManyRequests || !strings.Contains(rr.Body.String(), "rate_limit") || bvKindOf(rr) != "" {
				t.Errorf("%s, call %d: %d %s, want 429 rate_limit", when, i, rr.Code, rr.Body.String())
			}
		}
	}
	past("past the number")
	// A visitor at the address with a page of the daemon's asks and answers
	// under its token as before, and that takes nothing off the count.
	if rr := question(ip); rr.Code != http.StatusOK {
		t.Errorf("past the number, a page's question: %d %s, want 200", rr.Code, rr.Body.String())
	}
	if rr := answer(ip); rr.Code != http.StatusOK || bvKindOf(rr) == "" {
		t.Errorf("past the number, a page's answer: %d %s, want 200 and a _bv", rr.Code, rr.Body.String())
	}
	past("after a page's answer")
	// Another address answers as before.
	if rr := answer(other); rr.Code != http.StatusOK || bvKindOf(rr) == "" {
		t.Errorf("another address's answer: %d %s, want 200 and a _bv", rr.Code, rr.Body.String())
	}
	// The beacon and the credential's endpoint do not answer for it.
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	if rr := apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":"load","flags":0,"reload_count":0,"bt":"`+bt+`"}`, ip, nil); rr.Code != http.StatusOK {
		t.Errorf("the braked address's beacon: %d %s, want 200", rr.Code, rr.Body.String())
	}
	if rr := apiCall(h.IssueBVJ, http.MethodPost, "/unmask/api/bvj", "{}", ip, nil); rr.Code == http.StatusTooManyRequests {
		t.Errorf("the braked address's call for the credential was answered 429")
	}
}

// The number the refusals are counted to is the site's own: the limit its
// challenge settings give an address (the default record's, or the site's
// where it sets one), not the one the daemon falls back to.
func TestRefusalBrakeGoesByTheSitesLimit(t *testing.T) {
	h := newTestHandler(t)
	s := *h.cfg()
	s.Challenge.Default.DebugRateLimitPer5Min = 3
	s.Challenge.Sites = map[string]settings.ChallengeValues{"loose.example": {DebugRateLimitPer5Min: 6}}
	h.SetSettings(s)
	refused := func(ip string, hdr map[string]string) int {
		return apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":`, ip, hdr).Code
	}
	for _, c := range []struct {
		ip    string
		hdr   map[string]string
		limit int
	}{
		{"203.0.113.80", nil, 3},
		{"203.0.113.81", map[string]string{"X-Forwarded-Host": "loose.example"}, 6},
	} {
		for i := 1; i <= c.limit; i++ {
			if code := refused(c.ip, c.hdr); code != http.StatusBadRequest {
				t.Fatalf("%s, refused call %d of %d: %d, want its own 400", c.ip, i, c.limit, code)
			}
		}
		if code := refused(c.ip, c.hdr); code != http.StatusTooManyRequests {
			t.Errorf("%s, the call after %d refused ones: %d, want 429", c.ip, c.limit, code)
		}
	}
}

// The count the brake reads is one window's: asked after it, the address is
// not over, and a count never taken from is not over either.
func TestRefusalCountIsAWindows(t *testing.T) {
	var p passTrace
	now := time.Now()
	if p.over("refused|a", 3, now) {
		t.Fatal("over, with nothing counted")
	}
	for i := 0; i < 3; i++ {
		p.bump("refused|a", now)
	}
	if !p.over("refused|a", 3, now) || p.over("refused|a", 4, now) || p.over("refused|b", 3, now) {
		t.Fatal("three counted: want over at 3, not at 4, and not for another key")
	}
	// The same count is not the answer budget's: that one is still whole.
	if !p.takeQuiet("verify|a", 1, now) {
		t.Error("the refusals' count spent the answer budget")
	}
	if p.over("refused|a", 3, now.Add(passTraceWindow+time.Second)) {
		t.Error("still over once the window had passed")
	}
}

// The automatic bans' rule hears of the same refusals, of the beacon's
// bodies that are not the page's, and of nothing else: not what another
// site's page can make a browser send, not what a person gets, not a
// beacon under a token that has run out.
func TestProbeAPIHearsOfTheRefusedCalls(t *testing.T) {
	h := newTestHandler(t)
	s := *h.cfg()
	s.AutoBan.ProbeAPI = settings.AutoBanCountConfig{AutoBanRule: settings.AutoBanRule{Mode: settings.AutoBanObserve}, Count: 4}
	h.SetSettings(s)
	h.AutoBan = autoban.New(&noBans{},
		autoban.NewProbe4xx(h.AutoBanProbe4xx),
		autoban.NewProbeAPI(h.AutoBanProbeAPI),
		autoban.NewPassNoPage(h.AutoBanPassNoPage),
		autoban.NewPassRate(h.AutoBanPassRate))
	named := func() map[string]string {
		out := map[string]string{}
		for _, t := range h.AutoBan.Trips(autoban.ProbeAPIID, 0) {
			out[t.IP] = strings.Join(t.Samples, " ")
		}
		return out
	}
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)

	// A script feeling its way: four calls, two endpoints.  The questions it
	// asks under no token on the way are no part of the count.
	const script = "203.0.113.80"
	apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":`, script, nil)
	apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":"x","ct":"x","sig":{}}`, script, nil)
	apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":"t","ct":"x"}`, script, nil)
	for i := 0; i < 10; i++ {
		apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct=x", "", script, nil)
	}
	if len(named()) != 0 {
		t.Fatalf("named below the number: %v", named())
	}
	apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":"no_such_phase","bt":"`+bt+`"}`, script, nil)
	if got := named()[script]; got != "debug:invalid_phase verify:invalid verify:invalid_json verify:stale_challenge" {
		t.Fatalf("the script's finding lists %q", got)
	}

	// A body larger than anything the page collects, and a beacon that is
	// no JSON.
	const big = "203.0.113.81"
	for i := 0; i < 2; i++ {
		apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":"`+strings.Repeat("x", 70*1024)+`"}`, big, nil)
		apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":`, big, nil)
	}
	if got := named()[big]; got != "debug:invalid_json verify:too_large" {
		t.Errorf("the finding for oversized and broken bodies lists %q", got)
	}

	// Left alone, ten of each.
	const person, visitor, stalePage = "203.0.113.82", "203.0.113.83", "203.0.113.84"
	for i := 0; i < 10; i++ {
		// A person: wrong sums and low scores under the page's own token.
		postMath(t, h, person, map[string]any{"answer": -1, "token": "t", "ct": agedCT("test-base", person), "iv": 3, "dt": 2000})
		apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify",
			`{"token":"x","ct":"`+agedCT("test-base", person)+`","sig":{"hasMouseEvents":false,"clickAt":50,"windowSize":[0,0]}}`, person, nil)
		// A visitor of another site, whose page has the browser send these.
		apiCall(h.VerifyJSON, http.MethodPost, "/unmask/api/verify", `{"token":`, visitor, map[string]string{"Sec-Fetch-Site": "cross-site"})
		apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":`, visitor, map[string]string{"Content-Type": "text/plain"})
		apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct=x", "", visitor, map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Dest": "image"})
		apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct=x", "", visitor, map[string]string{"Referer": "https://elsewhere.example/"})
		// The same from a browser that says nothing of a request (an older
		// one, a mail program showing a picture), and as a script's HEAD.
		apiCall(h.CaptchaNew, http.MethodGet, "/unmask/api/captcha/new?ct=x", "", visitor, nil)
		apiCall(h.CaptchaNew, http.MethodHead, "/unmask/api/captcha/new?ct=x", "", visitor, nil)
		// A page left open: its beacons go out under a token that ran out.
		apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":"error","bt":"1.x.y"}`, stalePage, nil)
		apiCall(h.DebugBeacon, http.MethodPost, "/unmask/api/debug", `{"phase":"error","bt":""}`, stalePage, nil)
	}
	got := named()
	for _, ip := range []string{person, visitor, stalePage} {
		if _, is := got[ip]; is {
			t.Errorf("%s was named for %q", ip, got[ip])
		}
	}
	if len(got) != 2 {
		t.Errorf("named %v, want the two scripts alone", got)
	}
}

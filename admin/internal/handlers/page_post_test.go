package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The challenge page's own endpoints take only what the page sends: a body
// named application/json, from a browser that does not say the request is
// cross-site.  Another site's page can have a visitor's browser POST a
// form-safe type (text/plain, a form) to them without a preflight; before,
// /api/verify spent the visitor's per-address budget on it before it looked
// at anything, and /api/debug wrote rows in the visitor's name.
func TestPagePOSTRefusesWhatAnotherSitesPageSends(t *testing.T) {
	h := newTestHandler(t)
	const ip = "203.0.113.60"
	limit := h.cfg().Challenge.Resolve("").DebugRateLimitPer5Min
	if limit <= 0 {
		limit = passTraceDefaultLimit
	}
	send := func(fn http.HandlerFunc, path, body string, hdr map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		req.Header.Set("X-Real-IP", ip)
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		rr := httptest.NewRecorder()
		fn(rr, req)
		return rr
	}
	signal := `{"token":"x","ct":"` + agedCT("test-base", ip) + `","sig":{"hasMouseEvents":true,"clickAt":3000,"windowSize":[1440,900],"mouseTrail":[[10,10,1],[40,33,80],[70,55,160],[100,77,240],[130,99,320]]}}`
	forms := []map[string]string{
		{"Content-Type": "text/plain;charset=UTF-8"},
		{"Content-Type": "application/x-www-form-urlencoded"},
		{},
		{"Content-Type": "application/json", "Sec-Fetch-Site": "cross-site"},
	}
	// More of them than the budget holds: none may spend it.
	for i := 0; i < limit+2; i++ {
		hdr := forms[i%len(forms)]
		rr := send(h.VerifyJSON, "/unmask/api/verify", signal, hdr)
		if rr.Code != http.StatusUnsupportedMediaType && rr.Code != http.StatusForbidden {
			t.Fatalf("/api/verify with %v: %d %s, want 415 or 403", hdr, rr.Code, rr.Body.String())
		}
		if bvKindOf(rr) != "" {
			t.Fatalf("/api/verify with %v issued a _bv", hdr)
		}
	}
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	for _, hdr := range forms {
		if rr := send(h.DebugBeacon, "/unmask/api/debug", `{"phase":"verify_ng","flags":0,"reload_count":0,"bt":"`+bt+`"}`, hdr); rr.Code != http.StatusUnsupportedMediaType && rr.Code != http.StatusForbidden {
			t.Errorf("/api/debug with %v: %d %s, want 415 or 403", hdr, rr.Code, rr.Body.String())
		}
		if rr := send(h.IssueBVJ, "/unmask/api/bvj", "", hdr); rr.Code != http.StatusUnsupportedMediaType && rr.Code != http.StatusForbidden {
			t.Errorf("/api/bvj with %v: %d %s, want 415 or 403", hdr, rr.Code, rr.Body.String())
		}
	}
	var n int
	if err := h.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM unmask_event`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d rows were written for refused beacons", n)
	}
	// The page's own answer -- JSON with a charset, same-origin -- is taken
	// as if none of the above had been sent.
	rr := send(h.VerifyJSON, "/unmask/api/verify", signal, map[string]string{"Content-Type": "application/json; charset=utf-8", "Sec-Fetch-Site": "same-origin"})
	if rr.Code != http.StatusOK || bvKindOf(rr) == "" {
		t.Fatalf("the page's own answer after the refused ones: %d %s, want 200 and a _bv", rr.Code, rr.Body.String())
	}
}

// The answer's per-address budget is taken once the request's ct has checked
// out: a request with no page behind it is refused without spending it.
// What the budget is for -- answers tried against a page the client did
// load -- stays bounded (TestVerifyHasAPerAddressBudget), and the refused
// calls have a count of their own, which does not hold a page's answer back
// once it is full (TestRefusedCallsAreBraked).
func TestVerifyBudgetIsNotSpentWithoutAValidCT(t *testing.T) {
	h := newTestHandler(t)
	const ip = "203.0.113.61"
	limit := h.cfg().Challenge.Resolve("").DebugRateLimitPer5Min
	if limit <= 0 {
		limit = passTraceDefaultLimit
	}
	stale := []string{"", "x", agedCT("test-base", "203.0.113.99"), agedCT("other-base", ip)}
	for i := 0; i < limit; i++ {
		if i%2 == 0 {
			rr := postSignal(t, h, ip, stale[i%len(stale)], "", nil)
			if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "stale_challenge") {
				t.Fatalf("answer %d under no valid ct: %d %s, want 403 stale_challenge", i+1, rr.Code, rr.Body.String())
			}
			continue
		}
		// The math path likewise.
		res, out := postMath(t, h, ip, map[string]any{"answer": 5, "token": "t", "ct": stale[i%len(stale)], "iv": 3, "dt": 2000})
		if res.StatusCode != http.StatusForbidden || out["error"] != "stale_challenge" {
			t.Fatalf("sum %d under no valid ct: %d %v, want 403 stale_challenge", i+1, res.StatusCode, out)
		}
	}
	// The budget is whole: every answer it holds is still the address's.
	for i := 0; i < limit; i++ {
		_, out := postMath(t, h, ip, map[string]any{"answer": -1, "token": "t", "ct": agedCT("test-base", ip), "iv": 3, "dt": 2000})
		if out["error"] == "rate_limit" {
			t.Fatalf("answer %d under a page's own ct, after %d refused ones, met the budget's end", i+1, limit)
		}
	}
	if _, out := postMath(t, h, ip, map[string]any{"answer": -1, "token": "t", "ct": agedCT("test-base", ip), "iv": 3, "dt": 2000}); out["error"] != "rate_limit" {
		t.Fatalf("the answer past the budget: %v, want rate_limit", out)
	}
}

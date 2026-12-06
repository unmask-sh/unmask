package handlers

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A refusal takes no budget, so the refusals' table is kept only under
// beacon tokens the daemon issued: refused answers under made-up tokens,
// as many as a client posts, leave it empty.
func TestVerifyRefusalsKeepOnlyIssuedTokens(t *testing.T) {
	h := newTestHandler(t)
	for i := 0; i < 50; i++ {
		req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify",
			strings.NewReader(fmt.Sprintf(`{"token":"t","ct":"stale","answer":"3","bt":"made-up-%d"}`, i)))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Real-IP", "203.0.113.70")
		rr := httptest.NewRecorder()
		h.VerifyJSON(rr, req)
		if rr.Code != http.StatusForbidden {
			t.Fatalf("verify %d: %d %s, want a 403 refusal", i, rr.Code, rr.Body.String())
		}
	}
	h.verifyRefusals.mu.Lock()
	n := len(h.verifyRefusals.m)
	h.verifyRefusals.mu.Unlock()
	if n != 0 {
		t.Errorf("%d refusals kept under tokens the daemon never issued, want 0", n)
	}
}

// The sweep of expired entries runs when a new key lands, not on every put
// of a key already held: that put leaves the size where it was, and at a
// multiple of 256 walked the whole table each time.
func TestBTStashSweepsOnlyForANewKey(t *testing.T) {
	now := time.Now()
	var s btStash[string]
	s.m = map[string]btEntry[string]{}
	for i := 0; i < 255; i++ {
		s.m[fmt.Sprintf("old-%d", i)] = btEntry[string]{v: "x", at: now.Add(-2 * beaconTokenTTL)}
	}
	s.m["held"] = btEntry[string]{v: "x", at: now}
	s.put("held", "y", now)
	if len(s.m) != 256 {
		t.Errorf("a put of a held key at 256 entries left %d, want 256 (no sweep)", len(s.m))
	}
	s.put("new", "y", now)
	if len(s.m) != 2 {
		t.Errorf("a new key at 256 entries left %d, want 2 (expired swept)", len(s.m))
	}
}

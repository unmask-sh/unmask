package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
)

// obBeacon sends the page's beacon of phase from ip under bt, as the page
// does, and wants it taken.
func obBeacon(t *testing.T, h *Handler, ip, phase, bt string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/debug",
		strings.NewReader(`{"phase":"`+phase+`","flags":0,"reload_count":0,"orig_path":"/a","verify_refused":1,"pass_verified":1,"bt":"`+bt+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", ip)
	rr := httptest.NewRecorder()
	h.DebugBeacon(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("beacon %s from %s: %d %s", phase, ip, rr.Code, rr.Body.String())
	}
}

// obVerifyRefused has ip's /api/verify refuse an answer under bt: a stale
// page's proof-of-load token, the shape of a challenge loop.
func obVerifyRefused(t *testing.T, h *Handler, ip, bt string) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/verify",
		strings.NewReader(`{"token":"t","ct":"stale","answer":"3","bt":"`+bt+`"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", ip)
	rr := httptest.NewRecorder()
	h.VerifyJSON(rr, req)
	if rr.Code != http.StatusForbidden {
		t.Fatalf("verify from %s: %d %s, want a 403 refusal", ip, rr.Code, rr.Body.String())
	}
}

func obStuck(t *testing.T, h *Handler) events.StuckReport {
	t.Helper()
	r, err := events.StuckVisitors(context.Background(), h.DB, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The breaker's inputs are the daemon's own.  Addresses that hold a beacon
// token and never called /api/verify send "verify failed" beacons, and the
// page's word that a pass happened comes with no cookie behind it: neither
// makes anyone stuck, and the breaker stays shut.  Before, each such beacon
// was a stuck visitor, and a handful of addresses opened the breaker -- a
// false alarm, or with auto_passthrough the challenge stopped for everyone.
func TestOverBlockIgnoresBeaconsTheDaemonDidNotSee(t *testing.T) {
	h := newTestHandler(t)
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	for i := 1; i <= 8; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		obBeacon(t, h, ip, "load", bt)
		obBeacon(t, h, ip, "verify_ng", bt)
	}
	// A pass beacon no cookie stands behind, then the page asked for again:
	// any client asking twice.
	for i := 20; i <= 27; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		obBeacon(t, h, ip, "load", bt)
		obBeacon(t, h, ip, "bv_pow_only", bt)
		obEvent(t, h, ip, "serve", "/a", "none", time.Now().UTC().Add(time.Second))
	}
	r := obStuck(t, h)
	if r.Stuck != 0 || r.VerifyFailed != 0 || r.Rechallenged != 0 || r.Passed != 0 {
		t.Errorf("made-up beacons counted: stuck %d (verify failed %d, re-challenged %d), passed %d; want all 0: %+v",
			r.Stuck, r.VerifyFailed, r.Rechallenged, r.Passed, r.Examples)
	}
	h.checkOverBlock(context.Background(), true)
	if h.overBlockTripped.Load() {
		t.Error("the breaker opened on beacons the daemon never saw")
	}
	// The page's claim to the daemon's marks did not reach the rows.
	var n int
	if err := h.DB.QueryRow(`SELECT COUNT(*) FROM unmask_event WHERE payload_json LIKE '%verify_refused%' OR payload_json LIKE '%pass_verified%'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d rows carry a mark the page claimed", n)
	}
}

// What the breaker exists for still opens it: visitors whose answers the
// daemon's verify refuses.  Their verify_ng beacons carry the daemon's mark,
// and three of three stuck opens the breaker.  The mark is the refused
// address's: the same beacon token sent from another address carries none.
func TestOverBlockCountsTheVerifysOwnRefusals(t *testing.T) {
	h := newTestHandler(t)
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("198.51.100.%d", i)
		bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
		obBeacon(t, h, ip, "load", bt)
		obVerifyRefused(t, h, ip, bt)
		obBeacon(t, h, ip, "verify_ng", bt)
		// The token of a refusal, beaconed from elsewhere: not this one's.
		obBeacon(t, h, fmt.Sprintf("192.0.2.%d", 100+i), "verify_ng", bt)
	}
	r := obStuck(t, h)
	if r.Stuck != 3 || r.VerifyFailed != 3 || r.Loaders != 3 {
		t.Fatalf("stuck %d (verify failed %d) of %d loaders, want 3 (3) of 3: %+v", r.Stuck, r.VerifyFailed, r.Loaders, r.Examples)
	}
	h.checkOverBlock(context.Background(), true)
	if !h.overBlockTripped.Load() {
		t.Error("the breaker did not open on three visitors of three the verify refused")
	}
}

// An IPv6 client is one visitor per /64, refused or not: the addresses of
// one /64 that each had their verify refused are one stuck visitor, and
// their loads one visitor that ran the challenge.
func TestOverBlockCountsAnIPv6ClientAsItsPrefix(t *testing.T) {
	h := newTestHandler(t)
	for i := 1; i <= 10; i++ {
		ip := fmt.Sprintf("2001:db8:5:6::%x", i)
		bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
		obBeacon(t, h, ip, "load", bt)
		obVerifyRefused(t, h, ip, bt)
		obBeacon(t, h, ip, "verify_ng", bt)
	}
	r := obStuck(t, h)
	if r.Stuck != 1 || r.Loaders != 1 || len(r.Examples) != 1 || r.Examples[0].IP != "2001:db8:5:6::/64" || r.Examples[0].VerifyFailed != 10 {
		t.Errorf("ten addresses of one /64: stuck %d of %d loaders, examples %+v; want 1 of 1, 2001:db8:5:6::/64 with 10 failures",
			r.Stuck, r.Loaders, r.Examples)
	}
	h.checkOverBlock(context.Background(), true)
	if h.overBlockTripped.Load() {
		t.Error("the breaker opened on one /64")
	}
}

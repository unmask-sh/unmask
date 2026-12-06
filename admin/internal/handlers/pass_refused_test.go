package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/cookies"
	"github.com/unmask-sh/unmask/admin/internal/events"
)

// refusedBeacon sends a pass beacon from ip, with bv as its _bv when given,
// whose body claims every mark the daemon writes.
func refusedBeacon(t *testing.T, h *Handler, ip, host, phase, bv string) {
	t.Helper()
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	r := httptest.NewRequest(http.MethodPost, "https://"+host+"/unmask/api/debug",
		strings.NewReader(`{"phase":"`+phase+`","flags":0,"reload_count":0,"orig_path":"/a","pass_verified":1,"pass_refused":1,"bt":"`+bt+`"}`))
	r.Host = host
	r.Header.Set("X-Real-IP", ip)
	r.Header.Set("Content-Type", "application/json")
	if bv != "" {
		r.AddCookie(&http.Cookie{Name: "_bv", Value: bv})
	}
	rr := httptest.NewRecorder()
	h.DebugBeacon(rr, r)
	if rr.Code != http.StatusOK {
		t.Fatalf("%s beacon from %s: %d %s", phase, ip, rr.Code, rr.Body.String())
	}
}

// foreignPass is a signed pass bound to key: to any other address, a cookie
// of which no entry verifies.  (A proof-of-work entry is not used: at the
// tests' low difficulty a proof for one seed now and then also solves
// another.)
func foreignPass(h *Handler, key, host string) string {
	return cookies.IssueValueH(h.sigHash(), h.cfg().Secret.BVSecret, key, host, "captcha")
}

// passPayloadOf is the payload of ip's pass row.
func passPayloadOf(t *testing.T, h *Handler, ip string) string {
	t.Helper()
	var p string
	if err := h.DB.QueryRow(`SELECT COALESCE(payload_json, '') FROM unmask_event WHERE phase = 'bv_pow_only' AND ip_address = ?`,
		events.PackIP(ip)).Scan(&p); err != nil {
		t.Fatalf("pass row of %s: %v", ip, err)
	}
	return p
}

// The pass beacon's own request is the daemon's evidence: a _bv that
// verifies is a pass it vouches for; a _bv of which no entry verifies is a
// pass it would not honour itself, written as pass_refused; no _bv at all is
// nothing it saw.  The page's claim to either mark is dropped.
func TestPassBeaconMarksAPassTheDaemonRefuses(t *testing.T) {
	h := passTraceHandler(t)
	const host = "example.com"
	secret := h.cfg().Secret.BVSecret
	// Solved for another address: what a web server that does not look
	// through the proxy in front of it hands every other proxy address.
	refusedBeacon(t, h, "198.51.100.61", host, "bv_pow_only", foreignPass(h, "198.51.100.200", host))
	refusedBeacon(t, h, "198.51.100.62", host, "bv_pow_only", "")
	refusedBeacon(t, h, "198.51.100.63", host, "bv_pow_only", powPass(t, secret, "198.51.100.63", host))
	for _, c := range []struct {
		ip                string
		verified, refused bool
	}{
		{"198.51.100.61", false, true},
		{"198.51.100.62", false, false},
		{"198.51.100.63", true, false},
	} {
		p := passPayloadOf(t, h, c.ip)
		if strings.Contains(p, `"pass_verified":1`) != c.verified || strings.Contains(p, `"pass_refused":1`) != c.refused {
			t.Errorf("%s: payload %s, want pass_verified=%v pass_refused=%v", c.ip, p, c.verified, c.refused)
		}
	}
}

// obRefusedLoop: four addresses each load the page, report a pass carrying
// the given _bv maker's cookie, and are served the same page a second later.
func obRefusedLoop(t *testing.T, h *Handler, bv func(ip string) string) {
	t.Helper()
	const host = "example.com"
	for i := 1; i <= 4; i++ {
		ip := fmt.Sprintf("198.51.100.%d", 70+i)
		refusedBeacon(t, h, ip, host, "load", "")
		refusedBeacon(t, h, ip, host, "bv_pow_only", bv(ip))
		var site string
		if err := h.DB.QueryRow(`SELECT site FROM unmask_event WHERE phase = 'bv_pow_only' AND ip_address = ?`, events.PackIP(ip)).Scan(&site); err != nil {
			t.Fatal(err)
		}
		if err := events.Insert(context.Background(), h.DB, &events.Event{IPPacked: events.PackIP(ip), Site: site, Phase: "serve",
			UserAgent: "Mozilla/5.0 Chrome/126", Payload: map[string]any{"orig_path": "/a", "force_reason": "none"},
			OccurredAt: time.Now().UTC().Add(time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
}

// A proof-of-work-only site whose passes the daemon itself refuses -- every
// visitor's cookie verifies for nothing, and the page is served again -- is
// the loop the breaker exists for, with no /api/verify in it to refuse an
// answer.  It opens the breaker.  The same run with no cookie on the pass
// beacons is nothing the daemon saw, and leaves it shut.
func TestOverBlockSeesAPassTheDaemonRefuses(t *testing.T) {
	h := passTraceHandler(t)
	obRefusedLoop(t, h, func(string) string { return foreignPass(h, "203.0.113.250", "example.com") })
	r := obStuck(t, h)
	if r.Stuck != 4 || r.Rechallenged != 4 || r.Passed != 0 {
		t.Fatalf("refused passes then the page again: stuck %d (re-challenged %d), passed %d; want 4 (4), 0: %+v",
			r.Stuck, r.Rechallenged, r.Passed, r.Examples)
	}
	h.checkOverBlock(context.Background(), true)
	if !h.overBlockTripped.Load() {
		t.Error("the breaker did not open on four visitors whose pass the daemon refused")
	}

	h2 := passTraceHandler(t)
	obRefusedLoop(t, h2, func(string) string { return "" })
	if r := obStuck(t, h2); r.Stuck != 0 {
		t.Errorf("pass beacons with no cookie: stuck %d, want 0: %+v", r.Stuck, r.Examples)
	}
	h2.checkOverBlock(context.Background(), true)
	if h2.overBlockTripped.Load() {
		t.Error("the breaker opened on pass beacons that carried no cookie")
	}
}

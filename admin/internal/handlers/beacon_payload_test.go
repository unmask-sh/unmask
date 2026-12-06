package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// postBeacon sends body to DebugBeacon from one address and returns the
// status code.
func postBeacon(t *testing.T, h *Handler, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/unmask/api/debug", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Real-IP", "198.51.100.23")
	rr := httptest.NewRecorder()
	h.DebugBeacon(rr, req)
	return rr.Code
}

// lastBeaconPayload is the stored payload of the newest event, decoded.
func lastBeaconPayload(t *testing.T, h *Handler) map[string]any {
	t.Helper()
	var raw string
	if err := h.DB.QueryRowContext(context.Background(),
		`SELECT COALESCE(payload_json, '') FROM unmask_event ORDER BY id DESC LIMIT 1`).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatalf("stored payload %q: %v", raw, err)
	}
	return m
}

// deny, deny_rule and rl are what the serve paths write on a request the
// daemon refused or rate-limited.  A beacon is the page's JSON: the live
// counter read the marks as a refusal under the client's reason, and the
// hunt showed the client's deny_rule as the rule of the row.  They go, the
// way the daemon's other marks do.
func TestBeaconDropsTheDaemonsRefusalMarks(t *testing.T) {
	h := newTestHandler(t)
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	body := `{"phase":"load","bt":"` + bt + `","deny":1,"deny_rule":"made_up_rule","rl":1,"force_reason":"asn_deny","screen_w":1280}`
	if code := postBeacon(t, h, body); code != http.StatusOK {
		t.Fatalf("beacon: %d, want 200", code)
	}
	p := lastBeaconPayload(t, h)
	for _, k := range []string{"deny", "deny_rule", "rl"} {
		if v, ok := p[k]; ok {
			t.Errorf("stored payload keeps the client's %s = %v", k, v)
		}
	}
	if p["screen_w"] != float64(1280) {
		t.Errorf("the page's own fields are kept: screen_w = %v", p["screen_w"])
	}
}

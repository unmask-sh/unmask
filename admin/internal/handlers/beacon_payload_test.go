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

// A beacon's body becomes the event's payload, and Go's decoder reads JSON
// nested far deeper than the databases' JSON functions do: a row nested past
// them made every statistics query reading payload_json in SQL fail.  A body
// nested deeper than maxBeaconDepth is answered as unparsable and writes
// nothing; the page's own shape, and one exactly at the limit, are stored.
func TestBeaconRefusesJSONNestedDeeperThanThePageSends(t *testing.T) {
	h := newTestHandler(t)
	bt := issueBeaconToken(h.cfg().Secret.CaptchaSecretBase)
	// nested builds a beacon whose deepest value sits depth levels down,
	// the body's own object counting as one; brackets inside a string do
	// not count.
	nested := func(depth int) string {
		inner := strings.Repeat("[", depth-1) + `"]]]{{{[\"x"` + strings.Repeat("]", depth-1)
		return `{"phase":"error","bt":"` + bt + `","note":"[[[[[[[[[[","x":` + inner + `}`
	}
	count := func() int {
		var n int
		if err := h.DB.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM unmask_event`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	if code := postBeacon(t, h, nested(maxBeaconDepth+1)); code != http.StatusBadRequest {
		t.Errorf("a beacon nested %d levels: %d, want 400", maxBeaconDepth+1, code)
	}
	if n := count(); n != 0 {
		t.Fatalf("%d rows were written for a beacon nested past the limit", n)
	}

	stored := []string{
		nested(maxBeaconDepth),
		`{"phase":"load","bt":"` + bt + `","languages":["en-US","en"],"screen_w":1280,"nav_webdriver":false,"connection_type":null}`,
		`{"phase":"error","bt":"` + bt + `","kind":"js_exception","detail":{"message":"x is not defined","line":12,"col":3}}`,
	}
	for i, body := range stored {
		if code := postBeacon(t, h, body); code != http.StatusOK {
			t.Errorf("beacon %d: %d, want 200", i, code)
		}
	}
	if n := count(); n != len(stored) {
		t.Errorf("%d rows stored, want %d", n, len(stored))
	}
}

func TestJSONNestsDeeper(t *testing.T) {
	for _, tc := range []struct {
		in   string
		max  int
		want bool
	}{
		{`{}`, 1, false},
		{`{"a":{}}`, 1, true},
		{`[[1],[2],{"a":3}]`, 2, false},
		{`{"s":"{{{{\"[[[["}`, 1, false},
		{`{"s":"\\","a":[1]}`, 1, true},
		{`"[[["`, 0, false},
	} {
		if got := jsonNestsDeeper([]byte(tc.in), tc.max); got != tc.want {
			t.Errorf("jsonNestsDeeper(%s, %d) = %v, want %v", tc.in, tc.max, got, tc.want)
		}
	}
}

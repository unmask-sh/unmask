package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A request refused by a hard limit ("deny") is recorded with the address it
// asked for, as the challenge a zone serves instead is: the hunt log's URL
// column was blank for it, and the rate-limit card's ranking by path left it
// out.
func TestAHardLimitsRecordSaysWhatWasAskedFor(t *testing.T) {
	h := newTestHandler(t)
	s := *h.cfg()
	s.RateLimit.Zones = []settings.RateZone{
		{Name: "api", RequestsPerMin: 30, Burst: 5, PathPatterns: []string{"^/api/"}, ChallengeMode: settings.RateChallengeDeny},
		{Name: "list", RequestsPerMin: 30, Burst: 5, PathPatterns: []string{"^/list/"}, ChallengeMode: settings.RateChallengePoWOnly},
	}
	h.SetSettings(s)
	for i, page := range []string{"/api/list?page=3", "/list/a?page=3"} {
		ip := []string{"203.0.113.7", "203.0.113.8"}[i]
		r := httptest.NewRequest(http.MethodGet, "http://shop.example.com/unmask/_rl"+page, nil)
		r.Header.Set("X-Original-Host", "shop.example.com")
		r.Header.Set("X-Original-URI", page)
		r.Header.Set("X-Real-IP", ip)
		r.Header.Set("Accept", "text/html")
		r.Header.Set("Sec-Fetch-Dest", "document")
		r.Header.Set("User-Agent", pageTestUA)
		w := httptest.NewRecorder()
		h.ServeChallengeOrJSON(w, r)
		var payload map[string]any
		waitFor(t, "the record", 5*time.Second, func() bool {
			var raw string
			err := h.DB.QueryRowContext(context.Background(), `SELECT payload_json FROM unmask_event WHERE phase = 'serve' AND ip_address = ?`, events.PackIP(ip)).Scan(&raw)
			return err == nil && json.Unmarshal([]byte(raw), &payload) == nil
		})
		if payload["orig_path"] != page {
			t.Errorf("%s (status %d): recorded with the address %v", page, w.Code, payload["orig_path"])
		}
	}
}

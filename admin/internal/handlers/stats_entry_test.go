package handlers

import (
	"bytes"
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The statistics page of /admin/stats/ shows the site the picker names.  The
// sites that were seen are counted for the list behind ?list=1 alone: until
// the first hourly aggregate that is a scan of the events, seconds of it on a
// large table, which every opening of the page used to wait for.
func TestStatsPageDoesNotCountTheSitesItDoesNotList(t *testing.T) {
	h := newTestHandler(t)
	// No event table: whatever counts the sites fails, and says so in the log.
	if _, err := h.DB.ExecContext(context.Background(), `ALTER TABLE unmask_event RENAME TO unmask_event_away`); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&out)
	t.Cleanup(func() { log.SetOutput(prev) })
	open := func(query string) int {
		out.Reset()
		rr := httptest.NewRecorder()
		h.AdminSiteList(rr, asRole(jaRequest(http.MethodGet, "/unmask/admin/stats/"+query, nil), "admin"))
		return rr.Code
	}
	if code := open("?list=1"); code != http.StatusInternalServerError || !strings.Contains(out.String(), "sites: ") {
		t.Fatalf("the list without its table: status %d, log %q", code, out.String())
	}
	if code := open(""); code != http.StatusOK || strings.Contains(out.String(), "sites: ") {
		t.Errorf("the page: status %d; it counted the sites:\n%s", code, out.String())
	}
}

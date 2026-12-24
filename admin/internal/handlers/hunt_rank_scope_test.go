package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/events"
	"github.com/unmask-sh/unmask/admin/internal/i18n"
	"github.com/unmask-sh/unmask/admin/internal/ipgeo"
)

// huntScopeHandler has two sites on two hosts, one client on each, told apart
// by the address, the fingerprint, the name and the network they come from.
func huntScopeHandler(t *testing.T) *Handler {
	t.Helper()
	t.Setenv("UNMASK_TEST_GEO_OVERRIDE", "192.0.2.11:JP:64511,192.0.2.12:JP:64512,192.0.2.21:JP:64521,192.0.2.22:JP:64522")
	h := newTestHandler(t)
	h.IPGeo = ipgeo.Open("", "")
	cur := h.snapshotSettings()
	cur.Server.BasePath = "/unmask"
	h.SetSettings(cur)
	for _, c := range []struct{ n, site, host string }{
		{"11", "a.example", "web1"}, {"12", "a.example", "web2"},
		{"21", "b.example", "web1"}, {"22", "b.example", "web2"},
	} {
		if err := events.Insert(context.Background(), h.DB, &events.Event{
			Site: c.site, Host: c.host, IPPacked: events.PackIP("192.0.2." + c.n), UserAgent: "client-" + c.n + "/1",
			JA4: "t13d0000" + c.n, Phase: "serve", Payload: map[string]any{"force_reason": "ja4_bot"},
			OccurredAt: time.Now().UTC().Add(-time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}
	return h
}

func huntPage(t *testing.T, h *Handler, query string) string {
	t.Helper()
	rr := httptest.NewRecorder()
	h.AdminHuntIndex(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/hunt/?range=1h"+query, nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("%s: status %d", query, rr.Code)
	}
	return rr.Body.String()
}

// The tables at the top of the bot hunt carry ban buttons.  With a site or a
// host picked they are that site's and that host's top entries, like the log
// under them, not every site's.
func TestHuntRankingsFollowThePick(t *testing.T) {
	h := huntScopeHandler(t)
	all := []string{"11", "12", "21", "22"}
	for query, want := range map[string]string{
		"":                           "11 12 21 22",
		"&site=a.example":            "11 12",
		"&host=web1":                 "11 21",
		"&site=b.example&host=web2":  "22",
		"&site=a.example&asof=%ASOF": "11 12", // page 2 of a session, from the kept tables
		"&site=b.example&asof=%ASOF": "21 22", // the same session with the other site picked
	} {
		if strings.Contains(query, "%ASOF") {
			query = strings.ReplaceAll(query, "%ASOF", "4") // the id of the last event
			huntPage(t, h, query)
		}
		body := huntPage(t, h, query)
		for _, n := range all {
			// An address, a fingerprint, a name and a network each: one of
			// them left anywhere on the page is another site's client.
			for what, s := range map[string]string{
				"address": "192.0.2." + n, "fingerprint": "t13d0000" + n, "name": "client-" + n + "/1", "network": "645" + n,
			} {
				if got, listed := strings.Contains(body, s), strings.Contains(want, n); got != listed {
					t.Errorf("%q: the %s of client %s is on the page: %v, want %v", query, what, n, got, listed)
				}
			}
		}
	}
}

// A search hides the tables: they rank the whole window, and the log under
// them is the search's.  A reason is a search like any other.  And a page
// that will not show them does not wait for them.
func TestHuntSearchNeitherShowsNorReadsTheRankings(t *testing.T) {
	h := huntScopeHandler(t)
	heading := i18n.T("en", "hunt.rank.ip_h")
	if !strings.Contains(huntPage(t, h, ""), heading) {
		t.Fatal("the page without a search has no rankings")
	}
	for _, query := range []string{
		"&ip=192.0.2.11", "&ja4=t13d000011", "&ua=client-11", "&ref=0123456789abcdef", "&phase=serve", "&force_reason=ja4_bot", "&asn=64511",
	} {
		h.huntRank = huntRankCache{}
		if strings.Contains(huntPage(t, h, query), heading) {
			t.Errorf("%q: the rankings of the whole window stand above the search's log", query)
		}
		for key, e := range h.huntRank.entries {
			if e.set.ip != nil {
				t.Errorf("%q: the page read the rankings it hides (%s)", query, key)
			}
		}
	}
}

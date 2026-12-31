package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// The shared-ban list asks the hub which of an entry's rows this install
// wrote.  The entry goes on with the question, and nothing else the browser
// sent does; the token goes to the hub the install registered with, whichever
// one the entries themselves are read from.
func TestTheHubIsAskedAboutOneEntry(t *testing.T) {
	var asked []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		_, _ = w.Write([]byte(`{"hn":"an-otter"}`))
	}))
	t.Cleanup(hub.Close)
	h := installedHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.CommunityBans.RegisterURL, s.CommunityBans.Token = hub.URL+"/api/feed/register", "not-a-real-one"
		s.CommunityBans.AggregateURL = "http://127.0.0.1:9/aggregate"
	})
	for query, want := range map[string]string{
		"":                                 "",
		"?ip=203.0.113.9":                  "?ip=203.0.113.9",
		"?ip=&ja4=" + aJA4:                 "?ja4=" + aJA4,
		"?ja4=" + aJA4 + "&ip=2001:db8::9": "?ip=2001%3Adb8%3A%3A9&ja4=" + aJA4,
		"?ip=203.0.113.9&token=mine":       "?ip=203.0.113.9",
	} {
		asked = nil
		rr := httptest.NewRecorder()
		h.AdminCommunityBansMySubmissions(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/api/community-bans/me/submissions"+query, nil))
		if rr.Code != http.StatusOK || rr.Body.String() != `{"hn":"an-otter"}` {
			t.Errorf("%q: %d %s", query, rr.Code, rr.Body)
		}
		if want := "GET /api/feed/me/submissions" + want + " Bearer not-a-real-one"; len(asked) != 1 || asked[0] != want {
			t.Errorf("%q: the hub was asked %q, want %q", query, asked, want)
		}
	}
}

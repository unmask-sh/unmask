package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

const aJA4 = "t13d1516h2_8daaf6152771_b0da82dd1658"

// Opening an entry of the shared-ban list asks the hub two things about it,
// what is under the entry and which of that is this install's.  Both ask about
// an address, a fingerprint or both, in the spelling of the list.  Anything
// else is answered here, and the hub hears nothing of it.
func TestTheHubIsAskedAboutAnAddressOrAFingerprint(t *testing.T) {
	var asked []string
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.RequestURI())
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(hub.Close)
	h := installedHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.CommunityBans.RegisterURL, s.CommunityBans.Token = hub.URL+"/api/feed/register", "not-a-real-one"
		s.CommunityBans.AggregateURL = hub.URL + "/api/feed/aggregate"
	})
	for _, to := range []struct {
		path string
		ask  http.HandlerFunc
	}{
		{"/api/feed/aggregate", h.AdminCommunityBansDetail},
		{"/api/feed/me/submissions", h.AdminCommunityBansMySubmissions},
	} {
		for _, c := range []struct {
			ip, ja4 string
			refused string
		}{
			{ip: "203.0.113.9"},
			{ip: "2001:DB8::9"},
			{ja4: aJA4},
			{ip: "2001:db8::9", ja4: aJA4},
			{ip: "203.0.113.9' OR '1'='1", refused: "invalid ip"},
			{ip: "203.0.113.9&debug=1", refused: "invalid ip"},
			{ip: "203.0.113.0/24", refused: "invalid ip"},
			{ip: "fe80::1%eth0", refused: "invalid ip"},
			{ip: "example.com", refused: "invalid ip"},
			{ip: "example.com", ja4: aJA4, refused: "invalid ip"},
			{ja4: "' UNION SELECT 1--", refused: "invalid ja4"},
			{ja4: "{{7*7}}", refused: "invalid ja4"},
			{ja4: aJA4 + aJA4, refused: "invalid ja4"},
			{ip: "203.0.113.9", ja4: "<b>", refused: "invalid ja4"},
		} {
			q := url.Values{}
			if c.ip != "" {
				q.Set("ip", c.ip)
			}
			if c.ja4 != "" {
				q.Set("ja4", c.ja4)
			}
			asked = nil
			rr := httptest.NewRecorder()
			to.ask(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/api/community-bans/x?"+q.Encode(), nil))
			if c.refused != "" {
				if rr.Code != http.StatusBadRequest || rr.Body.String() != c.refused+"\n" || len(asked) != 0 {
					t.Errorf("%s of ip %q, ja4 %q: %d %q, and the hub was asked %q; want 400 %q and a hub that heard nothing",
						to.path, c.ip, c.ja4, rr.Code, rr.Body, asked, c.refused)
				}
				continue
			}
			if want := to.path + "?" + q.Encode(); rr.Code != http.StatusOK || len(asked) != 1 || asked[0] != want {
				t.Errorf("%s of ip %q, ja4 %q: %d %q, and the hub was asked %q, want %q",
					to.path, c.ip, c.ja4, rr.Code, rr.Body, asked, want)
			}
		}
	}

	// The panel is about one entry; the list of what this install sent is not.
	rr := httptest.NewRecorder()
	h.AdminCommunityBansDetail(rr, httptest.NewRequest(http.MethodGet, "/unmask/admin/api/community-bans/detail", nil))
	if rr.Code != http.StatusBadRequest {
		t.Errorf("the panel of no entry: %d %s", rr.Code, rr.Body)
	}
}

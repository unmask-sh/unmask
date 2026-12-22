package communitybans

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// A ban from the hunt's JA4 ranking is on the fingerprint alone, and so is
// the report of it when the operator shares it.  The hub takes one; it was
// refused here, for having no address, with nothing on the page.
func TestAFingerprintAloneIsReported(t *testing.T) {
	var got []SubmitRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req SubmitRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Errorf("the report is not JSON: %v", err)
		}
		got = append(got, req)
	}))
	defer srv.Close()
	var cur settings.Settings
	cur.CommunityBans.SubmitEnabled = true
	cur.CommunityBans.TermsAcceptedAt = 1
	cur.CommunityBans.TermsAcceptedVersion = settings.CurrentCommunityBansTermsVersion
	cur.CommunityBans.Token = "t"
	cur.CommunityBans.SubmitURL = srv.URL
	c := &Client{UserAgent: "unmask-test", SettingsGetter: func() settings.Settings { return cur }}

	if err := c.Submit(t.Context(), SubmitRequest{JA4: " " + botJA4 + " ", BanSource: "manual"}); err != nil {
		t.Errorf("a fingerprint alone: %v", err)
	}
	if len(got) != 1 || got[0].JA4 != botJA4 || got[0].IP != "" {
		t.Errorf("the hub received %+v, want the one fingerprint", got)
	}
	if err := c.Submit(t.Context(), SubmitRequest{IP: " ", Reason: "neither"}); err == nil || len(got) != 1 {
		t.Errorf("a report of nothing: error %v, %d reports at the hub", err, len(got))
	}
}

package handlers

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/settings"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// The removal requests page listed the shared parts of the bar by hand, and
// went without the ones added since: its times stayed unix seconds, and the
// buttons of the update notice were refused for want of the token.  Its two
// answers go to the hub and cannot be taken back: they ask, by the request's
// name.
func TestTheRemovalRequestsPageHasWhatEveryPageHas(t *testing.T) {
	hub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"rows":[{"id":7,"target_kind":"ip","target":"203.0.113.9","status":"pending","created_at":1766370000}]}`))
	}))
	t.Cleanup(hub.Close)
	token := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(token, []byte("not-a-real-one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := navHandler(t)
	h.updateSettingsInMemory(func(s *settings.Settings) {
		s.CommunityBans.OperatorEndpoint, s.CommunityBans.OperatorTokenFile = hub.URL, token
	})
	page := renderAs(t, h.AdminRemovalRequestsIndex, "/unmask/admin/community-bans/removals", user.RoleAdmin, "en")
	for what, once := range map[string]string{
		"what writes the times":               "window.unmaskFmtTimes =",
		"the token on what the notices send":  "var HEADER = 'X-CSRF-Token'",
		"the question before a button's work": "window.unmaskDialog =",
		"the question of the first answer":    `data-confirm="Marks the removal request for 203.0.113.9 as done.`,
		"the question of the second":          `data-confirm="Rejects the removal request for 203.0.113.9.`,
	} {
		if n := strings.Count(page, once); n != 1 {
			t.Errorf("%s is on the page %d times, want once (%s)", what, n, once)
		}
	}
}

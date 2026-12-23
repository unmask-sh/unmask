package handlers

import (
	"strings"
	"testing"

	"github.com/unmask-sh/unmask/admin/internal/ban"
	"github.com/unmask-sh/unmask/admin/internal/user"
)

// Lifting a ban takes nothing back from the hub, and the question says so --
// where the site has a name there, and of a ban an operator placed.
func TestTheLiftSaysTheReportStays(t *testing.T) {
	h := bansPageHandler(t)
	h.BanMgr.Add("203.0.113.90", "t13d230900_bfd000000000_000000000000")
	if err := h.BanMgr.AddManualWithScope(t.Context(), "203.0.113.91", "", ban.ScopeIPOnly, "x", "op", "deny", 0); err != nil {
		t.Fatal(err)
	}
	said := func() int {
		return strings.Count(renderAs(t, h.AdminBansIndex, "/unmask/admin/bans/", user.RoleAdmin, "en"), "the report stays")
	}
	if n := said(); n != 0 {
		t.Errorf("a site that never joined the shared bans is told of its reports %d times", n)
	}
	s := *h.cfg()
	s.CommunityBans.HN = "a-site"
	h.SetSettings(s)
	if n := said(); n != 1 {
		t.Errorf("the lift says that the report stays %d times, want once: of the operator's ban", n)
	}
}

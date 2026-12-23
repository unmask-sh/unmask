package handlers

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// "One TLS fingerprint spread across many addresses" is one of the signals of
// the ban candidates, and the list leaves out what is banned already.  A ban on
// an address and a fingerprint -- what a trap places -- is no ban on the
// fingerprint: the others who show it go on, and the herd is what the list is
// for.  One of its addresses in a trap took it off the list for a day.
func TestATrapsBanLeavesTheFingerprintACandidate(t *testing.T) {
	const herd, tool, noted = "t13d1516h2_8daaf6152771_02713d6af862", "t13d1517h2_8daaf6152772_02713d6af863", "t13d1518h2_8daaf6152773_02713d6af864"
	h := installedHandler(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), 24*time.Hour)
	h.BanMgr.Add("203.0.113.50", herd) // one address of the herd, in a trap
	for _, b := range []struct{ ip, ja4, scope string }{
		{"", tool, ban.ScopeJA4Only},
		{"203.0.113.60", noted, ban.ScopeIPOnly},           // the fingerprint is a note beside the address
		{"203.0.113.61", tool + "x", ban.ScopeJA4Only},     // the address is
		{"2001:db8:1:2::/64", "", ban.ScopeIPOnly},         // a visitor's network
		{"203.0.113.62", "t13d1519h2_a_b", ban.ScopeIPJA4}, // the pair
	} {
		if err := h.BanMgr.AddManualWithScope(t.Context(), b.ip, b.ja4, b.scope, "x", "op", "deny", 0); err != nil {
			t.Fatal(err)
		}
	}
	excl, err := h.advisorExclusions(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for ja4, want := range map[string]bool{herd: false, tool: true, noted: false, tool + "x": true, "t13d1519h2_a_b": false} {
		if excl.BannedJA4s[ja4] != want {
			t.Errorf("%s taken for a banned fingerprint: %v, want %v", ja4, excl.BannedJA4s[ja4], want)
		}
	}
	for ip, want := range map[string]bool{"203.0.113.50": true, "203.0.113.60": true, "203.0.113.61": false, "203.0.113.62": true, "2001:db8:1:2::9": true, "203.0.113.63": false} {
		if excl.IPBanned(ip) != want {
			t.Errorf("%s taken for a banned address: %v, want %v", ip, excl.IPBanned(ip), want)
		}
	}
}

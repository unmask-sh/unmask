package ban

import (
	"context"
	"testing"
)

// AutoBanRefused answers the questions an automatic ban asks before it is
// placed, without placing one: the bypass list, a CDN's shared address, a
// relay's shared exit, a proxy's own address.
func TestAutoBanRefusedNamesWhyNoBanGoesOnAnAddress(t *testing.T) {
	m := New(nil, "", 0)
	m.SetWhitelist(func(ip string) bool { return ip == "198.51.100.1" })
	m.SetEgress(func(ip string) (string, bool) {
		if ip == "198.51.100.2" {
			return "ExampleCDN", true
		}
		return "", false
	})
	m.SetSharedExit(func(ip string) (string, bool) {
		if ip == "198.51.100.3" {
			return "Example Relay", true
		}
		return "", false
	})
	m.SetTrustedProxy(func(ip string) bool { return ip == "198.51.100.5" })
	m.SetSpared(func(ip string) bool { return ip == "198.51.100.6" || ip == "198.51.100.1" })
	const ja4 = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
	for _, c := range []struct{ ip, ja4, want string }{
		{"198.51.100.1", "", RefusedBypass},
		{"198.51.100.2", "", RefusedEgress + ":ExampleCDN"},
		{"198.51.100.3", "", RefusedRelay + ":Example Relay"},
		{"198.51.100.4", "", ""},
		{"198.51.100.5", ja4, RefusedProxy},
		{"198.51.100.6", ja4, RefusedCrawler},
		{"127.0.0.1", ja4, RefusedProxy},
		{"::1", ja4, RefusedProxy},
		{"10.1.2.3", "", RefusedProxy},
		{"10.1.2.3", ja4, ""},
		{"", "", ""},
	} {
		if got := m.AutoBanRefused(c.ip, c.ja4); got != c.want {
			t.Errorf("AutoBanRefused(%q, %q) = %q, want %q", c.ip, c.ja4, got, c.want)
		}
	}
	var none *Manager
	if got := none.AutoBanRefused("198.51.100.1", ""); got != "" {
		t.Errorf("no ban list refuses %q", got)
	}
}

// The addresses of a crawler's vendor whose list rests: no automatic ban goes
// on one, whichever rule asks, nor on a /64 that holds one -- and an operator's
// own does.
func TestNoAutomaticBanOnARestingList(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ja4 = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
	spared := map[string]bool{"203.0.113.1": true, "2001:db8:1:2::/64": true}
	mgr.SetSpared(func(ip string) bool { return spared[ip] })
	mgr.Add("203.0.113.1", ja4)
	mgr.AddWithSourceAction(ctx, "203.0.113.1", "", SourceCrawlerForged, "forged", "", "deny")
	mgr.AddAutoNet(ctx, "203.0.113.1", ja4, ScopeIPJA4, "probe_4xx", "ten paths", "deny", 600)
	if mgr.IsBanned(ctx, "203.0.113.1", ja4) {
		t.Error("an automatic ban on an address of a resting list")
	}
	mgr.AddAutoNet(ctx, "2001:db8:1:2::9", "", ScopeIPOnly, "probe_4xx", "ten paths", "deny", 600)
	if mgr.IsBanned(ctx, "2001:db8:1:2::10", "") {
		t.Error("the /64 is banned that holds such an address")
	}
	if !mgr.IsBanned(ctx, "2001:db8:1:2::9", "") {
		t.Error("the address itself, which is none, is not banned")
	}
	if err := mgr.AddManual(ctx, "203.0.113.1", "", "by hand", "op", "deny", 0); err != nil {
		t.Fatalf("by hand: %v", err)
	}
	if !mgr.IsBanned(ctx, "203.0.113.1", ja4) {
		t.Error("the operator's own ban is not in force")
	}
}

// IsAddressBanned answers for the address as a whole: an address-only row or
// a prefix that holds it, in the table or kept in memory -- and not a ban on
// the address and one fingerprint, nor one on a fingerprint from anywhere,
// which IsBanned without a fingerprint takes for a ban on the address.
func TestIsAddressBannedAnswersForTheAddressAsAWhole(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ja4 = "t13d1516h2_8daaf6152771_aaaaaaaaaaaa"
	mgr.Add("203.0.113.1", ja4) // the address and one fingerprint
	if err := mgr.AddManualWithScope(ctx, "203.0.113.2", ja4, ScopeJA4Only, "the fingerprint, from anywhere", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddManualWithScope(ctx, "203.0.113.3", "t13d_kept_as_context", ScopeIPOnly, "the address, whatever it shows", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	if err := mgr.AddManualWithScope(ctx, "198.51.100.0/24", "", ScopeIPOnly, "a range", "op", "", 0); err != nil {
		t.Fatal(err)
	}
	// An automatic ban by the address alone, as a rule keyed on the address
	// places it; an IPv6 one goes on the /64.
	mgr.AddAutoNet(ctx, "203.0.113.4", "", ScopeIPOnly, "probe_4xx", "ten paths", "deny", 600)
	mgr.AddAutoNet(ctx, "2001:db8:1:2::9", "", ScopeIPOnly, "probe_4xx", "ten paths", "deny", 600)
	for _, c := range []struct {
		ip           string
		whole, named bool // IsAddressBanned; IsBanned without a fingerprint
	}{
		{"203.0.113.1", false, true}, // one fingerprint there is banned: the address is not
		{"203.0.113.2", false, true}, // the row stores the address, and bans the fingerprint
		{"203.0.113.3", true, true},
		{"198.51.100.7", true, true},
		{"203.0.113.4", true, true},
		{"2001:db8:1:2::9", true, true},
		{"2001:db8:1:2:aaaa::1", true, true}, // another address of the /64
		{"2001:db8:1:3::9", false, false},
		{"203.0.113.9", false, false},
		{"", false, false},
	} {
		if got := mgr.IsAddressBanned(ctx, c.ip); got != c.whole {
			t.Errorf("IsAddressBanned(%q) = %v, want %v", c.ip, got, c.whole)
		}
		if got := mgr.IsBanned(ctx, c.ip, ""); got != c.named {
			t.Errorf("IsBanned(%q, no fingerprint) = %v, want %v", c.ip, got, c.named)
		}
	}
	// A request showing the banned fingerprint from 203.0.113.1 is banned,
	// as ever: the question above is only about the address.
	if !mgr.IsBanned(ctx, "203.0.113.1", ja4) {
		t.Error("the tuple ban no longer holds on its own fingerprint")
	}
	var none *Manager
	if none.IsAddressBanned(ctx, "203.0.113.3") {
		t.Error("no ban list bans an address")
	}
}

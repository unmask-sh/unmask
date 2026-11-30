package ban

import "testing"

// AutoBanRefused answers the three questions an automatic ban asks before it
// is placed, without placing one: the bypass list, a CDN's shared address, a
// relay's shared exit.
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
	for ip, want := range map[string]string{
		"198.51.100.1": RefusedBypass,
		"198.51.100.2": RefusedEgress + ":ExampleCDN",
		"198.51.100.3": RefusedRelay + ":Example Relay",
		"198.51.100.4": "",
		"":             "",
	} {
		if got := m.AutoBanRefused(ip); got != want {
			t.Errorf("AutoBanRefused(%q) = %q, want %q", ip, got, want)
		}
	}
	var none *Manager
	if got := none.AutoBanRefused("198.51.100.1"); got != "" {
		t.Errorf("no ban list refuses %q", got)
	}
}

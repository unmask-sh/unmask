package cookies

import (
	"strings"
	"testing"
)

// TestSeedAddress: a seed names the address it was handed out to, among those
// next to the caller's.
func TestSeedAddress(t *testing.T) {
	const secret, host, relay = "test-secret", "example.com", "140.248.33.0/24"
	at := nowUnix()
	for _, h := range []SigHash{SigSHA1, SigSHA256, SigSHA256Wide} {
		for _, c := range []struct{ name, servedTo, caller, want string }{
			{"the caller itself", "198.51.100.7", "198.51.100.7", "198.51.100.7"},
			{"the first of the /24", "198.51.100.0", "198.51.100.7", "198.51.100.0"},
			{"the last", "198.51.100.255", "198.51.100.7", "198.51.100.255"},
			{"the next /24", "198.51.101.0", "198.51.100.255", ""},
			{"the caller's /64", "2001:db8::7", "2001:db8::9:1", "2001:db8::9:1"},
			{"the next /64", "2001:db8:0:1::7", "2001:db8::7", ""},
			{"the caller's relay", relay, relay, relay},
			{"an address of the relay", "140.248.33.9", relay, ""},
			{"the relay, asked from an address", relay, "140.248.33.9", ""},
		} {
			seed := PowSeedH(h, secret, c.servedTo, host, at)
			if got := SeedAddress(h, secret, seed, c.caller, host, at); got != c.want {
				t.Errorf("%s: %s: %q, want %q", h, c.name, got, c.want)
			}
		}
		seed := PowSeedH(h, secret, "198.51.100.9", host, at)
		for name, got := range map[string]string{
			"another secret":   SeedAddress(h, "other", seed, "198.51.100.7", host, at),
			"another host":     SeedAddress(h, secret, seed, "198.51.100.7", "other.example", at),
			"another time":     SeedAddress(h, secret, seed, "198.51.100.7", host, at+1),
			"the first half":   SeedAddress(h, secret, seed[:20], "198.51.100.7", host, at),
			"nothing":          SeedAddress(h, secret, "", "198.51.100.7", host, at),
			"no hex":           SeedAddress(h, secret, strings.Repeat("g", 40), "198.51.100.7", host, at),
			"more than a seed": SeedAddress(h, secret, seed+"00", "198.51.100.7", host, at),
		} {
			if got != "" {
				t.Errorf("%s: %s: %q, want none", h, name, got)
			}
		}
	}
}

// BenchmarkSeedAddress: a seed of nobody's, which every address of the /24 is
// tried for.
func BenchmarkSeedAddress(b *testing.B) {
	at := nowUnix()
	for b.Loop() {
		SeedAddress(SigSHA256, "test-secret", strings.Repeat("0", 40), "198.51.100.7", "example.com", at)
	}
}

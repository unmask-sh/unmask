package handlers

import (
	"testing"
)

// TestPeerIsTrustedProxy: r.RemoteAddr host vs the trusted-proxy CIDR list.
// It is what the forwarded client address is believed on -- it must match
// the proxy connection, not the visitor.
func TestPeerIsTrustedProxy(t *testing.T) {
	loopback := []string{"127.0.0.0/8", "::1/128"}
	cases := []struct {
		name       string
		remoteAddr string
		cidrs      []string
		want       bool
	}{
		{"loopback v4 in default", "127.0.0.1:54321", loopback, true},
		{"loopback v6 in default", "[::1]:54321", loopback, true},
		{"public v4 rejected", "203.0.113.7:443", loopback, false},
		{"private v4 not in loopback set", "10.0.0.4:8080", loopback, false},
		{"private v4 in explicit /8", "10.0.0.4:8080", []string{"10.0.0.0/8"}, true},
		{"docker-range peer in /12", "172.18.0.5:9477", []string{"172.16.0.0/12"}, true},
		{"no port still parses", "127.0.0.1", loopback, true},
		{"garbage addr", "not-an-ip", loopback, false},
		{"empty addr", "", loopback, false},
		{"empty cidr list rejects all", "127.0.0.1:1", nil, false},
		{"malformed cidr skipped, valid one still matches", "127.0.0.1:1", []string{"bogus", "127.0.0.0/8"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := peerIsTrustedProxy(c.remoteAddr, c.cidrs); got != c.want {
				t.Errorf("peerIsTrustedProxy(%q, %v) = %v, want %v", c.remoteAddr, c.cidrs, got, c.want)
			}
		})
	}
}

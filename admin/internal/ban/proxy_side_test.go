package ban

import (
	"context"
	"fmt"
	"testing"
)

// Behind a load balancer whose word for the visitor nginx does not take,
// every visitor comes from its address: one scanner at a trap, and the ban
// that followed closed the site to all of them for a day.  No automatic ban
// goes on such an address, by any of the ways one is placed.  A private
// address can be a visitor's own, on an intranet: there one goes on the
// address and the fingerprint together, and never on the address as a whole.
func TestNoAutomaticBanOnAProxysOwnAddress(t *testing.T) {
	mgr, _ := egressManager(t)
	mgr.SetEgress(nil)
	mgr.SetTrustedProxy(func(ip string) bool { return ip == "203.0.113.200" })
	ctx := context.Background()
	const ja4 = "t13d230800_bfd000000000_000000000000"
	rows := func() (out []string) {
		for _, e := range mgr.Snapshot() {
			out = append(out, e.IP+"|"+e.JA4+"|"+e.Scope)
		}
		return out
	}

	for _, ip := range []string{"127.0.0.1", "::1", "203.0.113.200"} {
		for _, fp := range []string{"", ja4} {
			mgr.Add(ip, fp)
			mgr.AddAuto(ctx, ip, fp, "", SourceRateLimitAbuse, "pass budget", "deny", 3600)
			mgr.AddAutoNet(ctx, ip, fp, "", SourceRateLimitAbuse, "pass budget", "deny", 3600)
		}
	}
	for _, ip := range []string{"10.0.0.7", "172.17.0.1", "192.168.1.9", "169.254.1.1", "100.64.0.9", "fd00::7", "fe80::7"} {
		mgr.Add(ip, "")
		mgr.AddAuto(ctx, ip, "", ScopeIPOnly, SourceRateLimitAbuse, "pass budget", "deny", 3600)
		mgr.AddAuto(ctx, ip, ja4, ScopeIPOnly, SourceRateLimitAbuse, "pass budget", "deny", 3600)
		mgr.AddAutoNet(ctx, ip, "", "", SourceRateLimitAbuse, "pass budget", "deny", 3600)
	}
	if got := rows(); len(got) != 0 {
		t.Fatalf("automatic bans on a proxy's own address: %v", got)
	}
	if ip, at := mgr.ProxySideRefusal(); ip != "fe80::7" || at.IsZero() {
		t.Errorf("the last one withheld is not kept for the pages: %q, %v", ip, at)
	}

	// With a fingerprint a private address is banned, however many of them
	// show there -- and no more than that: not the address, not its /64.
	for i := 0; i < ipEscalateMinJA4+1; i++ {
		mgr.Add("10.0.0.7", fmt.Sprintf("t13d230800_bfd00000000%d_000000000000", i))
	}
	for i := 1; i <= prefix64EscalateMin+1; i++ {
		mgr.Add(fmt.Sprintf("fd00::%d", i), ja4)
	}
	mgr.AddAutoNet(ctx, "fd00::99", ja4, "", SourceRateLimitAbuse, "pass budget", "deny", 3600)
	n := 0
	for _, e := range mgr.Snapshot() {
		n++
		if e.Scope != ScopeIPJA4 {
			t.Errorf("a ban wider than one fingerprint on a private address: %s %s %s", e.IP, e.JA4, e.Scope)
		}
	}
	if want := ipEscalateMinJA4 + 1 + prefix64EscalateMin + 1 + 1; n != want {
		t.Errorf("%d bans, want %d: %v", n, want, rows())
	}
	if _, _, b := mgr.IsBannedActionSource(ctx, "10.0.0.7", "t13d_somebody_else"); b {
		t.Error("another client behind the private address is banned too")
	}

	// An operator's own ban goes where the operator puts it.
	if err := mgr.AddManual(ctx, "203.0.113.200", "", "by hand", "alice", "deny", 0); err != nil {
		t.Fatal(err)
	}
	if _, src, b := mgr.IsBannedActionSource(ctx, "203.0.113.200", ja4); !b || src != "manual" {
		t.Errorf("the operator's ban on the load balancer: banned=%v source=%q", b, src)
	}
}

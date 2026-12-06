package handlers

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"strconv"
	"testing"
	"time"
)

// passBudgetHeld is what the table holds, walked: its clients, and the
// passes of all of them.
func passBudgetHeld(b *solveBudget) (clients, passes int) {
	for _, c := range b.counts {
		passes += len(c.ids)
	}
	return len(b.counts), passes
}

var passBudgetGaugeRE = regexp.MustCompile(`(?m)^(unmask_pass_budget_(?:clients|passes)) (\d+)$`)

// The table's two gauges are kept where the pass sets change rather than
// walked on a scrape, so every change has to be counted: a pass recorded,
// a client dropped (by the hourly sweep, by a full table's eviction, by a
// newcomer at a crowded address), a client settled, a client's day starting
// over, and a settings change that empties the table.  A seeded run mixes
// all of them -- the full table reached the way a flood reaches it, one
// pass per key from many addresses -- and after every step the kept number
// is the walked one.
func TestPassBudgetKeepsCountOfWhatItHolds(t *testing.T) {
	h := passBudgetHandler(t)
	b := &h.solveBudget
	rng := rand.New(rand.NewPCG(14, 9))
	const limit = 3
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	sig := "sig-0"
	addrs := []string{"198.51.100.1", "198.51.100.2", "198.51.100.3", "2001:db8:a::", "2001:db8:b::"}
	ipOf := func(addr string) string {
		if addr[len(addr)-1] == ':' { // an IPv6 /48: a few /64s of it
			return fmt.Sprintf("%s%x:0:0:0:%x", addr[:len(addr)-1], rng.IntN(4), 1+rng.IntN(3))
		}
		return addr
	}
	key := func(addr string, fp int) string {
		return addr + "|" + fmt.Sprintf("t13d1517h2_%012x_held", fp)
	}
	// A pass for a working client: from a small pool per key, so passes
	// repeat and a key goes past the budget; sometimes one with no identity.
	// Counted beforehand: the passes that start a key's day over (its day
	// ended since the last hourly sweep) and the newcomers that displace a
	// key at a crowded address, so the run can show it reached both.
	var restarts, displaced int
	pass := func(addr string, fp int) {
		k := key(addr, fp)
		b.mu.Lock()
		if c := b.counts[k]; c != nil && b.sig == sig && now.Sub(c.since) > solveBudgetWindow && now.Sub(b.sweptAt) <= time.Hour {
			restarts++
		}
		if b.counts[k] == nil && b.sig == sig && len(b.perAddr[addr]) >= solveBudgetKeysPerAddr {
			displaced++
		}
		b.mu.Unlock()
		id := passIDHash(fmt.Sprintf("%s-%d", k, rng.IntN(6)))
		if rng.IntN(10) == 0 {
			id = 0
		}
		b.add(k, addr, ipOf(addr), sig, id, limit, now)
	}
	flood := netip.MustParseAddr("10.0.0.0")
	floodSeq := 0
	fill := func() {
		b.mu.Lock()
		n := len(b.counts)
		b.mu.Unlock()
		for i := n; i < solveBudgetKeysMax+50; i++ {
			if floodSeq%60 == 0 {
				flood = flood.Next()
			}
			floodSeq++
			ip := flood.String()
			k := ip + "|" + fmt.Sprintf("t13d1517h2_%012x_flood", floodSeq%60)
			b.add(k, ip, ip, sig, uint64(floodSeq)<<20, limit, now)
		}
	}

	// The full table is walked after every step like the small one, so it
	// is let in twice and its day ends a few dozen steps after each.
	var floods, settles, sigs int
	fullFor := -1
	for step := 0; step < 4000; step++ {
		var what string
		fullFor--
		switch r := rng.IntN(1000); {
		case step == 500 || step == 2500:
			what = "flood"
			floods++
			fill()
			fullFor = 10 + rng.IntN(40)
		case fullFor == 0:
			what = "past the window"
			now = now.Add(solveBudgetWindow + time.Minute)
		case r < 2:
			what = "settings change"
			sigs++
			sig = fmt.Sprintf("sig-%d", sigs)
			pass(addrs[rng.IntN(len(addrs))], rng.IntN(8))
		case r < 5:
			what = "past the window"
			now = now.Add(solveBudgetWindow + time.Duration(rng.IntN(120))*time.Minute)
		case r < 15:
			// An address that shows fingerprint after fingerprint, as the
			// tests of the per-address bound do: past
			// solveBudgetKeysPerAddr each newcomer displaces a key.
			what = "crowd"
			addr := addrs[rng.IntN(len(addrs))]
			for j := 0; j < solveBudgetKeysPerAddr+8; j++ {
				pass(addr, 8+rng.IntN(200))
			}
		case r < 200:
			what = "time"
			now = now.Add(time.Duration(rng.IntN(90)) * time.Minute)
		case r < 280:
			what = "settle"
			addr := addrs[rng.IntN(len(addrs))]
			if _, _, ok := b.settle(key(addr, rng.IntN(8)), ipOf(addr)); ok {
				settles++
			}
		case r < 480:
			what = "new fingerprint"
			pass(addrs[rng.IntN(len(addrs))], 8+rng.IntN(200))
		default:
			what = "pass"
			pass(addrs[rng.IntN(len(addrs))], rng.IntN(8))
		}
		b.mu.Lock()
		clients, passes := passBudgetHeld(b)
		kept := b.passes
		b.mu.Unlock()
		if kept != passes || b.Clients() != clients {
			t.Fatalf("step %d (%s): kept %d passes and %d clients, the table holds %d passes and %d clients", step, what, kept, b.Clients(), passes, clients)
		}
	}
	if floods < 2 || settles == 0 || sigs == 0 || restarts == 0 || displaced == 0 || b.Evicted() == 0 {
		t.Fatalf("the run missed a case: %d floods, %d settles, %d settings changes, %d days started over, %d displaced, %d evicted",
			floods, settles, sigs, restarts, displaced, b.Evicted())
	}
	t.Logf("%d floods, %d settles, %d settings changes, %d days started over, %d displaced, %d evicted",
		floods, settles, sigs, restarts, displaced, b.Evicted())

	b.mu.Lock()
	clients, passes := passBudgetHeld(b)
	b.mu.Unlock()
	if passes == 0 {
		t.Fatal("the run ended with an empty table: the scrape would read nothing worth comparing")
	}
	_, body := scrapeMetrics(h)
	got := map[string]int{}
	for _, m := range passBudgetGaugeRE.FindAllStringSubmatch(body, -1) {
		got[m[1]], _ = strconv.Atoi(m[2])
	}
	if v, ok := got["unmask_pass_budget_clients"]; !ok || v != clients {
		t.Errorf("unmask_pass_budget_clients: %d (present %v), want %d", v, ok, clients)
	}
	if v, ok := got["unmask_pass_budget_passes"]; !ok || v != passes {
		t.Errorf("unmask_pass_budget_passes: %d (present %v), want %d", v, ok, passes)
	}
}

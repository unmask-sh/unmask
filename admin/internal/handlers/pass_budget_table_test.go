package handlers

import (
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/ban"
)

// passBudgetHandler is a handler whose pass budget is three a day, with a
// ban manager to place its bans.
func passBudgetHandler(t *testing.T) *Handler {
	t.Helper()
	h := passTraceHandler(t)
	h.BanMgr = ban.New(h.DB, filepath.Join(t.TempDir(), "ban.list"), time.Hour)
	s := *h.cfg()
	s.RateLimit.PassBudget.PerDay = 3
	h.SetSettings(s)
	return h
}

func passBudgetBanned(h *Handler, ip, ja4 string) bool {
	_, _, b := h.BanMgr.IsBannedActionSource(context.Background(), ip, ja4)
	return b
}

var passBudgetEvictedRE = regexp.MustCompile(`(?m)^unmask_pass_budget_evicted_total (\d+)$`)

// passBudgetEvicted reads unmask_pass_budget_evicted_total off a scrape;
// -1 when the scrape does not carry it.
func passBudgetEvicted(t *testing.T, h *Handler) int {
	t.Helper()
	_, body := scrapeMetrics(h)
	m := passBudgetEvictedRE.FindStringSubmatch(body)
	if m == nil {
		return -1
	}
	n, _ := strconv.Atoi(m[1])
	return n
}

// The table used to start over from empty at its 200,000th key, so a client
// that makes keys cheaply -- one pass shown under many fingerprints, from
// many addresses -- wiped every count, its own included.  A full table now
// drops the keys with the fewest passes: a client three passes into its
// budget is still counted after 200,000 one-pass keys, and its next pass
// bans it; a banned client stays in the table without its pass set, so it
// is not banned twice; the table stays within its bound; and the drops are
// counted where /metrics shows them.
func TestPassBudgetFullTableKeepsTheHighCounts(t *testing.T) {
	h := passBudgetHandler(t)
	const ja4 = "t13d1517h2_8daaf6152771_dcad5a053991"
	const heavy, banned = "198.51.100.71", "198.51.100.72"
	for i := 1; i <= 3; i++ {
		h.countPass(heavy, ja4, "", "captcha", fmt.Sprintf("heavy-%d", i))
	}
	for i := 1; i <= 4; i++ {
		h.countPass(banned, ja4, "", "captcha", fmt.Sprintf("banned-%d", i))
	}
	if !passBudgetBanned(h, banned, ja4) || passBudgetBanned(h, heavy, ja4) {
		t.Fatal("before the flood: the client over the budget is not banned, or the one within it is")
	}
	if n := passBudgetEvicted(t, h); n != 0 {
		t.Fatalf("evictions before the table was full: %d", n)
	}

	// 4,000 addresses with 60 fingerprints each, one pass a key.
	base := netip.MustParseAddr("11.0.0.0")
	a := base
	for i := 0; i < 4000; i++ {
		ip := a.String()
		for j := 0; j < 60; j++ {
			h.countPass(ip, fmt.Sprintf("t13d1517h2_%012x_flood", j), "", "captcha", "")
		}
		a = a.Next()
	}

	h.solveBudget.mu.Lock()
	size := len(h.solveBudget.counts)
	c := h.solveBudget.counts[banned+"|"+ja4]
	h.solveBudget.mu.Unlock()
	if size > solveBudgetKeysMax {
		t.Errorf("the table holds %d keys, over its bound of %d", size, solveBudgetKeysMax)
	}
	if c == nil {
		t.Error("the banned client was dropped from the table")
	} else if c.ids != nil {
		t.Errorf("the banned client still holds its pass set (%d ids)", len(c.ids))
	}
	if n := passBudgetEvicted(t, h); n <= 0 {
		t.Errorf("unmask_pass_budget_evicted_total after the flood: %d, want a count above 0", n)
	}

	h.countPass(heavy, ja4, "", "captcha", "heavy-4")
	if !passBudgetBanned(h, heavy, ja4) {
		t.Error("the client three passes in was not banned at its fourth after the flood: its count was lost")
	}
}

// One address that rotates its fingerprint is counted under a bounded
// number of keys: past the bound, a new fingerprint draws no budget of its
// own, and the address cannot fill the table by itself.  An IPv6 address
// is bounded by its /48.
func TestPassBudgetKeysPerAddressAreBounded(t *testing.T) {
	h := passBudgetHandler(t)
	keysOf := func(addr string) int {
		h.solveBudget.mu.Lock()
		defer h.solveBudget.mu.Unlock()
		n := 0
		for k := range h.solveBudget.counts {
			if strings.HasPrefix(k, addr+"|") {
				n++
			}
		}
		return n
	}
	for j := 0; j < 500; j++ {
		ja4 := fmt.Sprintf("t13d1517h2_%012x_rotate", j)
		h.countPass("198.51.100.81", ja4, "", "captcha", "")
		h.countPass(fmt.Sprintf("2001:db8:81:%x::1", j), ja4, "", "captcha", "")
	}
	if n := keysOf("198.51.100.81"); n > solveBudgetKeysPerAddr {
		t.Errorf("an IPv4 address holds %d keys, over the bound of %d", n, solveBudgetKeysPerAddr)
	}
	if n := keysOf("2001:db8:81::"); n > solveBudgetKeysPerAddr {
		t.Errorf("an IPv6 /48 holds %d keys, over the bound of %d", n, solveBudgetKeysPerAddr)
	}
	// Another address is not held back by the first one's keys.
	for i := 1; i <= 4; i++ {
		h.countPass("198.51.100.82", "t13d1517h2_000000000000_rotate", "", "captcha", "")
	}
	if !passBudgetBanned(h, "198.51.100.82", "t13d1517h2_000000000000_rotate") {
		t.Error("another address over the budget was not banned")
	}
}

// An IPv6 client is counted by its /48.  The ban used to go on the /64 that
// showed the pass over the budget -- whoever of the /48 came next, a
// neighbour as often as the client that spent the budget -- and a ban is
// enforced before any pass, so the neighbour was shut out for its
// lifetime.  The ban goes on the /64 that brought most of the passes now,
// and on nobody when none did.
func TestPassBudgetBansThe64ThatSpentTheBudget(t *testing.T) {
	h := passBudgetHandler(t)
	const ja4 = "t13d1517h2_8daaf6152771_dcad5a053991"
	const spender, neighbour = "2001:db8:7:1::1", "2001:db8:7:2::1"
	for i := 1; i <= 3; i++ {
		h.countPass(spender, ja4, "", "captcha", fmt.Sprintf("a-%d", i))
	}
	h.countPass(neighbour, ja4, "", "captcha", "b-1")
	if passBudgetBanned(h, neighbour, ja4) {
		t.Error("the neighbour that showed the one pass over the budget was banned")
	}
	if !passBudgetBanned(h, spender, ja4) || !passBudgetBanned(h, "2001:db8:7:1::2", ja4) {
		t.Error("the /64 that spent the budget was not banned")
	}

	// Four /64s, a pass each: none brought most, nobody is banned.
	const spread = "t13d1517h2_8daaf6152771_000000000002"
	for i := 1; i <= 4; i++ {
		h.countPass(fmt.Sprintf("2001:db8:8:%x::1", i), spread, "", "captcha", fmt.Sprintf("s-%d", i))
	}
	for i := 1; i <= 4; i++ {
		if ip := fmt.Sprintf("2001:db8:8:%x::1", i); passBudgetBanned(h, ip, spread) {
			t.Errorf("%s was banned though no /64 brought most of the passes", ip)
		}
	}
}

// Past the bound of keys an address holds, a new fingerprint used to go
// uncounted until the address's keys went stale, so a crowded address -- or
// one where somebody showed 64 throw-away fingerprints first -- hid the
// client the budget is for.  A newcomer takes the place of the address's
// weakest key now: the throw-away keys displace each other, and a client
// with a real count stays counted and is banned at the budget.
func TestPassBudgetNewFingerprintDisplacesTheWeakest(t *testing.T) {
	h := passBudgetHandler(t)
	const ip, ja4 = "198.51.100.91", "t13d1517h2_8daaf6152771_dcad5a053991"
	junk := func(from, to int) {
		for j := from; j < to; j++ {
			h.countPass(ip, fmt.Sprintf("t13d1517h2_%012x_junk", j), "", "captcha", "")
		}
	}
	keys := func() int {
		h.solveBudget.mu.Lock()
		defer h.solveBudget.mu.Unlock()
		n := 0
		for k := range h.solveBudget.counts {
			if strings.HasPrefix(k, ip+"|") {
				n++
			}
		}
		return n
	}
	junk(0, 100) // the address is full before the client comes
	h.countPass(ip, ja4, "", "captcha", "c-1")
	h.countPass(ip, ja4, "", "captcha", "c-2")
	junk(100, 500)
	if n := keys(); n > solveBudgetKeysPerAddr {
		t.Errorf("the address holds %d keys, over the bound of %d", n, solveBudgetKeysPerAddr)
	}
	h.solveBudget.mu.Lock()
	c := h.solveBudget.counts[ip+"|"+ja4]
	h.solveBudget.mu.Unlock()
	if c == nil || len(c.ids) != 2 {
		t.Fatalf("the client with two passes was not kept with its count: %+v", c)
	}
	h.countPass(ip, ja4, "", "captcha", "c-3")
	h.countPass(ip, ja4, "", "captcha", "c-4")
	if !passBudgetBanned(h, ip, ja4) {
		t.Error("the client was not banned at the budget")
	}
}

// A settled key holds the ban once a day and is not displaced: an address
// whose keys are all settled counts no newcomer and keeps every key.
func TestPassBudgetSettledKeysAreNotDisplaced(t *testing.T) {
	h := passBudgetHandler(t)
	const ip = "198.51.100.92"
	for j := 0; j < solveBudgetKeysPerAddr; j++ {
		for i := 1; i <= 4; i++ {
			h.countPass(ip, fmt.Sprintf("t13d1517h2_%012x_settled", j), "", "captcha", fmt.Sprintf("p-%d-%d", j, i))
		}
	}
	const late = "t13d1517h2_8daaf6152771_000000000009"
	for i := 1; i <= 4; i++ {
		h.countPass(ip, late, "", "captcha", fmt.Sprintf("late-%d", i))
	}
	h.solveBudget.mu.Lock()
	defer h.solveBudget.mu.Unlock()
	// (Not read off the ban list: 64 fingerprints banned at one address
	// carry the ban to the address, the newcomer's fingerprint included.)
	if h.solveBudget.counts[ip+"|"+late] != nil {
		t.Error("a newcomer was counted at an address whose keys are all settled")
	}
	for j := 0; j < solveBudgetKeysPerAddr; j++ {
		if h.solveBudget.counts[ip+"|"+fmt.Sprintf("t13d1517h2_%012x_settled", j)] == nil {
			t.Errorf("settled key %d was displaced", j)
		}
	}
}

// The row of an IPv6 client's ban is the /64 that brought most of the
// passes: its reason says how many of them that /64 brought and the last
// address seen from it, not "the last of them".
func TestPassBudgetIPv6BanReasonNamesThe64(t *testing.T) {
	h := passBudgetHandler(t)
	const ja4 = "t13d1517h2_8daaf6152771_dcad5a053991"
	h.countPass("2001:db8:9:1::1", ja4, "", "captcha", "a-1")
	h.countPass("2001:db8:9:1::2", ja4, "", "captcha", "a-2")
	h.countPass("2001:db8:9:1::3", ja4, "", "captcha", "a-3")
	h.countPass("2001:db8:9:2::1", ja4, "", "captcha", "b-1")
	var reason string
	for _, e := range h.BanMgr.Snapshot() {
		if e.IP == "2001:db8:9:1::/64" {
			reason = e.Reason
		}
	}
	const want = "4 challenge passes in a day (budget 3), 3 of them from this /64, the last seen from 2001:db8:9:1::3"
	if !strings.Contains(reason, want) {
		t.Errorf("the /64's reason: %q, want it to contain %q", reason, want)
	}
}

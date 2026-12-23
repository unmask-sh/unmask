package ban

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// The window between two writes of the file follows what the last one
// cost: the debounce for a quick write, ten times a slower one, at most
// five seconds.
func TestFlushWindowFollowsTheWrite(t *testing.T) {
	for _, c := range []struct{ took, want time.Duration }{
		{0, 200 * time.Millisecond},
		{10 * time.Millisecond, 200 * time.Millisecond},
		{50 * time.Millisecond, 500 * time.Millisecond},
		{2 * time.Second, 5 * time.Second},
	} {
		if got := flushWindow(c.took); got != c.want {
			t.Errorf("flushWindow(%v) = %v, want %v", c.took, got, c.want)
		}
	}
}

// After a slow write, a burst of bans is one write at the end of the longer
// window, not one every 200 ms: the write due is armed with that wait, and
// nothing is written before it.
func TestBurstAfterASlowWriteWaitsTheLongerWindow(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	mgr.settle()
	mgr.mu.Lock()
	mgr.lastFlushTook = 2 * time.Second // as a write of a long list would take
	mgr.mu.Unlock()
	before := mgr.flushCount()
	for i := 0; i < 20; i++ {
		mgr.AddWithSourceAction(ctx, fmt.Sprintf("203.0.113.%d", 150+i), fingerprintN(i), SourceHoneypot, "trap", "", "")
	}
	if n := mgr.flushCount() - before; n != 0 {
		t.Errorf("%d writes during the window after a slow write, want none", n)
	}
	mgr.mu.Lock()
	armed, wait := mgr.flushTimer != nil, mgr.flushTimerWait
	mgr.mu.Unlock()
	if !armed || wait < 4*time.Second {
		t.Errorf("the write due: armed %v, wait %v, want one armed for most of 5s", armed, wait)
	}
	mgr.settle()
	if n := mgr.flushCount() - before; n != 1 {
		t.Errorf("%d writes for the burst, want one", n)
	}
}

// cover, row by row: the address-wide row in either spelling, a prefix
// holding an address (a v4-mapped one read as IPv4) or a longer prefix, and
// a row that has run out or that skip rules out (lifted, a CDN's egress)
// passed over for the next one that holds.
func TestCoverTable(t *testing.T) {
	now := time.Now().Unix()
	mr := newMirror(nil)
	add := func(id int64, ip, scope string, expires int64) {
		mr.add(mirrorEntry{id: id, ip: ip, scope: scope, source: SourceHoneypot, bannedAt: now, expiresAt: expires})
	}
	add(1, "203.0.113.9", ScopeIPOnly, 0)
	add(2, "198.51.100.0/24", ScopeIPOnly, 0)
	add(3, "198.51.100.0/26", ScopeIPOnly, now-1) // run out
	add(4, "2001:db8:1:2::/64", ScopeIPOnly, 0)
	add(5, "2001:db8::/32", ScopeIPOnly, 0)
	add(6, "192.0.2.0/25", ScopeIPOnly, 0) // ruled out by skip
	add(7, "192.0.2.0/24", ScopeIPOnly, 0)
	mr.sortPrefixes()
	skip := func(e *mirrorEntry) bool { return e.id == 6 }
	const fp = "t13d1516h2_8daaf6152771_02713d6af862"
	for _, c := range []struct {
		ip, ja4, scope string
		want           int64 // 0: not covered
	}{
		{"203.0.113.9", fp, ScopeIPJA4, 1},
		{"::ffff:203.0.113.9", fp, ScopeIPJA4, 1},
		{"203.0.113.9", "", ScopeIPOnly, 0}, // its own key, not a wider row
		{"198.51.100.7", fp, ScopeIPJA4, 2}, // past the /26 that ran out
		{"::ffff:198.51.100.7", "", ScopeIPOnly, 2},
		{"198.51.101.7", fp, ScopeIPJA4, 0},
		{"2001:db8:1:2::5", "", ScopeIPOnly, 4},
		{"2001:db8:9:9::5", fp, ScopeIPJA4, 5},
		{"2001:db8:1:3::/64", "", ScopeIPOnly, 5},
		{"2001:db8::/32", "", ScopeIPOnly, 0}, // not shorter than itself
		{"192.0.2.5", fp, ScopeIPJA4, 7},      // past the skipped /25
		{"", fp, ScopeJA4Only, 0},
	} {
		e, ok := mr.cover(c.ip, c.ja4, c.scope, now, skip)
		if got := map[bool]int64{true: e.id, false: 0}[ok]; got != c.want {
			t.Errorf("cover(%s, %q, %s) = row %d, want %d", c.ip, c.ja4, c.scope, got, c.want)
		}
	}
}

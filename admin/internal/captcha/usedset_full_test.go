package captcha

import (
	"strconv"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/evict"
)

// Full of unexpired tokens, the set lets a tenth go -- the tokens closest to
// expiring -- and remembers the rest: a token spent later in the flood still
// earns no second pass.  The set used to forget every token but the last.
func TestUsedSetFullLetsTheSoonestToExpireGo(t *testing.T) {
	var u UsedSet
	now := time.Date(2026, 12, 9, 22, 0, 0, 0, time.UTC)
	ttl := func(i int) time.Duration { return TokenTTL + time.Duration(i)*time.Second }
	for i := 0; i <= maxUsedTokens; i++ {
		if !u.consumeAt("t"+strconv.Itoa(i), ttl(i), now) {
			t.Fatalf("token %d refused on its first use", i)
		}
	}
	// The token that found the set full is in it already, and stays.
	if len(u.m) != evict.Target(maxUsedTokens) {
		t.Errorf("the set holds %d tokens, want %d", len(u.m), evict.Target(maxUsedTokens))
	}
	for _, i := range []int{maxUsedTokens, maxUsedTokens - 5, maxUsedTokens / 2} {
		if u.consumeAt("t"+strconv.Itoa(i), ttl(i), now) {
			t.Errorf("token %d, spent and not near its expiry, earned a second pass", i)
		}
	}
	if !u.consumeAt("t0", ttl(0), now) {
		t.Error("the token closest to expiring is still held: nothing was let go in expiry order")
	}
}

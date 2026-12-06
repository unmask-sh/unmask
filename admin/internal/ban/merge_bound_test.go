package ban

import (
	"context"
	"testing"
	"time"
)

// ageKey moves the mirror's entry on (ip, ja4) a second into the past, end
// and start, as a second of the clock would: the package has no clock to
// step.
func ageKey(mgr *Manager, ip, ja4 string) {
	mgr.mirrorMu.Lock()
	defer mgr.mirrorMu.Unlock()
	for _, list := range [][]mirrorEntry{mgr.mirror.tuple[ip+"|"+ja4], mgr.mirror.byIP[ip]} {
		for i := range list {
			list[i].expiresAt--
			list[i].bannedAt--
		}
	}
}

// A client under a standing automatic deny that keeps tripping a milder
// trap: the first trip moves the end on (by more than a refresh interval),
// the next ones, each a second later, write nothing -- one write per
// refresh interval, not one a second.  The action stays deny.
func TestTripsUnderAStricterBanWriteOnceAnInterval(t *testing.T) {
	_, mgr, _ := openMirrorTest(t) // the trap's bans last an hour
	ctx := context.Background()
	const ip, ja4 = "203.0.113.60", "t13d1516h2_8daaf6152771_02713d6af862"
	mgr.AddAuto(ctx, ip, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", 600)
	trips := mgr.RepeatedTrips()
	// A write puts the entry back in the mirror with this second's start;
	// an aged entry left alone is a trip that wrote nothing.
	startOf := func() int64 {
		mgr.mirrorMu.RLock()
		defer mgr.mirrorMu.RUnlock()
		return mgr.mirror.tuple[ip+"|"+ja4][0].bannedAt
	}
	writes := 0
	ageKey(mgr, ip, ja4)
	for i := 0; i < 50; i++ {
		before := startOf()
		mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "captcha_only")
		if startOf() != before {
			writes++
		}
		ageKey(mgr, ip, ja4)
	}
	if writes != 1 {
		t.Errorf("the row was written %d times in 50 trips a second apart, want once", writes)
	}
	if got := mgr.RepeatedTrips() - trips; got != 49 {
		t.Errorf("RepeatedTrips moved by %d, want 49", got)
	}
	r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4)
	if r.action != "deny" || r.source != SourceRateLimitAbuse || r.expiresAt < time.Now().Unix()+3000 {
		t.Errorf("the row: %+v, want the deny with the trap's later end", r)
	}
}

// Under a standing ban that ends after the trap's would: no write at all.
// A strictly stricter ban replaces at once; one of equal strictness whose
// end is later by more than a refresh interval writes, with its own source
// and reason.
func TestMergeWritesOnlyForAStricterActionOrAMovedEnd(t *testing.T) {
	_, mgr, _ := openMirrorTest(t)
	ctx := context.Background()
	const ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	week := int64(7 * 24 * 3600)

	const ip = "203.0.113.61"
	mgr.AddAuto(ctx, ip, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", week)
	before := readBanRow(t, mgr, ip, ja4, ScopeIPJA4)
	trips := mgr.RepeatedTrips()
	for i := 0; i < 50; i++ {
		mgr.AddWithSourceAction(ctx, ip, ja4, SourceHoneypot, "trap", "", "captcha_only")
	}
	if r := readBanRow(t, mgr, ip, ja4, ScopeIPJA4); r != before {
		t.Errorf("the row became %+v, was %+v", r, before)
	}
	if got := mgr.RepeatedTrips() - trips; got != 50 {
		t.Errorf("RepeatedTrips moved by %d, want 50", got)
	}

	const ip2 = "203.0.113.62"
	mgr.AddAuto(ctx, ip2, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "captcha_only", week)
	mgr.AddWithSourceAction(ctx, ip2, ja4, SourceHoneypot, "trap", "", "deny")
	if r := readBanRow(t, mgr, ip2, ja4, ScopeIPJA4); r.action != "deny" || r.source != SourceHoneypot || r.expiresAt < time.Now().Unix()+week-60 {
		t.Errorf("a stricter ban: %+v, want the trap's deny and the week's end", r)
	}

	const ip3 = "203.0.113.63"
	mgr.AddAuto(ctx, ip3, ja4, ScopeIPJA4, SourceRateLimitAbuse, "pass budget", "deny", 600)
	mgr.AddAuto(ctx, ip3, ja4, ScopeIPJA4, SourceHoneypot, "trap", "deny", week)
	if r := readBanRow(t, mgr, ip3, ja4, ScopeIPJA4); r.source != SourceHoneypot || r.reason != "trap" || r.expiresAt < time.Now().Unix()+week-60 {
		t.Errorf("an equally strict, much longer ban: %+v, want the trap's source, reason and end", r)
	}
}

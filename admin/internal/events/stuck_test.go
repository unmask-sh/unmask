package events

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
	"github.com/unmask-sh/unmask/admin/internal/settings"
)

// seedStuck writes one of each case StuckVisitors has to tell apart, all in
// the last hour unless said otherwise.  The passes and the failed answers
// carry the daemon's marks, as the beacon handler writes them for a pass
// the request's cookie vouched for and an answer the verify refused.
func seedStuck(t *testing.T, d *db.DB) {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC().Add(-10 * time.Minute)
	ins := func(ip, site, phase, path, reason string, at time.Time) {
		t.Helper()
		pl := map[string]any{"orig_path": path}
		if reason != "" {
			pl["force_reason"] = reason
		}
		switch phase {
		case "verify_ng":
			pl["verify_refused"] = 1
		case "bv_pow_only", "bv_captcha_only", "bv_pow_then_captcha":
			pl["pass_verified"] = 1
		}
		if err := Insert(ctx, d, &Event{IPPacked: PackIP(ip), Site: site, Phase: phase, UserAgent: "Mozilla/5.0 Chrome/126",
			Payload: pl, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	// Ten addresses ran the challenge.
	for i := 1; i <= 10; i++ {
		ins(fmt.Sprintf("203.0.113.%d", i), "s1", "load", "/", "", now)
	}
	// .1: passed /a, and /a was challenged again two seconds later: stuck.
	ins("203.0.113.1", "s1", "bv_pow_only", "/a", "", now)
	ins("203.0.113.1", "s1", "serve", "/a", "none", now.Add(2*time.Second))
	ins("203.0.113.1", "s1", "serve", "/a", "none", now.Add(3*time.Second))
	// .2: passed /b, challenged on /b ten minutes later (the pass expired, a
	// cookie cleared): not stuck.
	ins("203.0.113.2", "s1", "bv_pow_only", "/b", "", now.Add(-10*time.Minute))
	ins("203.0.113.2", "s1", "serve", "/b", "none", now)
	// .3: passed /c, challenged on another page: someone else behind the
	// address, or another tab -- not stuck.
	ins("203.0.113.3", "s1", "bv_captcha_only", "/c", "", now)
	ins("203.0.113.3", "s1", "serve", "/d", "none", now.Add(2*time.Second))
	// .4: passed on s1, challenged on s2: another site's cookie -- not stuck.
	ins("203.0.113.4", "s1", "bv_pow_then_captcha", "/e", "", now)
	ins("203.0.113.4", "s2", "serve", "/e", "none", now.Add(2*time.Second))
	// .5: passed, then challenged on purpose (the reuse cap): not stuck.
	ins("203.0.113.5", "s1", "bv_pow_only", "/f", "", now)
	ins("203.0.113.5", "s1", "serve", "/f", "reuse_limit", now.Add(2*time.Second))
	// .6: its answers failed verification twice: stuck.
	ins("203.0.113.6", "s1", "verify_ng", "/g", "", now)
	ins("203.0.113.6", "s1", "verify_ng", "/g", "", now.Add(5*time.Second))
	// .7: a loop two hours ago, outside the window.
	ins("203.0.113.7", "s1", "bv_pow_only", "/h", "", now.Add(-2*time.Hour))
	ins("203.0.113.7", "s1", "serve", "/h", "none", now.Add(-2*time.Hour+time.Second))
	ins("203.0.113.7", "s1", "verify_ng", "/h", "", now.Add(-2*time.Hour))
	// .8: passed /i, whose script then asks for the same address without the
	// cookie and is refused, again and again: the page is open, so not stuck,
	// and no challenge was served for any of them.
	ins("203.0.113.8", "s1", "bv_pow_only", "/i", "", now)
	for i := 1; i <= 5; i++ {
		ins("203.0.113.8", "s1", "part_refused", "/i", "none", now.Add(time.Duration(i)*time.Second))
	}
	// A challenge served to an address that never ran it: volume only.
	ins("198.51.100.9", "s1", "serve", "/", "none", now)
}

func checkStuck(t *testing.T, d *db.DB) {
	t.Helper()
	r, err := StuckVisitors(context.Background(), d, 60, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 2 || r.Rechallenged != 1 || r.VerifyFailed != 1 {
		t.Errorf("stuck %d (re-challenged %d, verify failed %d), want 2 (1, 1): %+v", r.Stuck, r.Rechallenged, r.VerifyFailed, r.Examples)
	}
	if r.Loaders != 10 || r.Passed != 6 {
		t.Errorf("loaders %d passed %d, want 10 and 6", r.Loaders, r.Passed)
	}
	if r.StuckShare() != 20 {
		t.Errorf("share %d%%, want 20%%", r.StuckShare())
	}
	if r.Serves != 7 || r.ServeIPs != 6 || r.Loads != 10 {
		t.Errorf("volume: serves %d to %d addresses, loads %d; want 7, 6, 10", r.Serves, r.ServeIPs, r.Loads)
	}
	// Most marks first; .1 and .6 have two each, so by address.
	if len(r.Examples) != 2 || r.Examples[0].IP != "203.0.113.1" || r.Examples[0].Rechallenged != 2 || r.Examples[0].Path != "/a" || r.Examples[0].Site != "s1" ||
		r.Examples[1].IP != "203.0.113.6" || r.Examples[1].VerifyFailed != 2 {
		t.Errorf("examples = %+v, want .1 (shown /a again twice) then .6 (2 failed)", r.Examples)
	}
	// Without the volume, the decision's figures are the same.
	q, err := StuckVisitors(context.Background(), d, 60, false)
	if err != nil {
		t.Fatal(err)
	}
	if q.Stuck != r.Stuck || q.Loaders != r.Loaders || q.Serves != 0 {
		t.Errorf("without volume: %+v", q)
	}
}

// StuckVisitors counts the addresses a challenge loop leaves behind -- a pass
// not honoured on the same page, an answer failing verification -- against
// those that ran the challenge, and tells them from everything that looks
// alike: a later challenge, another page, another site, a challenge served on
// purpose, a loop outside the window.  The breaker used to divide serves by
// addresses, and one scanner lifted that average past the threshold while
// everyone passed (2026-10-07).
func TestStuckVisitors(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	seedStuck(t, d)
	checkStuck(t, d)
}

// An empty window: nothing stuck, nothing to divide by.
func TestStuckVisitorsEmpty(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	r, err := StuckVisitors(context.Background(), d, 10, true)
	if err != nil || r.Stuck != 0 || r.Loaders != 0 || r.StuckShare() != 0 {
		t.Errorf("empty window = %+v (%v)", r, err)
	}
}

// The breaker counts what the daemon saw, not what a client said.  A
// verify_ng beacon without the daemon's mark (its verify never refused that
// client) and a pass beacon no cookie stood behind are the page's word, which
// anyone holding a beacon token can send from as many addresses as they
// have: none of them is a stuck visitor.  And an IPv6 address counts as its
// /64, stuck or running the challenge: one machine holds the whole prefix.
func TestStuckVisitorsCountsTheDaemonsMarksAndIPv6Prefixes(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	ins := func(ip, phase string, pl map[string]any, at time.Time) {
		t.Helper()
		pl["orig_path"] = "/a"
		if err := Insert(ctx, d, &Event{IPPacked: PackIP(ip), Site: "s1", Phase: phase, UserAgent: "Mozilla/5.0 Chrome/126",
			Payload: pl, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 8; i++ {
		// A failure beacon the daemon's verify never stood behind.
		ip := fmt.Sprintf("192.0.2.%d", i)
		ins(ip, "load", map[string]any{}, now)
		ins(ip, "verify_ng", map[string]any{}, now)
		// A pass beacon without the daemon's word, then the page again.
		ip = fmt.Sprintf("198.51.100.%d", i)
		ins(ip, "load", map[string]any{}, now)
		ins(ip, "bv_pow_only", map[string]any{}, now)
		ins(ip, "serve", map[string]any{"force_reason": "none"}, now.Add(time.Second))
	}
	r, err := StuckVisitors(ctx, d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 0 || r.Passed != 0 || r.Loaders != 16 {
		t.Fatalf("unvouched beacons: stuck %d, passed %d of %d loaders; want 0, 0 of 16: %+v", r.Stuck, r.Passed, r.Loaders, r.Examples)
	}

	// Twelve addresses of one /64, each refused by the verify: one visitor,
	// in the stuck count and among those that ran the challenge.
	for i := 1; i <= 12; i++ {
		ip := fmt.Sprintf("2001:db8:a:b::%x", i)
		ins(ip, "load", map[string]any{}, now)
		ins(ip, "verify_ng", map[string]any{"verify_refused": 1}, now)
	}
	// And one of another /64 passed.
	ins("2001:db8:a:c::1", "bv_pow_only", map[string]any{"pass_verified": 1}, now)
	ins("2001:db8:a:c::2", "bv_pow_only", map[string]any{"pass_verified": 1}, now)
	r, err = StuckVisitors(ctx, d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 1 || r.VerifyFailed != 1 || r.Loaders != 17 || r.Passed != 1 {
		t.Errorf("one /64: stuck %d (verify failed %d), %d loaders, %d passed; want 1 (1), 17, 1", r.Stuck, r.VerifyFailed, r.Loaders, r.Passed)
	}
	if len(r.Examples) != 1 || r.Examples[0].IP != "2001:db8:a:b::/64" || r.Examples[0].VerifyFailed != 12 {
		t.Errorf("examples = %+v, want the /64 with 12 failures", r.Examples)
	}
}

// A pass the daemon refused (its own cookie verified for nothing) is a pass
// for the "pass not honoured" loop, and not one for Passed.
func TestStuckVisitorsReadsARefusedPassForTheLoop(t *testing.T) {
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	now := time.Now().UTC().Add(-time.Minute)
	ins := func(ip, phase string, pl map[string]any, at time.Time) {
		t.Helper()
		pl["orig_path"] = "/a"
		if err := Insert(ctx, d, &Event{IPPacked: PackIP(ip), Site: "s1", Phase: phase, UserAgent: "Mozilla/5.0 Chrome/126",
			Payload: pl, OccurredAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 1; i <= 3; i++ {
		ip := fmt.Sprintf("192.0.2.%d", 60+i)
		ins(ip, "load", map[string]any{}, now)
		ins(ip, "bv_pow_only", map[string]any{"pass_refused": 1}, now)
		ins(ip, "serve", map[string]any{"force_reason": "none"}, now.Add(time.Second))
	}
	r, err := StuckVisitors(ctx, d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 3 || r.Rechallenged != 3 || r.Passed != 0 || r.Loaders != 3 {
		t.Errorf("refused passes: stuck %d (re-challenged %d), passed %d of %d loaders; want 3 (3), 0 of 3: %+v",
			r.Stuck, r.Rechallenged, r.Passed, r.Loaders, r.Examples)
	}
}

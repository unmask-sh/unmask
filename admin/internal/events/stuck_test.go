package events

import (
	"context"
	"fmt"
	"strings"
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

// stuckLog is an empty event log.
func stuckLog(t *testing.T) *db.DB {
	t.Helper()
	d, err := db.Open(settings.DB{Driver: "sqlite", SQLitePath: t.TempDir() + "/s.sqlite"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	return d
}

// stuckWriter writes to the log: a minute ago and at seconds after, every row
// is on one page of one site, unless pl names another page (orig_path) or
// another site (site, which is no part of the payload).
func stuckWriter(t *testing.T, d *db.DB) func(ip, phase string, pl map[string]any, at int) {
	start := time.Now().UTC().Add(-time.Minute)
	return func(ip, phase string, pl map[string]any, at int) {
		t.Helper()
		all, site := map[string]any{"orig_path": "/a"}, "s1"
		for k, v := range pl {
			all[k] = v
		}
		if s, ok := pl["site"].(string); ok {
			delete(all, "site")
			site = s
		}
		if err := Insert(context.Background(), d, &Event{IPPacked: PackIP(ip), Site: site, Phase: phase, UserAgent: "Mozilla/5.0 Chrome/126",
			Payload: all, OccurredAt: start.Add(time.Duration(at) * time.Second)}); err != nil {
			t.Fatal(err)
		}
	}
}

// The box of the built-in CAPTCHA goes on to an arithmetic problem where its
// score is short of the pass mark: a refused answer, and then a pass.  That
// visitor is in, and not stuck; one whose last answer was refused is, whatever
// it passed before, and so is one that passed on another page.
func TestStuckVisitorsLeavesOutARefusalThatWasPassedAfter(t *testing.T) {
	checkRefusedThenPassed(t, stuckLog(t))
}

// checkRefusedThenPassed: for the test on MariaDB too, as checkHerdLeftOut.
func checkRefusedThenPassed(t *testing.T, d *db.DB) {
	t.Helper()
	ins := stuckWriter(t, d)
	refused, vouched := map[string]any{"verify_refused": 1}, map[string]any{"pass_verified": 1}
	elsewhere := func(mark string) map[string]any { return map[string]any{mark: 1, "orig_path": "/login"} }
	for i := 1; i <= 9; i++ {
		ins(fmt.Sprintf("192.0.2.%d", i), "load", nil, 0)
	}
	// .1: the sum was solved.
	ins("192.0.2.1", "verify_ng", refused, 1)
	ins("192.0.2.1", "bv_captcha_only", vouched, 5)
	// .2: solved at the second try, within the second.
	ins("192.0.2.2", "verify_ng", refused, 1)
	ins("192.0.2.2", "verify_ng", refused, 5)
	ins("192.0.2.2", "bv_captcha_only", vouched, 5)
	// .3: passed, and refused later.
	ins("192.0.2.3", "bv_captcha_only", vouched, 1)
	ins("192.0.2.3", "verify_ng", refused, 5)
	// .4: a pass by the page's word only.
	ins("192.0.2.4", "verify_ng", refused, 1)
	ins("192.0.2.4", "bv_captcha_only", nil, 5)
	// .5: solved, and then shown the page again: that loop is one all the same.
	ins("192.0.2.5", "verify_ng", refused, 1)
	ins("192.0.2.5", "bv_captcha_only", vouched, 5)
	ins("192.0.2.5", "serve", map[string]any{"force_reason": "none"}, 7)
	// .6: the page of a path nobody gets into, and then another of the site.
	ins("192.0.2.6", "verify_ng", elsewhere("verify_refused"), 1)
	ins("192.0.2.6", "bv_pow_only", vouched, 5)
	// .7: solved, and refused twice the next time.
	ins("192.0.2.7", "verify_ng", refused, 1)
	ins("192.0.2.7", "bv_captcha_only", vouched, 5)
	ins("192.0.2.7", "verify_ng", refused, 9)
	ins("192.0.2.7", "verify_ng", refused, 12)
	// .8: a pass the daemon would not honour.
	ins("192.0.2.8", "verify_ng", refused, 1)
	ins("192.0.2.8", "bv_captcha_only", map[string]any{"pass_refused": 1}, 5)
	// .9: the same path of another site.
	ins("192.0.2.9", "verify_ng", refused, 1)
	ins("192.0.2.9", "bv_pow_only", map[string]any{"pass_verified": 1, "site": "s2"}, 5)
	r, err := StuckVisitors(context.Background(), d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	var who []string
	for _, e := range r.Examples {
		who = append(who, fmt.Sprintf("%s%s:%d+%d", strings.TrimPrefix(e.IP, "192.0.2"), e.Path, e.Rechallenged, e.VerifyFailed))
	}
	if got, want := fmt.Sprint(who), "[.7/a:0+2 .3/a:0+1 .4/a:0+1 .5/a:1+0 .6/login:0+1]"; got != want {
		t.Errorf("stuck: %s, want %s", got, want)
	}
	if r.Stuck != 7 || r.VerifyFailed != 6 || r.Rechallenged != 1 || r.Loaders != 9 {
		t.Errorf("stuck %d (%d refused, %d re-challenged) of %d, want 7 (6, 1) of 9", r.Stuck, r.VerifyFailed, r.Rechallenged, r.Loaders)
	}
}

// A herd from a cloud is asked for a CAPTCHA to stay outside: it is on neither
// side of the share, or it would open the breaker that lets it in.  The daemon's
// own mark says who is of one; the reason of the page does not.
func TestStuckVisitorsLeavesOutAHerdFromACloud(t *testing.T) {
	checkHerdLeftOut(t, stuckLog(t))
}

// With the default action of the ASN tab or the country tab in force every
// visitor no rule names is challenged under "asn" or "geo", and a pass nobody
// honours shows in those challenges alone.  What a rule asks of a visitor who
// has passed is still the product deciding.
func TestStuckVisitorsReadsTheLoopUnderATabsDefault(t *testing.T) {
	checkTabsDefault(t, stuckLog(t))
}

func checkTabsDefault(t *testing.T, d *db.DB) {
	t.Helper()
	ins := stuckWriter(t, d)
	for i, c := range []map[string]any{
		{"force_reason": "asn", "force_rule": "(default)", "force_default": 1},
		{"force_reason": "geo", "force_rule": "US", "force_default": 1},
		{"force_reason": "asn", "force_rule": "AS64500"},
		{"force_reason": "geo", "force_rule": "US"},
		{"force_reason": "reuse_limit"},
	} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		ins(ip, "load", c, 0)
		ins(ip, "bv_pow_only", map[string]any{"pass_verified": 1}, 1)
		ins(ip, "serve", c, 3)
	}
	r, err := StuckVisitors(context.Background(), d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 2 || r.Rechallenged != 2 || r.Loaders != 5 || r.Examples[0].IP != "192.0.2.1" || r.Examples[1].IP != "192.0.2.2" {
		t.Errorf("%d stuck of %d, want the two under a default of 5: %+v", r.Stuck, r.Loaders, r.Examples)
	}
}

// The challenge opened at its own address, and a test page, are shown whatever
// pass their visitor holds.  Seen again right after a pass they are no loop:
// three people who tried the test pages twice raised the alert.
func TestStuckVisitorsLeavesOutAPageThatNamesNoPath(t *testing.T) {
	d := stuckLog(t)
	ins := stuckWriter(t, d)
	for i, path := range []string{"", "", "", "/a"} {
		ip := fmt.Sprintf("192.0.2.%d", i+1)
		ins(ip, "load", map[string]any{"orig_path": path, "chmode": "pow_only"}, 0)
		ins(ip, "bv_pow_only", map[string]any{"orig_path": path, "pass_verified": 1}, 1)
		ins(ip, "serve", map[string]any{"orig_path": path, "force_reason": "none", "ch_mode": "pow_only"}, 3)
	}
	r, err := StuckVisitors(context.Background(), d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 1 || r.AtProof().Stuck != 1 || r.Loaders != 4 || r.Passed != 4 || r.Examples[0].IP != "192.0.2.4" {
		t.Errorf("%d stuck (%d at a proof of work) of %d, want 192.0.2.4 alone of 4: %+v", r.Stuck, r.AtProof().Stuck, r.Loaders, r.Examples)
	}
}

// The breaker's pass-through opens the pages that ask for the proof of work
// alone, and goes by who is stuck at those: not by who fails a CAPTCHA, nor by
// who is shown a page again that has one behind the proof of work.
func TestStuckVisitorsTellsTheProofOfWorkAlone(t *testing.T) {
	checkAtProof(t, stuckLog(t))
}

func checkAtProof(t *testing.T, d *db.DB) {
	t.Helper()
	ins := stuckWriter(t, d)
	const proof, both, captcha = "pow_only", "pow_then_captcha", "captcha_only"
	run := func(ip, chain string) { ins(ip, "load", map[string]any{"chmode": chain}, 0) }
	again := func(ip, chain string) { // passed, and shown the page again
		run(ip, chain)
		ins(ip, "bv_"+chain, map[string]any{"pass_verified": 1}, 1)
		ins(ip, "serve", map[string]any{"force_reason": "none", "ch_mode": chain}, 3)
	}
	again("192.0.2.1", proof)
	again("192.0.2.2", proof)
	again("192.0.2.2", proof)
	again("2001:db8:a:b::1", proof) // one /64: one visitor
	again("2001:db8:a:b::2", proof)
	for i := 11; i <= 14; i++ {
		run(fmt.Sprintf("192.0.2.%d", i), proof) // and no more was heard of them
	}
	again("192.0.2.21", both)
	for i := 31; i <= 35; i++ {
		ip := fmt.Sprintf("192.0.2.%d", i)
		run(ip, captcha)
		ins(ip, "verify_ng", map[string]any{"verify_refused": 1}, 2)
	}
	ins("192.0.2.41", "load", map[string]any{"chmode": proof, "herd": 1}, 0)
	r, err := StuckVisitors(context.Background(), d, 10, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 9 || r.Rechallenged != 4 || r.VerifyFailed != 5 || r.Loaders != 13 {
		t.Errorf("in all: %d stuck (%d re-challenged, %d refused) of %d, want 9 (4, 5) of 13", r.Stuck, r.Rechallenged, r.VerifyFailed, r.Loaders)
	}
	if p := r.AtProof(); p.Stuck != 3 || p.Loaders != 7 || p.StuckShare() != 42 || p.Minutes != 10 {
		t.Errorf("at a proof of work alone: %d stuck of %d (%d%%) over %dm, want 3 of 7 (42%%) over 10m", p.Stuck, p.Loaders, p.StuckShare(), p.Minutes)
	}
}

func checkHerdLeftOut(t *testing.T, d *db.DB) {
	t.Helper()
	ins := stuckWriter(t, d)
	herd := map[string]any{"force_reason": "protected", "herd": 1, "verify_refused": 1}
	for i := 1; i <= 40; i++ {
		ip := fmt.Sprintf("203.0.113.%d", i)
		ins(ip, "serve", herd, 0)
		ins(ip, "load", herd, 0)
		ins(ip, "verify_ng", herd, 2)
	}
	for i := 1; i <= 5; i++ {
		ins(fmt.Sprintf("192.0.2.%d", i), "load", map[string]any{"force_reason": "cloud_herd"}, 0)
	}
	ins("192.0.2.1", "verify_ng", map[string]any{"force_reason": "cloud_herd", "verify_refused": 1}, 1)
	r, err := StuckVisitors(context.Background(), d, 10, true)
	if err != nil {
		t.Fatal(err)
	}
	if r.Stuck != 1 || r.Loaders != 5 {
		t.Errorf("%d stuck of %d, want 1 of 5: %+v", r.Stuck, r.Loaders, r.Examples)
	}
	// The volume is what was served, to whomever.
	if r.Serves != 40 || r.Loads != 45 {
		t.Errorf("volume: %d serves, %d loads; want 40, 45", r.Serves, r.Loads)
	}
}

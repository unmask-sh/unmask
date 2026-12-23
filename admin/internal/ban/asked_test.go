package ban

import (
	"context"
	"fmt"
	"math/rand"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/unmask-sh/unmask/admin/internal/db"
)

// asked is one automatic ban as somebody asked for it, on the run's own clock.
type asked struct {
	ip, ja4  string // ja4 "" is a rule's ban on the address (IPv6: on its /64)
	action   string
	from, to int64
	dropped  bool // it came under a stricter, shorter wide ban, as the fourth there
	again    bool // the client had a ban already
}

// askedRun is a run of bans asked for at random -- by rules on the address or on
// the client, by traps and by the pass budget, from an IPv4 address in both
// spellings and from the addresses of a /64, with time passing and with holds of
// the database in between -- beside the list of what was asked.
type askedRun struct {
	t    *testing.T
	d    *db.DB
	mgr  *Manager
	rnd  *rand.Rand
	aged int64 // how far into the past the bans were moved
	asks []asked
	// renewed: a wide ban that covers a milder one runs as long as that was asked
	// for, with its own action (covered).
	renewed []asked
	steps   []string
	just    bool // the last step asked for a ban,
	free    bool // with no other waiting for the end of a hold
	held    bool // a hold was in the run
}

func (r *askedRun) now() int64 { return time.Now().Unix() + r.aged }

// age lets time pass: every ban there is moves into the past.
func (r *askedRun) age(sec int64) {
	if _, err := r.d.Exec(`UPDATE unmask_ban SET banned_at = banned_at - ?, expires_at = expires_at - ? WHERE expires_at > 0`, sec, sec); err != nil {
		r.t.Fatal(err)
	}
	r.mgr.mu.Lock()
	for i := range r.mgr.held {
		r.mgr.held[i].bannedAt -= sec
		r.mgr.held[i].expiresAt -= sec
	}
	r.mgr.mu.Unlock()
	r.mgr.reloadMirror()
	r.aged += sec
	r.steps = append(r.steps, fmt.Sprintf("%d s pass", sec))
}

const askedNet = "2001:db8:1:2::/64"

func oneClient(ip string) string { // both spellings are one address, a /64 one network
	if strings.HasPrefix(ip, "2001:") {
		return askedNet
	}
	return strings.TrimPrefix(ip, "::ffff:")
}

// wide is the bans in force on the address, on its other spelling and on its /64.
func (r *askedRun) wide(ip string) (out []mirrorEntry) {
	for _, key := range []string{ip, altSpelling(ip), Net64(ip)} {
		if key == "" {
			continue
		}
		if b, ok := r.mgr.onKey(key, "", ScopeIPOnly, time.Now().Unix()); ok {
			out = append(out, b.e)
		}
	}
	return out
}

// ask asks for one ban, unless it is one of the two that make a wide ban stricter
// for all of its time -- one key has one row, with the stricter action and the
// later end: a strict ban on a client under a wide one that is milder and runs as
// long, and one on the key of a wide ban of another action.
func (r *askedRun) ask(ip, ja4, source, action string, sec int64) {
	now := time.Now().Unix()
	b := autoBan{source: source, action: action, bannedAt: now, expiresAt: now + sec}
	a := asked{ip: ip, ja4: ja4, action: action, from: r.now(), to: r.now() + sec}
	_, a.again = r.mgr.onKey(ip, ja4, ScopeIPJA4, now)
	front := false // a milder, shorter one is read before the others
	for _, w := range r.wide(ip) {
		stricter := actionRank(w.action) - actionRank(action)
		if ja4 == "" && (Net64(ip) == "" || w.ip == askedNet) && stricter != 0 && !r.mgr.givesWay(&w, &b, now) || stricter < 0 && !w.shorter(b.expiresAt, now) {
			return
		}
		if stricter > 0 && !w.shorter(b.expiresAt, now) {
			r.renewed = append(r.renewed, asked{ip: ip, action: w.action, to: a.to})
		}
		if prints, addrs := r.clients(ip, w.expiresAt); ja4 != "" && stricter > 0 && w.shorter(b.expiresAt, now) &&
			!front && (prints >= 3 || w.ip == askedNet && addrs >= 3) {
			a.dropped = !a.again
		}
		front = front || stricter < 0
	}
	r.steps = append(r.steps, fmt.Sprintf("%s asks for %s on %s %s for %d s (dropped %t, again %t)", source, action, ip, ja4, sec, a.dropped, a.again))
	r.free = !r.d.WritesHeld() && len(r.mgr.held) == 0
	switch {
	case ja4 == "":
		r.mgr.AddAutoNet(context.Background(), ip, "", ScopeIPOnly, source, "a rule", action, sec)
	case source == SourceHoneypot:
		r.mgr.AddWithSourceAction(context.Background(), ip, ja4, source, "a trap", "", action)
	default:
		r.mgr.AddAuto(context.Background(), ip, ja4, ScopeIPJA4, source, "a rule", action, sec)
	}
	r.asks = append(r.asks, a)
	r.just = true
}

// clients counts, from the table and the kept bans, the fingerprints of the
// address and the addresses of its /64 with an automatic ban that was placed
// within the last day and is in force at the time at.
func (r *askedRun) clients(ip string, at int64) (prints, addrs int) {
	fp, ad, now := map[string]bool{}, map[string]bool{}, time.Now().Unix()
	all := r.mgr.liveHeld(now)
	if _, err := r.mgr.liveRows("", func(e mirrorEntry) { all = append(all, e) }); err != nil {
		r.t.Fatal(err)
	}
	for _, e := range all {
		if oneClient(e.ip) != oneClient(ip) || !e.automatic() || !e.live(at) || e.bannedAt < now-86400 {
			continue
		}
		if e.scope == ScopeIPJA4 && (Net64(ip) == "" || e.ip == ip) {
			fp[e.ja4] = true
		}
		if Net64(e.ip) != "" {
			ad[e.ip] = true
		}
	}
	return len(fp), len(ad)
}

func (r *askedRun) check() {
	fail := func(format string, args ...any) {
		r.t.Helper()
		now := time.Now().Unix()
		var rows []string
		for _, e := range r.mgr.Snapshot() {
			rows = append(rows, fmt.Sprintf("%s %s %s %s by %s, placed %d s ago, for %d more", e.IP, e.JA4, e.Scope, e.Action, e.Source, now-e.BannedAt.Unix(), e.ExpiresAt.Unix()-now))
		}
		r.t.Fatalf("%s\nafter\n  %s\nthe list\n  %s", fmt.Sprintf(format, args...), strings.Join(r.steps, "\n  "), strings.Join(rows, "\n  "))
	}
	got := func(ip, ja4 string) string {
		action, _, banned := r.mgr.IsBannedActionSource(context.Background(), ip, ja4)
		if !banned {
			return ""
		}
		return action
	}
	now := r.now()
	strictest := map[string]string{}
	for _, a := range slices.Concat(r.asks, r.renewed) {
		if at := oneClient(a.ip); a.to >= now-5 && actionRank(a.action) > actionRank(strictest[at]) {
			strictest[at] = a.action
		}
	}
	for i, a := range r.asks {
		// As strict and as long as it was asked for, but for what a repeated trip
		// does not write (refreshInterval).  A ban on the address is on clients that
		// nothing else was asked for.
		if just := r.just && i == len(r.asks)-1; just || !a.dropped && a.to > now+3600+5 {
			ja4 := a.ja4
			if ja4 == "" {
				ja4 = fingerprintN(99)
			}
			if g := got(a.ip, ja4); actionRank(g) < actionRank(a.action) {
				fail("%s %s gets %q, asked for was %s for %d more seconds", a.ip, a.ja4, g, a.action, a.to-now)
			}
		}
	}
	// Nobody for whom nothing was asked gets more than somebody of the same
	// address is to get now.
	for _, ip := range []string{"203.0.113.60", "::ffff:203.0.113.60", "2001:db8:1:2::1", "2001:db8:1:2::99"} {
		if g, most := got(ip, fingerprintN(99)), strictest[oneClient(ip)]; actionRank(g) > actionRank(most) {
			fail("a client of %s that nothing was asked for gets %q, the strictest asked for there is %q", ip, g, most)
		}
	}
	// Three clients of an address with a ban placed within the day: the address.
	if a := r.asks[max(0, len(r.asks)-1):]; r.just && r.free && a[0].ja4 != "" && !a[0].again {
		ip, action := a[0].ip, a[0].action
		prints, addrs := r.clients(ip, time.Now().Unix())
		if _, placed := r.mgr.onKey(ip, a[0].ja4, ScopeIPJA4, time.Now().Unix()); !placed {
			prints, addrs = 0, 0 // a wider ban covers this one, or the operator's on the fingerprint
		}
		if g := got(ip, fingerprintN(99)); prints >= 3 && actionRank(g) < actionRank(action) {
			fail("after %d fingerprints of %s another gets %q, want %s", prints, ip, g, action)
		}
		if g := got("2001:db8:1:2::99", fingerprintN(99)); addrs >= 3 && actionRank(g) < actionRank(action) {
			fail("after %d addresses of the /64 another gets %q, want %s", addrs, g, action)
		}
	}
	// And few rows, however many clients there were.
	if all, _ := liveRows(r.t, r.mgr); !r.held && all > 24 {
		fail("%d rows", all)
	}
}

// Whatever rules and traps ask for, in whatever order: a client's ban is as strict
// and runs as long as somebody asked for it, nobody else is refused for longer or
// more strictly than somebody on the address asked, three clients widen the ban,
// and the rows stay few.  UNMASK_TEST_BAN_RUNS makes more runs than these, after
// the first UNMASK_TEST_BAN_FIRST.
func TestBansHoldAsTheyWereAsked(t *testing.T) {
	d, _, _ := openMirrorTest(t)
	runs := 25
	if n, err := strconv.Atoi(os.Getenv("UNMASK_TEST_BAN_RUNS")); err == nil {
		runs = n
	}
	actions := []string{"pow_only", "captcha_only", "pow_then_captcha", "deny"}
	first, _ := strconv.Atoi(os.Getenv("UNMASK_TEST_BAN_FIRST"))
	for seed := first + 1; seed <= first+runs; seed++ {
		if _, err := d.Exec(`DELETE FROM unmask_ban WHERE id > 0`); err != nil {
			t.Fatal(err)
		}
		r := &askedRun{t: t, d: d, rnd: rand.New(rand.NewSource(int64(seed)))}
		// Mostly the lengths a new install has.
		long, short := pick2(r.rnd, 86400, 86400, 86400, 7200, 7*86400), int64(pick2(r.rnd, 600, 600, 600, 5400, 2*86400))
		r.mgr = New(d, "", time.Duration(long)*time.Second)
		r.steps = append(r.steps, fmt.Sprintf("run %d", seed))
		pick := func(list ...string) string { return list[r.rnd.Intn(len(list))] }
		rule, trap := pick("deny", "deny", "captcha_only", "pow_only"), pick(actions...)
		if r.rnd.Intn(3) == 0 { // an operator's ban on a fingerprint is read before those on an address
			action := pick(actions...)
			r.steps = append(r.steps, "an operator bans "+fingerprintN(5)+" with "+action)
			if err := r.mgr.AddManualWithScope(context.Background(), "", fingerprintN(5), ScopeJA4Only, "", "op", action, 0); err != nil {
				t.Fatal(err)
			}
		}
		for step := 0; step < 60; step++ {
			ip := pick("203.0.113.60", "203.0.113.60", "::ffff:203.0.113.60", fmt.Sprintf("2001:db8:1:2::%x", 1+r.rnd.Intn(8)))
			ja4 := fingerprintN(r.rnd.Intn(30))
			switch n := r.rnd.Intn(20); {
			case n < 2:
				r.ask(ip, "", "probe_4xx", rule, short)
			case n < 6:
				r.ask(ip, ja4, "probe_4xx", rule, short)
			case n < 13:
				r.ask(ip, ja4, SourceHoneypot, trap, int64(long))
			case n < 15:
				r.ask(ip, ja4, SourceRateLimitAbuse, pick(actions...), int64(pick2(r.rnd, 3600, 7200, 86400)))
			case n < 18:
				r.age(int64(pick2(r.rnd, 60, 500, 700, 1800, 4000, 30000, 80000, 200000)))
			case n == 18 && seed%2 == 0:
				hold := !d.WritesHeld()
				d.HoldWrites(hold)
				r.held = true
				r.steps = append(r.steps, fmt.Sprintf("the writes are held: %t", hold))
			default:
				if !d.WritesHeld() && len(r.mgr.held) > 0 {
					r.mgr.writeHeld()
					r.steps = append(r.steps, "the kept bans are written")
				}
			}
			r.check()
			r.just = false
		}
		d.HoldWrites(false)
	}
}

func pick2(rnd *rand.Rand, list ...int) int { return list[rnd.Intn(len(list))] }
